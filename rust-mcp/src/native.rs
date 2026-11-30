//! Native execution owner. V3 projections are retained; no Python controls this queue.
//! Qualification uses an isolated queue. Production ownership shares the incumbent's mutex.
use crate::{files::{self, hash_bytes}, journal::{Journal,EffectState}, dispatch_mutation::{DispatchMutation,DispatchOwner}, platform::OwnedProcess,
    scheduler::{checked_id, digest, Scheduler}, resident_processes::{ResidentProcesses,StartContext,StartSpec}, Result};
use crate::process_policy::ProcessLimits;
use serde_json::{json, Value};
use std::{collections::{BTreeMap, BTreeSet, HashMap}, fs::{self, File}, io::{Read, Write},
    path::{Path, PathBuf}, sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}}, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

fn now() -> String { chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true) }

#[cfg(windows)]
struct Owner(windows_sys::Win32::Foundation::HANDLE);
#[cfg(windows)]
unsafe impl Send for Owner {}
#[cfg(windows)]
unsafe impl Sync for Owner {}
#[cfg(windows)]
impl Owner {
    fn acquire(name:&str,_:&Path)->Result<Self> {
        use windows_sys::Win32::{Foundation::{CloseHandle,GetLastError,ERROR_ALREADY_EXISTS},System::Threading::CreateMutexW};
        let name:Vec<u16>=name.encode_utf16().chain(Some(0)).collect();
        // Same existence-based fence used by runner_instance.py, not a second owner protocol.
        let handle=unsafe {CreateMutexW(std::ptr::null(),0,name.as_ptr())};
        if handle.is_null() {return Err("native_owner_mutex_unavailable".into());}
        if unsafe {GetLastError()}==ERROR_ALREADY_EXISTS {unsafe {CloseHandle(handle)};return Err("runner_execution_owner_already_active".into());}
        Ok(Self(handle))
    }
}
#[cfg(windows)]
impl Drop for Owner {fn drop(&mut self){unsafe {windows_sys::Win32::Foundation::CloseHandle(self.0);}}}
#[cfg(target_os="linux")]
struct Owner(File);
#[cfg(target_os="linux")]
impl Owner {
    fn acquire(_: &str,root:&Path)->Result<Self>{
        use std::os::unix::fs::OpenOptionsExt;
        let file=fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .mode(0o600).custom_flags(libc::O_NOFOLLOW).open(root.join(".native-owner.lock"))
            .map_err(|e|format!("native_owner_lock_unavailable:{e}"))?;
        crate::platform::lock_file(&file).map_err(|_|"runner_execution_owner_already_active")?;
        Ok(Self(file))
    }
}
#[cfg(not(any(windows,target_os="linux")))]
struct Owner;
#[cfg(not(any(windows,target_os="linux")))]
impl Owner {fn acquire(_: &str,_:&Path)->Result<Self>{Err("native_host_unsupported".into())}}

#[derive(Clone, Debug)]
struct Claims { entries: BTreeSet<String>, lane: String, serialize_lane: bool }
fn effect_path(value:&str,cwd:&Path)->Result<PathBuf> {
    let value=value.replace('\\',"/");let value=value.strip_suffix("/**").unwrap_or(&value);
    if value.contains(['*','?','[','\0']) || value.starts_with("//") {return Err("invalid_effect_path".into());}
    files::job_path(value,cwd)
}
fn canonical_path(value:&str,cwd:&Path)->Result<String> {
    let p=effect_path(value,cwd)?;
    // Resolve existing ancestors so junction aliases cannot evade resource conflicts.
    let mut ancestor=p.clone();let mut suffix=Vec::new();
    // An existing path can still fail to resolve: /proc/<pid>/exe of a process whose binary was replaced
    // stats fine but its link text ends in " (deleted)". Such a leaf has no alias, so keep its literal name
    // and resolve the nearest ancestor that does canonicalize (Dot fault, 14 Nov 2026).
    let mut resolved=loop {
        if let Ok(resolved)=fs::canonicalize(&ancestor){break resolved;}
        suffix.push(ancestor.file_name().ok_or("effect_path_has_no_existing_parent")?.to_owned());ancestor.pop();
    };
    for s in suffix.into_iter().rev(){resolved.push(s);}
    let text=resolved.to_string_lossy().trim_end_matches('/').to_owned();
    #[cfg(windows)] let text=text.trim_start_matches(r"\\?\").replace('\\',"/").trim_end_matches('/').to_lowercase();
    Ok(text)
}
// Atomic replacement follows parent-directory aliases but replaces the leaf itself.
// Directory scopes still name their resolved subtree; file scopes name the entry.
fn canonical_write_path(value:&str,cwd:&Path,directory_scope:bool)->Result<String> {
    let path=effect_path(value,cwd)?;
    if (directory_scope&&path.is_dir())||path.file_name().is_none(){return canonical_path(value,cwd);}
    let parent=path.parent().and_then(Path::to_str).ok_or("effect_path_parent_required")?;
    let parent=canonical_path(parent,cwd)?;
    let text=format!("{parent}/{}",path.file_name().unwrap().to_string_lossy());
    #[cfg(windows)] let text=text.to_lowercase();
    Ok(text)
}
fn split_claim(value:&str)->Option<(&str,&str)> {
    ["workspace:","readpath:"].into_iter().find_map(|prefix|value.strip_prefix(prefix).map(|p|(prefix,p)))
}
fn conflict(a:&str,b:&str)->bool {
    match (split_claim(a),split_claim(b)) {
        (Some(("readpath:",_)),Some(("readpath:",_)))=>false,
        (Some((_,ap)),Some((_,bp)))=>ap==bp||ap.starts_with(&format!("{bp}/"))||bp.starts_with(&format!("{ap}/")),
        _=>a==b,
    }
}
fn in_declared_scope(path:&str,scopes:&[String])->bool {
    scopes.iter().any(|scope|path==scope||path.starts_with(&format!("{scope}/")))
}

const SURFACE_SOURCE_LIMIT:u64=48*1024*1024;
const SURFACE_SOURCES_TOTAL_LIMIT:u64=64*1024*1024;
fn structured_surface_rpc(method:&str)->bool {matches!(method,"browser.act"|"computer.act"|"computer.input")}
struct SurfaceGuard<'a> { owner:&'a str, observed_at:f64, sources:Vec<(&'a str,&'a str)> }
fn surface_guard(job:&Value)->Result<Option<SurfaceGuard<'_>>> {
    let Some(guard)=job.get("surface_guard") else{return Ok(None);};
    if !guard.as_object().is_some_and(|o|o.len()==4)||guard["schema"]!="runner.surface-execution-guard/v1" {
        return Err("surface_execution_guard_shape_invalid".into());
    }
    if job.get("control_action").is_some(){return Err("surface_execution_guard_not_supported_on_control_job".into());}
    let owner=guard["owner_epoch"].as_str().filter(|s|!s.is_empty()&&s.len()<=200&&!s.contains('\0')).ok_or("surface_execution_owner_required")?;
    let observed_at=guard["observed_at"].as_f64().filter(|v|v.is_finite()&&*v>0.0).ok_or("surface_execution_observation_time_required")?;
    let sources=guard["source_preconditions"].as_array().filter(|v|!v.is_empty()&&v.len()<=32).ok_or("surface_execution_bounded_sources_required")?;
    let sources=sources.iter().map(|source| {
        if !source.as_object().is_some_and(|o|o.len()==2){return Err("surface_source_precondition_shape_invalid".into());}
        let path=source["path"].as_str().filter(|p|!p.is_empty()&&p.len()<=32768&&Path::new(p).is_absolute()
            &&!p.contains(['*','?','[','\0'])).ok_or("surface_source_exact_absolute_path_required")?;
        let hash=source["sha256"].as_str().filter(|s|s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit())).ok_or("surface_source_sha256_required")?;
        Ok((path,hash))
    }).collect::<Result<Vec<_>>>()?;
    Ok(Some(SurfaceGuard{owner,observed_at,sources}))
}
impl SurfaceGuard<'_> {
    fn current_owner(&self,owner:&str)->Result<()> {
        if self.owner!=owner{return Err("surface_execution_owner_changed_reobserve".into());}
        let time=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"surface_execution_clock_unavailable")?.as_secs_f64();
        if !(0.0..=300.0).contains(&(time-self.observed_at)){return Err("surface_execution_observation_expired_reobserve".into());}
        Ok(())
    }
}

impl Claims {
    fn compile(job:&Value)->Result<Self> {
        let cwd=Path::new(job["cwd"].as_str().ok_or("cwd_required")?);
        let mut entries=BTreeSet::new();
        let mut authorized_reads=Vec::new();
        let mut authorized_writes=Vec::new();
        for resource in job["resources"].as_array().ok_or("resources_required")? {
            let r=resource.as_str().ok_or("resource_must_be_string")?;
            if let Some((mode,path))=split_claim(r){
                entries.insert(format!("{mode}{}",canonical_path(path,cwd)?));
                if mode=="workspace:"{entries.insert(format!("{mode}{}",canonical_write_path(path,cwd,true)?));}
            }else{entries.insert(r.into());}
        }
        for (mode,prefix) in [("read","readpath:"),("write","workspace:")] {
            for path in job["touches"][mode].as_array().ok_or("effect_arrays_required")? {
                let path=path.as_str().ok_or("effect_path_required")?;
                let target=canonical_path(path,cwd)?;
                authorized_reads.push(target.clone());
                if mode=="write" {
                    let entry=canonical_write_path(path,cwd,true)?;
                    authorized_writes.push(entry.clone());
                    entries.insert(format!("{prefix}{entry}"));
                }
                // Retain referent claims for reads and existing resource-lock semantics.
                entries.insert(format!("{prefix}{target}"));
            }
        }
        if let Some(guard)=surface_guard(job)? {
            let mut seen=BTreeSet::new();
            for (path,_) in guard.sources {
                let target=canonical_path(path,cwd)?;
                if !in_declared_scope(&target,&authorized_reads)&&!in_declared_scope(&target,&authorized_writes){
                    return Err("surface_source_read_not_authorized_by_declared_touches".into());
                }
                if !seen.insert(target.clone()){return Err("surface_source_precondition_duplicate".into());}
                entries.insert(format!("readpath:{target}"));
            }
        }
        // Lock inference is not authorization. Structured effects must be covered
        // by caller-declared touches, not merely auto-added to resource locks.
        for operation in job["operations"].as_array().ok_or("operations_required")? {
            if operation["type"]=="rpc" && matches!(operation["method"].as_str(),Some("machine.fs.stat_many"|"machine.fs.read_many")) {
                let paths=if operation["method"]=="machine.fs.stat_many"{files::stat_paths(&operation["params"])?}
                    else{files::read_many_paths(&operation["params"])?};
                for path in paths {
                    files::host_path(path)?;
                    let target=canonical_path(path,cwd)?;
                    if !in_declared_scope(&target,&authorized_reads) && !in_declared_scope(&target,&authorized_writes){
                        return Err("structured_effect_not_authorized_by_declared_touches".into());
                    }
                    entries.insert(format!("readpath:{target}"));
                }
                continue;
            }
            let (mode,path)=match operation["type"].as_str() {
                Some("read_file")=>(Some("readpath:"),operation["path"].as_str()),
                Some("write_file")=>(Some("workspace:"),operation["path"].as_str()),
                Some("rpc")=>match operation["method"].as_str(){Some("machine.fs.read_text"|"machine.fs.read_range")=>(Some("readpath:"),operation["params"]["path"].as_str()),Some("machine.fs.write_text")=>(Some("workspace:"),operation["params"]["path"].as_str()),_=>(None,None)},
                _=>(None,None),
            };
            if let (Some(mode),Some(path))=(mode,path){
                let target=if mode=="workspace:"{canonical_write_path(path,cwd,false)?}else{canonical_path(path,cwd)?};
                let allowed=if mode=="workspace:" {in_declared_scope(&target,&authorized_writes)}
                    else {in_declared_scope(&target,&authorized_reads) || in_declared_scope(&target,&authorized_writes)};
                if !allowed{return Err("structured_effect_not_authorized_by_declared_touches".into());}
                entries.insert(format!("{mode}{target}"));
            }
        }
        if job["read_only"]==true && entries.iter().any(|s|s.starts_with("workspace:")){return Err("read_only_job_has_write_effect".into());}
        if job["read_only"]!=true && entries.is_empty(){entries.insert(format!("workspace:{}",canonical_path(job["cwd"].as_str().unwrap(),cwd)?));}
        let lane=job["lane"].as_str().ok_or("lane_required")?.to_owned();
        Ok(Self{entries,lane,serialize_lane:job["serialize_lane"]==true||job.get("control_action").is_some()})
    }
    fn conflicts(&self,other:&Self)->bool {
        (self.lane==other.lane&&(self.serialize_lane||other.serialize_lane))||self.entries.iter().any(|a|other.entries.iter().any(|b|conflict(a,b)))
    }

    // Explain the same predicate used by admission. Bound detail expansion;
    // the blocking job IDs are collected separately and are never inferred.
    fn explain_conflicts(&self,other:&Self,owner:&str,reasons:&mut QueueReasons) {
        if self.lane==other.lane&&(self.serialize_lane||other.serialize_lane) {
            reasons.push(json!({"kind":"serialized_lane","blocking_job_id":owner,"lane":self.lane}));
        }
        for requested in &self.entries {
            for held in &other.entries {
                if !conflict(requested,held){continue;}
                let detail=match (split_claim(requested),split_claim(held)) {
                    (Some((a,ap)),Some((b,bp)))=>json!({"kind":"file_conflict","blocking_job_id":owner,
                        "requested":{"access":if a=="readpath:"{"read"}else{"write"},"path":ap},
                        "held":{"access":if b=="readpath:"{"read"}else{"write"},"path":bp}}),
                    _=>json!({"kind":"resource_conflict","blocking_job_id":owner,"resource":requested}),
                };
                if !reasons.push(detail){return;}
            }
        }
    }
}

const QUEUE_DETAIL_LIMIT:usize=64;
const QUEUE_REASON_BYTES:usize=64*1024;
const QUEUE_SNAPSHOT_BYTES:usize=256*1024;
#[derive(Default)]
struct QueueReasons {items:Vec<Value>,bytes:usize,truncated:bool}
impl QueueReasons {
    fn push(&mut self,value:Value)->bool {
        let bytes=value.to_string().len();
        if self.items.len()>=QUEUE_DETAIL_LIMIT||self.bytes.saturating_add(bytes)>QUEUE_REASON_BYTES {self.truncated=true;return false;}
        self.bytes+=bytes;
        self.items.push(value);true
    }
    fn is_empty(&self)->bool {self.items.is_empty()&&!self.truncated}
    fn explanation(self,admission:&str,owners:BTreeSet<String>)->Value {
        let owners_truncated=owners.len()>QUEUE_DETAIL_LIMIT;
        json!({"observed_at":now(),"admission":admission,"blocked_by":self.items,
            "blocking_job_ids":owners.into_iter().take(QUEUE_DETAIL_LIMIT).collect::<Vec<_>>(),
            "blocking_job_ids_truncated":owners_truncated,"reasons_truncated":self.truncated,
            "status_snapshot":true,"note":"Queue status snapshot. Runner execution remains enabled; this report does not submit work or reserve capacity."})
    }
}
struct QueueObservation {
    active:Vec<(String,Claims)>,controls:BTreeMap<String,Value>,fatal:Option<String>,stopping:bool,
}

struct Active { claims:Claims, cancel:Arc<AtomicBool>, handle:tokio::task::JoinHandle<()> }
// A proof is specific to the current native owner; replayed receipts and pings
// never create a new proof. Expiration prevents an old success masking a stall.
const EXECUTOR_PROOF_TTL:Duration=Duration::from_secs(600);
struct ExecutorProof {job_id:String, finished_at:String, at:Instant}
struct Inner {
    pending_settlements:Mutex<std::collections::VecDeque<String>>,
    settlement_worker:Mutex<Option<tokio::task::JoinHandle<()>>>,
    last_settlement_retry:Mutex<Instant>,
    #[cfg(target_os="linux")]
    execution_authority:Option<crate::LinuxExecutionAuthority>,
    root:PathBuf,journal:Journal,dispatch_owner:DispatchOwner,owner_id:String,_owner:Owner,max_workers:usize,dispatch:tokio::sync::Mutex<()>,active:Mutex<HashMap<String,Active>>,fatal:Mutex<Option<String>>,stopping:AtomicBool,legacy_state:Mutex<Value>,last_heartbeat:Mutex<Instant>,heartbeat_error:Mutex<Option<String>>,executor_proof:Mutex<Option<ExecutorProof>>,resident_processes:ResidentProcesses,
    #[cfg(target_os="linux")] production_enabled:bool,
    #[cfg(all(test,windows))]
    admission_pause:Mutex<Option<Arc<admission_tests::AdmissionPause>>>,
}
#[derive(Clone)]
pub struct NativeRuntime {inner:Arc<Inner>}

#[cfg(all(test,windows))]
#[path="native_admission_tests.rs"]
mod admission_tests;

impl NativeRuntime {
    /// Isolated executable fixture. Never consumes a deployed Runner queue.
    pub fn qualification(root:PathBuf,max_workers:usize)->Result<Self> {
        let name=Self::qualification_name(&root)?;
        Self::open(root,max_workers,&name)
    }

    fn qualification_name(root:&Path)->Result<String> {
        let forbidden=["runner_mcp.py","runner_v3.py"];
        if forbidden.iter().any(|p|root.join(p).exists()) || (root.join(".runner_state.json").exists()&&!root.join("native-runtime.sqlite").exists()){return Err("qualification_must_not_use_a_live_runner_root".into());}
        let temp=std::env::temp_dir().canonicalize().map_err(|_|"temp_root_unavailable")?;
        let canonical=root.canonicalize().map_err(|_|"qualification_root_must_exist")?;
        if !canonical.starts_with(&temp){return Err("qualification_requires_isolated_os_temp_directory".into());}
        let name=format!(r"Local\RunnerNativeQualification-{}",&hash_bytes(canonical.to_string_lossy().to_lowercase().as_bytes())[..24]);
        Ok(name)
    }

    /// Exercises host composition only in an isolated queue; never enables production.
    #[cfg(target_os="linux")]
    pub fn qualification_with_authority(root:PathBuf,max_workers:usize,authority:crate::LinuxExecutionAuthority)->Result<Self> {
        let name=Self::qualification_name(&root)?;
        let owner=authority.owner.clone();
        Self::open_inner(root,max_workers,&name,owner,Some(authority))
    }

    /// Production activation must release the incumbent owner through its supervisor first.
    pub fn production(root:PathBuf,max_workers:usize)->Result<Self> {
        #[cfg(target_os="linux")]
        {
            // This public constructor is also callable without Config::load.
            // Refuse before acquiring the queue, opening a journal, recovering
            // work, or publishing a heartbeat. The optional per-job Dispatch
            // guard cannot supply the missing mandatory production authority.
            let _=(root,max_workers);
            Err(crate::config::LINUX_PRODUCTION_AUTHORITY_UNBOUND.into())
        }
        #[cfg(not(target_os="linux"))]
        {
            if !root.join("inbox").is_dir()||!root.join("archive").is_dir()||!root.join("outbox").is_dir(){return Err("existing_runner_queue_required".into());}
            Self::open(root,max_workers,r"Local\ChatGPTRunnerResident")
        }
    }

    #[cfg(target_os="linux")]
    pub(crate) fn production_with_authority(root:PathBuf,max_workers:usize,authority:crate::LinuxExecutionAuthority)->Result<Self> {
        authority.require_production_binding()?;
        if !root.join("inbox").is_dir()||!root.join("archive").is_dir()||!root.join("outbox").is_dir(){return Err("existing_runner_queue_required".into());}
        let owner=authority.owner.clone();
        Self::open_inner(root,max_workers,"ChatGPTRunnerResident",owner,Some(authority))
    }

    fn open(root:PathBuf,max_workers:usize,mutex_name:&str)->Result<Self> {
        Self::open_inner(root,max_workers,mutex_name,DispatchOwner::configured(),
            #[cfg(target_os="linux")] None)
    }

    fn open_inner(root:PathBuf,max_workers:usize,mutex_name:&str,dispatch_owner:DispatchOwner,
        #[cfg(target_os="linux")] execution_authority:Option<crate::LinuxExecutionAuthority>)->Result<Self> {
        let owner=Owner::acquire(mutex_name,&root)?;
        for p in ["inbox","archive","outbox"]{fs::create_dir_all(root.join(p)).map_err(|e|e.to_string())?;}
        let legacy_path=root.join(".runner_state.json");
        let legacy_state=if legacy_path.exists(){serde_json::from_slice::<Value>(&fs::read(&legacy_path).map_err(|e|e.to_string())?).map_err(|_|"legacy_job_state_invalid_no_replay")?}
            else{json!({"claimed_job_ids":[],"completed_job_ids":[]})};
        for key in ["claimed_job_ids","completed_job_ids"]{
            if !legacy_state[key].as_array().is_some_and(|a|a.iter().all(Value::is_string)){return Err("legacy_job_history_invalid_no_replay".into());}
        }
        let journal=Journal::open(&root.join("native-runtime.sqlite"))?;
        #[cfg(target_os="linux")]
        let production_enabled=mutex_name=="ChatGPTRunnerResident" && execution_authority.is_some();
        let runtime=Self{inner:Arc::new(Inner{
            #[cfg(target_os="linux")] execution_authority,
            #[cfg(target_os="linux")] production_enabled,
            pending_settlements:Mutex::new(std::collections::VecDeque::new()),settlement_worker:Mutex::new(None),last_settlement_retry:Mutex::new(Instant::now()-Duration::from_secs(1)),
            root,journal,dispatch_owner,owner_id:uuid::Uuid::new_v4().to_string(),_owner:owner,max_workers,dispatch:tokio::sync::Mutex::new(()),active:Mutex::new(HashMap::new()),fatal:Mutex::new(None),stopping:AtomicBool::new(false),legacy_state:Mutex::new(legacy_state),last_heartbeat:Mutex::new(Instant::now()-Duration::from_secs(2)),heartbeat_error:Mutex::new(None),executor_proof:Mutex::new(None),resident_processes:ResidentProcesses::default(),
            #[cfg(all(test,windows))]
            admission_pause:Mutex::new(None),
        })};
        // Rebuild only committed file projections, never their underlying operations.
        let mut cursor=String::new();
        loop {
            let page=runtime.inner.journal.committed_after(&cursor)?;
            if page.is_empty(){break;}
            for (id,job,receipt) in page {
                publish_immutable(&runtime.inner.root.join("archive").join(format!("{id}.json")),original(&job))?;
                publish_immutable(&runtime.inner.root.join("outbox").join(format!("{id}.json")),&receipt)?;
                // Settle historical receipts on the background worker: one owner
                // bridge call per job must not delay serving by minutes.
                let unsettled=match DispatchMutation::from_job(&job) {
                    Ok(Some(binding))=>binding.needs_settlement(&runtime.inner.journal).unwrap_or(true),
                    Ok(None)=>false, Err(_)=>true,
                };
                if unsettled { if let Ok(mut pending)=runtime.inner.pending_settlements.lock(){pending.push_back(id.clone());} }
                cursor=id;
            }
        }
        for job in runtime.inner.journal.interrupted()? {
            let recorded=DispatchMutation::from_job(&job)?.map(|binding|binding.recorded(&runtime.inner.journal)).transpose()?.flatten();
            let receipt=match recorded {Some(EffectState::Completed(receipt))=>receipt,
                _=>runtime.receipt(&job,"interrupted",vec![],Some("Previous owner ended during execution; reconcile effects before retry".into()),now())};
            runtime.finish(&job,&receipt)?;
            runtime.reconcile_dispatch_effect(&job);
        }
        runtime.import_controls()?;runtime.heartbeat()?;Ok(runtime)
    }

    fn import_controls(&self)->Result<()> {
        let path=self.inner.root.join(".runner_control_state.json");
        if path.exists(){let v:Value=serde_json::from_slice(&fs::read(path).map_err(|e|e.to_string())?).map_err(|_|"legacy_control_state_invalid")?;
            let lanes=v["paused_lanes"].as_array().ok_or("legacy_paused_lanes_invalid")?.iter()
                .map(|lane|lane.as_str().ok_or_else(||"legacy_lane_invalid".to_string())).collect::<Result<Vec<_>>>()?;
            self.inner.journal.import_controls(v["dispatch_draining"]==true,&lanes)?;}
        self.export_controls()
    }
    fn export_controls(&self)->Result<()> {
        let controls=self.inner.journal.controls()?;
        let lanes:Vec<String>=controls.iter().filter_map(|(k,v)|if *v==true{k.strip_prefix("pause:").map(str::to_owned)}else{None}).collect();
        write_atomic(&self.inner.root.join(".runner_control_state.json"),json!({"dispatch_draining":self.inner.journal.control("draining",None)?==true,"paused_lanes":lanes,"updated_at":now()}).to_string().as_bytes())
    }
    fn legacy_mark(&self,id:&str,completed:bool)->Result<()> {
        let mut state=self.inner.legacy_state.lock().map_err(|_|"legacy_state_lock_poisoned")?;
        let claims=state["claimed_job_ids"].as_array_mut().ok_or("legacy_claims_invalid")?;
        claims.retain(|v|v.as_str()!=Some(id));if !completed {claims.push(json!(id));}
        if completed {let done=state["completed_job_ids"].as_array_mut().ok_or("legacy_completions_invalid")?;if !done.iter().any(|v|v.as_str()==Some(id)){done.push(json!(id));}}
        state["updated_at"]=json!(now());write_atomic(&self.inner.root.join(".runner_state.json"),state.to_string().as_bytes())
    }
    fn legacy_known(&self,id:&str)->Result<bool> {
        let state=self.inner.legacy_state.lock().map_err(|_|"legacy_state_lock_poisoned")?;
        Ok(["claimed_job_ids","completed_job_ids"].iter().any(|k|state[*k].as_array().is_some_and(|a|a.iter().any(|v|v.as_str()==Some(id)))))
    }
    fn validate(job:&Value)->Result<()> {
        Scheduler::validate(job)?;
        DispatchMutation::from_job(job)?;
        Claims::compile(job)?;
        if let Some(deps)=job.get("depends_on") {
            for id in deps.as_array().ok_or("dependencies_must_be_array")? {
                checked_id(id.as_str().ok_or("dependency_id_required")?)?;
                if id==&job["id"]{return Err("job_cannot_depend_on_itself".into());}
            }
        }
        for operation in job["operations"].as_array().unwrap() {
            if let Some(timeout)=operation.get("timeout_seconds") {if !timeout.as_u64().is_some_and(|s|(1..=3600).contains(&s)){return Err("operation_deadline_invalid".into());}}
            match operation["type"].as_str().unwrap_or("") {
                "write_file"=>{if !operation["content"].is_string(){return Err("write_content_required".into());}files::job_path(operation["path"].as_str().ok_or("file_path_required")?,Path::new(job["cwd"].as_str().unwrap()))?;},
                "read_file"=>{files::job_path(operation["path"].as_str().ok_or("file_path_required")?,Path::new(job["cwd"].as_str().unwrap()))?;},
                "exec"=>{let _=ProcessLimits::from_operation(operation)?;let _=requested_output_limit(operation)?;let argv=operation["argv"].as_array().filter(|v|!v.is_empty()).ok_or("exec_argv_required")?;
                    if !argv.iter().all(|v|v.as_str().is_some_and(|s|!s.is_empty()&&!s.contains('\0'))){return Err("exec_argv_invalid".into());}
                    resolve_executable(argv[0].as_str().unwrap())?;},
                "rpc"=>{if structured_surface_rpc(operation["method"].as_str().unwrap_or("")){return Err("structured_surface_rpc_requires_native_surface_endpoint".into());}
                    if !operation["method"].as_str().is_some_and(|s|!s.is_empty()&&!s.contains('\0'))||operation.get("params").is_some_and(|p|!p.is_object()&&!p.is_null()){return Err("invalid_rpc_method_or_parameters".into());}
                    if operation["method"]=="machine.process.start_hidden"{start_hidden_spec(operation,Path::new(job["cwd"].as_str().unwrap()),job["read_only"]==true)?;}},
                "git_status"|"git_diff"|"apply_patch"=>{resolve_executable(native_git())?;},
                _=>return Err("native_operation_not_supported".into())
            }
        }
        Ok(())
    }

    #[cfg(target_os="linux")]
    pub(crate) fn requires_execution_authority(&self)->bool {self.inner.execution_authority.is_some()}

    /// Exact retained job provenance for a pending tool response. File
    /// projections and a caller's task/lane labels cannot supply this identity.
    #[cfg(target_os="linux")]
    pub(crate) fn context_job(&self,id:&str,principal:&str)->Result<Value> {
        checked_id(id)?;
        if self.inner.stopping.load(Ordering::SeqCst) {return Err("context_receive_native_owner_stopping".into());}
        let job=self.inner.journal.job_envelope(id)?.ok_or("context_receive_job_not_retained")?;
        if job["id"]!=id || job["execution_guard"]["provider"]["principal"]!=principal {
            return Err("context_receive_job_principal_mismatch".into());
        }
        let lane=job["lane"].as_str().filter(|s|!s.is_empty()).ok_or("context_receive_job_lane_missing")?;
        if self.inner.journal.control(&format!("cancel:{id}"),None)?==true
            || self.inner.journal.control(&format!("pause:{lane}"),None)?==true {
            return Err("context_receive_job_held_or_cancelled".into());
        }
        let authority=self.inner.execution_authority.as_ref().ok_or("context_receive_native_authority_required")?;
        let canonical=authority.context_job_binding(&job,principal)?;
        let conversation=match &canonical["epoch"]["conversationId"] {
            Value::String(value) if !value.is_empty()=>value.clone(),
            Value::Number(value) if value.as_u64().is_some_and(|n|n>0)=>value.to_string(),
            _=>return Err("context_receive_canonical_owner_invalid".into()),
        };
        let owner_generation=digest(&json!([self.inner.owner_id,canonical]))?;
        let identity_fence=json!({"native_owner_epoch":self.inner.owner_id,"canonical_owner":canonical,
            "job_sha256":digest(original(&job))?,"guard_sha256":digest(&job["execution_guard"])?});
        Ok(json!({"job_id":id,"task_id":authority.task_id(),"lane_id":lane,
            "owner_id":format!("dispatch-conversation:{conversation}"),"owner_generation":owner_generation,
            "identity_evidence_ref":format!("runner:job:{id}"),"identity_fence":identity_fence,
            "job_result":files::public(self.inner.journal.job(id)?)}))
    }

    /// The origin job is independently authorised; its optional source field is
    /// only a locator for work_source's independent human-record verifier.
    #[cfg(target_os="linux")]
    pub(crate) fn context_human_source(&self,id:&str,principal:&str)->Result<Value> {
        let snapshot=self.context_job(id,principal)?;
        let job=self.inner.journal.job_envelope(id)?.ok_or("context_receive_job_not_retained")?;
        if snapshot["identity_fence"]["job_sha256"]!=digest(original(&job))? {
            return Err("context_human_source_job_changed".into());
        }
        let source=job.get("human_source").filter(|v|!v.is_null()).ok_or("context_human_source_not_retained")?;
        Ok(json!({"human_source":source,"identity_fence":snapshot["identity_fence"]}))
    }

    #[cfg(target_os="linux")]
    fn compose_submission(&self,source:&Value,principal:Option<&str>)->Result<Value> {
        let Some(authority)=&self.inner.execution_authority else{
            return if principal.is_some(){Err("resident_repl_dispatch_authority_required".into())}else{Ok(source.clone())};
        };
        if source.get("execution_guard").is_some(){return Err("dispatch_authority_caller_guard_forbidden".into());}
        // Reconciliation must not depend on a former executable still existing.
        if source["version"]!=3{return Err("v3_required".into());}
        let id=checked_id(source["id"].as_str().ok_or("job_id_required")?)?;
        let old=self.inner.journal.job_envelope(id)?;
        let old=match old {Some(job)=>Some(job),None=>{
            let archive=self.inner.root.join("archive").join(format!("{id}.json"));
            match fs::read(archive) {
                Ok(bytes)=>Some(serde_json::from_slice(&bytes).map_err(|_|"archive_invalid_no_replay")?),
                Err(error) if error.kind()==std::io::ErrorKind::NotFound=>None,
                Err(error)=>return Err(error.to_string()),
            }
        }};
        if let Some(old)=old {
            let mut plain=original(&old).clone();
            plain.as_object_mut().ok_or("job_object_required")?.remove("execution_guard");
            if digest(&plain)?!=digest(source)?{return Err("job_id_already_bound_to_different_work".into());}
            authority.binding(&old)?;
            if principal.is_some_and(|caller|old["execution_guard"]["provider"]["principal"]!=caller) {
                return Err("resident_repl_job_owner_mismatch".into());
            }
            return Ok(old); // Reconcile the admitted grant; never mint a replacement after restart.
        }
        Self::validate(source)?;
        crate::LinuxExecutionAuthority::bounded(source)?;
        let composed=authority.compose(source)?;
        if principal.is_some_and(|caller|composed["execution_guard"]["provider"]["principal"]!=caller) {
            return Err("resident_repl_job_owner_mismatch".into());
        }
        Ok(composed)
    }

    #[cfg(target_os="linux")]
    pub(crate) fn require_workspace_task(&self,task:&str)->Result<()> {
        if self.inner.stopping.load(Ordering::SeqCst){return Err("native_runtime_is_stopping".into());}
        if let Some(authority)=&self.inner.execution_authority {
            if authority.task_id()!=task{return Err("workspace_task_owner_mismatch".into());}
            // A logical workspace grants no effect or kernel lifetime; those keep their own admission.
            authority.current_binding()?;
        }
        Ok(())
    }

    fn matches_submission(&self,source:&Value,job:&Value)->Result<bool> {
        #[cfg(target_os="linux")]
        if self.requires_execution_authority() && source.get("execution_guard").is_none() && job.get("execution_guard").is_some() {
            return Ok(digest(source)?==digest(&job["execution_guard"]["arguments"]["envelope"])?);
        }
        Ok(digest(source)?==digest(original(job))?)
    }

    fn dispatch_binding(&self,job:&Value)->Result<Option<DispatchMutation>> {
        #[cfg(target_os="linux")]
        if let Some(authority)=&self.inner.execution_authority{return authority.binding(job).map(Some);}
        DispatchMutation::from_job(job)
    }

    fn acquire_dispatch(&self,binding:&DispatchMutation,cancel:&AtomicBool)->Result<crate::dispatch_mutation::DispatchLock> {
        #[cfg(target_os="linux")]
        if let Some(authority)=&self.inner.execution_authority{return authority.acquire(binding,cancel);}
        binding.acquire(&self.inner.dispatch_owner,cancel)
    }

    fn reconcile_dispatch_effect(&self, job:&Value) {
        let result=(|| -> Result<()> {
            let Some(binding)=DispatchMutation::from_job(job)? else{return Ok(());};
            #[cfg(target_os="linux")]
            if let Some(authority)=&self.inner.execution_authority {
                return authority.settle(&binding,&self.inner.journal);
            }
            binding.settle(&self.inner.dispatch_owner,&self.inner.journal)
        })();
        // A degraded owner must not suppress cancellation/results. The existing
        // tick retries receipts on one bounded worker, never the underlying effect.
        if let Some(id)=job["id"].as_str() {
            if let Ok(mut pending)=self.inner.pending_settlements.lock() {
                // Log a job's settlement failure once, with its cause; retries rotate
                // the same entry rather than re-announcing it every tick.
                match &result {
                    Err(error) if !pending.iter().any(|queued|queued==id) => {
                        pending.push_back(id.into());eprintln!("dispatch_effect_settlement_pending:{id}:{error}");}
                    Err(_) => {pending.retain(|queued|queued!=id);pending.push_back(id.into());}
                    Ok(()) => pending.retain(|queued|queued!=id),
                }
            }
        }
    }

    fn retry_dispatch_settlement(&self) {
        let Ok(mut worker)=self.inner.settlement_worker.lock() else{return;};
        if worker.as_ref().is_some_and(|handle|!handle.is_finished()){return;}
        if self.inner.pending_settlements.lock().map_or(true,|pending|pending.is_empty()){return;}
        let runtime=self.clone();
        // Drain the backlog in one worker run; stop at the first entry that stays
        // queued (a failure rotates it to the back) and resume on a later tick.
        *worker=Some(tokio::task::spawn_blocking(move || loop {
            let Some(id)=runtime.inner.pending_settlements.lock().ok().and_then(|pending|pending.front().cloned()) else{return;};
            match runtime.inner.journal.job_envelope(&id) {
                Ok(Some(job))=>runtime.reconcile_dispatch_effect(&job),
                _=>{if let Ok(mut pending)=runtime.inner.pending_settlements.lock(){pending.retain(|queued|queued!=&id);pending.push_back(id.clone());}},
            }
            if runtime.inner.stopping.load(Ordering::SeqCst)
                || runtime.inner.pending_settlements.lock().map_or(true,|pending|pending.iter().any(|queued|queued==&id)) {return;}
        }));
    }

    pub fn submit(&self,source:&Value)->Result<Value> {
        self.submit_inner(source, #[cfg(target_os="linux")] None)
    }

    #[cfg(target_os="linux")]
    pub(crate) fn submit_resident_effect(&self,source:&Value,principal:&str)->Result<Value> {
        self.submit_inner(source,Some(principal))
    }

    fn submit_inner(&self,source:&Value,#[cfg(target_os="linux")] principal:Option<&str>)->Result<Value> {
        if source.get("_native_original_envelope").is_some(){return Err("reserved_native_envelope_field".into());}
        #[cfg(target_os="linux")]
        if self.requires_execution_authority() && self.inner.stopping.load(Ordering::SeqCst){return Err("native_runtime_is_stopping".into());}
        #[cfg(target_os="linux")]
        if self.requires_execution_authority() && source["control_action"]=="cancel" {
            if principal.is_some(){return Err("resident_repl_stop_requires_explicit_job_cancel".into());}
            return self.submit_stop(source);
        }
        #[cfg(target_os="linux")]
        if self.requires_execution_authority() && ["stop_guard","stop_verifier","stop_capability"].iter().any(|k|source.get(*k).is_some()) {return Err("dispatch_authority_reserved_field_forbidden".into());}
        #[cfg(target_os="linux")]
        let composed=self.compose_submission(source,principal)?;
        #[cfg(target_os="linux")]
        let source=&composed;
        let normalized=normalize_legacy(source)?;let job=&normalized;
        if self.inner.stopping.load(Ordering::SeqCst){return Err("native_runtime_is_stopping".into());}
        let id=job["id"].as_str().ok_or("job_id_missing")?;checked_id(id)?;
        if self.legacy_known(id)? {if let Some(old)=Scheduler::new(self.inner.root.clone())?.envelope(id)? {if !self.matches_submission(&old,job)?{return Err("job_id_already_bound_to_different_work".into());}}let mut v=self.result(id)?;v["reused_request"]=json!(true);return Ok(v);}
        Self::validate(job)?;
        if let Some(guard)=surface_guard(job)?{guard.current_owner(&self.inner.owner_id)?;}
        // Reconcile existing V3 receipts before adding anything to a native queue.
        let scheduler=Scheduler::new(self.inner.root.clone())?;
        let id=job["id"].as_str().unwrap();let existing=scheduler.result(id,Some(&digest(original(job))?))?;
        if existing["terminal"]==true {let mut v=existing;v["reused_request"]=json!(true);return Ok(v);}
        if let Some(previous)=scheduler.envelope(id)? {
            if !self.matches_submission(&previous,job)? {return Err("job_id_already_bound_to_different_v3_work".into());}
        }
        if let Some(error)=self.inner.fatal.lock().map_err(|_|"fatal_lock_poisoned")?.clone(){return Err(error);}
        // Recheck admission under the same canonical owner used at effect time.
        #[cfg(target_os="linux")]
        let _admission=match &self.inner.execution_authority {
            Some(authority)=>Some(authority.admission(&authority.binding(job)?,&AtomicBool::new(false))?),
            None=>None,
        };
        // Reserve the immutable envelope before making a job executable. A failed
        // archive check must never leave runnable work behind in the journal.
        if self.inner.root.join("archive").join(format!("{id}.json")).exists() && self.inner.journal.job(id)?["status"]=="not_found" {return Err("archived_effect_unknown_reconcile_before_retry".into());}
        publish_immutable(&self.inner.root.join("archive").join(format!("{id}.json")),original(job))?;
        self.inner.journal.enqueue(job)
    }

    /// Stop one exact owned target under the current authenticated request.
    /// This does not mint another Dispatch mutation or wait for the writer
    /// fence held by the target.
    #[cfg(target_os="linux")]
    fn submit_stop(&self,source:&Value)->Result<Value> {
        let prepared=(||->Result<Value>{
            Self::validate(source)?;
            let fields=source.as_object().ok_or("dispatch_stop_denied")?;
            if fields.keys().any(|key|!matches!(key.as_str(),"version"|"id"|"task"|"lane"|"cwd"|
                "read_only"|"control"|"control_action"|"target_job_id"|"capture_git_state"|
                "touches"|"resources"|"operations"|"human_source"|"priority"))
                || !DispatchMutation::is_owned_cancel(source) || source["control"]!=true
                || source["read_only"]!=false || source["capture_git_state"]!=false
                || source["touches"]!=json!({"read":[],"write":[]}) {
                return Err("dispatch_stop_denied".into());
            }
            let id=source["id"].as_str().ok_or("dispatch_stop_denied")?;
            let target_id=source["target_job_id"].as_str().ok_or("dispatch_stop_denied")?;
            if source["resources"]!=json!([format!("runner-job:{target_id}")]) {
                return Err("dispatch_stop_denied".into());
            }
            let authority=self.inner.execution_authority.as_ref().ok_or("dispatch_stop_denied")?;
            let caller=authority.authorize_stop_request(source)?;
            let target=self.inner.journal.job_envelope(target_id)?.ok_or("dispatch_stop_denied")?;
            let mut guard=authority.stop_guard(source,&target,&caller)?;
            if let Some(stored)=self.inner.journal.job_envelope(id)? {
                if digest(original(&stored))?!=digest(source)?
                    || stored["stop_guard"]["schema"]!="runner.dispatch-stop/v1"
                    || ["task_id","caller_principal","owner_sha256"].iter()
                        .any(|key|stored["stop_guard"][*key]!=guard[*key])
                    || ["job_id","job_sha256","execution_guard_sha256"].iter()
                        .any(|key|stored["stop_guard"]["target"][*key]!=guard["target"][*key]) {
                    return Err("dispatch_stop_denied".into());
                }
                return Ok(stored);
            }
            guard["requested_unix"]=json!(SystemTime::now().duration_since(UNIX_EPOCH)
                .map_err(|_|"stop_clock_unavailable")?.as_secs());
            let mut stop=source.clone();
            stop["stop_guard"]=guard;
            // Generated admission evidence never changes caller retry identity.
            stop["_native_original_envelope"]=source.clone();
            Ok(stop)
        })().map_err(|_|"dispatch_stop_denied".to_string())?;
        let id=prepared["id"].as_str().unwrap();
        let target=prepared["target_job_id"].as_str().unwrap();
        publish_immutable(&self.inner.root.join("archive").join(format!("{id}.json")),original(&prepared))?;
        let record=json!({"request":id,"target_job_sha256":prepared["stop_guard"]["target"]["job_sha256"],
            "owner_sha256":prepared["stop_guard"]["owner_sha256"]});
        let admitted=self.inner.journal.admit_stop(&prepared,target,&record)?;
        self.apply_recorded_stop(target)?;
        let stored=self.inner.journal.job_envelope(id)?.ok_or("admitted_stop_missing_reconcile")?;
        if self.inner.journal.job(id)?["terminal"]!=true { self.settle_stop(&stored)?; }
        let mut result=self.result(id)?;
        result["reused_request"]=admitted["reused_request"].clone();
        Ok(result)
    }

    /// Set the in-memory token of a target whose durable stop is recorded. Idempotent; also repairs a
    /// stop job found pending after a restart or an interrupted admission.
    #[cfg(target_os="linux")]
    fn apply_recorded_stop(&self,target:&str)->Result<()> {
        if self.inner.journal.job(target)?["terminal"]==true{return Ok(());}
        self.cancel_unchecked(target)
    }

    /// Complete a stop job only from the target's durable terminal receipt, within a bounded window.
    /// The stop itself stays enforced if acknowledgement is late; this only reports it.
    #[cfg(target_os="linux")]
    fn settle_stop(&self,job:&Value)->Result<()> {
        let target=job["target_job_id"].as_str().ok_or("cancel_target_required")?;
        let guard=&job["stop_guard"];
        let id=job["id"].as_str().ok_or("job_id_required")?;
        let state=self.inner.journal.job(target)?;
        // A caller-looking guard is never authority, even when the target is
        // already terminal. Every admitted stop keeps its own durable provenance.
        let record=self.inner.journal.control(&format!("stop-request:{id}"),None)?;
        if record["request"]!=id || record["target"]!=target
            || record["request_sha256"]!=digest(original(job))? {
            return self.finish(job,&self.receipt(job,"rejected",vec![],Some("dispatch_stop_denied".into()),now()));
        }
        if state["terminal"]!=true { self.apply_recorded_stop(target)?; }
        if state["terminal"]==true {
            let receipt=&state["receipt"];
            let result=json!({"stop_acknowledged":true,"cancel_requested":guard["target"]["terminal_at_request"]!=true,
                "target_job_id":target,"target_status":receipt["status"],"target_stopped":receipt["status"]=="cancelled",
                "target_receipt_sha256":digest(receipt)?});
            return self.finish(job,&self.receipt(job,"completed",vec![json!({"type":"control","result":result,"exit_code":0,"error":null})],None,now()));
        }
        let requested=guard["requested_unix"].as_u64().unwrap_or(0);
        let age=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d|d.as_secs()).unwrap_or(0).saturating_sub(requested);
        if age>STOP_ACK_SECONDS {
            return self.finish(job,&self.receipt(job,"failed",vec![],Some("stop_ack_timeout_stop_remains_enforced".into()),now()));
        }
        Ok(())
    }

    pub fn result(&self,id:&str)->Result<Value> {
        let mut result=self.inner.journal.job(id)?;
        if result["status"]=="queued" {
            let diagnostics=(|| {
                let job=self.inner.journal.job_envelope(id)?.ok_or("queued_envelope_missing")?;
                let observed=self.queue_observation()?;
                self.explain_queued(&job,&observed)
            })();
            // Diagnostic reads must never replace a newer running/terminal result.
            result=self.inner.journal.job(id)?;
            if result["status"]=="queued" {
                match diagnostics {
                    Ok(value)=>result["queue_diagnostics"]=value,
                    Err(error)=>result["queue_diagnostics_error"]=json!(error),
                }
            }
        }
        if result["terminal"]==true {
            // Publication is a projection; its failure cannot hide the durable receipt.
            let publication=self.legacy_mark(id,true).and_then(|_|publish_immutable(&self.inner.root.join("outbox").join(format!("{id}.json")),&result["receipt"]));
            if let Err(error)=publication {result["publication_error"]=json!(error);}
        }
        if result["status"]=="not_found" {Scheduler::new(self.inner.root.clone())?.result(id,None)}else{Ok(files::public(result))}
    }

    fn queue_observation(&self)->Result<QueueObservation> {
        // Copy each source and release its lock before reading another source.
        // In particular, dependency diagnostics never recurse into result().
        let mut active=self.inner.active.lock().map_err(|_|"active_jobs_lock_poisoned")?
            .iter().map(|(id,a)|(id.clone(),a.claims.clone())).collect::<Vec<_>>();
        active.sort_by(|a,b|a.0.cmp(&b.0));
        let controls=self.inner.journal.controls()?.into_iter().collect();
        let fatal=self.inner.fatal.lock().map_err(|_|"fatal_lock_poisoned")?.clone();
        Ok(QueueObservation{active,controls,fatal,stopping:self.inner.stopping.load(Ordering::SeqCst)})
    }

    fn observed_dependency(&self,id:&str)->Result<Value> {
        let value=self.inner.journal.job(id)?;
        if value["status"]=="not_found" {Scheduler::new(self.inner.root.clone())?.result(id,None)}else{Ok(value)}
    }

    fn explain_queued(&self,job:&Value,observed:&QueueObservation)->Result<Value> {
        let id=job["id"].as_str().ok_or("queued_id_missing")?;
        let lane=job["lane"].as_str().ok_or("queued_lane_missing")?;
        let mut reasons=QueueReasons::default();
        let mut owners=BTreeSet::new();
        if let Some(error)=&observed.fatal {reasons.push(json!({"kind":"resident_error","error":error}));}
        if observed.stopping {reasons.push(json!({"kind":"resident_stopping"}));}
        if !reasons.is_empty(){return Ok(reasons.explanation("blocked",owners));}
        let cancelled=observed.controls.get(&format!("cancel:{id}"))==Some(&json!(true));
        if cancelled{return Ok(reasons.explanation("cancellation_pending",owners));}
        if job.get("control_action").is_some(){return Ok(reasons.explanation("eligible_at_observation",owners));}
        // Match the order of tick()'s gates. For example, a drained job has not
        // reached dependency rejection or effect admission yet.
        if observed.controls.get("draining")==Some(&json!(true)) {reasons.push(json!({"kind":"dispatch_draining"}));}
        if observed.controls.get(&format!("pause:{lane}"))==Some(&json!(true)) {reasons.push(json!({"kind":"lane_paused","lane":lane}));}
        if !reasons.is_empty(){return Ok(reasons.explanation("blocked",owners));}
        let mut dependency_failed=false;
        for dep in job["depends_on"].as_array().into_iter().flatten() {
            let dependency=dep.as_str().ok_or("dependency_id_invalid")?;
            let state=self.observed_dependency(dependency)?;
            if state["terminal"]!=true {
                owners.insert(dependency.to_owned());
                reasons.push(json!({"kind":"dependency_pending","blocking_job_id":dependency,"status":state["status"]}));
            } else if state["success"]!=true {
                dependency_failed=true;
                reasons.push(json!({"kind":"dependency_failed","dependency_job_id":dependency,"status":state["status"]}));
            }
        }
        if dependency_failed{return Ok(reasons.explanation("dependency_rejection_pending",owners));}
        if !reasons.is_empty(){return Ok(reasons.explanation("blocked",owners));}
        let claims=match Claims::compile(job) {
            Ok(claims)=>claims,
            Err(error)=>{reasons.push(json!({"kind":"claim_validation_failed","error":error}));return Ok(reasons.explanation("blocked",owners));},
        };
        let limit=self.inner.max_workers;
        if limit!=0 && observed.active.len()>=limit {
            reasons.push(json!({"kind":"worker_capacity","active_jobs":observed.active.len(),"effective_limit":limit,
                "blocking_job_ids":observed.active.iter().map(|(id,_)|id).collect::<Vec<_>>()}));
            owners.extend(observed.active.iter().map(|(id,_)|id.clone()));
        }
        for (owner,held) in &observed.active {
            if claims.conflicts(held) {
                owners.insert(owner.clone());
                claims.explain_conflicts(held,owner,&mut reasons);
            }
        }
        let admission=if reasons.is_empty(){"eligible_at_observation"}else{"blocked"};
        Ok(reasons.explanation(admission,owners))
    }

    fn queue_snapshot(&self)->Result<Value> {
        let observed=self.queue_observation()?;
        let (queued_count,pending)=self.inner.journal.pending_snapshot(QUEUE_DETAIL_LIMIT)?;
        let mut queued=Vec::new();
        let mut detail_bytes=0;
        for job in pending.iter().take(QUEUE_DETAIL_LIMIT) {
            let mut item=json!({"job_id":job["id"],"lane":job["lane"]});
            match self.explain_queued(job,&observed) {
                Ok(value)=>item["queue_diagnostics"]=value,
                Err(error)=>item["queue_diagnostics_error"]=json!(error),
            }
            let item_bytes=item.to_string().len();
            if detail_bytes+item_bytes>QUEUE_SNAPSHOT_BYTES{break;}
            detail_bytes+=item_bytes;
            queued.push(item);
        }
        let paused_lanes=observed.controls.iter().filter_map(|(key,value)|
            (value.as_bool()==Some(true)).then(||key.strip_prefix("pause:").map(str::to_owned)).flatten()).collect::<Vec<_>>();
        let paused_lane_count=paused_lanes.len();
        let truncated=queued_count>queued.len();
        Ok(json!({"observed_at":now(),"queued_count":queued_count,"queued":queued,
            "details_limit":QUEUE_DETAIL_LIMIT,"details_bytes_limit":QUEUE_SNAPSHOT_BYTES,"truncated":truncated,
            "draining":observed.controls.get("draining")==Some(&json!(true)),
            "paused_lanes":paused_lanes.into_iter().take(QUEUE_DETAIL_LIMIT).collect::<Vec<_>>(),
            "paused_lane_count":paused_lane_count,"paused_lanes_truncated":paused_lane_count>QUEUE_DETAIL_LIMIT,
            "fatal_error":observed.fatal,"status_snapshot":true}))
    }
    pub async fn wait(&self,id:&str,timeout:Duration)->Result<Value> {
        let until=Instant::now()+timeout;
        loop {self.tick().await?;let v=self.result(id)?;if v["terminal"]==true||Instant::now()>=until{return Ok(v);}tokio::time::sleep(Duration::from_millis(20)).await;}
    }

    pub fn cancel(&self,id:&str)->Result<()> {
        #[cfg(target_os="linux")]
        if self.requires_execution_authority(){return Err("dispatch_authority_requires_bounded_effect_lifecycle".into());}
        self.cancel_unchecked(id)
    }

    /// Scheduler stop of one job. Under Linux authority only `submit_stop` reaches this, after caller,
    /// target and generation were authorized; `cancel()` itself stays refused there.
    fn cancel_unchecked(&self,id:&str)->Result<()> {
        checked_id(id)?;
        self.inner.journal.control(&format!("cancel:{id}"),Some(&json!(true)))?;
        let active=self.inner.active.lock().map_err(|_|"active_jobs_lock_poisoned")?;
        if self.inner.journal.job(id)?["terminal"]!=true {
            if let Some(work)=active.get(id){
                work.cancel.store(true,Ordering::SeqCst);
                self.inner.resident_processes.stop_job(id);
            }
        }
        Ok(())
    }

    pub async fn tick(&self)->Result<()> {
        let _dispatch=self.inner.dispatch.lock().await;
        // Reconcile accepted receipts independently of new-effect admission/publication.
        if !self.inner.stopping.load(Ordering::SeqCst) {
            let mut last=self.inner.last_settlement_retry.lock().map_err(|_|"settlement_retry_lock_poisoned")?;
            if last.elapsed()>=Duration::from_secs(1){self.retry_dispatch_settlement();*last=Instant::now();}
        }
        if let Some(error)=self.inner.fatal.lock().map_err(|_|"fatal_lock_poisoned")?.clone(){return Err(error);}
        {self.inner.active.lock().map_err(|_|"active_jobs_lock_poisoned")?.retain(|_,v|!v.handle.is_finished());}
        self.inner.resident_processes.reap()?;
        if self.inner.stopping.load(Ordering::SeqCst){return Ok(());}
        let mut pending=self.inner.journal.pending()?;
        pending.sort_by_key(|j|std::cmp::Reverse((j["control"]==true,j["priority"].as_i64().unwrap_or(0))));
        for job in pending {
            let id=job["id"].as_str().ok_or("queued_id_missing")?;
            #[cfg(target_os="linux")]
            if self.requires_execution_authority() && job.get("stop_guard").is_some() && DispatchMutation::is_owned_cancel(&job) {
                self.settle_stop(&job)?;continue;
            }
            #[cfg(target_os="linux")]
            if self.requires_execution_authority() {
                if let Err(error)=Self::validate(&job).and_then(|_|self.dispatch_binding(&job).map(|_|())) {
                    self.finish(&job,&self.receipt(&job,"rejected",vec![],Some(error),now()))?;continue;
                }
            }
            if self.inner.journal.control(&format!("cancel:{id}"),None)?==true {
                self.finish(&job,&self.receipt(&job,"cancelled",vec![],Some("Cancelled before execution".into()),now()))?;continue;
            }
            if job.get("control_action").is_some(){self.run_control(&job)?;continue;}
            if self.inner.journal.control("draining",None)?==true||self.inner.journal.control(&format!("pause:{}",job["lane"].as_str().unwrap()),None)?==true {continue;}
            let mut waiting=false;let mut failed=false;
            for dep in job["depends_on"].as_array().into_iter().flatten(){let state=self.result(dep.as_str().ok_or("dependency_id_invalid")?)?;
                if state["terminal"]!=true {waiting=true;}else if state["success"]!=true {failed=true;}}
            if failed {self.finish(&job,&self.receipt(&job,"rejected",vec![],Some("Dependency failed; no operation executed".into()),now()))?;continue;}
            if waiting {continue;}
            let claims=Claims::compile(&job)?;
            #[cfg(all(test,windows))]
            {
                let pause={self.inner.admission_pause.lock().map_err(|_|"admission_fixture_lock_poisoned")?.take()};
                if let Some(pause)=pause{pause.reached.notify_one();pause.release.notified().await;}
            }
            let mut active=self.inner.active.lock().map_err(|_|"active_jobs_lock_poisoned")?;
            let limit=self.inner.max_workers;
            if (limit!=0&&active.len()>=limit)||active.values().any(|a|claims.conflicts(&a.claims)){continue;}
            if self.inner.stopping.load(Ordering::SeqCst){break;}
            // cancel() takes the same lock. Recheck after acquiring it so a
            // queued cancellation cannot fall between lookup and insertion.
            if self.inner.journal.control(&format!("cancel:{id}"),None)?==true{
                drop(active);
                self.finish(&job,&self.receipt(&job,"cancelled",vec![],Some("Cancelled before execution".into()),now()))?;
                continue;
            }
            if !self.inner.journal.claim(id,&self.inner.owner_id)?{continue;}
            self.legacy_mark(id,false)?;
            let cancel=Arc::new(AtomicBool::new(false));let token=cancel.clone();let runtime=self.clone();let copied=job.clone();
            let handle=tokio::task::spawn_blocking(move||{
                if let Err(e)=runtime.execute_and_finish(&copied,token) {
                    runtime.inner.resident_processes.stop_job(copied["id"].as_str().unwrap());
                    if let Ok(mut fatal)=runtime.inner.fatal.lock(){*fatal=Some(format!("native_result_commit_failed_no_replay:{e}"));}
                }
            });
            active.insert(id.into(),Active{claims,cancel,handle});
        }
        let mut last=self.inner.last_heartbeat.lock().map_err(|_|"heartbeat_lock_poisoned")?;
        if last.elapsed()>=Duration::from_secs(1){
            // The heartbeat is an observation, not the job's durable commit. A reader
            // temporarily holding it must not cancel every running job or kill the host.
            let publication=self.heartbeat();*last=Instant::now();
            let mut failure=self.inner.heartbeat_error.lock().map_err(|_|"heartbeat_status_lock_poisoned")?;
            match publication {
                Ok(())=>{if failure.take().is_some(){eprintln!("{}",json!({"event":"heartbeat_projection_recovered"}));}},
                Err(error)=>{if failure.is_none(){eprintln!("{}",json!({"event":"heartbeat_projection_failed","error":error,"executor_continues":true}));}*failure=Some(error);}
            }
        }
        Ok(())
    }

    fn validate_surface_execution(&self,job:&Value)->Result<()> {
        let Some(guard)=surface_guard(job)? else{return Ok(());};
        guard.current_owner(&self.inner.owner_id)?;
        let mut total=0;
        for (path,expected) in guard.sources {
            let file=File::open(files::host_path(path)?).map_err(|_|"surface_execution_source_unavailable")?;
            let metadata=file.metadata().map_err(|_|"surface_execution_source_unavailable")?;
            let limit=SURFACE_SOURCE_LIMIT.min(SURFACE_SOURCES_TOTAL_LIMIT-total);
            if !metadata.is_file()||metadata.len()>limit{return Err("surface_execution_source_bound_exceeded".into());}
            let mut bytes=Vec::new();file.take(limit+1).read_to_end(&mut bytes).map_err(|_|"surface_execution_source_read_failed")?;
            if bytes.len() as u64>limit{return Err("surface_execution_source_bound_exceeded".into());}
            total+=bytes.len() as u64;
            if !hash_bytes(&bytes).eq_ignore_ascii_case(expected){return Err("surface_execution_source_changed_reobserve".into());}
        }
        Ok(())
    }

    fn execute_and_finish(&self,job:&Value,token:Arc<AtomicBool>)->Result<()> {
        let binding=self.dispatch_binding(job)?;
        let mut authority_lock=None;
        let mut fresh_effect=false;
        let mut replayed=false;
        let mut receipt=if let Some(binding)=&binding {
            match binding.recorded(&self.inner.journal)? {
                Some(EffectState::Completed(receipt))=>{replayed=true;receipt},
                Some(_)=>self.receipt(job,"interrupted",vec![],Some("Dispatch effect is ambiguous; reconcile before retry".into()),now()),
                None=>match self.acquire_dispatch(binding,&token) {
                    Err(error)=>self.receipt(job,"failed",vec![],Some(error),now()),
                    Ok(mut lock)=>{
                        let execution_error=lock.execution_error.take();
                        authority_lock=Some(lock);
                        match binding.begin(&self.inner.journal)? {
                            EffectState::New=>{fresh_effect=true;match execution_error {
                                Some(error)=>self.receipt(job,"failed",vec![],Some(error),now()),
                                None=>self.execute(job,token.clone()),
                            }},
                            EffectState::Completed(receipt)=>{replayed=true;receipt},
                            EffectState::Ambiguous=>self.receipt(job,"interrupted",vec![],Some("Dispatch effect is ambiguous; reconcile before retry".into()),now()),
                        }
                    },
                },
            }
        }else{self.execute(job,token.clone())};
        // Keep the existing cancellation/commit ordering. A replay observes an
        // immutable past result and cannot be rewritten by a new cancellation.
        let completion=self.inner.active.lock().map_err(|_|"native_completion_lock_failed_no_replay")?;
        // Under Linux authority a job whose every operation already completed stays `completed`: the stop
        // arrived too late and must not rewrite what happened.
        #[cfg(not(target_os="linux"))]
        let finished_all=false;
        #[cfg(target_os="linux")]
        let finished_all=self.requires_execution_authority() && receipt["status"]=="completed"
            && receipt["operations"].as_array().map(Vec::len)==job["operations"].as_array().map(Vec::len);
        if !replayed && token.load(Ordering::SeqCst) {
            self.inner.resident_processes.stop_job(job["id"].as_str().unwrap());
        }
        if !replayed && token.load(Ordering::SeqCst) && !finished_all {
            receipt["status"]=json!("cancelled");
            receipt["error"]=json!("Cancelled before terminal receipt; retained starts stopped");
            receipt["finished_at"]=json!(now());
        }
        if fresh_effect {binding.as_ref().unwrap().complete(&self.inner.journal,&receipt)?;}
        let publication=self.finish(job,&receipt);
        drop(completion);
        // The atomic effect receipt is authoritative even if an outbox projection failed.
        if fresh_effect || replayed { self.reconcile_dispatch_effect(job); }
        drop(authority_lock);
        publication
    }

    fn execute(&self,job:&Value,cancel:Arc<AtomicBool>)->Value {
        let started=now();let mut operations=Vec::new();let mut status="completed";let mut error=None;
        if let Err(e)=self.validate_surface_execution(job){return self.receipt(job,"failed",vec![],Some(e),started);}
        if let Some(binding)=job.get("repository_binding") {if let Err(e)=validate_binding(binding,Path::new(job["cwd"].as_str().unwrap()),&cancel){return self.receipt(job,"failed",vec![],Some(e),started);}}
        let cwd=Path::new(job["cwd"].as_str().unwrap());
        let capture=job["capture_git_state"].as_bool().unwrap_or(job["read_only"]!=true && cwd.to_string_lossy().replace('\\',"/").trim_end_matches('/').to_lowercase()!="d:/dev");
        let initial=if capture {git_capture(cwd,&["rev-parse","HEAD"],&cancel)}else{Value::Null};
        for (index,operation) in job["operations"].as_array().unwrap().iter().enumerate(){
            if cancel.load(Ordering::SeqCst){status="cancelled";error=Some("Cancelled between operations".into());break;}
            if let Err(e)=self.validate_surface_execution(job){status="failed";error=Some(e);break;}
            let begin=Instant::now();
            if cancel.load(Ordering::SeqCst){status="cancelled";error=Some("Cancelled before operation start".into());break;}
            let mut bounded=operation.clone();bounded["_native_read_only"]=json!(job["read_only"]==true);
            let result=if operation["type"]=="rpc"&&operation["method"]=="machine.process.start_hidden" {
                start_hidden_spec(&bounded,cwd,job["read_only"]==true).and_then(|spec|{
                    self.inner.resident_processes.start(spec,StartContext{
                        job_id:job["id"].as_str().unwrap(),operation:index,
                        owner_epoch:&self.inner.owner_id,resources:&job["resources"],
                    },&cancel)
                }).map(|result|json!({"exit_code":0,"error":null,"result":result}))
            }else{execute_operation(&bounded,cwd,&cancel,&self.inner.root)};
            let mut record=match result {Ok(v)=>v,Err(e)=>json!({"error":e,"exit_code":-1})};
            record["index"]=json!(index);record["type"]=operation["type"].clone();record["duration_ms"]=json!(begin.elapsed().as_millis());
            let failed=!record["error"].is_null()||record["exit_code"].as_i64().is_some_and(|c|c!=0);
            operations.push(record);
            if failed {status=if cancel.load(Ordering::SeqCst){"cancelled"}else{"failed"};error=Some("Operation failed; remaining operations not executed".into());break;}
        }
        let mut result=self.receipt(job,status,operations,error,started);result["git_state_capture"]=json!({"enabled":capture,"reason":if job.get("capture_git_state").is_some(){"explicit"}else if job["read_only"]==true{"read_only"}else if !capture{"broad_default_root"}else{"mutating_or_unspecified"}});
        result["initial_head"]=initial;
        if capture && status!="cancelled" {result["final_head"]=git_capture(cwd,&["rev-parse","HEAD"],&cancel);result["git_status"]=git_capture(cwd,&["status","--short","--untracked-files=normal"],&cancel);result["git_diff"]=git_capture(cwd,&["diff","--no-ext-diff","--no-textconv"],&cancel);}result
    }

    fn receipt(&self,job:&Value,status:&str,operations:Vec<Value>,error:Option<String>,started:String)->Value {
        let mut receipt=json!({"version":3,"id":job["id"],"status":status,"started_at":started,"finished_at":now(),"cwd":job["cwd"],
            "operations":operations,"error":error,"protocol_version":3,"job_sha256":digest(original(job)).ok(),"lane":job["lane"],
            "native_implementation":"rust","owner_epoch":self.inner.owner_id,"touches":job["touches"],"resources":job["resources"]});
        for key in ["repository_binding","port_binding","_admission","requested_model","requested_effort","requested_service_tier","model","reasoning_effort","service_tier","request_id","source","metadata","execution_intent","surface_guard","execution_guard"] {if let Some(v)=job.get(key){receipt[key]=v.clone();}}
        #[cfg(target_os="linux")]
        if let Some(guard)=receipt["execution_guard"].as_object_mut(){guard.remove("provider");}
        receipt
    }

    fn finish(&self,job:&Value,receipt:&Value)->Result<()> {
        let id=job["id"].as_str().ok_or("job_id_missing")?;
        self.inner.journal.finish(id,receipt)?;
        self.legacy_mark(id,true)?;
        publish_immutable(&self.inner.root.join("outbox").join(format!("{id}.json")),receipt)?;
        // A source inbox is removed only after durable matching receipt publication.
        let inbox=self.inner.root.join("inbox").join(format!("{id}.json"));
        if inbox.exists(){let bytes=fs::read(&inbox).map_err(|e|e.to_string())?;let source:Value=serde_json::from_slice(&bytes).map_err(|_|"inbox_changed_or_invalid")?;
            if self.matches_submission(&source,job)? {fs::remove_file(inbox).map_err(|e|e.to_string())?;}else{return Err("inbox_changed_after_execution_no_delete".into());}}
        // A live, successfully committed owned process execution is evidence
        // of the scheduler -> process -> receipt path. Neither mere process
        // creation nor a replayed historical receipt qualifies.
        if receipt["status"]=="completed" && receipt["error"].is_null() &&
            receipt["operations"].as_array().is_some_and(|ops|ops.iter().any(|op|
                op["type"]=="exec" && op["error"].is_null() && op["exit_code"]==0)) {
            if let Ok(mut last)=self.inner.executor_proof.lock() {
                *last=Some(ExecutorProof{
                    job_id:id.to_owned(),finished_at:receipt["finished_at"].as_str().unwrap_or("").to_owned(),at:Instant::now(),
                });
            }
        }
        Ok(())
    }

    fn run_control(&self,job:&Value)->Result<()> {
        #[cfg(target_os="linux")]
        if self.requires_execution_authority(){return self.finish(job,&self.receipt(job,"failed",vec![],Some("dispatch_authority_requires_bounded_effect_lifecycle".into()),now()));}
        if job.get("execution_guard").is_some(){return self.finish(job,&self.receipt(job,"failed",vec![],Some("dispatch_mutation_requires_bounded_effect_lifecycle".into()),now()));}
        if job.get("surface_guard").is_some(){return self.finish(job,&self.receipt(job,"failed",vec![],Some("surface_execution_guard_not_supported_on_control_job".into()),now()));}
        let action=job["control_action"].as_str().ok_or("control_action_required")?;
        let result=match action {
            "cancel"=>self.cancel(job["target_job_id"].as_str().ok_or("cancel_target_required")?).map(|_|json!({"cancel_requested":true})),
            "pause_lane"|"resume_lane"=>self.inner.journal.control(&format!("pause:{}",job["target_lane"].as_str().ok_or("target_lane_required")?),Some(&json!(action=="pause_lane"))),
            "drain"|"resume_dispatch"=>self.inner.journal.control("draining",Some(&json!(action=="drain"))),
            "snapshot"=>Ok(self.status()),
            "cancel_lane"=>{let lane=job["target_lane"].as_str().ok_or("target_lane_required")?;
                self.inner.journal.control(&format!("pause:{lane}"),Some(&json!(true)))?;
                for j in self.inner.journal.pending()?{if j["lane"]==lane{self.cancel(j["id"].as_str().unwrap())?;}}
                let active=self.inner.active.lock().map_err(|_|"active_jobs_lock_poisoned")?;
                for (id,work) in active.iter(){let p=self.inner.root.join("archive").join(format!("{id}.json"));let j:Value=serde_json::from_slice(&fs::read(p).map_err(|e|e.to_string())?).map_err(|_|"archive_invalid")?;if j["lane"]==lane&&self.inner.journal.job(id)?["terminal"]!=true{work.cancel.store(true,Ordering::SeqCst);self.inner.resident_processes.stop_job(id);}}
                Ok(json!({"lane":lane,"cancel_requested":true}))},
            _=>Err("unsupported_native_control".into()),
        };
        self.export_controls()?;
        let (status,ops,error)=match result {Ok(v)=>("completed",vec![json!({"type":"control","result":v,"exit_code":0,"error":null})],None),Err(e)=>("failed",vec![],Some(e))};
        self.finish(job,&self.receipt(job,status,ops,error,now()))
    }

    pub fn executor_health(&self)->Value {
        let scope="native-job-admission-owned-exec-committed-receipt";
        if self.inner.stopping.load(Ordering::SeqCst) {
            return json!({"proven":false,"reason":"resident_stopping","scope":scope});
        }
        let fatal=match self.inner.fatal.lock() {
            Ok(value)=>value.clone(),
            Err(_)=>return json!({"proven":false,"reason":"fatal_state_unavailable","scope":scope}),
        };
        if fatal.is_some() {return json!({"proven":false,"reason":"resident_fatal_error","scope":scope});}
        match self.inner.journal.control("draining",None) {
            Ok(value) if value==true=>return json!({"proven":false,"reason":"dispatch_draining","scope":scope}),
            Err(_)=>return json!({"proven":false,"reason":"control_state_unavailable","scope":scope}),
            _=>{},
        }
        let last=match self.inner.executor_proof.lock() {
            Ok(guard)=>guard.as_ref().map(|proof|(
                proof.job_id.clone(),proof.finished_at.clone(),proof.at.elapsed())),
            Err(_)=>return json!({"proven":false,"reason":"proof_state_unavailable","scope":scope}),
        };
        match last {
            None=>json!({"proven":false,"reason":"no_owned_execution_since_resident_start","scope":scope}),
            Some((job_id,finished_at,age)) if age<=EXECUTOR_PROOF_TTL=>json!({
                "proven":true,"scope":scope,"job_id":job_id,"finished_at":finished_at,
                "owner_epoch":self.inner.owner_id,"age_ms":age.as_millis() as u64,
                "ttl_ms":EXECUTOR_PROOF_TTL.as_millis() as u64,
            }),
            Some((_job_id,finished_at,age))=>json!({
                "proven":false,"reason":"execution_proof_expired","scope":scope,
                "last_finished_at":finished_at,"age_ms":age.as_millis() as u64,
                "ttl_ms":EXECUTOR_PROOF_TTL.as_millis() as u64,
            }),
        }
    }

    pub fn status(&self)->Value {let mut value=json!({"implementation":"native-rust-resident","pid":std::process::id(),"owner_epoch":self.inner.owner_id,
        "root":self.inner.root,"max_workers":self.inner.max_workers,"worker_capacity":worker_capacity(self.inner.max_workers),"active_jobs":self.inner.active.lock().map(|a|a.keys().cloned().collect::<Vec<_>>()).unwrap_or_default(),
        "stopping":self.inner.stopping.load(Ordering::SeqCst),"python_scheduler":false,
        "retained_processes":self.inner.resident_processes.status(),
        "heartbeat_projection_error":self.inner.heartbeat_error.lock().ok().and_then(|x|x.clone())});
        #[cfg(target_os="linux")]
        {value["execution_authority"]=json!({"required":self.requires_execution_authority(),
            "scope":if self.inner.production_enabled{"native-production-bounded-jobs"}else{"isolated-qualification-bounded-jobs"},"production_enabled":self.inner.production_enabled});}
        match self.queue_snapshot() {
            Ok(queue)=>value["queue"]=queue,
            Err(error)=>value["queue_diagnostics_error"]=json!(error),
        }
        value
    }

    fn transport_state(&self)->Value {fs::read(self.inner.root.join(".runner_native_transport.json")).ok().and_then(|b|serde_json::from_slice(&b).ok()).unwrap_or(json!({"last_transport_error":null,"publication_backlog_pending":false}))}

    pub fn heartbeat(&self)->Result<()> {write_atomic(&self.inner.root.join(".runner_heartbeat.json"),json!({"pid":std::process::id(),"runner":"active","implementation":"native-rust","updated_at":now(),"owner_epoch":self.inner.owner_id,"active_job_ids":self.inner.active.lock().map(|a|a.keys().cloned().collect::<Vec<_>>()).unwrap_or_default(),"last_transport_error":self.transport_state()["last_transport_error"],"publication_backlog_pending":self.transport_state()["publication_backlog_pending"]}).to_string().as_bytes())}

    pub fn ingest_inbox(&self)->Result<usize> {
        let mut count=0;
        for entry in fs::read_dir(self.inner.root.join("inbox")).map_err(|e|e.to_string())?.take(1000) {
            let path=entry.map_err(|e|e.to_string())?.path();if path.extension().and_then(|v|v.to_str())!=Some("json"){continue;}
            let id=path.file_stem().and_then(|v|v.to_str()).unwrap_or("");
            if self.legacy_known(id)? {continue;}
            let outcome=(||->Result<()> {let bytes=fs::read(&path).map_err(|e|e.to_string())?;if bytes.len()>8*1024*1024{return Err("inbox_job_too_large".into());}
                let job:Value=serde_json::from_slice(&bytes).map_err(|_|"inbox_job_invalid_json")?;
                if Some(id)!=job["id"].as_str(){return Err("inbox_filename_job_id_mismatch".into());}self.submit(&job)?;Ok(())})();
            match outcome {Ok(())=>count+=1,Err(error)=>{let rejected=self.inner.root.join("native-rejected");fs::create_dir_all(&rejected).map_err(|e|e.to_string())?;
                let target=rejected.join(format!("{}-{}.json",id,uuid::Uuid::new_v4()));fs::rename(&path,&target).map_err(|e|e.to_string())?;
                write_atomic(&target.with_extension("error.json"),json!({"source":path,"error":error,"rejected_at":now()}).to_string().as_bytes())?;}}
        }
        Ok(count)
    }

    pub async fn shutdown(&self) {
        self.inner.stopping.store(true,Ordering::SeqCst);
        // Fence a tick that has already passed its early stopping check before
        // taking the active set; no child may be admitted after this drain.
        let dispatch=self.inner.dispatch.lock().await;
        let active=if let Ok(mut a)=self.inner.active.lock(){std::mem::take(&mut *a)}else{HashMap::new()};
        for a in active.values(){a.cancel.store(true,Ordering::SeqCst);}
        drop(dispatch);
        for (_,a) in active {let _=a.handle.await;}
        let settlement=self.inner.settlement_worker.lock().ok().and_then(|mut worker|worker.take());
        if let Some(worker)=settlement {let _=worker.await;}
        self.inner.resident_processes.shutdown();
    }
}

fn publish_immutable(path:&Path,value:&Value)->Result<()> {
    fn compare(path:&Path,value:&Value)->Result<()> {
        let old:Value=serde_json::from_slice(&fs::read(path).map_err(|e|e.to_string())?).map_err(|_|"immutable_projection_invalid")?;
        if old!=*value{return Err("immutable_projection_conflict".into());}Ok(())
    }
    if path.exists(){return compare(path,value);}
    let parent=path.parent().ok_or("projection_parent_missing")?;
    fs::create_dir_all(parent).map_err(|e|e.to_string())?;
    let temporary=parent.join(format!(".projection-{}.tmp",uuid::Uuid::new_v4()));
    let outcome=(||{
        let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&temporary).map_err(|e|e.to_string())?;
        f.write_all(&serde_json::to_vec_pretty(value).map_err(|e|e.to_string())?).and_then(|_|f.sync_all()).map_err(|e|e.to_string())?;
        drop(f);
        match fs::hard_link(&temporary,path){Ok(())=>Ok(()),Err(e)if e.kind()==std::io::ErrorKind::AlreadyExists=>compare(path,value),Err(e)=>Err(e.to_string())}
    })();
    let _=fs::remove_file(temporary);outcome
}

pub fn write_atomic(path:&Path,bytes:&[u8])->Result<()> { crate::atomic_file::write_atomic(path,bytes) }

fn native_git()->&'static str { if cfg!(windows) {"git.exe"} else {"git"} }
fn resolve_executable(value:&str)->Result<PathBuf> {
    let path=PathBuf::from(value);
    if path.is_absolute(){if path.is_file(){return Ok(path);}return Err("executable_not_found".into());}
    if value.contains(['/', '\\', '\0']){return Err("executable_must_be_absolute_or_path_name".into());}
    for base in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()){
        let p=base.join(value);if p.is_file(){return Ok(p);}let p=base.join(format!("{value}.exe"));if p.is_file(){return Ok(p);}
    }
    Err(format!("executable_not_on_path:{value}"))
}

const MAX_COMMAND_OUTPUT_BYTES: u64 = 2_512_000;

fn requested_output_limit(operation: &Value) -> Result<Option<usize>> {
    match operation.get("max_output_bytes") {
        None => Ok(None),
        Some(cap) => cap.as_u64()
            .filter(|bytes| (1..=MAX_COMMAND_OUTPUT_BYTES).contains(bytes))
            .map(|bytes| Some(bytes as usize))
            .ok_or_else(|| "terminal_output_cap_invalid".into()),
    }
}

// Enforce the public byte budget *after* redaction, so redaction expansion never
// defeats a caller's limit. Both streams remain UTF-8, and stderr retains a
// proportional share instead of being silently starved by verbose stdout.
fn truncate_public_text(value: &mut String, budget: usize) -> bool {
    if value.len() <= budget { return false; }
    let mut edge = budget;
    while !value.is_char_boundary(edge) { edge -= 1; }
    value.truncate(edge);
    true
}
fn limit_public_output(stdout: &mut String, stderr: &mut String, cap: usize) -> (bool,bool) {
    let total = stdout.len().saturating_add(stderr.len());
    if total <= cap { return (false,false); }
    let stdout_cap = if total == 0 { 0 } else { cap * stdout.len() / total };
    let stderr_cap = cap - stdout_cap;
    (truncate_public_text(stdout,stdout_cap),truncate_public_text(stderr,stderr_cap))
}

fn start_hidden_directory(value:&str,cwd:&Path)->Result<PathBuf> {
    if value.contains('\0')||value.starts_with("\\\\")||value.starts_with("//"){
        return Err("process_start_cwd_invalid".into());
    }
    let expanded=if let Some(home_tail)=value.strip_prefix('~'){
        let split=home_tail.find(['/', '\\']).unwrap_or(home_tail.len());
        let requested_user=&home_tail[..split];
        #[cfg(windows)]
        let user_profile=std::env::var_os("USERPROFILE").map(PathBuf::from).or_else(||{
            let drive=std::env::var_os("HOMEDRIVE")?;let path=std::env::var_os("HOMEPATH")?;
            let mut combined=drive;combined.push(path);Some(PathBuf::from(combined))
        }).ok_or("process_start_home_unavailable")?;
        #[cfg(not(windows))]
        let user_profile=std::env::var_os("HOME").map(PathBuf::from).ok_or("process_start_home_unavailable")?;
        let home=if requested_user.is_empty()||std::env::var("USERNAME").ok().as_deref()==Some(requested_user){user_profile}
        else{
            let current_user=std::env::var("USERNAME").map_err(|_|"process_start_home_unavailable")?;
            if user_profile.file_name().and_then(|s|s.to_str())!=Some(current_user.as_str()){
                return Err("process_start_home_unavailable".into());
            }
            user_profile.parent().ok_or("process_start_home_unavailable")?.join(requested_user)
        };
        home.join(home_tail[split..].trim_start_matches(['/', '\\']))
    }else{PathBuf::from(value)};
    let resolved=fs::canonicalize(if expanded.is_absolute(){expanded}else{cwd.join(expanded)})
        .map_err(|_|"process_start_cwd_not_directory")?;
    // Legacy local_path resolves relative/home paths before checking local
    // C:/D: ownership. Strip only the ordinary Win32 verbatim path prefix.
    let text=resolved.to_str().ok_or("process_start_cwd_invalid")?;
    let directory=files::host_path(text.strip_prefix(r"\\?\").unwrap_or(text))?;
    if !directory.is_dir(){return Err("process_start_cwd_not_directory".into());}
    Ok(directory)
}

fn start_hidden_spec(operation:&Value,cwd:&Path,read_only:bool)->Result<StartSpec> {
    if read_only{return Err("read_only_process_start_forbidden".into());}
    let params=operation["params"].as_object().ok_or("process_start_parameters_required")?;
    let argv=params.get("argv").and_then(Value::as_array).filter(|v|!v.is_empty()).ok_or("process_start_argv_required")?;
    let arguments=argv.iter().map(|v|v.as_str().filter(|s|!s.is_empty()&&!s.contains('\0')).map(str::to_owned).ok_or("process_start_argv_invalid".into())).collect::<Result<Vec<String>>>()?;
    let directory=match params.get("cwd") {
        None|Some(Value::Null)=>cwd.to_path_buf(),
        Some(Value::String(value)) if value.is_empty()=>cwd.to_path_buf(),
        Some(Value::String(value))=>start_hidden_directory(value,cwd)?,
        _=>return Err("process_start_cwd_invalid".into()),
    };
    if !directory.is_dir(){return Err("process_start_cwd_not_directory".into());}
    // The short-lived legacy adapter had the admitted job's cwd. Resolve an
    // explicitly relative program there without changing the resident's cwd.
    let requested=PathBuf::from(&arguments[0]);
    let local=cwd.join(&requested);
    let executable=if !requested.is_absolute()&&local.is_file(){local}
        else{resolve_executable(&arguments[0])?};
    Ok(StartSpec{executable,arguments:arguments[1..].to_vec(),cwd:directory,limits:ProcessLimits::overlay(params.get("process_limits"),ProcessLimits::default())?})
}

fn drain(mut stream:File,limit:usize)->std::thread::JoinHandle<(Vec<u8>,bool)> {
    std::thread::spawn(move||{let mut kept=Vec::new();let mut truncated=false;let mut buffer=[0;8192];
        loop {match stream.read(&mut buffer){Ok(0)|Err(_)=>break,Ok(n)=>{let retain=n.min(limit.saturating_sub(kept.len()));kept.extend_from_slice(&buffer[..retain]);truncated|=retain<n;}}}
        (kept,truncated)})
}

pub(crate) fn execute_process(argv:&[String],cwd:&Path,input:Option<Vec<u8>>,timeout:u64,cancel:&AtomicBool)->Result<Value> {
    execute_process_limited(argv,cwd,input,timeout,cancel,None)
}
fn execute_process_limited(argv:&[String],cwd:&Path,input:Option<Vec<u8>>,timeout:u64,cancel:&AtomicBool,cap:Option<usize>)->Result<Value> {
    execute_process_with_limits(argv,cwd,input,timeout,cancel,cap,ProcessLimits::default())
}
fn execute_process_with_limits(argv:&[String],cwd:&Path,input:Option<Vec<u8>>,timeout:u64,cancel:&AtomicBool,cap:Option<usize>,limits:ProcessLimits)->Result<Value> {
    let exe=resolve_executable(&argv[0])?;
    let mut env:BTreeMap<String,String>=std::env::vars().collect();env.insert("GIT_TERMINAL_PROMPT".into(),"0".into());env.insert("GCM_INTERACTIVE".into(),"Never".into());
    let mut process=OwnedProcess::spawn_with_limits(&exe,&argv[1..],&env,cwd,limits)?;
    let out=drain(process.stdout.take().ok_or("process_stdout_missing")?,2_000_000);let err=drain(process.stderr.take().ok_or("process_stderr_missing")?,512_000);
    let stdin=process.stdin.take();let writer=std::thread::spawn(move||{if let (Some(mut f),Some(bytes))=(stdin,input){f.write_all(&bytes).map_err(|e|e.to_string())}else{Ok(())}});
    let deadline=Instant::now()+Duration::from_secs(timeout.clamp(1,3600));let mut error=None;
    while !process.exited(){if cancel.load(Ordering::SeqCst){error=Some("cancelled".to_string());process.terminate();break;}
        if Instant::now()>=deadline{error=Some("operation_timeout_effect_may_be_unknown".into());process.terminate();break;}
        std::thread::sleep(Duration::from_millis(15));}
    let code=process.exit_code().map(|c|c as i32 as i64).unwrap_or(-1);
    let process_resources=process.resource_usage().unwrap_or_else(|error|json!({"observation_error":error}));drop(process);
    let _=writer.join();let (stdout,mut stdout_truncated)=out.join().map_err(|_|"stdout_reader_failed")?;let (stderr,mut stderr_truncated)=err.join().map_err(|_|"stderr_reader_failed")?;
    let mut public_stdout=files::redact(&String::from_utf8_lossy(&stdout));
    let mut public_stderr=files::redact(&String::from_utf8_lossy(&stderr));
    if let Some(cap)=cap {
        let (out_cut,err_cut)=limit_public_output(&mut public_stdout,&mut public_stderr,cap);
        stdout_truncated|=out_cut;stderr_truncated|=err_cut;
    }
    Ok(json!({"exit_code":code,"stdout":public_stdout,"stderr":public_stderr,"stdout_truncated":stdout_truncated,"stderr_truncated":stderr_truncated,"error":error,"process_resources":process_resources}))
}

fn scheduled_browser_observation(args:&Value,cancel:&AtomicBool,timeout:u64)->Result<Value>{
    // Scheduled operations execute on a blocking worker; reuse its native Tokio
    // handle so the HTTP future remains cancellable without an adapter or runtime.
    let runtime=tokio::runtime::Handle::try_current().map_err(|_|"native_browser_runtime_unavailable")?;
    runtime.block_on(async {
        let cancelled=async {
            let mut interval=tokio::time::interval(Duration::from_millis(25));
            loop {if cancel.load(Ordering::SeqCst){break;}interval.tick().await;}
        };
        tokio::select! {
            _=cancelled=>Err("browser_observation_cancelled".into()),
            result=tokio::time::timeout(Duration::from_secs(timeout.clamp(1,3600)),crate::browser::observe(args))=>
                result.map_err(|_|"browser_observation_deadline_exceeded")?,
        }
    })
}

fn execute_operation(operation:&Value,cwd:&Path,cancel:&AtomicBool,root:&Path)->Result<Value> {
    let timeout=operation["timeout_seconds"].as_u64().unwrap_or(300);
    match operation["type"].as_str().unwrap_or("") {
        "read_file"=>{let p=files::job_path(operation["path"].as_str().ok_or("file_path_required")?,cwd)?;let result=files::read_range(&json!({"path":p,"max_bytes":operation["max_bytes"].as_u64().unwrap_or(512000)}))?;Ok(json!({"exit_code":0,"error":null,"result":result,"stdout":result["text"]}))},
        "write_file"=>{let p=files::job_path(operation["path"].as_str().ok_or("write_path_missing")?,cwd)?;
            if let Some(expected)=operation["expected_content_sha256"].as_str(){let current=fs::read(&p).map_err(|_|"write_preimage_unavailable")?;if hash_bytes(&current)!=expected{return Err("write_preimage_changed".into());}}
            let bytes=operation["content"].as_str().ok_or("write_content_missing")?.as_bytes();write_atomic(&p,bytes)?;
            Ok(json!({"exit_code":0,"error":null,"bytes":bytes.len(),"content_sha256":hash_bytes(bytes)}))},
        "exec"=>{let argv=operation["argv"].as_array().ok_or("argv_missing")?.iter().map(|v|v.as_str().map(str::to_owned).ok_or("argv_string_required".into())).collect::<Result<Vec<String>>>()?;
            execute_process_with_limits(&argv,cwd,None,timeout,cancel,requested_output_limit(operation)?,ProcessLimits::from_operation(operation)?)},
        "git_status"=>execute_process(&[native_git().into(),"status".into(),"--porcelain=v1".into()],cwd,None,timeout,cancel),
        "git_diff"=>{let mut args=vec![native_git().into(),"diff".into()];if operation["staged"]==true{args.push("--cached".into());}if let Some(path)=operation["path"].as_str(){args.extend(["--".into(),path.into()]);}execute_process(&args,cwd,None,timeout,cancel)},
        "apply_patch"=>execute_process(&[native_git().into(),"apply".into(),"--whitespace=nowarn".into(),"-".into()],cwd,Some(operation["patch"].as_str().ok_or("patch_missing")?.as_bytes().to_vec()),timeout,cancel),
        "rpc" if structured_surface_rpc(operation["method"].as_str().unwrap_or(""))=>Err("structured_surface_rpc_requires_native_surface_endpoint".into()),
        "rpc"=>match operation["method"].as_str().unwrap_or("") {
            #[cfg(windows)]
            "machine.snapshot"=>Ok(json!({"exit_code":0,"error":null,"result":crate::snapshot::observe(root)?})),
            #[cfg(target_os="linux")]
            "machine.snapshot"=>Ok(json!({"exit_code":0,"error":null,"result":crate::snapshot_linux::observe(root)?})),
            #[cfg(windows)]
            "runner.capabilities"=>Ok(json!({"exit_code":0,"error":null,"result":crate::capabilities::windows()?})),
            "browser.tabs"=>Ok(json!({"exit_code":0,"error":null,"result":scheduled_browser_observation(&operation["params"],cancel,timeout)?})),
            "machine.process.list"=>Ok(json!({"exit_code":0,"error":null,"result":crate::process::observe(&operation["params"])?})),
            "machine.window.list"=>Ok(json!({"exit_code":0,"error":null,"result":crate::windows::list(
                operation["params"]["title_contains"].as_str().unwrap_or(""),
                operation["params"]["limit"].as_u64().unwrap_or(100).clamp(1,500) as usize)?})),
            "machine.fs.stat_many"=>Ok(json!({"exit_code":0,"error":null,"result":files::stat_many(&operation["params"])?})),
            "machine.fs.read_many"=>Ok(json!({"exit_code":0,"error":null,"result":files::read_many(&operation["params"])?})),
            "machine.fs.read_text"|"machine.fs.read_range"=>Ok(json!({"exit_code":0,"error":null,"result":files::read_range(&operation["params"])?})),
            "machine.fs.write_text"=>execute_operation(&json!({"type":"write_file","path":operation["params"]["path"],"content":operation["params"]["content"]}),cwd,cancel,root),
            "runner.ping"=>Ok(json!({"exit_code":0,"error":null,"result":{"implementation":"native-rust-resident","pid":std::process::id()}})),
            method=>{let kind=crate::native_rpc::access(method).ok_or_else(||format!("Unknown registered Runner method: {method}"))?;
                if operation["_native_read_only"]==true&&kind!="read"{return Err(format!("write RPC disabled on this transport: {method}"));}
                let result=crate::native_rpc::call_blocking(method,&operation.get("params").cloned().unwrap_or(json!({})),Duration::from_secs(timeout),cancel)?;
                Ok(json!({"exit_code":0,"error":null,"result":result}))}},
        _=>Err("native_operation_unavailable".into()),
    }
}

fn validate_binding(binding:&Value,cwd:&Path,cancel:&AtomicBool)->Result<()> {
    let obj=binding.as_object().ok_or("repository_binding_object_required")?;
    if obj.len()!=2||!binding["root"].is_string()||!binding["origin"].is_string(){return Err("repository_binding_root_and_origin_required".into());}
    let expected=Path::new(binding["root"].as_str().unwrap());if !expected.is_absolute()||canonical_path(expected.to_str().unwrap(),cwd)?!=canonical_path(cwd.to_str().ok_or("cwd_not_unicode")?,cwd)?{return Err("repository_binding_cwd_mismatch".into());}
    let top=execute_process(&[native_git().into(),"rev-parse".into(),"--show-toplevel".into()],cwd,None,15,cancel)?;
    if top["exit_code"]!=0||canonical_path(top["stdout"].as_str().unwrap_or("").trim(),cwd)?!=canonical_path(expected.to_str().unwrap(),cwd)?{return Err("repository_binding_checkout_mismatch".into());}
    let origin=execute_process(&[native_git().into(),"remote".into(),"get-url".into(),"origin".into()],cwd,None,15,cancel)?;
    if origin["exit_code"]!=0||origin["stdout"].as_str().unwrap_or("").trim()!=binding["origin"].as_str().unwrap(){return Err("repository_binding_origin_mismatch".into());}Ok(())
}

fn git_capture(cwd:&Path,args:&[&str],cancel:&AtomicBool)->Value {let mut argv=vec![native_git().into()];argv.extend(args.iter().map(|s|s.to_string()));match execute_process(&argv,cwd,None,20,cancel){Ok(v)if v["exit_code"]==0=>v["stdout"].clone(),_=>Value::Null}}

const STOP_ACK_SECONDS:u64=30;
pub(crate) fn original(job:&Value)->&Value {job.get("_native_original_envelope").unwrap_or(job)}
fn normalize_legacy(source:&Value)->Result<Value> {
    let version=source["version"].as_u64().unwrap_or(1);if version==3{return Ok(source.clone());}if version!=1&&version!=2{return Err("unsupported_job_version".into());}
    let mut job=source.clone();if !job.is_object(){return Err("job_object_required".into());}
    job["version"]=json!(3);job["_native_original_envelope"]=source.clone();
    if job["task"].as_str().is_none_or(|s|s.is_empty()){job["task"]=json!("Existing authorized legacy mailbox job");}
    if job["lane"].as_str().is_none_or(|s|s.is_empty()){job["lane"]=source.get("session").cloned().unwrap_or(json!("legacy"));}
    let raw=source.get("cwd").or_else(||source.get("workspace")).and_then(Value::as_str).unwrap_or("D:/Dev");
    job["cwd"]=json!(if Path::new(raw).is_absolute(){PathBuf::from(raw)}else{Path::new("D:/Dev").join(raw)});
    if job.get("read_only").is_none(){job["read_only"]=json!(false);}if job.get("resources").is_none(){job["resources"]=json!([]);}
    if job.get("operations").is_none()&&job.get("control_action").is_some(){job["operations"]=json!([]);}
    let mut reads=Vec::new();let mut writes=Vec::new();let mut known=true;
    for op in job["operations"].as_array().ok_or("operations_array_required")? {
        if op["type"]=="rpc" && matches!(op["method"].as_str(),Some("machine.fs.stat_many"|"machine.fs.read_many")) {
            let paths=if op["method"]=="machine.fs.stat_many"{files::stat_paths(&op["params"])?}
                else{files::read_many_paths(&op["params"])?};
            reads.extend(paths.into_iter().map(|path|json!(path)));
            continue;
        }
        let pair=match op["type"].as_str(){Some("read_file")=>Some((false,op["path"].clone())),Some("write_file")=>Some((true,op["path"].clone())),Some("rpc")=>match op["method"].as_str(){Some("machine.fs.read_text"|"machine.fs.read_range")=>Some((false,op["params"]["path"].clone())),Some("machine.fs.write_text")=>Some((true,op["params"]["path"].clone())),_=>None},_=>None};
        if let Some((write,path))=pair {if !path.is_string(){return Err("legacy_file_path_required".into());}if write{writes.push(path);}else{reads.push(path);}}else{known=false;}
    }
    if job.get("touches").is_none(){if !known {reads.clear();writes.clear();if job["read_only"]!=true&&job["workspace_lock"]!=false{writes.push(job["cwd"].clone());}}
        job["touches"]=json!({"read":reads,"write":writes});
    }else{if job["touches"].get("read").is_none(){job["touches"]["read"]=json!([]);}if job["touches"].get("write").is_none(){job["touches"]["write"]=json!([]);}}
    Ok(job)
}

#[cfg(all(test,windows))]
mod native_rpc_contract {
 use super::*;
 #[test] fn unknown_scheduled_method_is_rejected(){
  let op=json!({"type":"rpc","method":"runner.not_registered","params":{},"timeout_seconds":5});
  assert!(execute_operation(&op,&std::env::temp_dir(),&AtomicBool::new(false),Path::new("C:/")).unwrap_err().contains("Unknown registered Runner method"));
 }
 #[test] fn read_only_job_rejects_write_method(){
  let op=json!({"type":"rpc","method":"machine.process.stop","params":{},"_native_read_only":true,"timeout_seconds":5});
  assert_eq!(execute_operation(&op,&std::env::temp_dir(),&AtomicBool::new(false),Path::new("C:/")).unwrap_err(),"write RPC disabled on this transport: machine.process.stop");
 }
}

#[cfg(test)]
mod output_cap_regressions {
    use super::*;
    #[test]
    fn combined_stream_budget_preserves_utf8_and_truncation_signals() {
        let mut stdout="🔥".repeat(128);
        let mut stderr="stderr".repeat(100);
        let (a,b)=limit_public_output(&mut stdout,&mut stderr,127);
        assert!(a&&b);
        assert!(stdout.len()+stderr.len()<=127);
        assert!(stdout.is_char_boundary(stdout.len()));
        assert!(stderr.is_char_boundary(stderr.len()));
        assert_eq!(requested_output_limit(&json!({"max_output_bytes":1})).unwrap(),Some(1));
        assert_eq!(requested_output_limit(&json!({})).unwrap(),None);
        for value in [json!(0),json!(-1),json!(2_512_001),json!("128"),Value::Null] {
            assert!(requested_output_limit(&json!({"max_output_bytes":value})).is_err());
        }
    }
    #[cfg(windows)]
    #[test]
    fn actual_process_cap_enforced_after_redaction() {
        let python=std::env::var("RUNNER_TEST_PYTHON").expect("explicit test Python required");
        let op=json!({"type":"exec","argv":[python,"-B","-c",
            "import sys;sys.stdout.write('A'*4096);sys.stderr.write('B'*4096)"],
            "timeout_seconds":10,"max_output_bytes":1024});
        let result=execute_operation(&op,&std::env::temp_dir(),&AtomicBool::new(false),Path::new("C:/")).unwrap();
        assert_eq!(result["exit_code"],0);
        let out=result["stdout"].as_str().unwrap();
        let err=result["stderr"].as_str().unwrap();
        assert!(out.len()+err.len()<=1024);
        assert_eq!(result["stdout_truncated"],true);
        assert_eq!(result["stderr_truncated"],true);
        assert!(out.starts_with('A')&&err.starts_with('B'));
    }
}

#[cfg(test)]
mod filesystem_root_claim_regression {
    use super::*;
    #[test]
    fn filesystem_root_claim_conflicts_with_descendant_access() {
        let fixture=tempfile::tempdir().unwrap();
        let root=fixture.path().ancestors().last().unwrap();
        let parent=canonical_path(root.to_str().unwrap(),fixture.path()).unwrap();
        let child=canonical_path(fixture.path().to_str().unwrap(),fixture.path()).unwrap();
        for (a,b) in [("workspace:","workspace:"),("workspace:","readpath:"),("readpath:","workspace:")] {
            assert!(conflict(&format!("{a}{parent}"),&format!("{b}{child}")));
            assert!(conflict(&format!("{b}{child}"),&format!("{a}{parent}")));
        }
        assert!(!conflict(&format!("readpath:{parent}"),&format!("readpath:{child}")));
    }
    #[cfg(target_os="linux")]
    #[test]
    fn existing_path_that_cannot_resolve_keeps_its_literal_name() {
        use std::os::fd::AsRawFd;
        let fixture=tempfile::tempdir().unwrap();
        let gone=fixture.path().join("replaced-binary");
        let file=fs::File::create(&gone).unwrap();fs::remove_file(&gone).unwrap();
        let link=format!("/proc/self/fd/{}",file.as_raw_fd());
        assert!(Path::new(&link).exists()&&fs::canonicalize(&link).is_err());
        assert_eq!(canonical_path(&link,fixture.path()).unwrap(),format!("/proc/{}/fd/{}",std::process::id(),file.as_raw_fd()));
        assert_eq!(canonical_path("no/such/dir/../x",fixture.path()).unwrap_err().to_string(),"absolute_local_posix_path_required");
    }
}

#[cfg(test)]
mod effect_path_shape_regression {
    use super::*;
    // Dot, 13 Nov 14:22Z: a glob in touches returned invalid_effect_path. The schema text in
    // tools.json states this rule; keep the two in step.
    #[test]
    fn effect_path_is_a_literal_path_or_trailing_subtree() {
        let fixture=tempfile::tempdir().unwrap();
        let cwd=fixture.path();
        let literal=canonical_path(cwd.to_str().unwrap(),cwd).unwrap();
        assert_eq!(canonical_path(&format!("{}/**",cwd.display()),cwd).unwrap(),literal);
        assert_eq!(canonical_path("out/frame.png",cwd).unwrap(),format!("{literal}/out/frame.png"));
        for bad in ["out/*.png","out/**/frame.png","frame?.png","frame[0-9].png","//host/share"] {
            assert_eq!(canonical_path(bad,cwd).unwrap_err(),"invalid_effect_path","{bad}");
        }
        let catalog:Value=serde_json::from_str(include_str!("tools.json")).unwrap();
        let exec=catalog.as_array().unwrap().iter().find(|t|t["name"]=="terminal_exec").unwrap();
        assert!(exec["inputSchema"]["properties"]["touches"]["description"].as_str().unwrap().contains("invalid_effect_path"));
    }
}

#[cfg(test)]
mod queue_diagnostics_regressions {
    use super::*;

    fn read_job(root:&Path,id:&str)->Value {
        let path=root.join("input.txt");
        fs::write(&path,b"fixture").unwrap();
        json!({"version":3,"id":id,"task":"isolated queue diagnostic regression","lane":"audit",
            "cwd":root,"read_only":true,"capture_git_state":false,
            "touches":{"read":[path],"write":[]},"resources":[],
            "operations":[{"type":"read_file","path":path}]})
    }
    fn claims(entries:&[String])->Claims {
        Claims{entries:entries.iter().cloned().collect(),lane:"other".into(),serialize_lane:false}
    }
    fn reasons(value:&Value)->&Vec<Value> {value["blocked_by"].as_array().unwrap()}

    #[tokio::test]
    async fn exact_queued_result_identifies_the_active_writer_and_preserves_terminal_results() {
        let fixture=tempfile::tempdir().unwrap();
        let runtime=NativeRuntime::qualification(fixture.path().to_path_buf(),2).unwrap();
        let job=read_job(fixture.path(),"queued-reader");
        runtime.submit(&job).unwrap();
        let root=canonical_path(fixture.path().to_str().unwrap(),fixture.path()).unwrap();
        let handle=tokio::spawn(std::future::pending::<()>());
        runtime.inner.active.lock().unwrap().insert("active-writer".into(),Active{
            claims:claims(&[format!("workspace:{root}")]),cancel:Arc::new(AtomicBool::new(false)),handle});

        let result=runtime.result("queued-reader").unwrap();
        assert_eq!(result["status"],"queued");
        let detail=reasons(&result["queue_diagnostics"]).iter().find(|r|r["kind"]=="file_conflict").unwrap();
        assert_eq!(detail["blocking_job_id"],"active-writer");
        assert_eq!(detail["requested"]["access"],"read");
        assert_eq!(detail["held"]["access"],"write");
        assert_eq!(detail["held"]["path"],root);
        assert_eq!(runtime.status()["queue"]["queued_count"],1);

        runtime.inner.active.lock().unwrap().remove("active-writer").unwrap().handle.abort();
        let completed=runtime.receipt(&job,"completed",vec![],None,now());
        runtime.finish(&job,&completed).unwrap();
        let result=runtime.result("queued-reader").unwrap();
        assert_eq!(result["terminal"],true);
        assert!(result.get("queue_diagnostics").is_none());
        assert_eq!(result["receipt"],completed);
    }

    #[test]
    fn diagnostics_distinguish_controls_dependencies_and_capacity_without_recursive_results() {
        let fixture=tempfile::tempdir().unwrap();
        let runtime=NativeRuntime::qualification(fixture.path().to_path_buf(),2).unwrap();
        let mut job=read_job(fixture.path(),"blocked-reader");
        job["depends_on"]=json!(["not-yet-submitted"]);
        let mut observed=QueueObservation{active:vec![("first".into(),claims(&[])),("second".into(),claims(&[]))],
            controls:[("draining".into(),json!(true)),("pause:audit".into(),json!(true))].into_iter().collect(),
            fatal:None,stopping:false};
        let value=runtime.explain_queued(&job,&observed).unwrap();
        for kind in ["dispatch_draining","lane_paused"] {
            assert!(reasons(&value).iter().any(|r|r["kind"]==kind),"missing {kind}: {value}");
        }
        assert_eq!(reasons(&value).len(),2);
        observed.controls.clear();
        let value=runtime.explain_queued(&job,&observed).unwrap();
        assert_eq!(reasons(&value).len(),1);
        assert_eq!(reasons(&value)[0]["kind"],"dependency_pending");
        assert_eq!(value["blocking_job_ids"],json!(["not-yet-submitted"]));
        job["depends_on"]=json!([]);
        let value=runtime.explain_queued(&job,&observed).unwrap();
        let capacity=reasons(&value).iter().find(|r|r["kind"]=="worker_capacity").unwrap();
        assert_eq!(capacity["effective_limit"],2);

        // Control actions bypass these ordinary admission gates in tick().
        job["control_action"]=json!("snapshot");
        let value=runtime.explain_queued(&job,&observed).unwrap();
        assert_eq!(value["admission"],"eligible_at_observation");
        assert!(reasons(&value).is_empty());

        observed.controls.insert("cancel:blocked-reader".into(),json!(true));
        let value=runtime.explain_queued(&job,&observed).unwrap();
        assert_eq!(value["admission"],"cancellation_pending");
        assert!(reasons(&value).is_empty());

        observed.stopping=true;
        let value=runtime.explain_queued(&job,&observed).unwrap();
        assert_eq!(value["admission"],"blocked");
        assert_eq!(reasons(&value)[0]["kind"],"resident_stopping");
    }

    #[test]
    fn shared_reads_are_not_reported_as_conflicts_and_named_resources_are_attributed() {
        let left=claims(&["readpath:c:/data".into(),"browser-cdp:9222".into()]);
        let right=claims(&["readpath:c:/data/input.json".into(),"browser-cdp:9222".into()]);
        let mut reasons=QueueReasons::default();
        left.explain_conflicts(&right,"browser-owner",&mut reasons);
        assert_eq!(reasons.items.len(),1);
        assert_eq!(reasons.items[0]["kind"],"resource_conflict");
        assert_eq!(reasons.items[0]["blocking_job_id"],"browser-owner");
        assert_eq!(reasons.items[0]["resource"],"browser-cdp:9222");

        let mut serialized=claims(&[]);serialized.serialize_lane=true;
        let mut reasons=QueueReasons::default();
        serialized.explain_conflicts(&claims(&[]),"lane-owner",&mut reasons);
        assert_eq!(reasons.items[0]["kind"],"serialized_lane");
        assert_eq!(reasons.items[0]["blocking_job_id"],"lane-owner");
        assert_eq!(reasons.items[0]["lane"],"other");
    }

    #[test]
    fn dependency_cycles_are_observed_without_recursion_and_failures_are_rejected_before_capacity() {
        let fixture=tempfile::tempdir().unwrap();
        let runtime=NativeRuntime::qualification(fixture.path().to_path_buf(),1).unwrap();
        let mut first=read_job(fixture.path(),"cycle-first");first["depends_on"]=json!(["cycle-second"]);
        let mut second=read_job(fixture.path(),"cycle-second");second["depends_on"]=json!(["cycle-first"]);
        runtime.submit(&first).unwrap();runtime.submit(&second).unwrap();
        let result=runtime.result("cycle-first").unwrap();
        assert_eq!(result["status"],"queued");
        assert_eq!(result["queue_diagnostics"]["blocked_by"][0]["blocking_job_id"],"cycle-second");
        let receipt=runtime.receipt(&second,"failed",vec![],Some("fixture dependency failure".into()),now());
        runtime.finish(&second,&receipt).unwrap();
        let observed=QueueObservation{active:vec![("capacity-owner".into(),claims(&[]))],
            controls:BTreeMap::new(),fatal:None,stopping:false};
        let value=runtime.explain_queued(&first,&observed).unwrap();
        assert_eq!(value["admission"],"dependency_rejection_pending");
        assert_eq!(reasons(&value).len(),1);
        assert_eq!(reasons(&value)[0]["kind"],"dependency_failed");
    }

    #[test]
    fn warm_session_checkpoint_claims_allow_independent_cells_and_preserve_real_conflicts() {
        let fixture=tempfile::tempdir().unwrap();
        let root=fixture.path();let state=root.join("state");
        let warm_job=|id:&str,session:&str| {
            let checkpoint=crate::recovery::session_journal_path(&state,session).unwrap();
            let mut writes=["","-wal","-shm"].iter().map(|suffix|
                json!(format!("{}{suffix}",checkpoint.display()))).collect::<Vec<_>>();
            for phase in ["started","completed","ambiguous"] {
                writes.push(json!(state.join("cells").join(format!("{id}.{phase}.json"))));
            }
            writes.push(json!(state.join("results").join(format!("{id}.json"))));
            writes.push(json!(state.join("session-leases").join(format!("{session}.lock"))));
            json!({"version":3,"id":id,"task":"warm session claims regression","lane":"runner-repl",
                "cwd":root,"read_only":false,"capture_git_state":false,
                "touches":{"read":[root.join("runner-mcp.exe"),root.join("native-config.json")],"write":writes},
                "resources":[format!("runner-repl-session:{session}")],"operations":[]})
        };
        let mut first=warm_job("cell-first","warm-first");
        let mut second=warm_job("cell-second","warm-second");
        assert!(!Claims::compile(&first).unwrap().conflicts(&Claims::compile(&second).unwrap()));

        // Keep every file claim independent to prove that the session resource
        // alone still serializes cells sharing a heap.
        let mut same_session=second.clone();same_session["resources"]=first["resources"].clone();
        assert!(Claims::compile(&first).unwrap().conflicts(&Claims::compile(&same_session).unwrap()));

        for job in [&mut first,&mut second] {
            job["touches"]["write"].as_array_mut().unwrap().push(json!(root.join("shared-user-file.txt")));
        }
        assert!(Claims::compile(&first).unwrap().conflicts(&Claims::compile(&second).unwrap()));
    }

    #[test]
    fn queue_snapshot_bounds_details_and_reports_omissions() {
        let fixture=tempfile::tempdir().unwrap();
        let runtime=NativeRuntime::qualification(fixture.path().to_path_buf(),2).unwrap();
        for index in 0..=QUEUE_DETAIL_LIMIT {
            runtime.inner.journal.enqueue(&read_job(fixture.path(),&format!("queued-{index}"))).unwrap();
        }
        let snapshot=runtime.queue_snapshot().unwrap();
        assert_eq!(snapshot["queued_count"],QUEUE_DETAIL_LIMIT+1);
        assert_eq!(snapshot["queued"].as_array().unwrap().len(),QUEUE_DETAIL_LIMIT);
        assert_eq!(snapshot["truncated"],true);

        // Omitting an oversized explanation must not mislabel a blocked job
        // as eligible, even if no complete reason fits the detail budget.
        let mut oversized=read_job(fixture.path(),"oversized-lane");
        let lane="L".repeat(QUEUE_REASON_BYTES+1);oversized["lane"]=json!(lane);
        let observed=QueueObservation{active:vec![],controls:[(format!("pause:{lane}"),json!(true))].into_iter().collect(),
            fatal:None,stopping:false};
        let value=runtime.explain_queued(&oversized,&observed).unwrap();
        assert_eq!(value["admission"],"blocked");
        assert_eq!(value["reasons_truncated"],true);
    }
}

#[cfg(test)]
mod metadata_legacy_scope_regressions {
    use super::*;
    #[test]
    fn legacy_metadata_infers_only_its_exact_reads_and_preserves_declared_scope(){
        let fixture=tempfile::tempdir().unwrap();
        let paths=json!([fixture.path().join("first.txt"),fixture.path().join("second.txt")]);
        let source=json!({"version":2,"id":"legacy-metadata-fixture","cwd":fixture.path(),"read_only":true,
            "operations":[{"type":"rpc","method":"machine.fs.stat_many","params":{"paths":paths}}]});
        let normalized=normalize_legacy(&source).unwrap();
        assert_eq!(normalized["touches"]["read"],paths);assert_eq!(normalized["touches"]["write"],json!([]));
        assert_eq!(normalized["_native_original_envelope"],source);
        let mut declared=source.clone();declared["touches"]=json!({"read":[],"write":[]});
        assert_eq!(normalize_legacy(&declared).unwrap()["touches"],declared["touches"]);
    }
}

#[cfg(test)]
mod batch_read_legacy_scope_regressions {
    use super::*;
    #[test]
    fn legacy_batch_reads_infer_exact_paths_without_overriding_explicit_scope(){
        let root=tempfile::tempdir().unwrap();let a=root.path().join("a.txt");let b=root.path().join("b.txt");
        let source=json!({"version":2,"id":"legacy-batch-read","cwd":root.path(),"read_only":true,
            "operations":[{"type":"rpc","method":"machine.fs.read_many","params":{"requests":[{"path":a},{"path":b}]}}]});
        let normalized=normalize_legacy(&source).unwrap();assert_eq!(normalized["touches"]["read"],json!([a,b]));
        assert_eq!(normalized["touches"]["write"],json!([]));assert_eq!(normalized["_native_original_envelope"],source);
        let mut declared=source.clone();declared["touches"]=json!({"read":[a],"write":[]});
        let preserved=normalize_legacy(&declared).unwrap();assert_eq!(preserved["touches"],declared["touches"]);
        assert_eq!(Claims::compile(&preserved).unwrap_err(),"structured_effect_not_authorized_by_declared_touches");
    }
}

#[cfg(all(test,windows))]
mod atomic_heartbeat_regressions {
 use super::*;
 use std::os::windows::fs::OpenOptionsExt;
 #[tokio::test]
 async fn locked_heartbeat_does_not_kill_executor_or_lose_admitted_work(){
  let fixture=tempfile::tempdir().unwrap();let runtime=NativeRuntime::qualification(fixture.path().to_path_buf(),2).unwrap();
  runtime.heartbeat().unwrap();let heartbeat=fixture.path().join(".runner_heartbeat.json");
  let held=fs::OpenOptions::new().read(true).share_mode(1|2).open(&heartbeat).unwrap();
  *runtime.inner.last_heartbeat.lock().unwrap()=Instant::now()-Duration::from_secs(2);
  runtime.tick().await.expect("a held telemetry file must not terminate the native executor");
  assert!(runtime.status()["heartbeat_projection_error"].as_str().unwrap().contains(".runner_heartbeat.json"));
  assert!(runtime.inner.fatal.lock().unwrap().is_none());drop(held);
  *runtime.inner.last_heartbeat.lock().unwrap()=Instant::now()-Duration::from_secs(2);
  let input=fixture.path().join("read.txt");fs::write(&input,b"still-working").unwrap();
  let job=json!({"version":3,"id":"after-locked-heartbeat","task":"isolated atomic failure recovery","lane":"test","cwd":fixture.path(),"read_only":true,"capture_git_state":false,"touches":{"read":[input],"write":[]},"resources":[],"operations":[{"type":"read_file","path":input}]});
  runtime.submit(&job).unwrap();
  for _ in 0..100{runtime.tick().await.unwrap();if runtime.result("after-locked-heartbeat").unwrap()["terminal"]==true{break;}tokio::time::sleep(Duration::from_millis(10)).await;}
  assert_eq!(runtime.result("after-locked-heartbeat").unwrap()["success"],true);
  assert!(runtime.status()["heartbeat_projection_error"].is_null());runtime.shutdown().await;
 }
 #[tokio::test]
 async fn authoritative_commit_failure_still_fails_closed_without_replay(){
  let fixture=tempfile::tempdir().unwrap();let runtime=NativeRuntime::qualification(fixture.path().to_path_buf(),1).unwrap();
  *runtime.inner.fatal.lock().unwrap()=Some("native_result_commit_failed_no_replay:fixture".into());
  let error=runtime.tick().await.unwrap_err();assert!(error.starts_with("native_result_commit_failed_no_replay:"));runtime.shutdown().await;
 }
}

#[cfg(test)]
mod relative_file_job_regressions {
    use super::*;

    fn read_job(workspace:&Path)->Value {
        json!({"version":3,"id":"cwd-relative-read","task":"Read the approved repository file",
            "lane":"relative-file-test","cwd":workspace,"read_only":true,"capture_git_state":false,
            "touches":{"read":["docs/input.txt"],"write":[]},"resources":[],
            "operations":[{"type":"read_file","path":"docs/input.txt"}],
            "model":"sol","reasoning_effort":"max","service_tier":"default",
            "port_binding":{"port_id":"relative-event","revision":1,"intent_id":"approved","task_id":"same-task"}})
    }

    #[tokio::test]
    async fn relative_read_uses_envelope_cwd_and_keeps_original_hash_and_single_job() {
        let workspace=tempfile::tempdir().unwrap();
        fs::create_dir(workspace.path().join("docs")).unwrap();
        fs::write(workspace.path().join("docs/input.txt"),b"approved repository content").unwrap();
        let state=tempfile::tempdir().unwrap();
        let runtime=NativeRuntime::qualification(state.path().to_path_buf(),1).unwrap();
        let job=read_job(workspace.path());
        let expected_hash=digest(&job).unwrap();
        runtime.submit(&job).unwrap();
        runtime.submit(&job).unwrap();
        let archived:Value=serde_json::from_slice(&fs::read(state.path().join("archive/cwd-relative-read.json")).unwrap()).unwrap();
        assert_eq!(archived,job);
        assert_eq!(runtime.status()["queue"]["queued_count"],1);
        for _ in 0..100 {
            runtime.tick().await.unwrap();
            if runtime.result("cwd-relative-read").unwrap()["terminal"]==true {break;}
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let result=runtime.result("cwd-relative-read").unwrap();
        assert_eq!(result["terminal"],true);
        let receipt=&result["receipt"];
        assert_eq!(receipt["status"],"completed");
        assert_eq!(receipt["job_sha256"],expected_hash);
        assert_eq!(receipt["operations"][0]["stdout"],"approved repository content");
        assert_eq!(receipt["port_binding"],job["port_binding"]);
        assert_eq!(receipt["model"],"sol");
        assert_eq!(receipt["reasoning_effort"],"max");
        runtime.submit(&job).unwrap();
        assert_eq!(runtime.result("cwd-relative-read").unwrap()["receipt"],*receipt);
        runtime.shutdown().await;
    }

    #[test]
    fn relative_write_and_absolute_read_share_the_declared_scope() {
        let workspace=tempfile::tempdir().unwrap();
        let path=workspace.path().join("output.txt");
        let job=json!({"version":3,"id":"cwd-relative-write","task":"Write approved output",
            "lane":"relative-file-test","cwd":workspace.path(),"read_only":false,"capture_git_state":false,
            "touches":{"read":[],"write":["output.txt"]},"resources":[],
            "operations":[{"type":"write_file","path":"output.txt","content":"bounded output"}]});
        NativeRuntime::validate(&job).unwrap();
        execute_operation(&job["operations"][0],workspace.path(),&AtomicBool::new(false),workspace.path()).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(),"bounded output");
        let result=execute_operation(&json!({"type":"read_file","path":path}),workspace.path(),&AtomicBool::new(false),workspace.path()).unwrap();
        assert_eq!(result["stdout"],"bounded output");
    }

    #[test]
    fn relative_files_do_not_expand_authorized_effects_or_accept_ambiguous_paths() {
        let workspace=tempfile::tempdir().unwrap();
        fs::create_dir(workspace.path().join("docs")).unwrap();
        fs::write(workspace.path().join("docs/input.txt"),b"fixture").unwrap();
        fs::write(workspace.path().join("other.txt"),b"not approved").unwrap();
        let mut job=read_job(workspace.path());
        job["operations"][0]["path"]=json!("other.txt");
        assert_eq!(NativeRuntime::validate(&job).unwrap_err(),"structured_effect_not_authorized_by_declared_touches");
        for invalid in ["../outside.txt","docs/../other.txt","","docs/\0file"] {
            assert!(files::job_path(invalid,workspace.path()).is_err(),"{invalid:?}");
        }
        #[cfg(windows)]
        for invalid in [r"\root-relative.txt",r"/root-relative.txt",r"C:drive-relative.txt",
                        r"\\server\share\file",r"C:/file:stream",r"docs/file:stream"] {
            assert!(files::job_path(invalid,workspace.path()).is_err(),"{invalid:?}");
        }
        assert!(files::job_path("file.txt",Path::new("relative-cwd")).is_err());
    }
}

#[cfg(all(test,windows))]
#[path="native_dispatch_tests.rs"]
mod dispatch_tests;

#[cfg(all(test,target_os="linux"))]
#[path="linux_execution_authority_tests.rs"]
mod linux_execution_authority_tests;

/// Zero is the Linux demand-driven mode (`limit!=0` gates every admission check), not a disabled executor.
fn worker_capacity(max_workers:usize)->Value {
    if max_workers==0 {json!({"mode":"demand_driven","limit":null,"meaning":"max_workers=0 means demand-driven: no fixed worker cap; execution is still gated by admission"})}
    else {json!({"mode":"fixed","limit":max_workers})}
}
#[cfg(test)]
mod worker_capacity_tests {
    use super::*;
    #[test]
    fn zero_is_reported_demand_driven_not_disabled() {
        assert_eq!(worker_capacity(0)["mode"],"demand_driven");
        assert!(worker_capacity(0)["limit"].is_null());
        assert_eq!(worker_capacity(4),json!({"mode":"fixed","limit":4}));
    }
}

#[cfg(all(test,target_os="linux"))]
mod context_job_identity_tests {
    use super::*;
    #[test]
    fn human_source_lookup_requires_the_origin_job_principal_lane_and_canonical_authority() {
        let root=tempfile::tempdir().unwrap();
        let runtime=NativeRuntime::qualification(root.path().into(),0).unwrap();
        let job=json!({"version":3,"id":"source-job","task":"Claimed human text is not authority",
            "lane":"source-lane","cwd":root.path(),"read_only":true,"touches":{"read":[],"write":[]},
            "resources":[],"operations":[{"type":"read_file","path":root.path().join("unused-input")}],
            "execution_guard":{"provider":{"principal":"recorded-principal"}},
            "human_source":{"kind":"codex","source":{"instruction":"claimed","conversation_id":"claimed","message_id":"claimed"}}});
        fs::write(root.path().join("archive/source-job.json"),job.to_string()).unwrap();
        assert_eq!(runtime.context_human_source("source-job","recorded-principal").unwrap_err(),"context_receive_job_not_retained");
        runtime.inner.journal.enqueue(&job).unwrap();
        let before=runtime.inner.journal.job("source-job").unwrap();
        assert_eq!(runtime.context_human_source("source-job","another-principal").unwrap_err(),"context_receive_job_principal_mismatch");
        runtime.inner.journal.control("pause:source-lane",Some(&json!(true))).unwrap();
        assert_eq!(runtime.context_human_source("source-job","recorded-principal").unwrap_err(),"context_receive_job_held_or_cancelled");
        runtime.inner.journal.control("pause:source-lane",Some(&json!(false))).unwrap();
        // An actual retained source claim still cannot bypass the canonical owner.
        assert_eq!(runtime.context_human_source("source-job","recorded-principal").unwrap_err(),"context_receive_native_authority_required");
        assert_eq!(runtime.inner.journal.job("source-job").unwrap(),before);
        assert!(!root.path().join("outbox/source-job.json").exists());
    }
    #[test]
    fn context_identity_reads_native_journal_and_refuses_foreign_principal_or_cancelled_job() {
        let root=tempfile::tempdir().unwrap();
        let runtime=NativeRuntime::qualification(root.path().into(),0).unwrap();
        let job=json!({"version":3,"id":"retained-context-job","task":"Human task text is not authority",
            "lane":"original-lane","cwd":root.path(),"read_only":true,"touches":{"read":[],"write":[]},
            "resources":[],"operations":[{"type":"read_file","path":root.path().join("unused-input")}],
            "execution_guard":{"provider":{"principal":"actual-recorded-principal"}}});
        let projection=root.path().join("archive/retained-context-job.json");
        fs::write(&projection,job.to_string()).unwrap();
        assert_eq!(runtime.context_job("retained-context-job","actual-recorded-principal").unwrap_err(),"context_receive_job_not_retained");
        runtime.inner.journal.enqueue(&job).unwrap();
        let before=runtime.inner.journal.job("retained-context-job").unwrap();
        assert_eq!(runtime.context_job("retained-context-job","different-principal").unwrap_err(),"context_receive_job_principal_mismatch");
        runtime.inner.journal.control("cancel:retained-context-job",Some(&json!(true))).unwrap();
        assert_eq!(runtime.context_job("retained-context-job","actual-recorded-principal").unwrap_err(),"context_receive_job_held_or_cancelled");
        assert_eq!(runtime.inner.journal.job("retained-context-job").unwrap(),before);
        assert_eq!(fs::read_to_string(&projection).unwrap(),job.to_string());
        assert!(!root.path().join("outbox/retained-context-job.json").exists());
    }
}


#[cfg(all(test,unix))]
mod structured_write_entry_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn fixture()->(tempfile::TempDir,PathBuf,PathBuf) {
        let root=tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("authorised")).unwrap();
        fs::create_dir(root.path().join("outside")).unwrap();
        let target=root.path().join("authorised/target.txt");fs::write(&target,b"original").unwrap();
        let link=root.path().join("outside/link.txt");symlink(&target,&link).unwrap();
        (root,target,link)
    }
    fn job(root:&Path,scope:&Path,operation:Value)->Value {
        json!({"version":3,"id":"write-entry","task":"isolated write-entry regression","lane":"test",
            "cwd":root,"read_only":false,"capture_git_state":false,"resources":[],
            "touches":{"read":[],"write":[scope]},"operations":[operation]})
    }
    fn write(path:&Path,rpc:bool)->Value {
        if rpc{json!({"type":"rpc","method":"machine.fs.write_text","params":{"path":path,"content":"replacement"}})}
        else{json!({"type":"write_file","path":path,"content":"replacement"})}
    }

    #[test]
    fn referent_scope_cannot_authorize_replacing_an_undeclared_symlink() {
        let (root,target,link)=fixture();
        for rpc in [false,true] {
            for scope in [&target,target.parent().unwrap()] {
                assert_eq!(Claims::compile(&job(root.path(),scope,write(&link,rpc))).unwrap_err(),
                    "structured_effect_not_authorized_by_declared_touches");
            }
        }
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&target).unwrap(),b"original");
    }

    #[test]
    fn explicit_leaf_scope_locks_and_replaces_the_entry_without_changing_its_referent() {
        for rpc in [false,true] {
            let (root,target,link)=fixture();
            let operation=write(&link,rpc);
            let claims=Claims::compile(&job(root.path(),&link,operation.clone())).unwrap();
            let reader=json!({"cwd":root.path(),"lane":"reader","read_only":true,"resources":[],
                "touches":{"read":[link.parent().unwrap()],"write":[]},"operations":[]});
            assert!(claims.conflicts(&Claims::compile(&reader).unwrap()));
            let read=json!({"type":"read_file","path":link});
            Claims::compile(&job(root.path(),&link,read.clone())).unwrap();
            assert_eq!(execute_operation(&read,root.path(),&AtomicBool::new(false),root.path()).unwrap()["stdout"],"original");
            execute_operation(&operation,root.path(),&AtomicBool::new(false),root.path()).unwrap();
            assert!(fs::symlink_metadata(&link).unwrap().file_type().is_file());
            assert_eq!(fs::read(&link).unwrap(),b"replacement");
            assert_eq!(fs::read(&target).unwrap(),b"original");
        }
    }

    #[test]
    fn directory_alias_scope_keeps_authorizing_writes_inside_the_resolved_subtree() {
        let root=tempfile::tempdir().unwrap();let directory=root.path().join("directory");
        fs::create_dir(&directory).unwrap();
        let alias=root.path().join("alias");symlink(&directory,&alias).unwrap();
        let operation=write(&alias.join("new.txt"),false);
        Claims::compile(&job(root.path(),&alias,operation.clone())).unwrap();
        execute_operation(&operation,root.path(),&AtomicBool::new(false),root.path()).unwrap();
        assert!(fs::symlink_metadata(&alias).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(directory.join("new.txt")).unwrap(),b"replacement");
    }
}
