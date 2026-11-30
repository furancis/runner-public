use crate::{canonical::Canonical, config::Config, upstream::Kernel,journal::Journal,
    files::{atomic_json,hash_bytes}, recovery, Result};
use serde_json::{json,Value};
use std::{collections::HashMap, fs::{File,OpenOptions}, ops::{Deref,DerefMut}, sync::{Arc,Mutex,MutexGuard,atomic::{AtomicBool,Ordering}}, time::{Instant,Duration}};

#[derive(Clone)]
pub struct Manager {config:Config,sessions:Arc<Mutex<HashMap<String,Arc<SessionEntry>>>>}
struct Session {task_id:String,registration:Option<String>,last_used:Instant,kernel:Option<Kernel>,instructions_delivered:bool,
    instance:String,invalidations:u64,durable_ready:bool,checkpoint_sequence:u64,recovery_report:Value,journal:Option<Journal>,checkpoint_store_ready:bool}
#[derive(Clone,Default)]
struct AdmissionState {generation:Option<String>,kernel_instance:Option<String>,instructions_delivered:bool,checkpoint_store_ready:bool}
struct SessionEntry {task_id:String,state:Mutex<Session>,admission:Mutex<AdmissionState>}
struct SessionGuard<'a> {state:MutexGuard<'a,Session>,admission:&'a Mutex<AdmissionState>}
impl Deref for SessionGuard<'_> {type Target=Session;fn deref(&self)->&Session{&self.state}}
impl DerefMut for SessionGuard<'_> {fn deref_mut(&mut self)->&mut Session{&mut self.state}}
impl Drop for SessionGuard<'_> {
    fn drop(&mut self){if let Ok(mut admission)=self.admission.lock(){*admission=self.state.admission_state();}}
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    fn warm()->CellAdmission{CellAdmission{pinned_generation:Some("canonical-a".into()),pinned_kernel_instance:Some("heap-a".into()),
        resolves_registration:false,imports_legacy_checkpoint:false}}
    fn current()->AdmissionState{AdmissionState{generation:Some("canonical-a".into()),kernel_instance:Some("heap-a".into()),
        instructions_delivered:true,checkpoint_store_ready:true}}

    #[test]
    fn admitted_warm_cell_cannot_fall_back_to_a_different_or_recreated_heap() {
        assert!(warm().verify_generation(&current()).is_ok());
        assert!(warm().verify_generation(&AdmissionState::default()).unwrap_err().contains("user_cell_not_executed"));
        let mut replaced=current();replaced.kernel_instance=Some("heap-b".into());
        assert!(warm().verify_generation(&replaced).is_err(),"same canonical generation must not hide a different heap");
        let mut changed=current();changed.generation=Some("canonical-b".into());
        assert!(warm().verify_generation(&changed).is_err());
        let cold=CellAdmission{pinned_generation:None,pinned_kernel_instance:None,resolves_registration:true,imports_legacy_checkpoint:true};
        assert!(cold.verify_generation(&AdmissionState::default()).is_ok());
        let mut unadmitted=cold;unadmitted.resolves_registration=false;
        assert!(unadmitted.verify_generation(&current()).is_err());
    }

    #[test]
    fn admission_does_not_wait_for_the_running_cells_heap_mutex() {
        let directory=tempfile::tempdir().unwrap();let path=directory.path();
        let config=Config{execution_mode:crate::config::ExecutionMode::NativeQualification,schema_version:1,runtime_root:path.to_path_buf(),
            codex_config:path.join("codex.toml"),alias_identity:path.join("identity.json"),state_dir:path.join("state"),
            default_cwd:path.to_path_buf(),max_kernels:2,idle_seconds:300,kernel_memory_mib:1024,kernel_process_limit:16,
            decision:crate::config::DecisionConfig{embedded_config:None,base_url:"http://127.0.0.1:1".into(),token_file:path.join("token"),
                expected_implementation:"native-rust".into(),timeout_ms:1000},warden:None,invocation:None,mailbox_git_executable:None,
                #[cfg(target_os="linux")] know:None};
        let manager=Manager::new(config);let workspace=manager.open("task-a").unwrap();let id=workspace["session_id"].as_str().unwrap();
        let entry=manager.get(id,"task-a").unwrap();
        *entry.admission.lock().unwrap()=current();
        let running=entry.state.lock().unwrap();
        let queued=manager.admit(id,"task-a","call").unwrap();
        assert_eq!(queued.pinned_kernel_instance.as_deref(),Some("heap-a"));
        assert!(!queued.resolves_registration);assert!(!queued.imports_legacy_checkpoint);
        assert!(manager.admit(id,"other-task","call").is_err());
        drop(running);
        // Publishing the completed/invalidated state happens on every guard exit.
        {let mut state=entry.try_lock().unwrap();state.checkpoint_store_ready=true;}
        assert!(manager.admit(id,"task-a","call").is_err());
        let describe=manager.admit(id,"task-a","describe").unwrap();
        assert!(describe.resolves_registration);assert!(!describe.imports_legacy_checkpoint);
    }
}
impl SessionEntry {
    fn try_lock(&self)->Result<SessionGuard<'_>>{Ok(SessionGuard{state:self.state.try_lock().map_err(|_|"session_busy")?,admission:&self.admission})}
    fn lock(&self)->Result<SessionGuard<'_>>{Ok(SessionGuard{state:self.state.lock().map_err(|_|"session_lock_poisoned")?,admission:&self.admission})}
}
impl Session {
    fn admission_state(&self)->AdmissionState{AdmissionState{generation:self.kernel.as_ref().map(|k|k.canonical.generation.clone()),
        kernel_instance:self.kernel.as_ref().map(|_|format!("{}-{}",self.instance,self.invalidations)),
        instructions_delivered:self.instructions_delivered,checkpoint_store_ready:self.checkpoint_store_ready}}
}
#[derive(Clone,Debug)]
pub struct CellAdmission {pub pinned_generation:Option<String>,pub pinned_kernel_instance:Option<String>,pub resolves_registration:bool,pub imports_legacy_checkpoint:bool}
impl CellAdmission {
    pub fn public(&self)->Value{json!({"pinned_generation":self.pinned_generation,"pinned_kernel_instance":self.pinned_kernel_instance,"resolves_registration":self.resolves_registration,
        "imports_legacy_checkpoint":self.imports_legacy_checkpoint})}
    fn verify_generation(&self,current:&AdmissionState)->Result<()> {
        if self.pinned_generation.as_deref().is_some_and(|expected|Some(expected)!=current.generation.as_deref())
            ||self.pinned_kernel_instance.as_deref().is_some_and(|expected|Some(expected)!=current.kernel_instance.as_deref()){
            return Err("admitted_kernel_generation_expired_or_changed_describe_again;user_cell_not_executed".into());
        }
        if !self.resolves_registration&&(self.pinned_generation.is_none()||self.pinned_kernel_instance.is_none()){
            return Err("repl_describe_required_before_evaluation;user_cell_not_executed".into());
        }
        Ok(())
    }
}
#[derive(Clone)]
pub struct Cell {pub job_id:String,pub session_id:String,pub task_id:String,pub turn_id:String,
    pub operation:String,pub tool:String,pub arguments:Value,pub sandbox_context:Option<Value>,pub timeout_seconds:u64,pub request_hash:String,pub admission:CellAdmission}

/// Only transport metadata supplies this context. Tool arguments are never authority.
/// Keep the native profile intact; the canonical host owns interpreting it.
pub fn caller_sandbox_context(metadata:&Value)->Result<Value> {
    let context=metadata.get("codex/sandbox-state-meta").filter(|v|v.is_object())
        .ok_or("canonical_caller_sandbox_metadata_required;no_user_code_executed")?;
    if !context["permissionProfile"].is_object() || context["permissionProfile"]["type"].as_str().is_none()
        || context["sandboxCwd"].as_str().filter(|v|!v.is_empty()).is_none() {
        return Err("canonical_caller_sandbox_metadata_invalid;no_user_code_executed".into());
    }
    Ok(context.clone())
}
impl Cell {
    pub fn upstream_metadata(&self)->Result<Value> {
        let metadata=json!({"codex/sandbox-state-meta":self.sandbox_context});
        let context=caller_sandbox_context(&metadata)?;
        Ok(json!({"codex/sandbox-state-meta":context}))
    }
}

fn bind_caller_sandbox(journal:&Journal,metadata:&Value)->Result<()> {
    let fingerprint=crate::scheduler::digest(metadata)?;
    let previous=journal.control("caller_sandbox_context/v1",None)?;
    if !previous.is_null() && previous!=fingerprint {
        return Err("canonical_caller_sandbox_context_changed_reset_required;no_user_code_executed".into());
    }
    if previous.is_null(){journal.control("caller_sandbox_context/v1",Some(&json!(fingerprint)))?;}
    Ok(())
}

impl Manager {
    pub fn new(config:Config)->Self {Self{config,sessions:Arc::new(Mutex::new(HashMap::new()))}}
    pub fn open(&self,task_id:&str)->Result<Value> {
        if task_id.trim().is_empty()||task_id.len()>240{return Err("valid_native_task_id_required".into());}
        let id=format!("task-{}",&hash_bytes(task_id.as_bytes())[..24]);
        let mut sessions=self.sessions.lock().map_err(|_|"session_lock_poisoned")?;
        if !sessions.contains_key(&id) {
            sessions.insert(id.clone(),Arc::new(SessionEntry{task_id:task_id.into(),admission:Mutex::new(AdmissionState::default()),
                state:Mutex::new(Session{task_id:task_id.into(),registration:None,last_used:Instant::now(),
                kernel:None,instructions_delivered:false,instance:uuid::Uuid::new_v4().to_string(),invalidations:0,durable_ready:false,checkpoint_sequence:0,recovery_report:Value::Null,
                journal:None,checkpoint_store_ready:false})}));
        }
        Ok(json!({"session_id":id,"task_id":task_id,"kernel_created":false,"workspace_location":"caller-sandbox-first",
            "recovery":"Managed data in globalThis.runnerState is checkpointed after successful js cells. Other lexical globals and resource handles are not silently serialized.",
            "note":"Logical task identity is reusable. Opening it does not start Node. Use runner_repl with this task session for host-bound work."}))
    }
    fn get(&self,id:&str,task_id:&str)->Result<Arc<SessionEntry>> {
        let session=self.sessions.lock().map_err(|_|"session_lock_poisoned")?.get(id).cloned().ok_or("session_not_found_open_logical_workspace_first")?;
        if session.task_id!=task_id{return Err("session_task_owner_mismatch".into());}
        Ok(session)
    }
    /// Admission pins a warm cell to the heap it actually inspected. If idle
    /// reaping or another cell invalidates it before execution, no cold fallback
    /// may reread unclaimed configuration or replay user code.
    pub fn admit(&self,id:&str,task_id:&str,operation:&str)->Result<CellAdmission> {
        let entry=self.get(id,task_id)?;
        // This short metadata lock stays available while a cell owns the heap.
        // Queued cells pin the last completed heap and are checked again before use.
        let session=entry.admission.lock().map_err(|_|"session_lock_poisoned")?;
        let generation=session.generation.clone();let instance=session.kernel_instance.clone();
        match operation {
            "call"=>{
                if generation.is_none()||!session.instructions_delivered{return Err("repl_describe_required_before_evaluation".into());}
                Ok(CellAdmission{pinned_generation:generation,pinned_kernel_instance:instance,resolves_registration:false,imports_legacy_checkpoint:false})
            },
            "describe"=>Ok(CellAdmission{resolves_registration:generation.is_none(),pinned_generation:generation,pinned_kernel_instance:instance,
                imports_legacy_checkpoint:!session.checkpoint_store_ready}),
            "reset"|"release"=>Ok(CellAdmission{pinned_generation:None,pinned_kernel_instance:None,resolves_registration:false,imports_legacy_checkpoint:false}),
            _=>Err("invalid_repl_operation".into()),
        }
    }
    fn slot(&self)->Result<Option<File>> {
        if self.config.max_kernels==0{return Ok(None);}
        let directory=self.config.state_dir.join("kernel-slots");std::fs::create_dir_all(&directory).map_err(|e|e.to_string())?;
        #[cfg(windows)] {use std::os::windows::fs::OpenOptionsExt;
            for i in 0..self.config.max_kernels {
                if let Ok(f)=OpenOptions::new().read(true).write(true).create(true).truncate(false).share_mode(0).open(directory.join(format!("{i}.lock"))){return Ok(Some(f));}
            }
            Err("machine_wide_kernel_capacity_busy; keep compute in caller sandbox or release an idle task".into())
        }
        #[cfg(target_os="linux")] {
            use std::os::unix::fs::OpenOptionsExt;
            for i in 0..self.config.max_kernels {
                let file=OpenOptions::new().read(true).write(true).create(true).truncate(false)
                    .mode(0o600).custom_flags(libc::O_NOFOLLOW).open(directory.join(format!("{i}.lock"))).map_err(|e|e.to_string())?;
                if crate::platform::lock_file(&file).is_ok(){return Ok(Some(file));}
            }
            Err("machine_wide_kernel_capacity_busy; release an idle task".into())
        }
        #[cfg(not(any(windows,target_os="linux")))] {let _=directory;Err("native_kernel_host_unsupported".into())}
    }
    fn session_lease(&self,session:&str)->Result<File> {
        let directory=self.config.state_dir.join("session-leases");std::fs::create_dir_all(&directory).map_err(|e|e.to_string())?;
        crate::scheduler::checked_id(session)?;
        let path=directory.join(format!("{session}.lock"));
        let mut options=OpenOptions::new();options.read(true).write(true).create(true).truncate(false);
        #[cfg(windows)] {use std::os::windows::fs::OpenOptionsExt;options.share_mode(0);}
        #[cfg(target_os="linux")] {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file=options.open(path).map_err(|_|"session_is_owned_by_another_cell")?;
        #[cfg(target_os="linux")]
        crate::platform::lock_file(&file).map_err(|_|"session_is_owned_by_another_cell")?;
        Ok(file)
    }

    pub fn execute(&self,cell:&Cell,cancel:Arc<AtomicBool>)->Result<Value> {
        let entry=self.get(&cell.session_id,&cell.task_id)?;
        let mut s=entry.try_lock().map_err(|_|"session_busy")?;
        let _lease=self.session_lease(&cell.session_id)?;
        s.last_used=Instant::now();
        if cancel.load(Ordering::SeqCst){return Err("cell_cancelled_before_execution".into());}
        if cell.operation=="describe"||cell.operation=="call" {
            cell.admission.verify_generation(&s.admission_state())?;
        }
        let journal=match &s.journal {
            Some(journal)=>journal.clone(),
            None=>{let journal=recovery::session_journal(&self.config.state_dir,&cell.session_id)?;s.journal=Some(journal.clone());journal},
        };
        if cell.operation=="release"||cell.operation=="reset" {
            // Explicit reset/release clears recovery; it must never import and
            // resurrect an older shared checkpoint on the next describe.
            journal.initialize_checkpoint_store(&cell.session_id,&cell.task_id,None)?;
            journal.clear_checkpoint(&cell.session_id,&cell.task_id)?;
            s.checkpoint_store_ready=true;
            s.kernel.take();journal.control("caller_sandbox_context/v1",Some(&Value::Null))?;s.registration=None;s.instructions_delivered=false;s.durable_ready=false;s.checkpoint_sequence=0;s.invalidations+=1;
            if cell.operation=="release" {
                drop(s);self.sessions.lock().map_err(|_|"session_lock_poisoned")?.remove(&cell.session_id);
                return Ok(json!({"released":true,"checkpoint_cleared":true,"globals_preserved":false,"session_id":cell.session_id}));
            }
            return Ok(json!({"reset":true,"checkpoint_cleared":true,"globals_preserved":false,"next_use_resolves_current_canonical_generation":true}));
        }
        if !["describe","call"].contains(&cell.operation.as_str()){return Err("invalid_repl_operation".into());}
        recovery::prepare_session_journal(&self.config.state_dir,&cell.session_id,&cell.task_id,&journal,cell.admission.imports_legacy_checkpoint)?;
        s.checkpoint_store_ready=true;
        let requested=if cell.operation=="describe" {
            cell.arguments.get("registration").map(|v|v.as_str().ok_or("registration_must_be_a_string")).transpose()?
        } else {None};
        if let Some(name)=requested {
            if !["node_repl","cua_repl"].contains(&name){return Err("canonical_registration_must_be_node_repl_or_cua_repl".into());}
            if s.registration.as_deref().is_some_and(|old|old!=name){return Err("session_registration_pinned_reset_before_switching".into());}
        }
        let checkpoint=journal.restore(&cell.session_id,&cell.task_id)?;
        let latest=checkpoint.as_ref().map(|c|c.sequence).unwrap_or(0);
        if s.kernel.is_some() && s.durable_ready && latest!=s.checkpoint_sequence {
            // Another admitted caller advanced/cleared the same task. Do not mutate from a stale heap.
            s.kernel.take();s.instructions_delivered=false;s.durable_ready=false;s.invalidations+=1;
            return Err("managed_checkpoint_advanced_describe_again;user_cell_not_executed".into());
        }
        if s.kernel.is_none() {
            if !cell.admission.resolves_registration{return Err("admitted_kernel_expired_describe_again;user_cell_not_executed".into());}
            let canonical=Canonical::resolve_registration(&self.config,requested.or(s.registration.as_deref()))?;
            if let Some(reason)=canonical.startup_constraint() {
                if cell.operation=="describe" {
                    s.registration=Some(canonical.registration.clone());
                    return Ok(json!({"session_id":cell.session_id,"executed":false,"status":"registration_resolved_startup_unavailable",
                        "runtime":{"canonical":canonical.public(),"started":false,"persistent":false},"reason":reason,
                        "checkpoint_available":checkpoint.is_some(),"checkpoint_sequence":latest,
                        "instructions_required_before_evaluation":false,"automatic_user_cell_replay":false}));
                }
                return Err(reason.into());
            }
            let slot=self.slot()?;
            let kernel=Kernel::start(&self.config,canonical,slot,&cancel)?;
            s.registration=Some(kernel.canonical.registration.clone());s.kernel=Some(kernel);
            s.durable_ready=false;
        }
        let include=!s.instructions_delivered;
        let public=s.kernel.as_ref().unwrap().public(include);s.instructions_delivered=true;
        if cell.operation=="describe" {
            return Ok(json!({"session_id":cell.session_id,"runtime":public,"instructions_required_before_evaluation":true,
                "checkpoint_available":checkpoint.is_some(),"checkpoint_sequence":latest,
                "managed_namespace":"globalThis.runnerState","automatic_user_cell_replay":false}));
        }
        if include {
            return Ok(json!({"session_id":cell.session_id,"executed":false,"status":"read_upstream_instructions_first","runtime":public}));
        }
        let sandbox=cell.upstream_metadata()?;
        bind_caller_sandbox(&journal,&sandbox)?;
        // Predictable local rejection must not restore state or mark an effect as started.
        s.kernel.as_ref().unwrap().validate_tool(&cell.tool)?;
        if !s.durable_ready && cell.tool=="js" {
            match recovery::restore(&self.config.state_dir,s.kernel.as_mut().unwrap(),checkpoint.as_ref(),cell,&cancel) {
                Ok(report)=>{s.recovery_report=report;s.durable_ready=true;s.checkpoint_sequence=latest;},
                Err(e)=>{s.kernel.take();s.instructions_delivered=false;s.durable_ready=false;s.invalidations+=1;
                    return Err(format!("managed_state_restore_failed_before_user_cell:{e};prior_checkpoint_preserved"));}
            }
        }
        let base=self.config.state_dir.join("cells");
        atomic_json(&base.join(format!("{}.started.json",cell.job_id)),&json!({"job_id":cell.job_id,"session_id":cell.session_id,
            "task_id":cell.task_id,"request_hash":cell.request_hash,"phase":"started","prior_checkpoint_sequence":s.checkpoint_sequence}))?;
        let mut metadata=cell.upstream_metadata()?;
        let runner_metadata=json!({"x-codex-turn-metadata":{"session_id":cell.session_id,"turn_id":cell.turn_id,"thread_id":cell.task_id,"thread_source":"runner"},
            "runner":{"task_id":cell.task_id,"job_id":cell.job_id,"identity_source":"admitted-runner-envelope;not-a-Codex-login-or-approval"}});
        metadata.as_object_mut().unwrap().extend(runner_metadata.as_object().unwrap().clone());
        let result=s.kernel.as_mut().unwrap().call(&cell.tool,cell.arguments.clone(),metadata,cell.timeout_seconds,&cancel);
        s.last_used=Instant::now();
        match result {
            Ok(value)=>{
                let checkpoint_report=if value["isError"]!=true && cell.tool=="js" {
                    match recovery::checkpoint(s.kernel.as_mut().unwrap(),&journal,cell,&cancel) {
                        Ok(report)=>{s.checkpoint_sequence=report["sequence"].as_u64().unwrap_or(s.checkpoint_sequence);report},
                        Err(e)=>json!({"committed":false,"error":e,"previous_checkpoint_sequence":s.checkpoint_sequence,
                            "user_cell_executed":true,"do_not_replay_user_cell":true})
                    }
                } else if value["isError"]!=true && cell.tool=="js_reset" {
                    journal.clear_checkpoint(&cell.session_id,&cell.task_id)?;s.durable_ready=false;s.checkpoint_sequence=0;s.invalidations+=1;
                    json!({"cleared":true,"explicit_reset":true})
                } else {json!({"committed":false,"reason":"cell_was_not_a_successful_js_evaluation"})};
                atomic_json(&base.join(format!("{}.completed.json",cell.job_id)),&json!({"job_id":cell.job_id,"request_hash":cell.request_hash,
                    "phase":"completed","result_sha256":hash_bytes(value.to_string().as_bytes()),"upstream_is_error":value["isError"],"checkpoint":checkpoint_report}))?;
                let recovery_report=s.recovery_report.take();
                Ok(json!({"session_id":cell.session_id,"task_id":cell.task_id,"executed":true,"runtime":s.kernel.as_ref().map(|k|k.public(false)),
                    "upstream":value,"checkpoint":checkpoint_report,"recovery":recovery_report}))
            },
            Err(e)=>{
                s.kernel.take();s.instructions_delivered=false;s.durable_ready=false;s.invalidations+=1;
                let _=atomic_json(&base.join(format!("{}.ambiguous.json",cell.job_id)),&json!({"job_id":cell.job_id,"request_hash":cell.request_hash,
                    "phase":"ambiguous","reason":e,"retained_checkpoint_sequence":s.checkpoint_sequence}));
                Err(format!("{e};kernel_invalidated;effect_outcome_may_be_unknown;do_not_replay;managed_checkpoint_retained"))
            }
        }
    }

    pub fn reap(&self) {
        if self.config.idle_seconds==0{return;}
        let Ok(sessions)=self.sessions.lock()else{return};
        for s in sessions.values(){if let Ok(mut s)=s.try_lock(){if s.last_used.elapsed()>Duration::from_secs(self.config.idle_seconds)&&s.kernel.is_some(){
            s.kernel.take();s.instructions_delivered=false;s.durable_ready=false;s.invalidations+=1;
        }}}
    }
    pub fn shutdown(&self) {
        if let Ok(sessions)=self.sessions.lock(){for s in sessions.values(){if let Ok(mut s)=s.lock(){if s.kernel.take().is_some(){s.invalidations+=1;}s.durable_ready=false;s.instructions_delivered=false;}}}
    }
    pub fn status(&self)->Value {
        let Ok(sessions)=self.sessions.lock()else{return json!({"error":"session_lock_poisoned"})};let mut items=vec![];
        for(id,s) in sessions.iter(){match s.try_lock(){
            Ok(s)=>items.push(json!({"session_id":id,"task_id":s.task_id,"registration":s.registration,"kernel":s.kernel.as_ref().map(|k|k.public(false)),
                "idle_seconds":s.last_used.elapsed().as_secs(),"invalidations":s.invalidations,"checkpoint_sequence":s.checkpoint_sequence,"managed_state_ready":s.durable_ready})),
            Err(_)=>items.push(json!({"session_id":id,"busy":true}))
        }}
        json!({"sessions":items,"machine_wide_max_kernel_trees":self.config.max_kernels,"idle_reap_seconds":self.config.idle_seconds,
            "new_process_per_tool_call":false,"managed_state_recovery":true,"arbitrary_heap_recovery":false})
    }
}

#[cfg(test)]
mod caller_sandbox_tests {
    use super::*;
    #[test]
    fn permission_binding_survives_kernel_loss_and_clears_only_on_explicit_reset(){
        let temp=tempfile::tempdir().unwrap();let path=temp.path().join("session.sqlite");
        let original=json!({"codex/sandbox-state-meta":{"permissionProfile":{"type":"managed"},"sandboxCwd":"file:///C:/first"}});
        let changed=json!({"codex/sandbox-state-meta":{"permissionProfile":{"type":"disabled"},"sandboxCwd":"file:///C:/first"}});
        {let journal=Journal::open(&path).unwrap();bind_caller_sandbox(&journal,&original).unwrap();}
        let reopened=Journal::open(&path).unwrap();bind_caller_sandbox(&reopened,&original).unwrap();
        assert!(bind_caller_sandbox(&reopened,&changed).unwrap_err().contains("context_changed_reset_required"));
        reopened.control("caller_sandbox_context/v1",Some(&Value::Null)).unwrap();
        bind_caller_sandbox(&reopened,&changed).unwrap();
    }
    #[test]
    fn caller_profile_is_preserved_exactly_without_a_default_or_argument_override(){
        let context=json!({"permissionProfile":{"type":"managed","filesystem":{"read":["C:/fixture"],"write":[]}},
            "sandboxCwd":"file:///C:/fixture","useLegacyLandlock":false,"useMxc":true,"futureNativeField":{"keep":1}});
        assert_eq!(caller_sandbox_context(&json!({"codex/sandbox-state-meta":context,"unrelated":"not forwarded"})).unwrap(),context);
        for absent in [Value::Null,json!({}),json!({"arguments":{"codex/sandbox-state-meta":context}})]{
            assert!(caller_sandbox_context(&absent).unwrap_err().contains("metadata_required"));
        }
        for malformed in [json!({}),json!({"permissionProfile":{"type":"disabled"}}),json!({"permissionProfile":"disabled","sandboxCwd":"file:///C:/fixture"})]{
            assert!(caller_sandbox_context(&json!({"codex/sandbox-state-meta":malformed})).unwrap_err().contains("metadata_invalid"));
        }
    }
}


#[cfg(test)]
mod capacity_tests {
    use super::*;
    use std::collections::HashSet;

    fn configuration(root:&std::path::Path)->Config {
        for name in ["inbox","outbox","archive"] { std::fs::create_dir_all(root.join(name)).unwrap(); }
        let config:Config=serde_json::from_value(json!({
            "schema_version":1,"execution_mode":"native_qualification","runtime_root":root,
            "codex_config":root.join("codex.toml"),"alias_identity":root.join("identity.json"),
            "state_dir":root.join("state"),"default_cwd":root,
            "decision":{"base_url":"http://127.0.0.1:1","token_file":root.join("unused-token"),
                "expected_implementation":"native-rust","timeout_ms":1000}
        })).unwrap();
        config.validate().unwrap();
        config
    }

    #[test]
    fn omitted_allowances_open_tasks_without_capacity_or_slot_files() {
        let directory=tempfile::tempdir().unwrap();
        let manager=Manager::new(configuration(directory.path()));
        let mut identities=HashSet::new();
        for i in 0..137 {
            let task=format!("resource-default-{i}");
            let opened=manager.open(&task).unwrap();
            let id=opened["session_id"].as_str().unwrap();
            assert!(identities.insert(id.to_owned()));
            manager.admit(id,&task,"describe").unwrap();
            assert!(manager.admit(id,"another-task","describe").is_err());
            assert!(manager.slot().unwrap().is_none());
        }
        assert!(!directory.path().join("state/kernel-slots").exists());
        assert_eq!(manager.status()["idle_reap_seconds"],0);
        assert_eq!(manager.config.kernel_memory_mib,0);
        assert_eq!(manager.config.kernel_process_limit,0);
    }

    #[test]
    fn explicit_slot_limit_is_exclusive_and_reusable_after_release() {
        let directory=tempfile::tempdir().unwrap();
        let mut config=configuration(directory.path());
        config.max_kernels=2;
        config.idle_seconds=1;
        config.kernel_memory_mib=768;
        config.kernel_process_limit=16;
        config.validate().unwrap();
        let other=Manager::new(config.clone());
        let manager=Manager::new(config);
        let first=manager.slot().unwrap().unwrap();
        let second=other.slot().unwrap().unwrap();
        assert!(manager.slot().unwrap_err().contains("machine_wide_kernel_capacity_busy"));
        drop(first);
        let replacement=other.slot().unwrap().unwrap();
        assert!(manager.slot().is_err());
        drop(second);
        drop(replacement);
        assert!(manager.slot().unwrap().is_some());
    }

    #[test]
    fn explicit_large_capacity_and_idle_allowances_are_not_clamped() {
        let directory=tempfile::tempdir().unwrap();
        let mut config=configuration(directory.path());
        config.max_kernels=64;
        config.idle_seconds=7200;
        config.validate().unwrap();
        let manager=Manager::new(config);
        let slots:Vec<File>=(0..9).map(|_|manager.slot().unwrap().unwrap()).collect();
        assert_eq!(slots.len(),9);
        assert_eq!(manager.status()["machine_wide_max_kernel_trees"],64);
        assert_eq!(manager.status()["idle_reap_seconds"],7200);
    }
}
