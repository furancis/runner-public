//! Target-side Dispatch fencing for bounded native Runner effects.
//! Dispatch owns admission semantics; this module retains its write lock through
//! the effect and Runner's immutable receipt, including result reconciliation.
use crate::{journal::{EffectState, Journal}, native::{execute_process, original}, scheduler::{checked_id, digest}, Result};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use std::{path::PathBuf, sync::atomic::AtomicBool, time::Duration};

const SCHEMA: &str = "runner.dispatch-mutation/v1";
const EFFECT_SCOPE: &str = "dispatch-mutation";

#[derive(Clone, Debug)]
pub(crate) struct DispatchOwner {
    pub database: PathBuf,
    pub python: PathBuf,
    pub bridge: PathBuf,
    #[cfg(target_os="linux")]
    database_incarnation: Option<std::sync::Arc<DatabaseIncarnation>>,
}

#[cfg(all(test, target_os="linux"))]
mod provider_binding_tests {
    use super::*;
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
    struct Source(std::sync::Mutex<Result<Value>>);
    impl LinuxJobGrantSource for Source {
        fn authorize(&self, _: &str, _: &Value, _: Option<&Value>) -> Result<Value> { self.0.lock().unwrap().clone() }
    }
    fn fixture() -> (tempfile::TempDir, LinuxExecutionAuthority, Arc<AtomicUsize>, Value, Arc<Source>) {
        let root=tempfile::tempdir().unwrap(); let calls=Arc::new(AtomicUsize::new(0)); let observed=calls.clone();
        let job=json!({"version":3,"id":"request-1","task":"Exact granted operation","lane":"test",
            "cwd":root.path(),"read_only":false,"touches":{"read":[],"write":[root.path()]},"resources":[],
            "operations":[{"type":"write_file","path":root.path().join("effect"),"content":"authorized"}]});
        let source=Arc::new(Source(std::sync::Mutex::new(Ok(json!({"principal":"synthetic-account", "revision":"grant-1",
            "task_id":"task-a", "request_hash":digest(&job).unwrap()})))));
        let authority=LinuxExecutionAuthority::from_host(root.path().join("missing.db"),PathBuf::from("/not-executed/python"),
            root.path().join("not-executed.py"),"task-a".into(),None,move || {
                observed.fetch_add(1,Ordering::SeqCst); Err("owner_must_not_execute".into())
            }).unwrap().with_provider(source.clone());
        (root,authority,calls,job,source)
    }
    #[test]
    fn exact_trusted_provider_projection_is_pinned_and_revalidated() {
        let (_,authority,_,job,source)=fixture();
        let grant=authority.provider_grant(&job,None).unwrap().unwrap();
        assert_eq!(authority.provider_grant(&job,Some(&grant)).unwrap(),Some(grant.clone()));
        source.0.lock().unwrap().as_mut().unwrap()["revision"]=json!("grant-2");
        assert_eq!(authority.provider_grant(&job,Some(&grant)).unwrap_err(),"linux_provider_request_binding_mismatch");
    }
    #[test]
    fn wrong_task_hash_or_principal_and_forged_guard_are_denied() {
        let (_,authority,calls,job,source)=fixture(); let good=source.0.lock().unwrap().clone().unwrap();
        for (key,value) in [("task_id",json!("task-b")),("request_hash",json!("forged")),("principal",json!("")),("revision",json!(true))] {
            let mut bad=good.clone(); bad[key]=value; *source.0.lock().unwrap()=Ok(bad);
            assert_eq!(authority.provider_grant(&job,None).unwrap_err(),"linux_provider_request_binding_mismatch");
        }
        let mut forged=job; forged["execution_guard"]=json!({"provider":good});
        assert_eq!(authority.compose(&forged).unwrap_err(),"dispatch_authority_caller_guard_forbidden");
        assert_eq!(calls.load(Ordering::SeqCst),0);
    }
    #[test]
    fn unavailable_or_revoked_grants_deny_before_owner_enqueue_and_effect() {
        let (root,authority,calls,job,source)=fixture();
        let grant=source.0.lock().unwrap().clone().unwrap();
        let mut bound=job.clone(); bound["execution_guard"]=json!({"schema":SCHEMA,
            "permit":{"operationId":"mutation-1","permitId":"permit-1","fence":"fence-1"},
            "arguments":{"envelope":job},"provider":grant});
        let mutation=authority.binding(&bound).unwrap();
        *source.0.lock().unwrap()=Err("synthetic_revocation".into());
        assert_eq!(authority.compose(&job).unwrap_err(),"linux_provider_request_not_current_or_granted");
        assert!(matches!(authority.acquire(&mutation,&AtomicBool::new(false)),Err(ref e) if e=="linux_provider_request_not_current_or_granted"));
        assert_eq!(calls.load(Ordering::SeqCst),0); assert!(!root.path().join("effect").exists());
        assert!(!root.path().join("archive").exists());
        bound["execution_guard"].as_object_mut().unwrap().remove("provider");
        assert!(matches!(authority.binding(&bound),Err(ref e) if e=="linux_provider_request_binding_required"));
    }
    #[test]
    fn production_without_provider_refuses_before_creating_queue_or_state() {
        let (root,mut authority,calls,_,_)=fixture(); authority.provider=None;
        let result=crate::native::NativeRuntime::production_with_authority(root.path().into(),0,authority);
        assert!(matches!(result,Err(ref e) if e=="linux_native_production_provider_authority_unavailable"));
        assert_eq!(calls.load(Ordering::SeqCst),0); assert_eq!(fs_count(root.path()),0);
    }
    fn fs_count(path:&std::path::Path)->usize {std::fs::read_dir(path).unwrap().count()}
    #[test]
    fn changed_installed_owner_source_refuses_only_while_changed() {
        let (_root,authority,calls,_,_)=fixture(); let current=Arc::new(AtomicBool::new(true)); let check=current.clone();
        let authority=authority.with_source_check(move || check.load(Ordering::SeqCst).then_some(())
            .ok_or("linux_host_installation_source_changed".into()));
        current.store(false,Ordering::SeqCst);
        assert_eq!(authority.current_binding().unwrap_err(),"linux_host_installation_source_changed");
        assert_eq!(calls.load(Ordering::SeqCst),0);
        current.store(true,Ordering::SeqCst);
        // The fixture deliberately rejects owner execution; recovery must reach it again.
        assert_eq!(authority.current_binding().unwrap_err(),"owner_must_not_execute");
        assert_eq!(calls.load(Ordering::SeqCst),1);
    }
}
impl DispatchOwner {
    pub(crate) fn configured() -> Self {
        Self {
            database: crate::dispatch::database_path(),
            python: std::env::var_os("RUNNER_DISPATCH_PYTHON").map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("C:/Python314/python.exe")),
            bridge: std::env::var_os("RUNNER_DISPATCH_BRIDGE").map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("D:/Dev/Control Plane/tools/claude-code-context-relay/pi-durable/owner_bridge.py")),
            #[cfg(target_os="linux")]
            database_incarnation: None,
        }
    }

    fn check_database(&self) -> Result<()> {
        #[cfg(target_os="linux")]
        if let Some(incarnation) = &self.database_incarnation { incarnation.check(&self.database)?; }
        Ok(())
    }
}

// A trusted host selects the live database. Neither its pathname nor its bytes
// establish canonicality. Retaining the open file prevents inode reuse and lets
// us refuse an observed replacement rather than follow a clone/successor store.
// This is not an atomic fence against a hostile filesystem owner swapping paths
// between checks; the installed owner paths remain part of the trusted host.
#[cfg(target_os="linux")]
#[derive(Debug)]
struct DatabaseIncarnation {
    file: std::fs::File,
}

#[cfg(target_os="linux")]
impl DatabaseIncarnation {
    fn open(path: &std::path::Path) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path).map_err(|_| "dispatch_authority_database_incarnation_unavailable")?;
        let pin = Self { file };
        pin.check(path)?;
        Ok(pin)
    }

    fn check(&self, path: &std::path::Path) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        // Recheck the held original, never adopt a replacement or latch a transient absence.
        let unchanged = self.file.metadata().ok().zip(std::fs::symlink_metadata(path).ok())
            .is_some_and(|(held, current)| held.is_file() && current.is_file() && held.nlink() > 0
                && held.dev() == current.dev() && held.ino() == current.ino());
        if !unchanged {
            return Err("dispatch_authority_database_incarnation_changed".into());
        }
        Ok(())
    }
}

pub(crate) struct DispatchMutation {
    operation: String,
    hash: String,
    permit: Value,
    arguments: Value,
    project: Option<String>,
    job_id: String,
    job_hash: String,
    #[cfg(target_os="linux")]
    provider: Option<Value>,
}

// A durable canonical claim, not a database transaction. Dropping it cannot
// release ownership: only reconciliation of the target's durable receipt can.
pub(crate) struct DispatchLock {
    _admission: Option<Connection>,
    // A confirmed claim can be refused before execution; journal that outcome before settlement.
    pub(crate) execution_error: Option<String>,
}

impl DispatchMutation {
    pub(crate) fn from_job(job: &Value) -> Result<Option<Self>> {
        let Some(guard) = job.get("execution_guard") else { return Ok(None); };
        let fields = guard.as_object().ok_or("dispatch_mutation_guard_object_required")?;
        if guard["schema"] != SCHEMA || fields.keys().any(|k| !matches!(k.as_str(), "schema" | "permit" | "arguments" | "project")
            && !(cfg!(target_os="linux") && k == "provider")) {
            return Err("dispatch_mutation_guard_schema_invalid".into());
        }
        if original(job)["version"] != 3 { return Err("dispatch_mutation_requires_exact_v3_envelope".into()); }
        let mut envelope = original(job).clone();
        envelope.as_object_mut().ok_or("dispatch_mutation_envelope_required")?.remove("execution_guard");
        if !guard["arguments"].is_object() || guard["arguments"]["envelope"] != envelope {
            return Err("dispatch_mutation_envelope_differs_from_authorized_arguments".into());
        }
        // A retained start continues effects after the transaction ends. It must
        // have a lifecycle owner before it can use this bounded-effect contract.
        if job.get("control_action").is_some() || job["operations"].as_array().is_some_and(|ops| ops.iter().any(|op|
            op["type"] == "rpc" && op["method"] == "machine.process.start_hidden")) {
            return Err("dispatch_mutation_requires_bounded_effect_lifecycle".into());
        }
        let permit = guard["permit"].as_object().filter(|p| p.len() == 3).ok_or("dispatch_mutation_permit_required")?;
        for key in ["operationId", "permitId", "fence"] {
            permit.get(key).and_then(Value::as_str).filter(|s| !s.trim().is_empty()).ok_or("dispatch_mutation_permit_invalid")?;
        }
        let operation = checked_id(guard["permit"]["operationId"].as_str().unwrap())?.to_owned();
        let project = match guard.get("project") {
            None => None,
            Some(Value::String(v)) if !v.trim().is_empty() => Some(v.clone()),
            _ => return Err("dispatch_mutation_project_invalid".into()),
        };
        Ok(Some(Self { operation, hash: digest(guard)?, permit: guard["permit"].clone(), arguments: guard["arguments"].clone(), project,
            #[cfg(target_os="linux")]
            provider: guard.get("provider").cloned(),
            job_id:job["id"].as_str().ok_or("dispatch_mutation_job_id_required")?.into(),job_hash:digest(original(job))? }))
    }

    /// Shape of the only control the Linux authority serves: stop one named job, no operations.
    /// It is never a new Dispatch mutation. Private current-caller and exact
    /// target checks precede durable admission; recovery only settles that stop.
    pub(crate) fn is_owned_cancel(job: &Value) -> bool {
        let job = original(job);
        job["control_action"] == "cancel" && job["target_job_id"].as_str().is_some_and(|t| checked_id(t).is_ok())
            && job["operations"].as_array().is_some_and(Vec::is_empty) && job["target_job_id"] != job["id"]
    }

    pub(crate) fn recorded(&self, journal: &Journal) -> Result<Option<EffectState>> {
        journal.job_effect(EFFECT_SCOPE, &self.operation, &self.hash, &self.job_id, &self.job_hash)
    }
    pub(crate) fn begin(&self, journal: &Journal) -> Result<EffectState> {
        match journal.begin_effect(EFFECT_SCOPE, &self.operation, &self.hash)? {
            EffectState::Completed(_)=>self.recorded(journal)?.ok_or_else(||"completed_effect_disappeared".into()),
            state=>Ok(state),
        }
    }
    pub(crate) fn complete(&self, journal: &Journal, receipt: &Value) -> Result<()> {
        journal.complete_job_effect(EFFECT_SCOPE, &self.operation, &self.hash, &self.job_id, receipt)
    }

    pub(crate) fn acquire(&self, owner: &DispatchOwner, cancel: &AtomicBool) -> Result<DispatchLock> {
        self.acquire_with(owner, cancel, None)
    }

    #[cfg(target_os="linux")]
    pub(crate) fn acquire_for_task(&self, owner: &DispatchOwner, cancel: &AtomicBool, task: &str) -> Result<DispatchLock> {
        self.acquire_with(owner, cancel, Some(task))
    }

    fn acquire_with(&self, owner: &DispatchOwner, cancel: &AtomicBool, task: Option<&str>) -> Result<DispatchLock> {
        owner.check_database()?;
        let (db, python, bridge) = (&owner.database, &owner.python, &owner.bridge);
        if !db.is_absolute() || !db.is_file() || !python.is_absolute() || !python.is_file() || !bridge.is_absolute() || !bridge.is_file() {
            return Err("dispatch_mutation_trusted_owner_configuration_unavailable".into());
        }
        let mut args = self.effect_arguments(owner);
        if let Some(task) = task { args["task_id"] = json!(task); }
        let reply = owner_call(python, bridge, "dispatch.effect.acquire", args, cancel)?;
        owner.check_database()?;
        if reply["operationId"] != self.operation || reply["taskId"].as_str().is_none_or(str::is_empty)
            || task.is_some_and(|task| reply["taskId"] != task) {
            return Err("dispatch_mutation_owner_binding_mismatch".into());
        }
        Ok(DispatchLock { _admission: None, execution_error: None })
    }

    fn admission(&self, owner: &DispatchOwner, cancel: &AtomicBool, task: &str) -> Result<DispatchLock> {
        owner.check_database()?;
        let connection=Connection::open_with_flags(&owner.database,OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e|e.to_string())?;
        connection.busy_timeout(Duration::from_secs(2)).map_err(|e|e.to_string())?;
        connection.execute_batch("BEGIN IMMEDIATE").map_err(|e|e.to_string())?;
        self.observe(owner,cancel,Some(task))?;
        Ok(DispatchLock { _admission: Some(connection), execution_error: None })
    }

    fn effect_arguments(&self, owner: &DispatchOwner) -> Value {
        let mut args = json!({"db":owner.database,"operation_id":self.operation,"permit":self.permit,
            "tool_name":"runner_job_submit","arguments":self.arguments});
        if let Some(project)=&self.project {args["project"]=json!(project);}
        args
    }

    /// True when a completed effect receipt has not yet been confirmed by the owner.
    pub(crate) fn needs_settlement(&self, journal: &Journal) -> Result<bool> {
        let Some(EffectState::Completed(receipt)) = self.recorded(journal)? else {return Ok(false);};
        Ok(!journal.effect_settled(EFFECT_SCOPE, &self.operation, &digest(&receipt)?)?)
    }

    pub(crate) fn settle(&self, owner: &DispatchOwner, journal: &Journal) -> Result<()> {
        // Read back the immutable effect receipt. Never settle from a computed
        // result, an interrupted job projection, a timeout, or process death.
        let Some(EffectState::Completed(receipt)) = self.recorded(journal)? else {return Ok(());};
        let receipt_sha256 = digest(&receipt)?;
        // The owner already confirmed this exact receipt: a restart must not
        // re-spawn the bridge for every historical job before serving.
        if journal.effect_settled(EFFECT_SCOPE, &self.operation, &receipt_sha256)? { return Ok(()); }
        owner.check_database()?;
        let mut args = self.effect_arguments(owner);
        args["receipt"] = json!({"id":self.job_id,"status":receipt["status"],"sha256":receipt_sha256});
        let reply = owner_call(&owner.python,&owner.bridge,"dispatch.effect.settle",args,&AtomicBool::new(false))?;
        if reply["operationId"] != self.operation { return Err("dispatch_effect_settlement_unconfirmed".into()); }
        // An effect admitted under the legacy fence never held a claim; the owner
        // reports that typed absence (claims are undeletable), so nothing is pending.
        match (&reply["settled"], &reply["claimed"]) {
            (Value::Bool(true), _) | (Value::Bool(false), Value::Bool(false)) =>
                journal.mark_effect_settled(EFFECT_SCOPE, &self.operation, &receipt_sha256),
            _ => Err("dispatch_effect_settlement_unconfirmed".into()),
        }
    }

    /// Read the exact admitted target without taking another writer fence.
    /// Observation cannot start an effect; the effect path still holds its fence.
    fn observe(&self, owner: &DispatchOwner, cancel: &AtomicBool, task: Option<&str>) -> Result<()> {
        owner.check_database()?;
        let mut args = json!({"db": owner.database, "operation_id": self.operation, "permit": self.permit,
            "tool_name": "runner_job_submit", "arguments": self.arguments});
        if let Some(project) = &self.project { args["project"] = json!(project); }
        let reply = owner_call(&owner.python, &owner.bridge, "dispatch.mutation.observe", args, cancel)?;
        owner.check_database()?;
        if reply["operationId"] != self.operation || reply["taskId"].as_str().is_none_or(str::is_empty)
            || task.is_some_and(|task| reply["taskId"] != task) {
            return Err("dispatch_mutation_owner_binding_mismatch".into());
        }
        Ok(())
    }
}

fn owner_call(python: &std::path::Path, bridge: &std::path::Path, op: &str, args: Value, cancel: &AtomicBool) -> Result<Value> {
    let input = serde_json::to_vec(&json!({"schema": "pi-durable-owner-bridge/v1", "op": op, "args": args}))
        .map_err(|e| e.to_string())?;
    let argv = vec![python.to_string_lossy().into_owned(), "-I".into(), "-B".into(), bridge.to_string_lossy().into_owned()];
    let result = execute_process(&argv, bridge.parent().ok_or("dispatch_mutation_bridge_parent_required")?, Some(input), 30, cancel)?;
    if !result["error"].is_null() || result["stdout_truncated"] == true {
        return Err("dispatch_mutation_canonical_observation_incomplete".into());
    }
    let reply: Value = serde_json::from_str(result["stdout"].as_str().ok_or("dispatch_mutation_owner_reply_missing")?)
        .map_err(|_| "dispatch_mutation_owner_reply_invalid")?;
    if reply["schema"] != "pi-durable-owner-bridge/v1" || reply["ok"] != true || result["exit_code"] != 0 {
        return Err(format!("dispatch_mutation_denied:{}", reply["error"]["message"].as_str().unwrap_or("canonical owner failed")));
    }
    Ok(reply["result"].clone())
}

/// Host-only composition for one canonical task; production also requires the
/// installed live provider binding. This is not serializable or an owner transfer.
/// The host must select the actual installed owner, never a caller declaration or
/// a copied authority database. `from_canonical_owner` reads and pins the owner's
/// existing epoch privately. Runner obtains mutation permits from the canonical
/// bridge itself and revalidates them at the effect target.
#[cfg(target_os="linux")]
#[derive(Clone)]
pub struct LinuxExecutionAuthority {
    pub(crate) owner: DispatchOwner,
    task: String,
    project: Option<String>,
    current_epoch: std::sync::Arc<dyn Fn() -> Result<Value> + Send + Sync>,
    stop_owner: Option<Value>,
    provider: Option<std::sync::Arc<dyn LinuxJobGrantSource>>,
    source_check: Option<std::sync::Arc<dyn Fn() -> Result<()> + Send + Sync>>,
    require_human_source: bool,
}

/// Private request-scoped evidence. It cannot be deserialized from MCP input.
#[cfg(target_os="linux")]
pub(crate) struct StopAuthorization {
    provider: Value,
    owner: Value,
}

/// A trusted installed App owner resolves the exact request independently of MCP
/// fields. Implementations must re-read current account permission and revocation.
#[cfg(target_os="linux")]
pub trait LinuxJobGrantSource: Send + Sync + 'static {
    fn authorize(&self, task: &str, job: &Value, previous: Option<&Value>) -> Result<Value>;
}

#[cfg(target_os="linux")]
impl LinuxExecutionAuthority {
    /// Bind a trusted installed canonical owner to one exact, already-owned epoch.
    ///
    /// These paths and the existing address come from trusted host composition,
    /// not configuration, grant files, MCP arguments, or discovery of a successor.
    /// A successful read does not prove that a host-selected database is the live
    /// owner: installing the real owner is the host's responsibility. The bridge
    /// only reads existing authority here, without schema setup or transfer.
    /// The binding stays in memory and cannot adopt later revisions or permits.
    /// This constructor does not enable CLI or production execution.
    pub fn from_canonical_owner(database: PathBuf, python: PathBuf, bridge: PathBuf,
        task: String, project: Option<String>, expected_epoch: Value) -> Result<Self> {
        checked_id(&task)?;
        if !database.is_absolute() || !python.is_absolute() || !bridge.is_absolute()
            || !python.is_file() || !bridge.is_file()
            || project.as_ref().is_some_and(|p| p.trim().is_empty())
            || !Self::epoch_address_valid(&expected_epoch) {
            return Err("dispatch_authority_host_configuration_invalid".into());
        }
        let owner = DispatchOwner { database: database.clone(), python, bridge,
            database_incarnation: Some(std::sync::Arc::new(DatabaseIncarnation::open(&database)?)) };
        let read_owner = owner.clone();
        let read_task = task.clone();
        let read_project = project.clone();
        let read = move || -> Result<Value> {
            read_owner.check_database()?;
            let mut args = json!({"db": read_owner.database, "task_id": read_task,
                "expected_epoch": expected_epoch});
            if let Some(project) = &read_project { args["project"] = json!(project); }
            let observed = owner_call(&read_owner.python, &read_owner.bridge, "dispatch.epoch.binding",
                args, &AtomicBool::new(false))?;
            read_owner.check_database()?;
            if observed.is_null() { return Err("dispatch_authority_canonical_binding_unavailable".into()); }
            if !Self::canonical_binding_valid(&observed, &read_task, &expected_epoch) {
                return Err("dispatch_authority_canonical_binding_invalid".into());
            }
            Ok(observed)
        };
        let expected = read()?;
        Ok(Self { owner, task, project, provider: None, source_check: None, require_human_source: false,
            stop_owner: Some(expected.clone()), current_epoch: std::sync::Arc::new(move || {
            let observed = read()?;
            if observed != expected { return Err("dispatch_authority_host_generation_changed".into()); }
            Ok(observed)
        }) })
    }

    fn epoch_address_valid(epoch: &Value) -> bool {
        epoch.as_object().is_some_and(|o| o.len() == 2
            && epoch["epoch"].as_u64().is_some_and(|n| n > 0)
            && (epoch["conversationId"].as_u64().is_some_and(|n| n > 0)
                || epoch["conversationId"].as_str().is_some_and(|s| !s.trim().is_empty())))
    }

    fn canonical_binding_valid(binding: &Value, task: &str, epoch: &Value) -> bool {
        binding.as_object().is_some_and(|o| o.len() == 3
            && ["snapshot", "epoch", "permit"].iter().all(|key| o.contains_key(*key)))
            && binding["snapshot"].as_object().is_some_and(|o| o.len() == 2
                && binding["snapshot"]["taskId"] == task
                && binding["snapshot"]["revision"].as_str().is_some_and(|s| !s.trim().is_empty()))
            && binding["epoch"] == *epoch
            && binding["permit"].as_object().is_some_and(|o| o.len() == 2
                && ["permitId", "fence"].iter().all(|key|
                    binding["permit"][*key].as_str().is_some_and(|s| !s.trim().is_empty())))
    }

    /// Callback injection retained for isolated qualification fixtures and hosts
    /// that already own an in-memory projection. Prefer `from_canonical_owner`
    /// for the concrete installed canonical bridge; never deserialize this API.
    pub fn from_host(database: PathBuf, python: PathBuf, bridge: PathBuf, task: String,
        project: Option<String>, current_epoch: impl Fn() -> Result<Value> + Send + Sync + 'static) -> Result<Self> {
        checked_id(&task)?;
        if !database.is_absolute() || !python.is_absolute() || !bridge.is_absolute()
            || project.as_ref().is_some_and(|p| p.trim().is_empty()) {
            return Err("dispatch_authority_host_configuration_invalid".into());
        }
        Ok(Self { owner: DispatchOwner { database, python, bridge, database_incarnation: None }, task, project, provider: None, source_check: None, require_human_source: false, stop_owner: None,
            current_epoch: std::sync::Arc::new(current_epoch) })
    }

    pub(crate) fn with_provider(mut self, provider: std::sync::Arc<dyn LinuxJobGrantSource>) -> Self {
        self.provider = Some(provider); self
    }

    /// Retained-message gate, no longer enabled by any production constructor (Issa withdrew it, 7 November).
    /// Kept for the legacy gate tests only.
    #[cfg_attr(not(test),allow(dead_code))]
    pub(crate) fn with_human_source_admission(mut self) -> Self {
        self.require_human_source = true; self
    }

    pub(crate) fn with_source_check(mut self, check: impl Fn() -> Result<()> + Send + Sync + 'static) -> Self {
        // Evaluated on every use: a restored source restores the binding without a restart.
        self.source_check = Some(std::sync::Arc::new(check)); self
    }

    fn check_source(&self) -> Result<()> {
        match &self.source_check { Some(check) => check(), None => Ok(()) }
    }

    pub(crate) fn require_production_binding(&self) -> Result<()> {
        if self.provider.is_none() { return Err("linux_native_production_provider_authority_unavailable".into()); }
        self.current_binding().map(|_| ())
    }

    fn provider_grant(&self, job: &Value, previous: Option<&Value>) -> Result<Option<Value>> {
        let Some(provider) = &self.provider else { return Ok(None); };
        let grant = provider.authorize(&self.task, job, previous)
            .map_err(|_| "linux_provider_request_not_current_or_granted")?;
        if !grant.as_object().is_some_and(|o| o.len() == 4)
            || grant["task_id"] != self.task || grant["request_hash"] != digest(job)?
            || ["principal", "revision"].iter().any(|key| grant[*key].as_str()
                .is_none_or(|s| s.is_empty() || s.len() > 512 || s.chars().any(char::is_control)))
            || previous.is_some_and(|old| *old != grant) {
            return Err("linux_provider_request_binding_mismatch".into());
        }
        Ok(Some(grant))
    }

    pub(crate) fn bounded(job: &Value) -> Result<()> {
        // Retained kernels and detached generic RPC threads can outlive the fence.
        if job.get("control_action").is_some() || !job["execution_intent"]["repl_admission"].is_null()
            || job["resources"].as_array().is_some_and(|a| a.iter().any(|v|
                v.as_str().is_some_and(|s| s.starts_with("runner-repl-session:")))) {
            return Err("dispatch_authority_requires_bounded_effect_lifecycle".into());
        }
        for op in job["operations"].as_array().ok_or("operations_required")? {
            if op["type"] == "rpc" && !matches!(op["method"].as_str(), Some(
                "machine.fs.stat_many" | "machine.fs.read_many" | "machine.fs.read_text" |
                "machine.fs.read_range" | "machine.fs.write_text" | "machine.process.list" | "runner.ping")) {
                return Err("dispatch_authority_rpc_lifecycle_unqualified".into());
            }
        }
        Ok(())
    }

    pub(crate) fn binding(&self, job: &Value) -> Result<DispatchMutation> {
        Self::bounded(job)?;
        let binding = DispatchMutation::from_job(job)?.ok_or("dispatch_authority_guard_required")?;
        if binding.project != self.project { return Err("dispatch_authority_project_mismatch".into()); }
        if self.provider.is_some() && job["execution_guard"]["provider"].is_null() {
            return Err("linux_provider_request_binding_required".into());
        }
        Ok(binding)
    }

    pub(crate) fn compose(&self, job: &Value) -> Result<Value> {
        if job.get("execution_guard").is_some() { return Err("dispatch_authority_caller_guard_forbidden".into()); }
        if self.require_human_source { crate::work_source::require_current(job)?; }
        Self::bounded(job)?;
        let provider = self.provider_grant(job, None)?;
        let mut request = self.host_context()?;
        let arguments = json!({"envelope": job});
        request["toolName"] = json!("runner_job_submit");
        request["callId"] = json!(format!("runner:{}", job["id"].as_str().ok_or("job_id_required")?));
        request["arguments"] = arguments.clone();
        if !self.owner.database.is_file() || !self.owner.python.is_file() || !self.owner.bridge.is_file() {
            return Err("dispatch_mutation_trusted_owner_configuration_unavailable".into());
        }
        self.owner.check_database()?;
        let mut args = json!({"db": self.owner.database, "request": request});
        if let Some(project) = &self.project { args["project"] = json!(project); }
        let permit = owner_call(&self.owner.python, &self.owner.bridge, "dispatch.mutation.authorize", args, &AtomicBool::new(false))?;
        self.check_source()?;
        self.owner.check_database()?;
        if permit.is_null() { return Err("dispatch_authority_canonical_admission_denied".into()); }
        if let Some(provider) = &provider { self.provider_grant(job, Some(provider))?; }
        let mut bound = job.clone();
        bound["execution_guard"] = json!({"schema": SCHEMA, "permit": permit, "arguments": arguments});
        if let Some(provider) = provider { bound["execution_guard"]["provider"] = provider; }
        if let Some(project) = &self.project { bound["execution_guard"]["project"] = json!(project); }
        self.binding(&bound)?;
        Ok(bound)
    }

    fn host_context(&self) -> Result<Value> {
        self.check_source()?;
        let request = (self.current_epoch)()?;
        self.check_source()?;
        if !request.as_object().is_some_and(|o| o.len() == 3 &&
            ["snapshot", "epoch", "permit"].iter().all(|key| o.contains_key(*key)))
            || request["snapshot"]["taskId"] != self.task {
            return Err("dispatch_authority_host_epoch_binding_invalid".into());
        }
        Ok(request)
    }

    pub(crate) fn task_id(&self) -> &str { &self.task }

    /// Query-only provenance for a response to an existing admitted job. This
    /// never composes a new permit or takes the mutation's writer fence.
    pub(crate) fn context_job_binding(&self, job: &Value, principal: &str) -> Result<Value> {
        let binding = self.binding(job)?;
        let provider = binding.provider.as_ref().ok_or("context_receive_provider_binding_required")?;
        if !provider.as_object().is_some_and(|object| object.len() == 4)
            || provider["principal"] != principal || provider["task_id"] != self.task
            || provider["request_hash"] != digest(&binding.arguments["envelope"])?
            || provider["revision"].as_str().is_none_or(str::is_empty) {
            return Err("context_receive_job_principal_mismatch".into());
        }
        let current = self.current_binding()?;
        if binding.permit["permitId"] != current["permit"]["permitId"]
            || binding.permit["fence"] != current["permit"]["fence"] {
            return Err("context_receive_job_owner_changed".into());
        }
        binding.observe(&self.owner, &AtomicBool::new(false), Some(&self.task))?;
        self.check_source()?;
        self.owner.check_database()?;
        Ok(current)
    }

    pub(crate) fn current_binding(&self) -> Result<Value> {
        let binding = self.host_context()?;
        self.owner.check_database()?;
        let mut args = json!({"db": self.owner.database, "task_id": self.task,
            "expected_epoch": binding["epoch"]});
        if let Some(project) = &self.project { args["project"] = json!(project); }
        // The canonical reader applies the same current-owner predicate in a
        // query-only transaction. Observation must not wait for the writer
        // fence retained by the job it observes.
        let observed = owner_call(&self.owner.python, &self.owner.bridge, "dispatch.epoch.binding", args,
            &AtomicBool::new(false))?;
        self.check_source()?;
        self.owner.check_database()?;
        let expected = json!({"snapshot":{"taskId":self.task,"revision":binding["snapshot"]["revision"]},
            "epoch":binding["epoch"],"permit":binding["permit"]});
        if !Self::canonical_binding_valid(&observed, &self.task, &binding["epoch"]) || observed != expected {
            return Err("dispatch_authority_canonical_epoch_not_current".into());
        }
        Ok(binding)
    }

    /// Authenticate before the native owner looks up any requested target.
    pub(crate) fn authorize_stop_request(&self, source: &Value) -> Result<StopAuthorization> {
        let provider = self.provider_grant(source, None)?.ok_or("dispatch_stop_denied")?;
        // Stopping an admitted effect needs authenticated ownership, not permission for a new effect.
        let owner = self.stop_owner.clone().ok_or("dispatch_stop_denied")?;
        self.provider_grant(source, Some(&provider))?;
        Ok(StopAuthorization { provider, owner })
    }

    pub(crate) fn stop_guard(&self, source: &Value, target: &Value,
        authorization: &StopAuthorization) -> Result<Value> {
        let binding = self.binding(target)?;
        let previous = binding.provider.as_ref().ok_or("dispatch_stop_denied")?;
        if !previous.as_object().is_some_and(|o| o.len()==4)
            || previous["principal"] != authorization.provider["principal"]
            || previous["task_id"] != self.task
            || previous["request_hash"] != digest(&binding.arguments["envelope"])?
            || previous["revision"].as_str().is_none_or(str::is_empty)
            || binding.permit["permitId"] != authorization.owner["permit"]["permitId"]
            || binding.permit["fence"] != authorization.owner["permit"]["fence"] {
            return Err("dispatch_stop_denied".into());
        }
        // The immutable journal target and retained owner pin remain authoritative for stop;
        // changed Dispatch state/source may deny new work, but cannot strand this owner's job.
        self.provider_grant(source, Some(&authorization.provider))?;
        Ok(json!({"schema":"runner.dispatch-stop/v1","task_id":self.task,
            "caller_principal":authorization.provider["principal"],
            "owner_sha256":digest(&authorization.owner)?,
            "target":{"job_id":target["id"],"job_sha256":digest(original(target))?,
                "execution_guard_sha256":digest(&target["execution_guard"])?}}))
    }

    pub(crate) fn pin_current(mut self) -> Result<Self> {
        let expected = self.current_binding()?;
        self.stop_owner = Some(expected.clone());
        let current = self.current_epoch;
        self.current_epoch = std::sync::Arc::new(move || {
            let observed = current()?;
            if observed != expected { return Err("dispatch_authority_host_generation_changed".into()); }
            Ok(observed)
        });
        Ok(self)
    }

    pub(crate) fn settle(&self, binding: &DispatchMutation, journal: &Journal) -> Result<()> {
        binding.settle(&self.owner, journal)
    }

    pub(crate) fn admission(&self, binding: &DispatchMutation, cancel: &AtomicBool) -> Result<DispatchLock> {
        self.acquire_checked(binding,cancel,true)
    }

    pub(crate) fn acquire(&self, binding: &DispatchMutation, cancel: &AtomicBool) -> Result<DispatchLock> {
        self.acquire_checked(binding,cancel,false)
    }

    fn acquire_checked(&self, binding: &DispatchMutation, cancel: &AtomicBool, admission: bool) -> Result<DispatchLock> {
        self.check_source()?;
        if self.provider.is_some() {
            let previous = binding.provider.as_ref().ok_or("linux_provider_request_binding_required")?;
            self.provider_grant(&binding.arguments["envelope"], Some(previous))?;
        }
        if self.owner.database_incarnation.is_some() {
            let current = self.host_context()?;
            if binding.permit["permitId"] != current["permit"]["permitId"]
                || binding.permit["fence"] != current["permit"]["fence"] {
                return Err("dispatch_authority_host_generation_changed".into());
            }
        }
        let mut fence = if admission { binding.admission(&self.owner,cancel,&self.task)? }
            else { binding.acquire_for_task(&self.owner, cancel, &self.task)? };
        let checked=(|| -> Result<()> {
            self.check_source()?;
            if self.provider.is_some() {
                self.provider_grant(&binding.arguments["envelope"], binding.provider.as_ref())?;
            }
            Ok(())
        })();
        if let Err(error)=checked {
            if admission {return Err(error);}
            // Preserve the acknowledged claim so NativeRuntime records durable
            // non-execution and uses the same recoverable settlement path.
            fence.execution_error=Some(error);
        }
        Ok(fence)
    }
}

#[cfg(all(test, target_os="linux"))]
mod canonical_owner_bootstrap_tests {
    use super::*;

    #[test]
    fn canonical_constructor_rejects_caller_grants_and_invalid_host_input_without_execution() {
        let root = tempfile::tempdir().unwrap();
        let database = root.path().join("missing.db");
        let bridge = root.path().join("not-executed.py");
        std::fs::write(&bridge, "raise AssertionError('must not execute')").unwrap();
        for epoch in [Value::Null, json!({}), json!({"epoch": 0, "conversationId": "host"}),
            json!({"epoch": true, "conversationId": "host"}), json!({"epoch": 1, "conversationId": " "}),
            json!({"epoch": 1, "conversationId": false}),
            json!({"epoch": 1, "conversationId": "host", "permit": {}})] {
            let result = LinuxExecutionAuthority::from_canonical_owner(database.clone(),
                PathBuf::from("/usr/bin/python3"), bridge.clone(), "task-a".into(), None, epoch);
            assert!(matches!(result, Err(ref e) if e == "dispatch_authority_host_configuration_invalid"));
        }
        let epoch = json!({"epoch": 1, "conversationId": "host"});
        for (path, project) in [(PathBuf::from("relative.db"), None),
            (database.clone(), Some(" ".into()))] {
            assert!(matches!(LinuxExecutionAuthority::from_canonical_owner(path,
                PathBuf::from("/usr/bin/python3"), bridge.clone(), "task-a".into(), project, epoch.clone()),
                Err(ref e) if e == "dispatch_authority_host_configuration_invalid"));
        }
        assert!(matches!(LinuxExecutionAuthority::from_canonical_owner(database.clone(),
            PathBuf::from("/usr/bin/python3"), bridge, "task-a".into(), None, epoch),
            Err(ref e) if e == "dispatch_authority_database_incarnation_unavailable"));
        assert!(!database.exists());
    }

    #[test]
    fn canonical_database_pin_refuses_identical_clone_symlink_and_missing_original() {
        let root = tempfile::tempdir().unwrap();
        let database = root.path().join("owner.db");
        std::fs::write(&database, b"shape-only, not an authority database").unwrap();
        let pin = DatabaseIncarnation::open(&database).unwrap();
        pin.check(&database).unwrap();
        let original = root.path().join("retained-owner.db");
        std::fs::rename(&database, &original).unwrap();
        std::fs::copy(&original, &database).unwrap();
        assert_eq!(pin.check(&database).unwrap_err(), "dispatch_authority_database_incarnation_changed");
        std::fs::remove_file(&database).unwrap();
        assert!(pin.check(&database).is_err());
        std::os::unix::fs::symlink(&original, &database).unwrap();
        assert!(pin.check(&database).is_err());
        assert!(DatabaseIncarnation::open(&database).is_err());
    }

    #[test]
    fn canonical_database_pin_recovers_only_after_exact_original_is_restored() {
        for replace in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let database = root.path().join("owner.db");
            let original = root.path().join("retained-owner.db");
            std::fs::write(&database, b"shape-only, not an authority database").unwrap();
            let pin = std::sync::Arc::new(DatabaseIncarnation::open(&database).unwrap());
            let alias = pin.clone();
            std::fs::rename(&database, &original).unwrap();
            if replace { std::fs::copy(&original, &database).unwrap(); }
            assert!(alias.check(&database).is_err());
            if replace { std::fs::remove_file(&database).unwrap(); }
            std::fs::rename(&original, &database).unwrap();
            pin.check(&database).expect("the exact retained owner must recover without a restart");
            alias.check(&database).unwrap();
            std::fs::remove_file(&database).unwrap();
            std::fs::write(&database, b"shape-only, not an authority database").unwrap();
            assert_eq!(alias.check(&database).unwrap_err(), "dispatch_authority_database_incarnation_changed");
        }
    }

    #[test]
    fn canonical_binding_requires_exact_private_projection() {
        let epoch = json!({"epoch": 1, "conversationId": "host"});
        // Shape-only data is never passed to a bridge or used to authorize work.
        let binding = json!({"snapshot": {"taskId": "task-a", "revision": "shape-only"},
            "epoch": epoch, "permit": {"permitId": "shape-only", "fence": "shape-only"}});
        assert!(LinuxExecutionAuthority::canonical_binding_valid(&binding, "task-a", &epoch));
        assert!(!LinuxExecutionAuthority::canonical_binding_valid(&binding, "task-b", &epoch));
        for changed in [json!({"snapshot": {}, "epoch": epoch, "permit": {}}),
            { let mut v=binding.clone(); v["snapshot"]["status"]=json!("active"); v },
            { let mut v=binding.clone(); v["permit"]["extra"]=json!(true); v },
            { let mut v=binding.clone(); v["snapshot"]["revision"]=json!(" "); v },
            { let mut v=binding.clone(); v["epoch"]["epoch"]=json!(2); v }] {
            assert!(!LinuxExecutionAuthority::canonical_binding_valid(&changed, "task-a", &epoch));
        }
    }
}
