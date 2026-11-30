//! The default tests prove refusal through real Runner entry points. The ignored
//! tests additionally run the canonical Dispatch bridge with delegated cgroups.
use super::*;
use crate::{config::{Config, DecisionConfig, ExecutionMode}, server::App, LinuxExecutionAuthority};
use std::sync::atomic::AtomicUsize;

fn job(id: &str, root: &Path) -> Value {
    json!({"version":3,"id":id,"task":"Qualify bounded Linux authority composition",
        "lane":"authority-test","cwd":root,"read_only":false,"capture_git_state":false,
        "touches":{"read":[],"write":[root]},"resources":[],
        "operations":[{"type":"write_file","path":root.join("effect.txt"),"content":"authorized"}]})
}
fn config(root: &Path) -> Config {
    Config { execution_mode:ExecutionMode::NativeQualification,schema_version:1,
        runtime_root:root.into(),codex_config:root.join("codex.toml"),alias_identity:root.join("alias.json"),
        state_dir:root.join("state"),default_cwd:root.into(),mailbox_git_executable:None,
        max_kernels:0,idle_seconds:0,kernel_memory_mib:128,kernel_process_limit:16,
        decision:DecisionConfig {embedded_config:None,base_url:"http://127.0.0.1:1".into(),
            token_file:root.join("unused-token"),expected_implementation:"native-rust".into(),timeout_ms:1000},
        warden:None,invocation:None,know:None }
}
fn unavailable(root: &Path, calls: Arc<AtomicUsize>) -> LinuxExecutionAuthority {
    LinuxExecutionAuthority::from_host(root.join("dispatch.db"),PathBuf::from("/usr/bin/python3"),
        root.join("owner_bridge.py"),"fixture-task".into(),None,move || {
            calls.fetch_add(1,Ordering::SeqCst);
            Err("current_host_epoch_unavailable".into())
        }).unwrap()
}

#[tokio::test]
async fn provider_projection_is_not_exposed_in_public_effect_receipt() {
    let root=tempfile::tempdir().unwrap();
    let runtime=NativeRuntime::qualification(root.path().into(),0).unwrap();
    let mut request=job("private-provider-receipt",root.path());
    request["execution_guard"]=json!({"schema":"runner.dispatch-mutation/v1",
        "provider":{"principal":"private-account","revision":"private-grant"},
        "permit":{"operationId":"operation","permitId":"permit","fence":"fence"}});
    let receipt=runtime.receipt(&request,"failed",vec![],Some("not executed".into()),now());
    assert!(receipt["execution_guard"].get("provider").is_none());
    assert_eq!(receipt["execution_guard"]["permit"],request["execution_guard"]["permit"]);
    runtime.shutdown().await;
}

struct CompositionRoutes(Arc<AtomicBool>);
impl crate::native_events::HostRouteResolver for CompositionRoutes {
    fn bind(&self, _: &crate::native_events::AuthenticatedLocalPeer) -> Option<crate::native_events::HostRouteGrant> {
        self.0.load(Ordering::SeqCst).then(|| crate::native_events::HostRouteGrant::new(
            "fixture-principal".into(), "fixture-route".into(), "fixture-grant-v1".into(),
            crate::native_events::EVENT_METHODS.map(str::to_owned)).unwrap())
    }
    fn is_current(&self, _: &crate::native_events::AuthenticatedLocalPeer,
        _: &crate::native_events::HostRouteGrant, _: &str) -> bool { self.0.load(Ordering::SeqCst) }
}
struct CompositionPolicy;
impl crate::linux_events::LinuxEventPolicy for CompositionPolicy {
    fn allow(&self, _: &str, _: &str, _: &str, _: &Value) -> bool { true }
}
fn composition_worker(root: &Path) -> crate::linux_events::NativeLinuxEventWorker {
    use std::os::unix::fs::PermissionsExt;
    let state=root.join("events");fs::create_dir(&state).unwrap();
    fs::set_permissions(&state,fs::Permissions::from_mode(0o700)).unwrap();
    let python=fs::canonicalize("/usr/bin/python3").unwrap();
    crate::linux_events::NativeLinuxEventWorker::from_host_installation(&python,state.clone(),
        json!({"database":state.join("events.sqlite")}),Default::default(),Arc::new(CompositionPolicy),
        Duration::from_secs(30)).unwrap()
}

#[test]
fn composed_host_refuses_production_and_malformed_owner_before_queue_effects() {
    use crate::linux_composition::LinuxHostComposition;
    let root=tempfile::tempdir().unwrap();let calls=Arc::new(AtomicUsize::new(0));
    let mut cfg=config(root.path());cfg.execution_mode=ExecutionMode::NativeProduction;
    let result=LinuxHostComposition::qualification(cfg,root.path().join("config.json"),
        unavailable(root.path(),calls.clone()),Arc::new(CompositionRoutes(Arc::new(AtomicBool::new(true)))),
        composition_worker(root.path()),"fixture-principal".into());
    assert!(matches!(result,Err(ref e) if e=="dispatch_composition_requires_isolated_qualification"));
    assert_eq!(calls.load(Ordering::SeqCst),0);
    assert!(!root.path().join(".native-owner.lock").exists());
    assert!(!root.path().join("native-runtime.sqlite").exists());
    let other=tempfile::tempdir().unwrap();
    let authority=LinuxExecutionAuthority::from_host(other.path().join("db"),PathBuf::from("/usr/bin/python3"),
        other.path().join("bridge"),"task-a".into(),None,
        ||Ok(json!({"snapshot":{"taskId":"task-b"},"epoch":{},"permit":{}}))).unwrap();
    let result=LinuxHostComposition::qualification(config(other.path()),other.path().join("config.json"),
        authority,Arc::new(CompositionRoutes(Arc::new(AtomicBool::new(true)))),composition_worker(other.path()),
        "fixture-principal".into());
    assert!(matches!(result,Err(ref e) if e=="dispatch_authority_host_epoch_binding_invalid"));
    assert!(!other.path().join(".native-owner.lock").exists());
    assert!(!other.path().join("events/events.sqlite").exists());
}

#[tokio::test]
async fn ordinary_builders_and_raw_submit_require_host_authority_before_enqueue() {
    let root=tempfile::tempdir().unwrap();let calls=Arc::new(AtomicUsize::new(0));
    let app=App::qualification_with_authority(config(root.path()),root.path().join("config.json"),
        unavailable(root.path(),calls.clone())).unwrap();
    let cases=[
        ("machine_write_text",json!({"job_id":"file","task":"Exact file write","path":root.path().join("effect.txt"),"content":"forbidden"})),
        ("terminal_exec",json!({"job_id":"exec","task":"Exact command","argv":["/usr/bin/true"],
            "touches":{"read":[],"write":[]},"resources":[],"wait_seconds":0})),
        ("runner_job_submit",json!({"envelope":job("raw",root.path())})),
    ];
    for (name,args) in cases {
        assert_eq!(app.call(name,args).await.unwrap_err(),"current_host_epoch_unavailable");
    }
    assert_eq!(calls.load(Ordering::SeqCst),3);
    assert_eq!(fs::read_dir(root.path().join("archive")).unwrap().count(),0);
    assert!(!root.path().join("effect.txt").exists());
    app.scheduler.shutdown_native().await;
}

#[tokio::test]
async fn caller_guards_controls_and_retained_lifetimes_cannot_supply_authority() {
    let root=tempfile::tempdir().unwrap();let calls=Arc::new(AtomicUsize::new(0));
    let app=App::qualification_with_authority(config(root.path()),root.path().join("config.json"),
        unavailable(root.path(),calls.clone())).unwrap();
    let mut forged=job("forged",root.path());forged["execution_guard"]=json!({"permit":"caller"});
    assert_eq!(app.call("runner_job_submit",json!({"envelope":forged})).await.unwrap_err(),"dispatch_authority_caller_guard_forbidden");
    assert_eq!(app.call("terminal_exec",json!({"execution_guard":{}})).await.unwrap_err(),"dispatch_authority_caller_guard_forbidden");
    let mut control=job("control",root.path());control["control_action"]=json!("resume_dispatch");control["operations"]=json!([]);
    assert_eq!(app.call("runner_job_submit",json!({"envelope":control})).await.unwrap_err(),"dispatch_authority_requires_bounded_effect_lifecycle");
    let mut retained=job("retained",root.path());retained["operations"]=json!([{"type":"rpc","method":"machine.process.start_hidden","params":{"argv":["/usr/bin/true"]}}]);
    assert_eq!(app.call("runner_job_submit",json!({"envelope":retained})).await.unwrap_err(),"dispatch_authority_rpc_lifecycle_unqualified");
    let mut detached=job("detached",root.path());detached["operations"]=json!([{"type":"rpc","method":"dsh.session.send","params":{}}]);
    assert_eq!(app.call("runner_job_submit",json!({"envelope":detached})).await.unwrap_err(),"dispatch_authority_rpc_lifecycle_unqualified");
    assert_eq!(app.call_with_metadata("runner_repl",json!({}),&json!({})).await.unwrap_err(),"dispatch_authority_requires_bounded_effect_lifecycle");
    assert_eq!(app.call("runner_rpc_call",json!({"method":"runner.invoke","params":{}})).await.unwrap_err(),"dispatch_authority_endpoint_lifecycle_unqualified");
    assert_eq!(calls.load(Ordering::SeqCst),0);
    assert!(!root.path().join("state/cells").exists());
    assert!(!root.path().join("effect.txt").exists());
    app.scheduler.shutdown_native().await;
}

#[tokio::test]
async fn recovered_unguarded_queue_and_controls_fail_without_effects_or_reauthorization() {
    let root=tempfile::tempdir().unwrap();
    let previous=NativeRuntime::qualification(root.path().into(),1).unwrap();
    let plain=job("old-queue",root.path());previous.submit(&plain).unwrap();
    fs::write(root.path().join("inbox/old-queue.json"),serde_json::to_vec(&plain).unwrap()).unwrap();
    let mut control=job("old-control",root.path());control["control_action"]=json!("resume_dispatch");control["operations"]=json!([]);
    previous.submit(&control).unwrap();previous.inner.journal.control("draining",Some(&json!(true))).unwrap();
    previous.export_controls().unwrap();drop(previous);
    let calls=Arc::new(AtomicUsize::new(0));
    let runtime=NativeRuntime::qualification_with_authority(root.path().into(),1,unavailable(root.path(),calls.clone())).unwrap();
    runtime.tick().await.unwrap();
    for id in ["old-queue","old-control"] {
        let result=runtime.result(id).unwrap();assert_eq!(result["status"],"rejected","{result}");
        assert_eq!(result["receipt"]["operations"],json!([]));
    }
    assert_eq!(runtime.inner.journal.control("draining",None).unwrap(),true);
    assert!(!root.path().join("inbox/old-queue.json").exists());
    assert!(runtime.execute_and_finish(&plain,Arc::new(AtomicBool::new(false))).is_err());
    assert_eq!(runtime.cancel("old-queue").unwrap_err(),"dispatch_authority_requires_bounded_effect_lifecycle");
    assert_eq!(calls.load(Ordering::SeqCst),0);
    assert!(!root.path().join("effect.txt").exists());
    runtime.shutdown().await;
}

#[test]
fn interrupted_unguarded_work_is_reconciled_not_executed() {
    let root=tempfile::tempdir().unwrap();let previous=NativeRuntime::qualification(root.path().into(),1).unwrap();
    let plain=job("interrupted",root.path());previous.submit(&plain).unwrap();
    previous.inner.journal.claim("interrupted",&previous.inner.owner_id).unwrap();drop(previous);
    let runtime=NativeRuntime::qualification_with_authority(root.path().into(),1,
        unavailable(root.path(),Arc::new(AtomicUsize::new(0)))).unwrap();
    assert_eq!(runtime.result("interrupted").unwrap()["status"],"interrupted");
    assert!(!root.path().join("effect.txt").exists());
}

#[test]
fn host_context_and_production_remain_separate_boundaries() {
    let root=tempfile::tempdir().unwrap();
    let authority=LinuxExecutionAuthority::from_host(root.path().join("db"),PathBuf::from("/usr/bin/python3"),
        root.path().join("bridge"),"task-a".into(),None,
        ||Ok(json!({"snapshot":{"taskId":"task-b"},"epoch":{},"permit":{}}))).unwrap();
    let runtime=NativeRuntime::qualification_with_authority(root.path().into(),1,authority).unwrap();
    assert_eq!(runtime.submit(&job("wrong-task",root.path())).unwrap_err(),"dispatch_authority_host_epoch_binding_invalid");
    let production=tempfile::tempdir().unwrap();
    assert!(NativeRuntime::production(production.path().into(),1).is_err());
    assert!(!production.path().join("native-runtime.sqlite").exists());
    let mut cfg=config(production.path());cfg.execution_mode=ExecutionMode::NativeProduction;
    assert!(App::qualification_with_authority(cfg,production.path().join("config.json"),
        unavailable(production.path(),Arc::new(AtomicUsize::new(0)))).is_err());
    assert!(!production.path().join(".native-owner.lock").exists());
}

// This fixture calls the real owner implementation. It creates a disposable
// canonical store, not a replica or a grant fixture standing in for production.
const SETUP: &str=r#"
import json,sys
from pathlib import Path
root,db=Path(sys.argv[1]),Path(sys.argv[2])
sys.path.insert(0,str(root/'master-kanban'))
sys.path.insert(0,str(root/'tools'/'Context Fabric'))
from dispatch.store import DispatchStore
from dispatch.execution import ExecutionEpochs
from context_fabric_core.adapters.dispatch import read_execution_snapshot
store=DispatchStore(db);store.initialize()
task=store.ingest({'source_type':'direct_intake','source_ref':'fixture://linux-authority',
'source_item_id':'one','runtime':'fixture','kind':'task','title':'Exact bounded effect',
'body':'Qualify authority composition','status':'in_progress','priority':1,'metadata':{}}).task_id
owner=ExecutionEpochs(store,lambda conn,task:read_execution_snapshot(conn,task,'Harbour'));owner.initialize()
with store.connection() as conn:
    conn.execute('BEGIN');read=read_execution_snapshot(conn,task,'Harbour')
snapshot={'taskId':task,'revision':read['revision'],'status':read['status'],'input':{}}
epoch={'epoch':1,'conversationId':'linux-authority-fixture'}
permit=owner.transfer({'taskId':task,'expectedRevision':snapshot['revision'],
'operationId':'fixture-transfer','from':None,'to':epoch})
print(json.dumps({'snapshot':snapshot,'epoch':epoch,'permit':permit}))
"#;
const OVERRIDE: &str=r#"
import sys
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1])/'master-kanban'))
from dispatch.store import DispatchStore
DispatchStore(Path(sys.argv[2])).set_override(sys.argv[3],'status',sys.argv[4],set_by='linux-fixture')
print('{}')
"#;
struct CanonicalFixture {root:tempfile::TempDir,control:PathBuf,context:Value,calls:Arc<AtomicUsize>}
impl CanonicalFixture {
    fn new()->Self {
        let root=tempfile::tempdir().unwrap();
        let control=PathBuf::from(std::env::var_os("RUNNER_DISPATCH_TEST_CONTROL_PLANE")
            .expect("set RUNNER_DISPATCH_TEST_CONTROL_PLANE to the canonical Control Plane source tree"));
        assert!(control.join("master-kanban/dispatch/execution.py").is_file());
        assert!(control.join("tools/claude-code-context-relay/pi-durable/owner_bridge.py").is_file());
        let mut value=Self {root,control,context:Value::Null,calls:Arc::new(AtomicUsize::new(0))};
        value.context=value.python(SETUP,&[]);value
    }
    fn python(&self,script:&str,tail:&[&str])->Value {
        let output=std::process::Command::new("/usr/bin/python3").args(["-I","-B","-c",script])
            .arg(&self.control).arg(self.root.path().join("dispatch.db")).args(tail).output().unwrap();
        assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        serde_json::from_slice(&output.stdout).unwrap()
    }
    fn authority(&self)->LinuxExecutionAuthority {
        let context=self.context.clone();let calls=self.calls.clone();
        LinuxExecutionAuthority::from_host(self.root.path().join("dispatch.db"),PathBuf::from("/usr/bin/python3"),
            if self.root.path().join("contract-owner-bridge.py").is_file(){self.root.path().join("contract-owner-bridge.py")}
                else{self.control.join("tools/claude-code-context-relay/pi-durable/owner_bridge.py")},
            self.context["snapshot"]["taskId"].as_str().unwrap().into(),Some("Harbour".into()),move || {
                calls.fetch_add(1,Ordering::SeqCst);Ok(context.clone())
            }).unwrap()
    }
    fn runtime(&self)->NativeRuntime {
        NativeRuntime::qualification_with_authority(self.root.path().into(),1,self.authority()).unwrap()
    }
    fn canonical_authority(&self)->Result<LinuxExecutionAuthority> {
        self.canonical_authority_at(self.context["epoch"].clone())
    }
    fn canonical_authority_at(&self, epoch:Value)->Result<LinuxExecutionAuthority> {
        LinuxExecutionAuthority::from_canonical_owner(self.root.path().join("dispatch.db"),
            PathBuf::from("/usr/bin/python3"),
            if self.root.path().join("contract-owner-bridge.py").is_file(){self.root.path().join("contract-owner-bridge.py")}
                else{self.control.join("tools/claude-code-context-relay/pi-durable/owner_bridge.py")},
            self.context["snapshot"]["taskId"].as_str().unwrap().into(),Some("Harbour".into()),
            epoch)
    }
    fn override_status(&self,status:&str) {
        self.python(OVERRIDE,&[self.context["snapshot"]["taskId"].as_str().unwrap(),status]);
    }
}

#[test]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2 for the private bridge process"]
fn canonical_bootstrap_reads_existing_epoch_and_refuses_changed_revision_without_admission() {
    let f=CanonicalFixture::new();
    let authority=f.canonical_authority().unwrap();
    let binding=authority.current_binding().unwrap();
    assert!(binding["epoch"]==f.context["epoch"]);
    assert!(binding["permit"]==f.context["permit"]);
    assert!(binding["snapshot"]["revision"]==f.context["snapshot"]["revision"]);
    assert_eq!(binding["snapshot"].as_object().unwrap().len(),2);
    let db=rusqlite::Connection::open(f.root.path().join("dispatch.db")).unwrap();
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_transfers",[],|r|r.get::<_,u32>(0)).unwrap(),1);
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_mutations",[],|r|r.get::<_,u32>(0)).unwrap(),0);
    f.override_status("verify");f.override_status("in_progress");
    assert!(matches!(authority.current_binding(),Err(ref e) if e=="dispatch_authority_canonical_binding_unavailable"));
    assert!(f.canonical_authority().is_err());
    assert!(!f.root.path().join("effect.txt").exists());
}

#[test]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2 for the private bridge process"]
fn canonical_bootstrap_never_discovers_or_adopts_a_successor_epoch() {
    let f=CanonicalFixture::new();let authority=f.canonical_authority().unwrap();
    let prior=json!({"taskId":f.context["snapshot"]["taskId"],"revision":f.context["snapshot"]["revision"],
        "epoch":f.context["epoch"]});
    f.python(r#"
import json,sys
from pathlib import Path
root,db=Path(sys.argv[1]),Path(sys.argv[2]);prior=json.loads(sys.argv[3])
sys.path.insert(0,str(root/'master-kanban'));sys.path.insert(0,str(root/'tools'/'Context Fabric'))
from dispatch.store import DispatchStore
from dispatch.execution import ExecutionEpochs
from context_fabric_core.adapters.dispatch import read_execution_snapshot
owner=ExecutionEpochs(DispatchStore(db),lambda conn,task:read_execution_snapshot(conn,task,'Harbour'))
permit=owner.transfer({'taskId':prior['taskId'],'expectedRevision':prior['revision'],
'operationId':'bootstrap-successor','from':prior['epoch'],'to':{'epoch':2,'conversationId':'bootstrap-successor'}})
assert 'permitId' in permit
print('{}')
"#,&[&prior.to_string()]);
    assert!(matches!(authority.current_binding(),Err(ref e) if e=="dispatch_authority_canonical_binding_unavailable"));
    assert!(f.canonical_authority().is_err());
    assert!(authority.compose(&job("successor-denied",f.root.path())).is_err());
    let successor=f.canonical_authority_at(json!({"epoch":2,"conversationId":"bootstrap-successor"})).unwrap();
    let granted=successor.compose(&job("successor-recovered-guard",f.root.path())).unwrap();
    let mutation=successor.binding(&granted).unwrap();
    assert!(matches!(authority.acquire(&mutation,&AtomicBool::new(false)),
        Err(ref e) if e=="dispatch_authority_canonical_binding_unavailable"));
    assert!(!f.root.path().join("effect.txt").exists());
}

#[test]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2 for the private bridge process"]
fn canonical_bootstrap_refuses_replaced_database_at_read_admission_and_effect_fence() {
    let f=CanonicalFixture::new();let authority=f.canonical_authority().unwrap();
    let bound=authority.compose(&job("original-store",f.root.path())).unwrap();
    let mutation=authority.binding(&bound).unwrap();
    let db=f.root.path().join("dispatch.db");let original=f.root.path().join("retained-owner.db");
    fs::rename(&db,&original).unwrap();fs::copy(&original,&db).unwrap();
    assert!(matches!(authority.current_binding(),Err(ref e) if e=="dispatch_authority_database_incarnation_changed"));
    assert!(matches!(authority.compose(&job("clone-denied",f.root.path())),
        Err(ref e) if e=="dispatch_authority_database_incarnation_changed"));
    assert!(matches!(authority.acquire(&mutation,&AtomicBool::new(false)),
        Err(ref e) if e=="dispatch_authority_database_incarnation_changed"));
    fs::remove_file(&db).unwrap();fs::rename(&original,&db).unwrap();
    // Exact-original restoration was accepted by the preceding repair; unlike
    // the clone above, it must recover without changing the retained epoch.
    assert_eq!(authority.current_binding().unwrap()["epoch"],f.context["epoch"]);
    assert!(authority.compose(&job("restored-owner",f.root.path())).is_ok());
    assert!(authority.acquire(&mutation,&AtomicBool::new(false)).is_ok());
    assert!(!f.root.path().join("effect.txt").exists());
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_bootstrap_native_effect_keeps_durable_fence_receipt_and_replay() {
    let f=CanonicalFixture::new();
    let runtime=NativeRuntime::qualification_with_authority(f.root.path().into(),1,f.canonical_authority().unwrap()).unwrap();
    let mut request=job("concrete-owner-effect",f.root.path());
    request["operations"]=json!([{"type":"exec","argv":["/usr/bin/python3","-I","-B","-c",
        "from pathlib import Path; import sys,time\np=Path(sys.argv[1]);(p/'started').write_text('yes')\nwhile not (p/'release').exists(): time.sleep(.01)\n(p/'effect.txt').write_text('authorized')",f.root.path()],"timeout_seconds":10}]);
    let checked:Result<()>=async {
        let admission_started=Instant::now();runtime.submit(&request)?;
        // Submit completes four private helper calls; startup needs two, each bounded at 30s.
        let startup_budget=admission_started.elapsed().saturating_mul(2)
            .saturating_add(Duration::from_secs(5)).min(Duration::from_secs(65));
        let summary=|state:&Value|format!("status={} error={}",state["status"].as_str().unwrap_or("unknown"),
            state["receipt"]["error"].as_str().unwrap_or("none"));
        runtime.tick().await?;
        let until=Instant::now()+startup_budget;
        loop {
            let state=runtime.result("concrete-owner-effect")?;
            if state["terminal"]==true{return Err(format!("concrete_owner_startup_terminal:{}",summary(&state)));}
            if f.root.path().join("started").exists(){break;}
            if Instant::now()>=until {
                let fatal=runtime.inner.fatal.lock().ok().and_then(|f|f.clone()).unwrap_or_else(||"none".into());
                return Err(format!("concrete_owner_startup_deadline:{}; fatal_error={fatal}",summary(&state)));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let db=rusqlite::Connection::open(f.root.path().join("dispatch.db")).map_err(|e|e.to_string())?;
        db.busy_timeout(Duration::ZERO).map_err(|e|e.to_string())?;
        db.execute_batch("BEGIN IMMEDIATE;ROLLBACK").map_err(|e|format!("unrelated_writer_waited_for_effect:{e}"))?;
        assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_active_effects WHERE receipt_json IS NULL",[],|r|r.get::<_,u32>(0)).unwrap(),1);
        let transfer=json!({"taskId":f.context["snapshot"]["taskId"],"expectedRevision":f.context["snapshot"]["revision"],
            "operationId":"during-running-effect","from":f.context["epoch"],"to":{"epoch":2,"conversationId":"next-owner"}});
        let outcome=f.python(r#"
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1])/'master-kanban'))
sys.path.insert(0,str(Path(sys.argv[1])/'tools'/'Context Fabric'))
from dispatch.store import DispatchStore
from dispatch.execution import ExecutionEpochs,ExecutionError
from context_fabric_core.adapters.dispatch import read_execution_snapshot
owner=ExecutionEpochs(DispatchStore(Path(sys.argv[2])),lambda c,t:read_execution_snapshot(c,t,'Harbour'))
try: print(json.dumps(owner.transfer(json.loads(sys.argv[3]))))
except ExecutionError as e: print(json.dumps({'error':e.code}))
"#,&[&transfer.to_string()]);
        assert_eq!(outcome["error"],"effect_unreconciled");
        fs::write(f.root.path().join("release"),"continue").map_err(|e|e.to_string())?;
        let result=runtime.wait("concrete-owner-effect",startup_budget).await?;
        if result["success"]!=true{return Err(format!("concrete_owner_effect_failed:{}",summary(&result)));}
        if fs::read_to_string(f.root.path().join("effect.txt")).map_err(|e|e.to_string())?!="authorized" {
            return Err("concrete_owner_effect_content_mismatch".into());
        }
        db.busy_timeout(Duration::from_secs(2)).map_err(|e|e.to_string())?;
        db.execute_batch("BEGIN IMMEDIATE;ROLLBACK").map_err(|e|e.to_string())?;
        // Terminal publication can become visible just before owner settlement.
        let until=Instant::now()+startup_budget;
        while db.query_row("SELECT COUNT(*) FROM execution_active_effects WHERE receipt_json IS NULL",[],|r|r.get::<_,u32>(0)).unwrap()!=0 {
            if Instant::now()>=until{return Err("durable_effect_not_settled".into());}
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        f.override_status("verify");fs::write(f.root.path().join("effect.txt"),"later user edit").map_err(|e|e.to_string())?;
        if runtime.submit(&request)?["receipt"]!=result["receipt"]{return Err("concrete_owner_immutable_receipt_changed".into());}
        if fs::read_to_string(f.root.path().join("effect.txt")).map_err(|e|e.to_string())?!="later user edit" {
            return Err("concrete_owner_replay_changed_user_edit".into());
        }
        if runtime.submit(&job("revoked-concrete-owner",f.root.path())).is_ok(){return Err("concrete_owner_revocation_not_enforced".into());}
        Ok(())
    }.await;
    runtime.shutdown().await;
    checked.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_composition_couples_jobs_events_and_provider_revocation() {
    use crate::linux_composition::LinuxHostComposition;
    let f=CanonicalFixture::new();let provider=Arc::new(AtomicBool::new(true));
    let composed=LinuxHostComposition::qualification(config(f.root.path()),f.root.path().join("config.json"),
        f.authority(),Arc::new(CompositionRoutes(provider.clone())),composition_worker(f.root.path()),
        "fixture-principal".into()).unwrap();
    let peer=crate::native_events::AuthenticatedLocalPeer::after_host_verification(
        std::process::id(),"fixture-config".into()).unwrap();
    let connection=composed.events().bridge.bind_verified_peer(peer);
    assert!(connection.advertises_events());
    provider.store(false,Ordering::SeqCst);assert!(!connection.advertises_events());
    provider.store(true,Ordering::SeqCst);assert!(connection.advertises_events());
    let request=json!({"job_id":"composition-write","task":"Exact composed bounded write",
        "path":f.root.path().join("composed.txt"),"content":"one canonical owner","wait_seconds":5});
    let done=composed.app().call("machine_write_text",request.clone()).await.unwrap();
    assert_eq!(done["success"],true,"{done}");
    assert_eq!(fs::read_to_string(f.root.path().join("composed.txt")).unwrap(),"one canonical owner");
    f.override_status("verify");
    assert!(!connection.advertises_events());
    let mut denied=request.clone();denied["job_id"]=json!("composition-denied");
    denied["path"]=json!(f.root.path().join("forbidden.txt"));
    assert!(composed.app().call("machine_write_text",denied).await.is_err());
    assert!(!f.root.path().join("forbidden.txt").exists());
    assert_eq!(composed.app().call("machine_write_text",request).await.unwrap()["receipt"],done["receipt"]);
    assert!(!f.root.path().join("events/events.sqlite").exists());
    composed.app().scheduler.shutdown_native().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_composition_never_adopts_a_new_host_generation() {
    use crate::linux_composition::LinuxHostComposition;
    let f=CanonicalFixture::new();let context=Arc::new(std::sync::Mutex::new(f.context.clone()));
    let current=context.clone();
    let authority=LinuxExecutionAuthority::from_host(f.root.path().join("dispatch.db"),
        PathBuf::from("/usr/bin/python3"),f.control.join("tools/claude-code-context-relay/pi-durable/owner_bridge.py"),
        f.context["snapshot"]["taskId"].as_str().unwrap().into(),Some("Harbour".into()),
        move||Ok(current.lock().unwrap().clone())).unwrap();
    let composed=LinuxHostComposition::qualification(config(f.root.path()),f.root.path().join("config.json"),
        authority,Arc::new(CompositionRoutes(Arc::new(AtomicBool::new(true)))),composition_worker(f.root.path()),
        "fixture-principal".into()).unwrap();
    let peer=crate::native_events::AuthenticatedLocalPeer::after_host_verification(
        std::process::id(),"fixture-config".into()).unwrap();
    let connection=composed.events().bridge.bind_verified_peer(peer);assert!(connection.advertises_events());
    let next=f.python(r#"
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1])/'master-kanban'))
sys.path.insert(0,str(Path(sys.argv[1])/'tools'/'Context Fabric'))
from dispatch.store import DispatchStore
from dispatch.execution import ExecutionEpochs
from context_fabric_core.adapters.dispatch import read_execution_snapshot
context=json.loads(sys.argv[3]);owner=ExecutionEpochs(DispatchStore(Path(sys.argv[2])),lambda conn,task:read_execution_snapshot(conn,task,'Harbour'))
epoch={'epoch':2,'conversationId':'next-native-fixture'}
permit=owner.transfer({'taskId':context['snapshot']['taskId'],'expectedRevision':context['snapshot']['revision'],
'operationId':'composition-next-generation','from':context['epoch'],'to':epoch})
print(json.dumps({'snapshot':context['snapshot'],'epoch':epoch,'permit':permit}))
"#,&[&f.context.to_string()]);
    assert!(next["permit"]["permitId"].is_string());*context.lock().unwrap()=next;
    assert!(!connection.advertises_events());
    let denied=composed.app().call("machine_write_text",json!({"job_id":"new-generation-denied",
        "task":"Must not adopt successor","path":f.root.path().join("successor.txt"),"content":"forbidden"})).await;
    assert_eq!(denied.unwrap_err(),"dispatch_authority_host_generation_changed");
    assert!(!f.root.path().join("successor.txt").exists());
    composed.app().scheduler.shutdown_native().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_composes_real_mcp_jobs_and_replays_after_revocation_and_restart() {
    let f=CanonicalFixture::new();
    let app=App::qualification_with_authority(config(f.root.path()),f.root.path().join("config.json"),f.authority()).unwrap();
    let write=json!({"job_id":"composed-write","task":"Exact file write","path":f.root.path().join("file.txt"),"content":"first","wait_seconds":5});
    let first=app.call("machine_write_text",write.clone()).await.unwrap();assert_eq!(first["success"],true,"{first}");
    let exec=app.call("terminal_exec",json!({"job_id":"composed-exec","task":"Exact bounded process",
        "argv":["/usr/bin/printf","native-bound"],"touches":{"read":[],"write":[]},"resources":[],"wait_seconds":5})).await.unwrap();
    assert_eq!(exec["success"],true,"{exec}");assert_eq!(exec["receipt"]["operations"][0]["stdout"],"native-bound");
    let raw=job("composed-raw",f.root.path());
    let done=app.call("runner_job_submit",json!({"envelope":raw,"wait_seconds":5})).await.unwrap();assert_eq!(done["success"],true,"{done}");
    assert_eq!(done["receipt"]["execution_guard"]["arguments"]["envelope"],raw);
    assert_eq!(f.calls.load(Ordering::SeqCst),3);
    fs::write(f.root.path().join("file.txt"),"later user edit").unwrap();f.override_status("verify");
    assert_eq!(app.call("machine_write_text",write).await.unwrap()["receipt"],first["receipt"]);
    app.scheduler.shutdown_native().await;drop(app);
    let recovered=f.runtime();assert_eq!(recovered.submit(&raw).unwrap()["receipt"],done["receipt"]);
    assert_eq!(fs::read_to_string(f.root.path().join("file.txt")).unwrap(),"later user edit");
    assert_eq!(f.calls.load(Ordering::SeqCst),3);recovered.shutdown().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_rejects_stale_recovered_queue_and_changed_arguments() {
    let f=CanonicalFixture::new();let runtime=f.runtime();let request=job("queued-stale",f.root.path());
    runtime.submit(&request).unwrap();drop(runtime);f.override_status("verify");f.override_status("in_progress");
    let recovered=f.runtime();let result=recovered.wait("queued-stale",Duration::from_secs(5)).await.unwrap();
    assert_eq!(result["success"],false,"{result}");assert_eq!(result["receipt"]["operations"],json!([]));
    assert!(!f.root.path().join("effect.txt").exists());assert_eq!(f.calls.load(Ordering::SeqCst),1);
    let mut changed=request.clone();changed["operations"][0]["content"]=json!("replacement");assert!(recovered.submit(&changed).is_err());
    assert!(recovered.submit(&job("new-stale",f.root.path())).unwrap_err().contains("canonical_admission_denied"));
    assert!(!f.root.path().join("archive/new-stale.json").exists());recovered.shutdown().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_claim_remains_until_effect_receipt_and_task_identity_matches() {
    let f=CanonicalFixture::new();let runtime=f.runtime();let mut request=job("held",f.root.path());
    request["operations"]=json!([{"type":"exec","argv":["/usr/bin/python3","-I","-B","-c",
        "from pathlib import Path; import sys,time\np=Path(sys.argv[1]);(p/'started').write_text('yes')\nwhile not (p/'release').exists(): time.sleep(.01)\n(p/'effect.txt').write_text('authorized')",f.root.path()],"timeout_seconds":10}]);
    runtime.submit(&request).unwrap();
    let bound=runtime.inner.journal.job_envelope("held").unwrap().unwrap();
    let binding=DispatchMutation::from_job(&bound).unwrap().unwrap();
    let error=binding.acquire_for_task(&runtime.inner.dispatch_owner,&AtomicBool::new(false),"wrong-task").err().unwrap();
    assert!(error.contains("Effect belongs to another task"),"{error}");
    runtime.tick().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5),async {while !f.root.path().join("started").exists(){tokio::time::sleep(Duration::from_millis(10)).await;}}).await.unwrap();
    let db=rusqlite::Connection::open(f.root.path().join("dispatch.db")).unwrap();db.busy_timeout(Duration::ZERO).unwrap();
    db.execute_batch("BEGIN IMMEDIATE;ROLLBACK").unwrap();
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_active_effects WHERE receipt_json IS NULL",[],|r|r.get::<_,u32>(0)).unwrap(),1);
    fs::write(f.root.path().join("release"),"continue").unwrap();
    let result=runtime.wait("held",Duration::from_secs(5)).await.unwrap();assert_eq!(result["success"],true,"{result}");
    db.busy_timeout(Duration::from_secs(2)).unwrap();db.execute_batch("BEGIN IMMEDIATE;ROLLBACK").unwrap();
    let receipt:Value=serde_json::from_slice(&fs::read(f.root.path().join("outbox/held.json")).unwrap()).unwrap();
    assert_eq!(receipt,result["receipt"]);runtime.shutdown().await;
}

// ---- Dispatch-owned stop of a running job -------------------------------------------------------
// Stop admission uses the private authenticated request and the exact current target.
// Direct journal fixtures below exercise only crash and competing-request windows;
// public admission is also checked with the actual OAuth grant owner.
struct Callers(std::sync::Mutex<String>);
impl crate::dispatch_mutation::LinuxJobGrantSource for Callers {
    fn authorize(&self,task:&str,job:&Value,_:Option<&Value>)->Result<Value> {
        Ok(json!({"principal":self.0.lock().unwrap().clone(),"revision":"r1","task_id":task,"request_hash":crate::scheduler::digest(job)?}))
    }
}
fn cancel_job(id:&str,target:&str,root:&Path) -> Value {
    json!({"version":3,"id":id,"task":"Stop the exact owned job","lane":"_control","cwd":root,"read_only":false,"control":true,
        "control_action":"cancel","target_job_id":target,"capture_git_state":false,"touches":{"read":[],"write":[]},
        "resources":[format!("runner-job:{target}")],"operations":[]})
}
/// Two scheduled effects. The first starts a real OS child and waits; the second writes `second.txt`.
fn two_effects(id:&str,root:&Path)->Value {
    let mut request=job(id,root);
    request["operations"]=json!([
        {"type":"exec","argv":["/usr/bin/python3","-I","-B","-c",
         "import subprocess,sys,time\nfrom pathlib import Path\nr=Path(sys.argv[1])\nc=subprocess.Popen(['/usr/bin/sleep','120'])\n(r/'child.pid').write_text(str(c.pid))\n(r/'parent.pid').write_text(str(__import__('os').getpid()))\n(r/'started').write_text('yes')\nfor _ in range(600):\n    if (r/'release').exists(): break\n    time.sleep(.1)\n",root],"timeout_seconds":90},
        {"type":"write_file","path":root.join("second.txt"),"content":"must-never-exist"}]);
    request
}
fn alive(pid_file:&Path)->bool {
    let pid=fs::read_to_string(pid_file).unwrap();
    fs::read_to_string(format!("/proc/{}/stat",pid.trim())).map(|s|!s.rsplit(')').next().unwrap_or("").trim_start().starts_with('Z')).unwrap_or(false)
}
async fn wait_for(path:std::path::PathBuf) {
    tokio::time::timeout(Duration::from_secs(20),async {while !path.exists(){tokio::time::sleep(Duration::from_millis(10)).await;}}).await.unwrap();
}
fn stop_fixture(f:&CanonicalFixture)->(NativeRuntime,Arc<Callers>) {
    let callers=Arc::new(Callers(std::sync::Mutex::new("caller-alice".into())));
    let authority=f.canonical_authority().unwrap().with_provider(callers.clone());
    (NativeRuntime::qualification_with_authority(f.root.path().into(),2,authority).unwrap(),callers)
}
fn tree_contains(root:&Path,needle:&str)->bool {
    let mut stack=vec![root.to_path_buf()];
    while let Some(path)=stack.pop() {
        let Ok(meta)=fs::symlink_metadata(&path) else{continue};
        if meta.is_dir(){if let Ok(entries)=fs::read_dir(&path){stack.extend(entries.flatten().map(|e|e.path()));}}
        else if meta.is_file()&&fs::read(&path).map(|b|b.windows(needle.len()).any(|w|w==needle.as_bytes())).unwrap_or(false){return true;}
    }
    false
}
/// Retain a prepared stop without signalling, to expose recovery and competing-request windows.
fn queue_stop(runtime:&NativeRuntime,id:&str,target:&str,root:&Path) {
    let mut stop=cancel_job(id,target,root);
    stop["stop_guard"]=json!({"schema":"runner.dispatch-stop/v1","task":"t","caller_principal":"p","target":{"job_id":target},
        "requested_unix":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()});
    runtime.inner.journal.admit_stop(&stop,target,&json!({"request":id})).unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_stop_refuses_other_principal_unknown_and_forged_requests() {
    let f=CanonicalFixture::new();let root=f.root.path();let (runtime,callers)=stop_fixture(&f);
    let response=runtime.submit(&two_effects("run-a",root)).unwrap();
    assert!(response.get("stop_capability").is_none()&&!response.to_string().contains("stop_"),"submission issued stop material: {response}");
    runtime.tick().await.unwrap();wait_for(root.join("started")).await;
    // The running job holds a durable claim, not the global writer.
    let db=rusqlite::Connection::open(root.join("dispatch.db")).unwrap();db.busy_timeout(Duration::ZERO).unwrap();
    db.execute_batch("BEGIN IMMEDIATE;ROLLBACK").unwrap();
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_active_effects WHERE receipt_json IS NULL",[],|r|r.get::<_,u32>(0)).unwrap(),1);
    let denied="dispatch_stop_denied";
    let mut with_secret=cancel_job("stop-secret","run-a",root);with_secret["stop_capability"]=json!("0".repeat(64));
    for request in [cancel_job("stop-2","no-such-job",root),with_secret,cancel_job("stop-self","stop-self",root)] {
        assert_eq!(runtime.submit(&request).unwrap_err(),denied,"{request}");
    }
    *callers.0.lock().unwrap()="caller-bob".into();
    assert_eq!(runtime.submit(&cancel_job("stop-3","run-a",root)).unwrap_err(),denied);
    // Nothing was admitted, recorded, archived or applied; the target still runs.
    for id in ["stop-1","stop-2","stop-secret","stop-self","stop-3"] {assert_eq!(runtime.result(id).unwrap()["status"],"not_found",
        "denied stop left a job: {}",id); assert!(!root.join("archive").join(format!("{id}.json")).exists());}
    assert_ne!(runtime.inner.journal.control("cancel:run-a",None).unwrap(),true);
    assert!(alive(&root.join("parent.pid"))&&alive(&root.join("child.pid")));
    // Reserved stop fields are never accepted on ordinary work, and no stop secret exists anywhere.
    for key in ["stop_capability","stop_verifier","stop_guard"] {
        let mut work=job("work-b",root);work[key]=json!("x");
        assert_eq!(runtime.submit(&work).unwrap_err(),"dispatch_authority_reserved_field_forbidden","{}",key);
    }
    assert!(!tree_contains(root,"stop_capability")&&!tree_contains(root,"stop_verifier"));
    fs::write(root.join("release"),"go").unwrap();
    let done=runtime.wait("run-a",Duration::from_secs(20)).await.unwrap();assert_eq!(done["status"],"completed","{done}");
    assert!(root.join("second.txt").exists(),"an undisturbed job must finish both effects");
    runtime.shutdown().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_recorded_stop_cancels_running_job_before_its_second_effect() {
    let f=CanonicalFixture::new();let root=f.root.path();let (runtime,_)=stop_fixture(&f);
    runtime.submit(&two_effects("run-a",root)).unwrap();runtime.tick().await.unwrap();
    wait_for(root.join("started")).await;
    assert!(alive(&root.join("parent.pid"))&&alive(&root.join("child.pid")));
    let stop=cancel_job("stop-run-a","run-a",root);
    assert_eq!(runtime.submit(&stop).unwrap()["reused_request"],false);
    runtime.tick().await.unwrap();
    let ack=runtime.wait("stop-run-a",Duration::from_secs(20)).await.unwrap();
    assert_eq!(ack["success"],true,"{ack}");
    let result=&ack["receipt"]["operations"][0]["result"];
    assert_eq!(result["target_stopped"],true,"{ack}");
    // Wait after terminal: the target's receipt is immutable and equals what the acknowledgement hashed.
    let target=runtime.wait("run-a",Duration::from_secs(5)).await.unwrap();
    assert_eq!(target["status"],"cancelled","{target}");assert_eq!(target["terminal"],true);
    assert_eq!(result["target_receipt_sha256"],crate::scheduler::digest(&target["receipt"]).unwrap());
    let again=runtime.wait("run-a",Duration::from_millis(1)).await.unwrap();assert_eq!(again["receipt"],target["receipt"]);
    let retry=runtime.submit(&stop).unwrap();
    assert_eq!(retry["reused_request"],true);
    assert_eq!(retry["receipt"],ack["receipt"]);
    assert_eq!(retry["correlation"],ack["correlation"]);
    assert_eq!(ack["receipt"]["job_sha256"],crate::scheduler::digest(&stop).unwrap());
    fs::write(root.join("release"),"go").unwrap();tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!root.join("second.txt").exists(),"second effect ran after a terminal cancel");
    assert!(!alive(&root.join("parent.pid"))&&!alive(&root.join("child.pid")),"owned OS processes survived the stop");
    runtime.shutdown().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_recorded_stop_of_completed_target_changes_nothing() {
    let f=CanonicalFixture::new();let root=f.root.path();let (runtime,_)=stop_fixture(&f);
    runtime.submit(&job("done-a",root)).unwrap();runtime.tick().await.unwrap();
    let done=runtime.wait("done-a",Duration::from_secs(10)).await.unwrap();assert_eq!(done["success"],true,"{done}");
    runtime.submit(&cancel_job("stop-done","done-a",root)).unwrap();runtime.tick().await.unwrap();
    let ack=runtime.wait("stop-done",Duration::from_secs(10)).await.unwrap();
    let result=&ack["receipt"]["operations"][0]["result"];
    assert_eq!(result["cancel_requested"],false,"{ack}");
    assert_eq!(result["target_status"],"completed");assert_eq!(result["target_stopped"],false);
    assert_eq!(runtime.wait("done-a",Duration::from_secs(1)).await.unwrap()["receipt"],done["receipt"]);
    assert_ne!(runtime.inner.journal.control("cancel:done-a",None).unwrap(),true);
    runtime.shutdown().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_recorded_stop_survives_restart_and_pending_stop_without_cancel_is_repaired() {
    let f=CanonicalFixture::new();let root=f.root.path();
    let (runtime,_)=stop_fixture(&f);
    runtime.submit(&two_effects("run-r",root)).unwrap();runtime.tick().await.unwrap();
    wait_for(root.join("started")).await;
    // Crash window: the stop job and records are durable, the in-memory token was never set.
    let mut stop=cancel_job("stop-r","run-r",root);
    stop["stop_guard"]=json!({"schema":"runner.dispatch-stop/v1","task":"t","caller_principal":"p","target":{"job_id":"run-r"},
        "requested_unix":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()});
    runtime.inner.journal.admit_stop(&stop,"run-r",&json!({"request":"stop-r"})).unwrap();
    runtime.shutdown().await;drop(runtime);
    let (second,_)=stop_fixture(&f);
    second.tick().await.unwrap();
    let ack=second.wait("stop-r",Duration::from_secs(20)).await.unwrap();
    assert_eq!(ack["terminal"],true,"{ack}");assert_eq!(ack["success"],true,"{ack}");
    assert_eq!(second.inner.journal.control("cancel:run-r",None).unwrap(),true,"durable stop lost across restart");
    let target=second.result("run-r").unwrap();assert_eq!(target["terminal"],true,"{target}");assert_ne!(target["status"],"completed","{target}");
    fs::write(root.join("release"),"go").unwrap();tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!root.join("second.txt").exists(),"second effect ran after the stop was recorded");
    assert!(!alive(&root.join("parent.pid"))&&!alive(&root.join("child.pid")));
    second.shutdown().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn public_cancel_preserves_owned_targets_under_degraded_mutation_authority() {
    for degradation in ["source", "database"] {
    for state in ["queued", "running", "completed"] {
        let f=CanonicalFixture::new();let root=f.root.path();
        let callers=Arc::new(Callers(std::sync::Mutex::new("caller-alice".into())));
        let current=Arc::new(AtomicBool::new(true));let check=current.clone();
        let authority=f.canonical_authority().unwrap().with_provider(callers.clone())
            .with_source_check(move || check.load(Ordering::SeqCst).then_some(()).ok_or("fixture_source_changed".into()));
        let app=App::qualification_with_authority(config(root),root.join("config.json"),authority).unwrap();
        let runtime=app.scheduler.native_runtime().unwrap();
        let request=if state=="running" {two_effects("owned",root)} else {job("owned",root)};
        runtime.submit(&request).unwrap();
        if state=="running" {runtime.tick().await.unwrap();wait_for(root.join("started")).await;}
        if state=="completed" {assert_eq!(runtime.wait("owned",Duration::from_secs(10)).await.unwrap()["status"],"completed");}
        let before=runtime.result("owned").unwrap();
        let bound=runtime.inner.journal.job_envelope("owned").unwrap().unwrap();
        // Journal-only foreign records: no foreign operation is executed.
        for (id,key,value) in [("foreign-task","task_id","another-task"),("foreign-session","fence","another-session")] {
            let mut foreign=bound.clone();foreign["id"]=json!(id);
            let mut original_request=original(&bound).clone();original_request["id"]=json!(id);
            foreign["_native_original_envelope"]=original_request.clone();
            foreign["execution_guard"]["arguments"]["envelope"]=original_request.clone();
            foreign["execution_guard"]["provider"]["request_hash"]=json!(digest(&original_request).unwrap());
            if key=="task_id" {foreign["execution_guard"]["provider"][key]=json!(value);}
            else {foreign["execution_guard"]["permit"][key]=json!(value);}
            runtime.inner.journal.enqueue(&foreign).unwrap();
        }
        let saved=root.join("dispatch-retained.db");
        if degradation=="source" {current.store(false,Ordering::SeqCst);}
        else {fs::rename(root.join("dispatch.db"),&saved).unwrap();}
        assert!(runtime.submit(&job("new-effect",root)).is_err());
        let args=|id:&str,target:&str|json!({"job_id":id,"task":"Stop exact fixture job","target_job_id":target,"wait_seconds":0});
        for target in ["unknown","foreign-task","foreign-session"] {
            assert_eq!(app.call("runner_job_cancel",args(&format!("stop-{target}"),target)).await.unwrap_err(),"dispatch_stop_denied");
        }
        *callers.0.lock().unwrap()="caller-bob".into();
        assert_eq!(app.call("runner_job_cancel",args("wrong-principal","owned")).await.unwrap_err(),"dispatch_stop_denied");
        *callers.0.lock().unwrap()="caller-alice".into();
        let stop=args("stop-owned","owned");
        app.call("runner_job_cancel",stop.clone()).await.expect("authenticated owned cancellation must survive missing Dispatch and changed source");
        let result=runtime.wait("owned",Duration::from_secs(15)).await.unwrap();
        assert_eq!(result["status"],if state=="completed" {"completed"} else {"cancelled"},"{result}");
        let ack=runtime.wait("stop-owned",Duration::from_secs(10)).await.unwrap();assert_eq!(ack["success"],true,"{ack}");
        let retry=app.call("runner_job_cancel",stop).await.unwrap();assert_eq!(retry["receipt"],ack["receipt"]);
        if state=="completed" {assert_eq!(result["receipt"],before["receipt"]);}
        if state=="running" {assert!(!alive(&root.join("parent.pid"))&&!alive(&root.join("child.pid")));assert!(!root.join("second.txt").exists());}
        assert_eq!(app.call("runner_job_result",json!({"job_id":"owned","wait_seconds":0})).await.unwrap()["receipt"],result["receipt"]);
        // Retry identity is immutable even for an authenticated owner.
        let mut changed=args("stop-owned","owned");changed["task"]=json!("different request with reused ID");
        assert_eq!(app.call("runner_job_cancel",changed).await.unwrap_err(),"dispatch_stop_denied");
        assert_eq!(runtime.result("stop-owned").unwrap()["receipt"],ack["receipt"]);
        if degradation=="database" {fs::rename(saved,root.join("dispatch.db")).unwrap();}
        app.scheduler.shutdown_native().await;
    }
    }
}

#[tokio::test]
async fn public_cancel_without_current_provider_is_denied_before_target_lookup() {
    let args=|target:&str|json!({"job_id":format!("stop-of-{target}"),"task":"Stop","target_job_id":target,"wait_seconds":0});
    // Without a provider grant, known and unknown targets remain indistinguishable.
    let root=tempfile::tempdir().unwrap();let calls=Arc::new(AtomicUsize::new(0));
    let app=App::qualification_with_authority(config(root.path()),root.path().join("config.json"),unavailable(root.path(),calls.clone())).unwrap();
    let native=app.scheduler.native_runtime().unwrap();native.inner.journal.enqueue(&job("known",root.path())).unwrap();
    for target in ["known","unknown"] {
        assert_eq!(app.call("runner_job_cancel",args(target)).await.unwrap_err(),"dispatch_stop_denied","{}",target);
    }
    assert_eq!(app.call("runner_job_cancel",json!({"job_id":"x","task":"t"})).await.unwrap_err(),"dispatch_stop_denied");
    assert_eq!(calls.load(Ordering::SeqCst),0,"a denied stop consulted host authority");
    assert_eq!(fs::read_dir(root.path().join("archive")).unwrap().count(),0);
    assert_eq!(native.result("stop-of-known").unwrap()["status"],"not_found");
    app.scheduler.shutdown_native().await;
    // Non-authority host keeps the original missing-target error (no Windows/other-host regression).
    let plain=tempfile::tempdir().unwrap();
    let other=App::new(config(plain.path()),plain.path().join("config.json")).unwrap();
    assert_eq!(other.call("runner_job_cancel",args("unknown")).await.unwrap_err(),"cancel_target_not_known");
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_queued_stop_with_forged_guard_never_signals_a_target() {
    let f=CanonicalFixture::new();let root=f.root.path();let (runtime,_)=stop_fixture(&f);
    runtime.submit(&two_effects("run-f",root)).unwrap();runtime.tick().await.unwrap();wait_for(root.join("started")).await;
    let guard=json!({"schema":"runner.dispatch-stop/v1","task":"t","caller_principal":"p","target":{"job_id":"run-f","terminal_at_request":false},
        "requested_unix":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()});
    // 1) A caller-looking guard enqueued without the atomic admission records.
    let mut forged=cancel_job("stop-forged","run-f",root);forged["stop_guard"]=guard.clone();
    runtime.inner.journal.enqueue(&forged).unwrap();runtime.tick().await.unwrap();
    // 2) Provenance belonging to a DIFFERENT stop job does not authorize this one.
    runtime.inner.journal.control("stop:run-f",Some(&json!({"request":"someone-else"}))).unwrap();
    runtime.inner.journal.control("cancel:run-f",Some(&json!(true))).unwrap();
    let mut other=cancel_job("stop-other","run-f",root);other["stop_guard"]=guard;
    runtime.inner.journal.enqueue(&other).unwrap();runtime.tick().await.unwrap();
    for id in ["stop-forged","stop-other"] {
        let r=runtime.result(id).unwrap();assert_eq!(r["terminal"],true,"{r}");assert_eq!(r["receipt"]["error"],"dispatch_stop_denied","{r}");
    }
    assert!(alive(&root.join("parent.pid"))&&alive(&root.join("child.pid")),"a forged guard signalled the target");
    assert_eq!(runtime.result("run-f").unwrap()["terminal"],false);
    fs::write(root.join("release"),"go").unwrap();
    assert_eq!(runtime.wait("run-f",Duration::from_secs(20)).await.unwrap()["status"],"completed");
    runtime.shutdown().await;
}

#[tokio::test]
async fn recovered_wrong_project_and_malformed_host_epoch_do_not_reach_effects() {
    let root=tempfile::tempdir().unwrap();let calls=Arc::new(AtomicUsize::new(0));
    let runtime=NativeRuntime::qualification_with_authority(root.path().into(),1,unavailable(root.path(),calls.clone())).unwrap();
    let plain=job("wrong-project",root.path());let mut wrong=plain.clone();
    wrong["execution_guard"]=json!({"schema":"runner.dispatch-mutation/v1","project":"another-project",
        "permit":{"operationId":"untrusted","permitId":"not-a-grant","fence":"not-a-grant"},"arguments":{"envelope":plain}});
    runtime.inner.journal.enqueue(&wrong).unwrap();runtime.tick().await.unwrap();
    let result=runtime.result("wrong-project").unwrap();assert_eq!(result["status"],"rejected");
    assert_eq!(result["receipt"]["error"],"dispatch_authority_project_mismatch");
    assert_eq!(calls.load(Ordering::SeqCst),0);assert!(!root.path().join("effect.txt").exists());
    runtime.shutdown().await;
    let other=tempfile::tempdir().unwrap();
    let authority=LinuxExecutionAuthority::from_host(other.path().join("db"),PathBuf::from("/usr/bin/python3"),
        other.path().join("bridge"),"task-a".into(),None,||Ok(json!({"snapshot":{"taskId":"task-a"},"permit":{}}))).unwrap();
    let runtime=NativeRuntime::qualification_with_authority(other.path().into(),1,authority).unwrap();
    assert_eq!(runtime.submit(&job("malformed-epoch",other.path())).unwrap_err(),"dispatch_authority_host_epoch_binding_invalid");
    runtime.shutdown().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_admission_response_loss_reuses_permit_and_raw_inbox_identity() {
    let f=CanonicalFixture::new();let request=job("lost-admission-ack",f.root.path());
    let issued=f.authority().compose(&request).unwrap(); // Simulate lost reply before Runner enqueue.
    let runtime=f.runtime();
    fs::write(f.root.path().join("inbox/lost-admission-ack.json"),serde_json::to_vec(&request).unwrap()).unwrap();
    assert_eq!(runtime.ingest_inbox().unwrap(),1);
    let stored=runtime.inner.journal.job_envelope("lost-admission-ack").unwrap().unwrap();
    assert_eq!(stored["execution_guard"],issued["execution_guard"]);
    assert_eq!(runtime.submit(&request).unwrap()["reused_request"],true);
    let result=runtime.wait("lost-admission-ack",Duration::from_secs(5)).await.unwrap();assert_eq!(result["success"],true,"{result}");
    assert!(!f.root.path().join("inbox/lost-admission-ack.json").exists());
    let db=rusqlite::Connection::open(f.root.path().join("dispatch.db")).unwrap();
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_mutations",[],|r|r.get::<_,u32>(0)).unwrap(),1);
    runtime.shutdown().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_epoch_transfer_revokes_queued_work_without_minting_a_new_grant() {
    let f=CanonicalFixture::new();let runtime=f.runtime();runtime.submit(&job("old-epoch",f.root.path())).unwrap();
    let script=format!(r#"
import json,sys
from pathlib import Path
root,db=Path(sys.argv[1]),Path(sys.argv[2])
sys.path.insert(0,str(root/'master-kanban'));sys.path.insert(0,str(root/'tools'/'Context Fabric'))
from dispatch.store import DispatchStore
from dispatch.execution import ExecutionEpochs
from context_fabric_core.adapters.dispatch import read_execution_snapshot
request=json.loads({context:?})
owner=ExecutionEpochs(DispatchStore(db),lambda conn,task:read_execution_snapshot(conn,task,'Harbour'))
reply=owner.transfer({{'taskId':request['snapshot']['taskId'],'expectedRevision':request['snapshot']['revision'],
'operationId':'successor-transfer','from':request['epoch'],'to':{{'epoch':2,'conversationId':'successor-fixture'}}}})
assert 'permitId' in reply
print('{{}}')
"#,context=f.context.to_string());
    f.python(&script,&[]);
    let result=runtime.wait("old-epoch",Duration::from_secs(5)).await.unwrap();assert_eq!(result["success"],false,"{result}");
    assert!(result["receipt"]["error"].as_str().unwrap().contains("stale"));
    assert_eq!(f.calls.load(Ordering::SeqCst),1);assert!(!f.root.path().join("effect.txt").exists());runtime.shutdown().await;
}

const CONTRACT_SETUP: &str=r#"
import hashlib,json,sys
from pathlib import Path
root,db=Path(sys.argv[1]),Path(sys.argv[2]);prior=json.loads(sys.argv[3]);envelope=json.loads(sys.argv[4])
sys.path.insert(0,str(root/'master-kanban'));sys.path.insert(0,str(root/'tools'/'Context Fabric'))
from contracts import SourceSpan
from evidence_cas import snapshot as pin
import context_fabric_core.continuation as inputs
inputs.CAS_ROOT=db.parent/'cas'
from dispatch.store import DispatchStore
from dispatch.continuation import ContinuationContracts
from dispatch.execution import ExecutionEpochs
from context_fabric_core.adapters.dispatch import read_execution_snapshot
path=db.parent/'fixture-human.md';path.write_text('Write exactly the contracted fixture file once.',encoding='utf-8')
sha=hashlib.sha256(path.read_bytes()).hexdigest()
ref=pin(SourceSpan(source_id='fixture-human',source_type='human-message-transcription',uri=str(path),
content_sha256=sha,locator='whole-file'),inputs.CAS_ROOT)
store=DispatchStore(db)
ingested=store.ingest({'source_type':'direct_intake','source_ref':'fixture://linux-authority','source_item_id':'one',
'runtime':'fixture','kind':'task','title':'Exact bounded effect','body':'Qualify authority composition',
'status':'in_progress','priority':1,'metadata':{'requests_sha256':sha,'source_snapshots':{'requests':ref},
'human_input_spans':[{'id':'human','byte_start':0,'byte_end':len(path.read_bytes()),'sha256':sha}]}})
task=ingested.task_id;assert task==prior['snapshot']['taskId']
reader=lambda conn,task:read_execution_snapshot(conn,task,'Harbour')
contracts=ContinuationContracts(store,reader,lambda conn,task,revision:inputs.read_continuation_inputs(conn,task,revision,'Harbour'))
contracts.initialize();identity=ingested.event_id+':requests:human'
with store.connection() as conn:
    conn.execute('BEGIN');current=reader(conn,task)
contract={'inputIds':[identity],
'requirements':[{'id':'write','text':'Write the exact fixture file once','closesWhen':'Exact file and receipt match','sourceInputIds':[identity]}],
'constraints':[],'allowedTools':['runner_job_submit'],
'operations':[{'id':'write','mutates':True,'call':{'tool':'runner_job_submit','args':{'envelope':envelope}},'instruction':'Write exactly this file once'}],
'acceptance':[{'requirementId':'write','owner':'fixture.file-and-receipt','condition':'Exact file and receipt match'}],
'doneWhen':'The exact fixture file and receipt match',
'sourceCoverage':[{'id':'human','sourceId':identity,'section':'whole-file','finding':'One exact file write'}]}
contracts.define(task_id=task,expected_revision=current['revision'],operation_id='fixture-contract',expected_contract_revision=None,contract=contract)
with store.connection() as conn:
    conn.execute('BEGIN');current=reader(conn,task)
snapshot={'taskId':task,'revision':current['revision'],'status':current['status'],'input':{}}
epoch={'epoch':2,'conversationId':'contract-fixture'}
owner=ExecutionEpochs(store,reader,read_contract=contracts.read)
permit=owner.transfer({'taskId':task,'expectedRevision':snapshot['revision'],'operationId':'contract-transfer','from':prior['epoch'],'to':epoch})
assert 'permitId' in permit
print(json.dumps({'snapshot':snapshot,'epoch':epoch,'permit':permit}))
"#;
impl CanonicalFixture {
    fn contracted()->(Self,Value) {
        let mut f=Self::new();let request=job("contracted-effect",f.root.path());
        f.context=f.python(CONTRACT_SETUP,&[&f.context.to_string(),&request.to_string()]);
        // Only source storage is mapped: authorization executes unchanged canonical code.
        let wrapper=format!(r#"import importlib.util,sys
from pathlib import Path
root=Path({control});sys.path.insert(0,str(root/'master-kanban'));sys.path.insert(0,str(root/'tools'/'Context Fabric'))
import context_fabric_core.continuation as continuation
continuation.CAS_ROOT=Path({cas})
spec=importlib.util.spec_from_file_location('canonical_owner_bridge',root/'tools'/'claude-code-context-relay'/'pi-durable'/'owner_bridge.py')
bridge=importlib.util.module_from_spec(spec);spec.loader.exec_module(bridge)
raise SystemExit(bridge.main())
"#,control=json!(f.control).to_string(),cas=json!(f.root.path().join("cas")).to_string());
        fs::write(f.root.path().join("contract-owner-bridge.py"),wrapper).unwrap();(f,request)
    }
    fn mutation(&self,arguments:Value,tool:&str,call_id:&str)->Value {
        let mut request=self.context.clone();request["toolName"]=json!(tool);request["callId"]=json!(call_id);request["arguments"]=arguments;
        let input=json!({"schema":"pi-durable-owner-bridge/v1","op":"dispatch.mutation.authorize",
            "args":{"db":self.root.path().join("dispatch.db"),"project":"Harbour","request":request}});
        let mut child=std::process::Command::new("/usr/bin/python3").args(["-I","-B"])
            .arg(self.root.path().join("contract-owner-bridge.py"))
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&serde_json::to_vec(&input).unwrap()).unwrap();
        let result=child.wait_with_output().unwrap();assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
        let reply:Value=serde_json::from_slice(&result.stdout).unwrap();assert_eq!(reply["ok"],true,"{reply}");reply["result"].clone()
    }
}

#[test]
#[ignore="requires canonical Control Plane sources; owner bridge component test, no native execution"]
fn canonical_contract_owner_denies_changed_effects_and_duplicate_semantic_operation() {
    let (f,request)=CanonicalFixture::contracted();
    for field in ["content","path"] {
        let mut changed=request.clone();changed["operations"][0][field]=json!("different");
        assert_eq!(f.mutation(json!({"envelope":changed}),"runner_job_submit",&format!("changed-{field}")),Value::Null);
    }
    let args=json!({"envelope":request});
    assert_eq!(f.mutation(args.clone(),"other.write","wrong-tool"),Value::Null);
    let permit=f.mutation(args.clone(),"runner_job_submit","one-call");assert!(permit["operationId"].is_string());
    assert_eq!(f.mutation(args.clone(),"runner_job_submit","one-call"),permit);
    assert_eq!(f.mutation(args,"runner_job_submit","new-call-same-effect"),Value::Null);
    assert!(!f.root.path().join("effect.txt").exists());
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_contract_composes_only_the_exact_granted_native_effect() {
    let (f,request)=CanonicalFixture::contracted();let runtime=f.runtime();
    let mut changed=request.clone();changed["operations"][0]["content"]=json!("unapproved");
    assert_eq!(runtime.submit(&changed).unwrap_err(),"dispatch_authority_canonical_admission_denied");
    assert!(!f.root.path().join("archive/contracted-effect.json").exists());
    runtime.submit(&request).unwrap();let result=runtime.wait("contracted-effect",Duration::from_secs(5)).await.unwrap();
    assert_eq!(result["success"],true,"{result}");assert_eq!(fs::read_to_string(f.root.path().join("effect.txt")).unwrap(),"authorized");
    runtime.shutdown().await;
}

#[test]
fn immutable_receipt_reconciliation_needs_no_current_executable_or_owner() {
    let root=tempfile::tempdir().unwrap();let calls=Arc::new(AtomicUsize::new(0));
    let runtime=NativeRuntime::qualification_with_authority(root.path().into(),1,unavailable(root.path(),calls.clone())).unwrap();
    let mut plain=job("historical-exec",root.path());
    plain["operations"]=json!([{"type":"exec","argv":[root.path().join("removed-executable")]}]);
    let mut recorded=plain.clone();
    // Synthetic committed history only: these values never authorize an effect.
    recorded["execution_guard"]=json!({"schema":"runner.dispatch-mutation/v1",
        "permit":{"operationId":"history","permitId":"history-only","fence":"history-only"},"arguments":{"envelope":plain}});
    runtime.inner.journal.enqueue(&recorded).unwrap();
    let receipt=runtime.receipt(&recorded,"completed",vec![],None,now());runtime.finish(&recorded,&receipt).unwrap();
    assert_eq!(runtime.submit(&plain).unwrap()["receipt"],receipt);
    assert_eq!(calls.load(Ordering::SeqCst),0);
    assert!(!root.path().join("effect.txt").exists());
    assert!(!root.path().join("removed-executable").exists());
}

fn durable_row(root: &Path, id: &str) -> Option<(Option<String>, Option<String>)> {
    // Independent read-only view of the canonical SQLite row; no runtime object involved.
    let db=rusqlite::Connection::open_with_flags(root.join("native-runtime.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    db.query_row("SELECT correlation,receipt FROM jobs WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?))).ok()
}

#[tokio::test]
async fn admitted_file_edit_carries_one_host_correlation_to_its_committed_result_across_restart() {
    let root=tempfile::tempdir().unwrap();
    let runtime=NativeRuntime::qualification(root.path().into(),2).unwrap();
    let mut request=job("corr-e2e",root.path());request["correlation"]=json!({"id":"corr_supplied_by_caller"});
    let accepted=runtime.submit(&request).unwrap();
    let id=accepted["correlation"]["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("corr_")&&id!="corr_supplied_by_caller","{accepted}");
    let done=runtime.wait("corr-e2e",Duration::from_secs(20)).await.unwrap();
    assert_eq!(done["success"],true,"{done}");
    // Independent observation: the file bytes, and the database row, not the response.
    assert_eq!(fs::read(root.path().join("effect.txt")).unwrap(),b"authorized");
    let (stored,receipt)=durable_row(root.path(),"corr-e2e").unwrap();
    assert_eq!(stored.as_deref(),Some(id.as_str()));
    let receipt=receipt.unwrap();
    assert_eq!(done["correlation"]["id"],json!(id));
    assert_eq!(done["correlation"]["receipt_sha256"],json!(crate::files::hash_bytes(receipt.as_bytes())));
    assert_eq!(done["correlation"]["job_sha256"],serde_json::from_str::<Value>(&receipt).unwrap()["job_sha256"]);
    assert_eq!(done["correlation"]["authorizes"],false);
    // Retry of the identical request never rebinds; a changed body is refused, not rebound.
    assert_eq!(runtime.submit(&request).unwrap()["correlation"]["id"],json!(id));
    let mut changed=request.clone();changed["task"]=json!("changed");
    assert!(runtime.submit(&changed).is_err());
    runtime.shutdown().await;drop(runtime);
    let restarted=NativeRuntime::qualification(root.path().into(),0).unwrap();
    assert_eq!(restarted.result("corr-e2e").unwrap()["correlation"],done["correlation"]);
    restarted.shutdown().await;
}

#[tokio::test]
async fn refused_ordinary_submission_creates_no_row_no_correlation_and_no_effect() {
    let root=tempfile::tempdir().unwrap();let calls=Arc::new(AtomicUsize::new(0));
    let app=App::qualification_with_authority(config(root.path()),root.path().join("config.json"),unavailable(root.path(),calls.clone())).unwrap();
    assert_eq!(app.call("runner_job_submit",json!({"envelope":job("refused",root.path())})).await.unwrap_err(),"current_host_epoch_unavailable");
    let db=rusqlite::Connection::open_with_flags(root.path().join("native-runtime.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(db.query_row("SELECT COUNT(*) FROM jobs",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    assert!(durable_row(root.path(),"refused").is_none());
    assert!(!root.path().join("effect.txt").exists());
    app.scheduler.shutdown_native().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
async fn public_tool_replies_keep_the_journal_correlation_for_acceptance_and_terminal_readback() {
    let root=tempfile::tempdir().unwrap();let app=App::new(config(root.path()),root.path().join("config.json")).unwrap();
    let target=root.path().join("public.txt");
    let tasks=crate::server::RuntimeTasks::start(&app);
    for (name,args) in [
        ("machine_write_text",json!({"job_id":"pub-write","task":"public write","path":target,"content":"public-bytes","wait_seconds":0})),
        ("terminal_exec",json!({"job_id":"pub-exec","task":"public exec","argv":["/usr/bin/true"],"touches":{"read":[],"write":[]},"resources":[],"wait_seconds":0})),
    ] {
        let accepted=app.call(name,args.clone()).await.unwrap();
        let id=accepted["correlation"]["id"].as_str().unwrap_or_else(||panic!("{name} acceptance dropped correlation: {accepted}")).to_owned();
        let mut waited=json!({"job_id":args["job_id"],"wait_seconds":20});
        let done=loop{let v=app.call("runner_job_result",waited.clone()).await.unwrap();if v["terminal"]==true{break v;}waited["wait_seconds"]=json!(5);};
        assert_eq!(done["correlation"]["id"],json!(id),"{name}: {done}");
        assert!(done["correlation"]["receipt_sha256"].is_string(),"{name}: {done}");
        // Same-id retry through the public path returns the same link.
        assert_eq!(app.call(name,args).await.unwrap()["correlation"]["id"],json!(id));
    }
    assert_eq!(fs::read(&target).unwrap(),b"public-bytes");
    drop(tasks);app.scheduler.shutdown_native().await;
}

#[tokio::test]
async fn workspace_opens_distinct_tasks_without_execution_authority() {
    let root=tempfile::tempdir().unwrap();let calls=Arc::new(AtomicUsize::new(0));
    let app=App::qualification_with_authority(config(root.path()),root.path().join("config.json"),
        unavailable(root.path(),calls.clone())).unwrap();
    let first=app.call("runner_workspace",json!({"operation":"open","task_id":"another-task"})).await.unwrap();
    let second=app.call("runner_workspace",json!({"operation":"open","task_id":"fixture-task"})).await.unwrap();
    assert_ne!(first["session_id"],second["session_id"]);
    assert_eq!(first["kernel_created"],false);
    assert_eq!(second["kernel_created"],false);
    assert_eq!(calls.load(Ordering::SeqCst),0);
    let status=app.call("runner_workspace",json!({"operation":"status"})).await.unwrap();
    assert_eq!(status["sessions"].as_array().unwrap().len(),2);
    assert!(!root.path().join("state/kernel-slots").exists());
    assert!(!root.path().join("state/cells").exists());
    app.scheduler.shutdown_native().await;
}

#[tokio::test]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2 for the owner bridge"]
async fn canonical_workspace_reuses_current_task_without_effects_after_revocation() {
    let f=CanonicalFixture::new();
    let app=App::qualification_with_authority(config(f.root.path()),f.root.path().join("config.json"),
        f.canonical_authority().unwrap()).unwrap();
    let task=f.context["snapshot"]["taskId"].as_str().unwrap();
    let request=json!({"operation":"open","task_id":task});
    let first=app.call("runner_workspace",request.clone()).await.unwrap();
    let second=app.call("runner_workspace",request.clone()).await.unwrap();
    assert_eq!(first["session_id"],second["session_id"]);
    assert_eq!(first["kernel_created"],false);
    let status=app.call("runner_workspace",json!({"operation":"status"})).await.unwrap();
    let sessions=status["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(),1);
    assert!(sessions[0]["kernel"].is_null());
    assert!(!f.root.path().join("state/kernel-slots").exists());
    assert!(!f.root.path().join("state/cells").exists());
    let db=rusqlite::Connection::open(f.root.path().join("dispatch.db")).unwrap();
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_mutations",[],|r|r.get::<_,u32>(0)).unwrap(),0);
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_transfers",[],|r|r.get::<_,u32>(0)).unwrap(),1);
    drop(db);
    f.override_status("paused");
    let reopened=app.call("runner_workspace",request).await.unwrap();
    assert_eq!(reopened["session_id"],first["session_id"]);
    assert_eq!(app.call("runner_workspace",json!({"operation":"status"})).await.unwrap()["sessions"].as_array().unwrap().len(),1);
    assert!(!f.root.path().join("state/kernel-slots").exists());
    app.scheduler.shutdown_native().await;
}


#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_workspace_remains_available_while_execution_holds_dispatch_fence() {
    let f=CanonicalFixture::new();let root=f.root.path();
    let callers=Arc::new(Callers(std::sync::Mutex::new("workspace-owner".into())));
    let app=App::qualification_with_authority(config(root),root.join("config.json"),
        f.canonical_authority().unwrap().with_provider(callers)).unwrap();
    let runtime=app.scheduler.native_runtime().unwrap();
    runtime.submit(&two_effects("workspace-held",root)).unwrap();
    runtime.tick().await.unwrap();wait_for(root.join("started")).await;
    let db=rusqlite::Connection::open(root.join("dispatch.db")).unwrap();
    db.busy_timeout(Duration::ZERO).unwrap();
    db.execute_batch("BEGIN IMMEDIATE;ROLLBACK").unwrap();
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_active_effects WHERE receipt_json IS NULL",[],|r|r.get::<_,u32>(0)).unwrap(),1);
    let opened=app.call("runner_workspace",json!({"operation":"open","task_id":f.context["snapshot"]["taskId"]})).await;
    // Always settle the real owned process, including on the pre-repair failure.
    runtime.cancel_unchecked("workspace-held").unwrap();
    let stopped=runtime.wait("workspace-held",Duration::from_secs(10)).await.unwrap();
    app.scheduler.shutdown_native().await;
    let opened=opened.expect("logical workspace observation waited for the running effect's writer fence");
    assert_eq!(opened["kernel_created"],false);
    assert_eq!(stopped["status"],"cancelled");
    assert!(!root.join("second.txt").exists());
    assert!(!alive(&root.join("parent.pid"))&&!alive(&root.join("child.pid")));
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_mutations",[],|row|row.get::<_,u32>(0)).unwrap(),1);
    assert!(!root.join("state/kernel-slots").exists());
}


#[test]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
fn canonical_effect_claim_crash_reconciles_only_committed_original_receipt() {
    for completed in [false,true] {
        let f=CanonicalFixture::new();let runtime=f.runtime();
        let request=job("lease-crash",f.root.path());
        runtime.submit(&request).unwrap();
        let admitted=Scheduler::new(f.root.path().into()).unwrap().envelope("lease-crash").unwrap().unwrap();
        runtime.inner.journal.claim("lease-crash",&runtime.inner.owner_id).unwrap();
        let binding=DispatchMutation::from_job(&admitted).unwrap().unwrap();
        let claim=runtime.acquire_dispatch(&binding,&AtomicBool::new(false)).unwrap();
        assert_eq!(binding.begin(&runtime.inner.journal).unwrap(),EffectState::New);
        // The effect really ran in both cases. Absence of a committed receipt
        // must remain ambiguous, not be mistaken for proof of non-execution.
        let receipt=runtime.execute(&admitted,Arc::new(AtomicBool::new(false)));
        assert_eq!(receipt["status"],"completed");
        assert_eq!(fs::read_to_string(f.root.path().join("effect.txt")).unwrap(),"authorized");
        if completed {
            binding.complete(&runtime.inner.journal,&receipt).unwrap();
            let db=f.root.path().join("dispatch.db");let retained=f.root.path().join("retained.db");
            fs::rename(&db,&retained).unwrap();
            runtime.reconcile_dispatch_effect(&admitted);
            assert_eq!(runtime.inner.pending_settlements.lock().unwrap().len(),1);
            fs::rename(&retained,&db).unwrap();
        }
        fs::write(f.root.path().join("effect.txt"),"later user edit").unwrap();
        drop(claim);drop(runtime);
        let recovered=f.runtime();
        let db=rusqlite::Connection::open(f.root.path().join("dispatch.db")).unwrap();
        let pending:u32=db.query_row("SELECT COUNT(*) FROM execution_active_effects WHERE receipt_json IS NULL",[],|r|r.get(0)).unwrap();
        assert_eq!(pending,if completed{0}else{1});
        assert_eq!(recovered.result("lease-crash").unwrap()["status"],if completed{"completed"}else{"interrupted"});
        assert!(recovered.acquire_dispatch(&binding,&AtomicBool::new(false)).is_err(),"crash reconciliation must never grant replay");
        assert_eq!(fs::read_to_string(f.root.path().join("effect.txt")).unwrap(),"later user edit");
    }
}

#[test]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
fn canonical_effect_postclaim_revocation_retains_claim_until_durable_nonexecution() {
    let f=CanonicalFixture::new();let authority=f.authority();
    let admitted=authority.compose(&job("postclaim-revoked",f.root.path())).unwrap();
    let binding=authority.binding(&admitted).unwrap();
    let checks=Arc::new(AtomicUsize::new(0));let source=checks.clone();
    let authority=authority.with_source_check(move || {
        if source.fetch_add(1,Ordering::SeqCst)==0{Ok(())}else{Err("source_changed_after_claim".into())}
    });
    let claim=authority.acquire(&binding,&AtomicBool::new(false)).unwrap();
    assert_eq!(claim.execution_error.as_deref(),Some("source_changed_after_claim"));
    let db=rusqlite::Connection::open(f.root.path().join("dispatch.db")).unwrap();
    let receipt:Option<String>=db.query_row("SELECT receipt_json FROM execution_active_effects",[],|r|r.get(0)).unwrap();
    assert!(receipt.is_none(),"an in-memory refusal is not a durable receipt");
    assert!(!f.root.path().join("effect.txt").exists());
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_effect_settlement_recovers_without_restart_or_replay() {
    let f=CanonicalFixture::new();let runtime=f.runtime();
    runtime.submit(&job("settlement-outage",f.root.path())).unwrap();
    let admitted=runtime.inner.journal.job_envelope("settlement-outage").unwrap().unwrap();
    runtime.inner.journal.claim("settlement-outage",&runtime.inner.owner_id).unwrap();
    let binding=DispatchMutation::from_job(&admitted).unwrap().unwrap();
    let claim=runtime.acquire_dispatch(&binding,&AtomicBool::new(false)).unwrap();
    assert_eq!(binding.begin(&runtime.inner.journal).unwrap(),EffectState::New);
    let receipt=runtime.execute(&admitted,Arc::new(AtomicBool::new(false)));
    assert_eq!(receipt["status"],"completed");
    binding.complete(&runtime.inner.journal,&receipt).unwrap();
    runtime.finish(&admitted,&receipt).unwrap();
    let db=f.root.path().join("dispatch.db");let retained=f.root.path().join("retained.db");
    fs::rename(&db,&retained).unwrap();
    runtime.reconcile_dispatch_effect(&admitted);
    assert_eq!(runtime.inner.pending_settlements.lock().unwrap().len(),1);
    assert_eq!(runtime.result("settlement-outage").unwrap()["receipt"],receipt);
    fs::rename(&retained,&db).unwrap();
    fs::write(f.root.path().join("effect.txt"),"later user edit").unwrap();
    let connection=rusqlite::Connection::open(db).unwrap();
    tokio::time::timeout(Duration::from_secs(5),async {
        loop {
            runtime.tick().await.unwrap();
            if connection.query_row("SELECT COUNT(*) FROM execution_active_effects WHERE receipt_json IS NULL",[],|r|r.get::<_,u32>(0)).unwrap()==0{break;}
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.unwrap();
    assert_eq!(fs::read_to_string(f.root.path().join("effect.txt")).unwrap(),"later user edit");
    assert_eq!(runtime.result("settlement-outage").unwrap()["receipt"],receipt);
    drop(claim);runtime.shutdown().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_effect_postclaim_outage_recovers_durable_nonexecution() {
    let f=CanonicalFixture::new();
    let db=f.root.path().join("dispatch.db");let retained=f.root.path().join("retained.db");
    let watched=db.clone();let moved=retained.clone();
    let authority=f.canonical_authority().unwrap().with_source_check(move || {
        let conn=rusqlite::Connection::open(&watched).map_err(|e|e.to_string())?;
        let claimed:u32=conn.query_row("SELECT COUNT(*) FROM execution_active_effects",[],|r|r.get(0)).map_err(|e|e.to_string())?;
        drop(conn);
        if claimed>0 {fs::rename(&watched,&moved).map_err(|e|e.to_string())?;return Err("source_changed_after_claim".into());}
        Ok(())
    }).with_provider(Arc::new(Callers(std::sync::Mutex::new("owner".into()))));
    let app=App::qualification_with_authority(config(f.root.path()),f.root.path().join("config.json"),authority).unwrap();
    app.call("runner_job_submit",json!({"envelope":job("postclaim-outage",f.root.path())})).await.unwrap();
    let runtime=app.scheduler.native_runtime().unwrap();
    let result=runtime.wait("postclaim-outage",Duration::from_secs(10)).await.unwrap();
    assert_eq!(result["status"],"failed");
    assert!(!f.root.path().join("effect.txt").exists());
    let observed=app.call("runner_job_result",json!({"job_id":"postclaim-outage","wait_seconds":0})).await.unwrap();
    assert_eq!(observed["receipt"],result["receipt"]);
    fs::rename(&retained,&db).unwrap();
    let conn=rusqlite::Connection::open(&db).unwrap();
    let reconciled=tokio::time::timeout(Duration::from_secs(5),async {
        loop {
            runtime.tick().await.unwrap();
            if conn.query_row("SELECT COUNT(*) FROM execution_active_effects WHERE receipt_json IS NULL",[],|r|r.get::<_,u32>(0)).unwrap()==0 {break;}
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await;
    runtime.shutdown().await;
    assert!(reconciled.is_ok(),"known non-execution stranded the canonical claim after settlement outage");
    assert!(!f.root.path().join("effect.txt").exists());
}

#[test]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
fn canonical_effect_projection_failure_does_not_strand_committed_receipt() {
    let f=CanonicalFixture::new();let runtime=f.runtime();
    runtime.submit(&job("projection-failure",f.root.path())).unwrap();
    let admitted=runtime.inner.journal.job_envelope("projection-failure").unwrap().unwrap();
    runtime.inner.journal.claim("projection-failure",&runtime.inner.owner_id).unwrap();
    fs::create_dir_all(f.root.path().join("outbox/projection-failure.json")).unwrap();
    assert!(runtime.execute_and_finish(&admitted,Arc::new(AtomicBool::new(false))).is_err());
    assert_eq!(runtime.inner.journal.job("projection-failure").unwrap()["status"],"completed");
    assert_eq!(fs::read_to_string(f.root.path().join("effect.txt")).unwrap(),"authorized");
    let db=rusqlite::Connection::open(f.root.path().join("dispatch.db")).unwrap();
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_active_effects WHERE receipt_json IS NULL",[],|r|r.get::<_,u32>(0)).unwrap(),0,
        "outbox projection failure hid the authoritative committed receipt from settlement");
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_effect_combined_outage_reconciles_despite_fatal_publication() {
    let f=CanonicalFixture::new();let root=f.root.path();
    let db=root.join("dispatch.db");let retained=root.join("retained.db");
    let watched=db.clone();let moved=retained.clone();let outage=AtomicBool::new(false);
    let authority=f.canonical_authority().unwrap().with_source_check(move || {
        if outage.load(Ordering::SeqCst){return Ok(());}
        let conn=rusqlite::Connection::open(&watched).map_err(|e|e.to_string())?;
        let claimed:u32=conn.query_row("SELECT COUNT(*) FROM execution_active_effects",[],|r|r.get(0)).map_err(|e|e.to_string())?;
        drop(conn);
        if claimed>0 {fs::rename(&watched,&moved).map_err(|e|e.to_string())?;outage.store(true,Ordering::SeqCst);}
        Ok(())
    }).with_provider(Arc::new(Callers(std::sync::Mutex::new("owner".into()))));
    let app=App::qualification_with_authority(config(root),root.join("config.json"),authority).unwrap();
    let mut request=job("combined-outage",root);
    request["operations"]=json!([{"type":"exec","argv":["/usr/bin/python3","-I","-B","-c",
        "with open('effect.txt','a') as f: f.write('once\\n')"],"timeout_seconds":10}]);
    app.call("runner_job_submit",json!({"envelope":request})).await.unwrap();
    fs::create_dir_all(root.join("outbox/combined-outage.json")).unwrap();
    let runtime=app.scheduler.native_runtime().unwrap();
    tokio::time::timeout(Duration::from_secs(10),async {
        loop {let _=app.scheduler.tick_native().await;
            if runtime.inner.fatal.lock().unwrap().is_some(){break;}
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.unwrap();
    let fatal=runtime.inner.fatal.lock().unwrap().clone().unwrap();
    assert!(fatal.starts_with("native_result_commit_failed_no_replay:"));
    let observed=app.call("runner_job_result",json!({"job_id":"combined-outage","wait_seconds":0})).await.unwrap();
    assert_eq!(observed["scheduler_error"],fatal);
    assert!(observed["publication_error"].is_string());
    let receipt=runtime.inner.journal.job("combined-outage").unwrap()["receipt"].clone();
    assert_eq!(observed["receipt"],receipt);
    assert_eq!(receipt["status"],"completed");
    assert_eq!(runtime.inner.pending_settlements.lock().unwrap().len(),1);
    assert_eq!(fs::read_to_string(root.join("effect.txt")).unwrap(),"once\n");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(app.scheduler.tick_native().await.unwrap_err(),fatal);
    let worker_id=runtime.inner.settlement_worker.lock().unwrap().as_ref().unwrap().id();
    for _ in 0..20 {
        assert_eq!(app.scheduler.tick_native().await.unwrap_err(),fatal);
        assert_eq!(runtime.inner.settlement_worker.lock().unwrap().as_ref().unwrap().id(),worker_id);
        assert!(runtime.inner.pending_settlements.lock().unwrap().len()<=1);
    }
    fs::rename(&retained,&db).unwrap();
    fs::remove_dir(root.join("outbox/combined-outage.json")).unwrap();
    assert_eq!(runtime.submit(&job("new-effect-through-fault",root)).unwrap_err(),fatal);
    assert_eq!(app.call("runner_job_submit",json!({"envelope":job("new-public-effect",root)})).await.unwrap_err(),fatal);
    assert!(runtime.inner.journal.job_envelope("new-effect-through-fault").unwrap().is_none());
    assert!(runtime.inner.journal.job_envelope("new-public-effect").unwrap().is_none());
    assert!(matches!(NativeRuntime::qualification_with_authority(root.into(),1,f.authority()),
        Err(error) if error=="runner_execution_owner_already_active"));
    let conn=rusqlite::Connection::open(&db).unwrap();
    let original_claim:String=conn.query_row("SELECT operation_id FROM execution_active_effects",[],|r|r.get(0)).unwrap();
    let reconciled=tokio::time::timeout(Duration::from_secs(5),async {
        loop {
            assert_eq!(app.scheduler.tick_native().await.unwrap_err(),fatal);
            assert!(runtime.inner.pending_settlements.lock().unwrap().len()<=1);
            if conn.query_row("SELECT COUNT(*) FROM execution_active_effects WHERE receipt_json IS NULL",[],|r|r.get::<_,u32>(0)).unwrap()==0{break;}
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await;
    runtime.shutdown().await;
    assert!(reconciled.is_ok(),"publication fatal state stranded committed receipt settlement after both outages recovered");
    assert!(runtime.inner.settlement_worker.lock().unwrap().is_none());
    assert_eq!(app.scheduler.tick_native().await.unwrap_err(),fatal);
    assert!(runtime.inner.settlement_worker.lock().unwrap().is_none());
    assert_eq!(conn.query_row("SELECT operation_id FROM execution_active_effects",[],|r|r.get::<_,String>(0)).unwrap(),original_claim);
    let settled:String=conn.query_row("SELECT receipt_json FROM execution_active_effects",[],|r|r.get(0)).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&settled).unwrap(),json!({"id":"combined-outage","status":"completed","sha256":digest(&receipt).unwrap()}));
    let recovered=app.call("runner_job_result",json!({"job_id":"combined-outage","wait_seconds":0})).await.unwrap();
    assert_eq!(recovered["receipt"],receipt);
    assert!(recovered.get("publication_error").is_none());
    assert_eq!(recovered["scheduler_error"],fatal);
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(root.join("outbox/combined-outage.json")).unwrap()).unwrap(),receipt);
    assert_eq!(fs::read_to_string(root.join("effect.txt")).unwrap(),"once\n");
}

struct OAuthStops {
    path: PathBuf,
    state: Value,
    owner: Arc<crate::linux_oauth_grants::LinuxOAuthGrantOwner>,
}
const STOP_ORIGINAL: &str="fixture-stop-original";
const STOP_REPLACEMENT: &str="fixture-stop-replacement";
const STOP_OTHER: &str="fixture-stop-other-client";
const STOP_REVOKED: &str="fixture-stop-revoked";
impl OAuthStops {
    fn new(root:&Path)->Self {
        use std::os::unix::fs::PermissionsExt;
        let directory=root.join("stop-oauth");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory,fs::Permissions::from_mode(0o700)).unwrap();
        let path=directory.join("state.json");
        let expires=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()+600;
        let mut tokens=serde_json::Map::new();
        for (token,client) in [(STOP_ORIGINAL,"owner"),(STOP_REPLACEMENT,"owner"),
            (STOP_OTHER,"other"),(STOP_REVOKED,"owner")] {
            tokens.insert(hash_bytes(token.as_bytes()),json!({"client":client,"kind":"access","family":token,"expires":expires}));
        }
        let state=json!({"owner_key":"fixture-owned-stop-issuer","clients":{
            "owner":{"redirects":["https://claude.ai/api/mcp/auth_callback"],"secret_hash":null,"auth_method":"none"},
            "other":{"redirects":["https://claude.ai/api/mcp/auth_callback"],"secret_hash":null,"auth_method":"none"}},
            "tokens":tokens,"passkeys":[]});
        fs::write(&path,serde_json::to_vec(&state).unwrap()).unwrap();
        fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
        let owner=Arc::new(crate::linux_oauth_grants::LinuxOAuthGrantOwner::from_host(
            path.clone(),"https://owned-stop.example".into(),unsafe{libc::geteuid()}).unwrap());
        Self{path,state,owner}
    }
    fn revoke(&mut self,token:&str) {
        self.state["tokens"].as_object_mut().unwrap().remove(&hash_bytes(token.as_bytes()));
        crate::atomic_file::write_atomic(&self.path,&serde_json::to_vec(&self.state).unwrap()).unwrap();
    }
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_stop_public_oauth_scope_stops_tree_without_a_human_source() {
    let f=CanonicalFixture::new();let root=f.root.path();
    let mut oauth=OAuthStops::new(root);
    let current=Arc::new(AtomicBool::new(true));let check=current.clone();
    let app=App::qualification_with_authority(config(root),root.join("config.json"),
        f.canonical_authority().unwrap().with_provider(oauth.owner.clone())
            .with_source_check(move || check.load(Ordering::SeqCst).then_some(()).ok_or("fixture_source_changed".into()))).unwrap();
    let request=two_effects("oauth-running",root);
    oauth.owner.with_bearer(STOP_ORIGINAL,async {
        app.call("runner_job_submit",json!({"envelope":request,"wait_seconds":0})).await
    }).await.unwrap();
    let runtime=app.scheduler.native_runtime().unwrap();
    runtime.tick().await.unwrap();wait_for(root.join("started")).await;
    let db=rusqlite::Connection::open(root.join("dispatch.db")).unwrap();
    db.busy_timeout(Duration::ZERO).unwrap();
    db.execute_batch("BEGIN IMMEDIATE;ROLLBACK").unwrap();
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_active_effects WHERE receipt_json IS NULL",[],|r|r.get::<_,u32>(0)).unwrap(),1);
    current.store(false,Ordering::SeqCst);
    let args=|id:&str,target:&str|json!({"job_id":id,"task":"Stop this owned job",
        "target_job_id":target,"wait_seconds":0});
    for (id,target) in [("anonymous-known","oauth-running"),("anonymous-unknown","missing")] {
        assert_eq!(app.call("runner_job_cancel",args(id,target)).await.unwrap_err(),"dispatch_stop_denied");
    }
    assert_eq!(oauth.owner.with_bearer(STOP_OTHER,async {
        app.call("runner_job_cancel",args("different-principal","oauth-running")).await
    }).await.unwrap_err(),"dispatch_stop_denied");
    let mut forged=args("forged-proof","oauth-running");forged["stop_guard"]=json!({"caller_principal":"invented"});
    assert!(oauth.owner.with_bearer(STOP_REPLACEMENT,async {
        app.call("runner_job_cancel",forged).await
    }).await.is_err());
    let grants=oauth.owner.clone();
    let revoked=grants.with_bearer(STOP_REVOKED,async {
        // Revoke after entering the real private request scope. Admission must reread it.
        oauth.revoke(STOP_REVOKED);
        app.call("runner_job_cancel",args("revoked-request","oauth-running")).await
    }).await;
    assert_eq!(revoked.unwrap_err(),"dispatch_stop_denied");
    for id in ["anonymous-known","anonymous-unknown","different-principal","forged-proof","revoked-request"] {
        assert_eq!(runtime.result(id).unwrap()["status"],"not_found");
        assert!(!root.join("archive").join(format!("{id}.json")).exists());
    }
    assert_ne!(runtime.inner.journal.control("cancel:oauth-running",None).unwrap(),true);
    assert!(alive(&root.join("parent.pid"))&&alive(&root.join("child.pid")));

    // A current credential for the same principal can stop a target whose original
    // access credential has expired or been revoked; it need not reuse that secret.
    oauth.revoke(STOP_ORIGINAL);
    let stop=args("oauth-stop","oauth-running");
    let accepted=oauth.owner.with_bearer(STOP_REPLACEMENT,async {
        app.call("runner_job_cancel",stop.clone()).await
    }).await.unwrap();
    assert_eq!(accepted["reused_request"],false);
    let ack=app.call("runner_job_result",json!({"job_id":"oauth-stop","wait_seconds":20})).await.unwrap();
    assert_eq!(ack["success"],true,"{ack}");
    let target=app.call("runner_job_result",json!({"job_id":"oauth-running","wait_seconds":0})).await.unwrap();
    assert_eq!(target["status"],"cancelled");
    assert_eq!(ack["receipt"]["operations"][0]["result"]["target_receipt_sha256"],digest(&target["receipt"]).unwrap());
    assert!(!alive(&root.join("parent.pid"))&&!alive(&root.join("child.pid")));
    fs::write(root.join("release"),"late release").unwrap();
    assert!(!root.join("second.txt").exists());

    let retry=oauth.owner.with_bearer(STOP_REPLACEMENT,async {
        app.call("runner_job_cancel",stop).await
    }).await.unwrap();
    assert_eq!(retry["reused_request"],true);
    assert_eq!(retry["receipt"],ack["receipt"]);
    assert_eq!(retry["correlation"],ack["correlation"]);
    let archived:Value=serde_json::from_slice(&fs::read(root.join("archive/oauth-stop.json")).unwrap()).unwrap();
    assert!(archived.get("stop_guard").is_none()&&archived.get("_native_original_envelope").is_none());
    assert_eq!(ack["receipt"]["job_sha256"],digest(&archived).unwrap());
    assert!(!ack.to_string().contains("caller_principal"));
    for credential in [STOP_ORIGINAL,STOP_REPLACEMENT,STOP_OTHER,STOP_REVOKED] {
        assert!(!ack.to_string().contains(credential));
    }
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_mutations",[],|row|row.get::<_,u32>(0)).unwrap(),1,
        "stop must not mint another Dispatch mutation");
    app.scheduler.shutdown_native().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_stop_preserves_cancellation_after_task_pause() {
    let f=CanonicalFixture::new();let root=f.root.path();let oauth=OAuthStops::new(root);
    let runtime=NativeRuntime::qualification_with_authority(root.into(),0,
        f.canonical_authority().unwrap().with_provider(oauth.owner.clone())).unwrap();
    oauth.owner.with_bearer(STOP_ORIGINAL,async {runtime.submit(&job("queued-stale",root))}).await.unwrap();
    f.override_status("paused");
    assert!(oauth.owner.with_bearer(STOP_REPLACEMENT,async {
        runtime.submit(&job("new-after-pause",root))
    }).await.is_err(),"paused authority must still refuse new effects");
    oauth.owner.with_bearer(STOP_REPLACEMENT,async {
        runtime.submit(&cancel_job("stale-stop","queued-stale",root))
    }).await.unwrap();
    assert_eq!(runtime.inner.journal.control("cancel:queued-stale",None).unwrap(),true);
    assert_eq!(runtime.wait("queued-stale",Duration::from_secs(10)).await.unwrap()["status"],"cancelled");
    assert_eq!(runtime.wait("stale-stop",Duration::from_secs(10)).await.unwrap()["success"],true);
    assert!(!root.join("effect.txt").exists());
    runtime.shutdown().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_stop_distinct_durable_requests_share_terminal_result() {
    let f=CanonicalFixture::new();let root=f.root.path();let (runtime,_)=stop_fixture(&f);
    runtime.submit(&two_effects("competing-target",root)).unwrap();
    runtime.tick().await.unwrap();wait_for(root.join("started")).await;
    // Both transactions commit before either in-memory signal is applied.
    queue_stop(&runtime,"competing-a","competing-target",root);
    queue_stop(&runtime,"competing-b","competing-target",root);
    assert_eq!(runtime.inner.journal.control("stop:competing-target",None).unwrap()["request"],"competing-b");
    assert!(alive(&root.join("parent.pid")));
    runtime.tick().await.unwrap();
    let first=runtime.wait("competing-a",Duration::from_secs(20)).await.unwrap();
    let second=runtime.wait("competing-b",Duration::from_secs(20)).await.unwrap();
    assert_eq!(first["success"],true,"{first}");
    assert_eq!(second["success"],true,"{second}");
    let target=runtime.result("competing-target").unwrap();
    assert_eq!(target["status"],"cancelled");
    for ack in [first,second] {
        assert_eq!(ack["receipt"]["operations"][0]["result"]["target_receipt_sha256"],digest(&target["receipt"]).unwrap());
    }
    assert!(!root.join("second.txt").exists());
    assert!(!alive(&root.join("parent.pid"))&&!alive(&root.join("child.pid")));
    runtime.shutdown().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires canonical Control Plane sources and delegated cgroup v2"]
async fn canonical_owner_stop_forged_terminal_guard_cannot_acknowledge_an_unadmitted_request() {
    let f=CanonicalFixture::new();let root=f.root.path();let (runtime,_)=stop_fixture(&f);
    runtime.submit(&job("terminal-target",root)).unwrap();
    let target=runtime.wait("terminal-target",Duration::from_secs(10)).await.unwrap();
    let mut forged=cancel_job("terminal-forgery","terminal-target",root);
    forged["stop_guard"]=json!({"schema":"runner.dispatch-stop/v1","target":{"terminal_at_request":true}});
    runtime.inner.journal.enqueue(&forged).unwrap();
    runtime.tick().await.unwrap();
    let denied=runtime.result("terminal-forgery").unwrap();
    assert_eq!(denied["status"],"rejected","{denied}");
    assert_eq!(denied["receipt"]["error"],"dispatch_stop_denied");
    assert_eq!(runtime.result("terminal-target").unwrap()["receipt"],target["receipt"]);
    runtime.shutdown().await;
}
