//! Real canonical Dispatch -> native admission -> effect -> immutable receipt.
use super::*;
use crate::dispatch_mutation::DispatchOwner;
use rusqlite::Connection;

const SETUP: &str = r#"
import json, sys
from pathlib import Path
root, db = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, str(root / 'master-kanban'))
sys.path.insert(0, str(root / 'tools' / 'Context Fabric'))
from dispatch.store import DispatchStore
from dispatch.execution import ExecutionEpochs
from context_fabric_core.adapters.dispatch import read_execution_snapshot
store = DispatchStore(db); store.initialize()
task = store.ingest({'source_type':'direct_intake','source_ref':'fixture://runner-dispatch',
    'source_item_id':'one','runtime':'fixture','kind':'task','title':'Exact native effect',
    'body':'Complete this effect','status':'in_progress','priority':1,'metadata':{}}).task_id
owner = ExecutionEpochs(store, lambda conn, task: read_execution_snapshot(conn, task, 'Harbour'))
owner.initialize()
with store.connection() as conn:
    conn.execute('BEGIN')
    read = read_execution_snapshot(conn, task, 'Harbour')
snapshot = {'taskId':task,'revision':read['revision'],'status':read['status'],'input':{}}
epoch = {'epoch':1,'conversationId':101}
permit = owner.transfer({'taskId':task,'expectedRevision':snapshot['revision'],
    'operationId':'native-transfer','from':None,'to':epoch})
mutation = owner.authorize_mutation({'snapshot':snapshot,'epoch':epoch,'permit':permit,
    'toolName':'runner_job_submit','callId':'native-effect','arguments':json.load(sys.stdin)})
assert mutation is not None
print(json.dumps({'task':task,'permit':mutation}))
"#;
const OVERRIDE: &str = r#"
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]) / 'master-kanban'))
from dispatch.store import DispatchStore
store = DispatchStore(Path(sys.argv[2]))
store.set_override(sys.argv[3], 'status', sys.argv[4], set_by='native-fixture')
print('{}')
"#;

enum FixtureEffect { Write, Blocking, Large }

struct Fixture { root:tempfile::TempDir, owner:DispatchOwner, control:PathBuf, task:String, job:Value }
impl Fixture {
    fn new(id:&str, effect:FixtureEffect)->Self {
        let root=tempfile::tempdir().unwrap();
        let control=Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().parent().unwrap().to_path_buf();
        let owner=DispatchOwner{database:root.path().join("dispatch.db"),python:PathBuf::from("C:/Python314/python.exe"),
            bridge:control.join("tools/claude-code-context-relay/pi-durable/owner_bridge.py")};
        let operation=if matches!(effect, FixtureEffect::Blocking) {json!({"type":"exec","argv":[owner.python,"-I","-B","-c",
            "from pathlib import Path; import sys,time
p=Path(sys.argv[1]); (p/'started').write_text('ready')
while not (p/'release').exists(): time.sleep(.01)
(p/'effect.txt').write_text('Exact effect: مرحبا',encoding='utf-8')",root.path()],"timeout_seconds":10})}
            else{json!({"type":"write_file","path":root.path().join("effect.txt"),"content":"Exact effect: مرحبا"})};
        let mut operations=vec![operation];
        if matches!(effect, FixtureEffect::Large) {
            for _ in 0..5 { operations.push(json!({"type":"exec","argv":[owner.python,"-I","-B","-c",
                "import sys; sys.stdout.write('x' * 1_800_000)"],"timeout_seconds":10})); }
        }
        let envelope=json!({"version":3,"id":id,"task":"Exact native effect","cwd":root.path(),"lane":"dispatch-qualification",
            "read_only":false,"capture_git_state":false,"touches":{"read":[],"write":[root.path()]},"resources":[],"operations":operations});
        let arguments=json!({"envelope":envelope,"wait_seconds":0});
        let mut fixture=Self{root,owner,control,task:String::new(),job:envelope};
        let grant=fixture.python(SETUP,vec![],Some(serde_json::to_vec(&arguments).unwrap()));
        fixture.task=grant["task"].as_str().unwrap().to_owned();
        fixture.job["execution_guard"]=json!({"schema":"runner.dispatch-mutation/v1","permit":grant["permit"],"arguments":arguments,"project":"Harbour"});
        fixture
    }
    fn python(&self,script:&str,tail:Vec<String>,input:Option<Vec<u8>>)->Value {
        let mut argv=vec![self.owner.python.to_string_lossy().into_owned(),"-I".into(),"-B".into(),"-c".into(),script.into(),
            self.control.to_string_lossy().into_owned(),self.owner.database.to_string_lossy().into_owned()];
        argv.extend(tail);
        let result=execute_process(&argv,self.root.path(),input,15,&AtomicBool::new(false)).unwrap();
        assert_eq!(result["exit_code"],0,"{result}"); assert!(result["error"].is_null(),"{result}");
        serde_json::from_str(result["stdout"].as_str().unwrap()).unwrap()
    }
    fn override_status(&self,status:&str){self.python(OVERRIDE,vec![self.task.clone(),status.into()],None);}
    fn runtime(&self)->NativeRuntime {
        let mut runtime=NativeRuntime::qualification(self.root.path().to_path_buf(),1).unwrap();
        Arc::get_mut(&mut runtime.inner).unwrap().dispatch_owner=self.owner.clone();runtime
    }
}
async fn terminal(runtime:&NativeRuntime,id:&str)->Value {
    tokio::time::timeout(Duration::from_secs(20),async {
        loop {runtime.tick().await.unwrap();let value=runtime.result(id).unwrap();if value["terminal"]==true{return value;}
            tokio::time::sleep(Duration::from_millis(10)).await;}
    }).await.expect("native target did not settle")
}
async fn file_ready(path:&Path) {
    tokio::time::timeout(Duration::from_secs(10),async {while !path.exists(){tokio::time::sleep(Duration::from_millis(10)).await;}}).await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
async fn real_guarded_effect_replays_receipt_without_repeating_effect() {
    let f=Fixture::new("guarded-effect",FixtureEffect::Write);let runtime=f.runtime();runtime.submit(&f.job).unwrap();
    let first=terminal(&runtime,"guarded-effect").await;assert_eq!(first["success"],true,"{first}");
    assert_eq!(fs::read_to_string(f.root.path().join("effect.txt")).unwrap(),"Exact effect: مرحبا");
    fs::write(f.root.path().join("effect.txt"),"A later user edit").unwrap();
    let replay=runtime.submit(&f.job).unwrap();assert_eq!(replay["receipt"],first["receipt"]);
    assert_eq!(fs::read_to_string(f.root.path().join("effect.txt")).unwrap(),"A later user edit");
    f.override_status("verify");
    let binding=DispatchMutation::from_job(&f.job).unwrap().unwrap();
    assert!(matches!(binding.recorded(&runtime.inner.journal).unwrap(),Some(EffectState::Completed(_))));
    assert_eq!(runtime.submit(&f.job).unwrap()["receipt"],first["receipt"]);
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
async fn queued_old_grant_and_changed_arguments_never_reach_the_effect() {
    let f=Fixture::new("queued-stale",FixtureEffect::Write);let runtime=f.runtime();runtime.submit(&f.job).unwrap();
    f.override_status("verify");f.override_status("in_progress");
    let denied=terminal(&runtime,"queued-stale").await;assert_eq!(denied["success"],false,"{denied}");
    assert!(denied["receipt"]["error"].as_str().unwrap().contains("stale"),"{denied}");
    assert!(!f.root.path().join("effect.txt").exists());
    let changed=Fixture::new("changed-args",FixtureEffect::Write);let runtime=changed.runtime();let mut job=changed.job.clone();
    job["operations"][0]["content"]=json!("Unauthorized replacement");
    let mut plain=job.clone();plain.as_object_mut().unwrap().remove("execution_guard");
    job["execution_guard"]["arguments"]["envelope"]=plain;
    runtime.submit(&job).unwrap();let denied=terminal(&runtime,"changed-args").await;
    assert_eq!(denied["success"],false,"{denied}");assert!(!changed.root.path().join("effect.txt").exists());
    assert!(denied["receipt"]["error"].as_str().unwrap().contains("different effect"),"{denied}");
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
async fn native_target_holds_authority_through_effect_and_published_receipt() {
    let f=Fixture::new("held-native-effect",FixtureEffect::Blocking);let runtime=f.runtime();runtime.submit(&f.job).unwrap();runtime.tick().await.unwrap();
    file_ready(&f.root.path().join("started")).await;
    let db=Connection::open(&f.owner.database).unwrap();db.busy_timeout(Duration::ZERO).unwrap();
    db.execute_batch("BEGIN IMMEDIATE;ROLLBACK").unwrap();
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_active_effects WHERE receipt_json IS NULL",[],|r|r.get::<_,u32>(0)).unwrap(),1);
    // A task hold can commit while the bounded effect is still running; it
    // denies future work without stranding this effect's durable settlement.
    f.override_status("verify");
    assert!(!f.root.path().join("outbox/held-native-effect.json").exists());
    fs::write(f.root.path().join("release"),"continue").unwrap();
    let result=terminal(&runtime,"held-native-effect").await;assert_eq!(result["success"],true,"{result}");
    runtime.shutdown().await;
    assert_eq!(db.query_row("SELECT COUNT(*) FROM execution_active_effects WHERE receipt_json IS NULL",[],|r|r.get::<_,u32>(0)).unwrap(),0);
}

#[test]
fn completed_effect_recovers_after_owner_loss_before_outbox_publication() {
    let f=Fixture::new("lost-terminal-ack",FixtureEffect::Write);let runtime=f.runtime();runtime.submit(&f.job).unwrap();
    runtime.inner.journal.claim("lost-terminal-ack",&runtime.inner.owner_id).unwrap();
    let binding=DispatchMutation::from_job(&f.job).unwrap().unwrap();let lock=binding.acquire(&f.owner,&AtomicBool::new(false)).unwrap();
    assert_eq!(binding.begin(&runtime.inner.journal).unwrap(),EffectState::New);
    let receipt=runtime.execute(&f.job,Arc::new(AtomicBool::new(false)));assert_eq!(receipt["status"],"completed");
    binding.complete(&runtime.inner.journal,&receipt).unwrap();
    assert_eq!(runtime.inner.journal.job("lost-terminal-ack").unwrap()["receipt"],receipt);
    assert!(!f.root.path().join("outbox/lost-terminal-ack.json").exists());drop(lock);drop(runtime);
    fs::write(f.root.path().join("effect.txt"),"A later edit survives recovery").unwrap();
    let recovered=f.runtime();let result=recovered.result("lost-terminal-ack").unwrap();assert_eq!(result["receipt"],receipt);
    assert_eq!(fs::read_to_string(f.root.path().join("effect.txt")).unwrap(),"A later edit survives recovery");
}

#[test]
fn started_effect_remains_ambiguous_after_owner_loss() {
    let f=Fixture::new("ambiguous-effect",FixtureEffect::Write);let runtime=f.runtime();runtime.submit(&f.job).unwrap();
    runtime.inner.journal.claim("ambiguous-effect",&runtime.inner.owner_id).unwrap();
    let binding=DispatchMutation::from_job(&f.job).unwrap().unwrap();assert_eq!(binding.begin(&runtime.inner.journal).unwrap(),EffectState::New);drop(runtime);
    let recovered=f.runtime();let result=recovered.result("ambiguous-effect").unwrap();assert_eq!(result["receipt"]["status"],"interrupted");
    assert!(!f.root.path().join("effect.txt").exists());
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
async fn large_guarded_receipt_is_durable_and_replayed_without_repeating_effect() {
    let f=Fixture::new("large-guarded-effect",FixtureEffect::Large);let runtime=f.runtime();runtime.submit(&f.job).unwrap();
    let first=terminal(&runtime,"large-guarded-effect").await;
    assert_eq!(first["success"],true,"large guarded job must settle with a durable receipt");
    assert!(serde_json::to_vec(&first["receipt"]).unwrap().len()>8*1024*1024);
    let outputs=first["receipt"]["operations"].as_array().expect("operation receipts");
    assert_eq!(outputs.len(),6);
    for output in outputs.iter().skip(1) {
        assert_eq!(output["stdout"].as_str().unwrap().len(),1_800_000);
        assert_eq!(output["stdout_truncated"],false);
    }
    fs::write(f.root.path().join("effect.txt"),"A later edit survives the large receipt").unwrap();
    drop(runtime); let recovered=f.runtime();
    assert_eq!(recovered.result("large-guarded-effect").unwrap()["receipt"],first["receipt"]);
    assert_eq!(recovered.submit(&f.job).unwrap()["receipt"],first["receipt"]);
    let binding=DispatchMutation::from_job(&f.job).unwrap().unwrap();
    assert_eq!(binding.recorded(&recovered.inner.journal).unwrap(),Some(EffectState::Completed(first["receipt"].clone())));
    assert_eq!(fs::read_to_string(f.root.path().join("effect.txt")).unwrap(),"A later edit survives the large receipt");
}
