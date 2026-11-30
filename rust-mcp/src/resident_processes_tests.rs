use super::*;
use std::{path::Path,time::{Duration,Instant}};

fn python()->PathBuf{PathBuf::from("C:/Python314/python.exe")}
fn spec(root:&Path,code:&str)->StartSpec{
 StartSpec{executable:python(),arguments:vec!["-c".into(),code.into()],cwd:root.to_path_buf(),limits:ProcessLimits::default()}
}
fn context<'a>(id:&'a str,resources:&'a Value)->StartContext<'a>{
 StartContext{job_id:id,operation:0,owner_epoch:"fixture-epoch",resources}
}
fn wait_for(mut predicate:impl FnMut()->bool){
 let deadline=Instant::now()+Duration::from_secs(5);
 while !predicate(){assert!(Instant::now()<deadline,"fixture deadline exceeded");std::thread::sleep(Duration::from_millis(15));}
}

#[test]
fn retained_capacity_and_cancellation_are_bounded(){
 let root=tempfile::tempdir().unwrap();
 let registry=ResidentProcesses{processes:Mutex::new(BTreeMap::new()),limit:2};
 let resources=json!(["fixture:resident"]);
 let running=AtomicBool::new(false);
 for id in ["first","second"]{
  registry.start(spec(root.path(),"import time; time.sleep(20)"),context(id,&resources),&running).unwrap();
 }
 assert_eq!(registry.status()["processes"].as_array().unwrap().len(),2);
 let denied=registry.start(spec(root.path(),"raise AssertionError('must not start')"),context("third",&resources),&running).unwrap_err();
 assert_eq!(denied,"resident_process_capacity_exhausted");
 assert_eq!(registry.stop_job("first"),1);
 assert_eq!(registry.stop_job("first"),0);
 let cancelled=AtomicBool::new(true);
 assert_eq!(registry.start(spec(root.path(),"raise AssertionError('must not start')"),context("cancelled",&resources),&cancelled).unwrap_err(),"cancelled");
 assert_eq!(registry.status()["processes"].as_array().unwrap().len(),1);
 registry.shutdown();
 assert!(registry.status()["processes"].as_array().unwrap().is_empty());
}

#[test]
fn reaping_waits_for_descendants_after_the_launcher_exits(){
 let root=tempfile::tempdir().unwrap();
 let registry=ResidentProcesses::default();
 let ready=root.path().join("child-ready");
 let release=root.path().join("release-child");
 let child=format!("import pathlib,time,sys; ready=pathlib.Path({}); release=pathlib.Path({}); ready.write_text('ready'); deadline=time.monotonic()+10\nwhile not release.exists() and time.monotonic()<deadline: time.sleep(.01)\n",json!(ready.to_string_lossy()),json!(release.to_string_lossy()));
 let parent=format!("import subprocess,sys; subprocess.Popen([sys.executable,'-c',{}])",json!(child));
 registry.start(spec(root.path(),&parent),context("launcher",&json!([])),&AtomicBool::new(false)).unwrap();
 wait_for(||ready.exists());
 wait_for(||registry.status()["processes"][0]["root_exited"]==true);
 registry.reap().unwrap();
 assert_eq!(registry.status()["processes"].as_array().unwrap().len(),1,"A live descendant still owns the tree");
 std::fs::write(release,"release").unwrap();
 wait_for(||{registry.reap().unwrap();registry.status()["processes"].as_array().unwrap().is_empty()});
}

#[test]
fn discarded_pipes_cannot_block_a_retained_start(){
 let root=tempfile::tempdir().unwrap();
 let marker=root.path().join("drained");
 let code=format!("import sys,pathlib; sys.stdout.write('x'*1048576); sys.stdout.flush(); sys.stderr.write('y'*1048576); sys.stderr.flush(); pathlib.Path({}).write_text('done')",json!(marker.to_string_lossy()));
 let registry=ResidentProcesses::default();
 registry.start(spec(root.path(),&code),context("drain",&json!([])),&AtomicBool::new(false)).unwrap();
 wait_for(||marker.exists());
 wait_for(||{registry.reap().unwrap();registry.status()["processes"].as_array().unwrap().is_empty()});
}
