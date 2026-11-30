use super::*;

pub(super) struct AdmissionPause{
 pub reached:tokio::sync::Notify,
 pub release:tokio::sync::Notify,
}
fn paused(runtime:&NativeRuntime)->Arc<AdmissionPause>{
 let pause=Arc::new(AdmissionPause{reached:tokio::sync::Notify::new(),release:tokio::sync::Notify::new()});
 *runtime.inner.admission_pause.lock().unwrap()=Some(pause.clone());
 pause
}
fn request(root:&Path,id:&str)->Value{
 let marker=root.join("must-not-start");
 let code=format!("import pathlib,time; pathlib.Path({}).write_text('wrong'); time.sleep(10)",json!(marker.to_string_lossy()));
 json!({"version":3,"id":id,"task":"Authorized isolated admission interleaving fixture","lane":"admission-fixture",
  "cwd":root,"capture_git_state":false,"read_only":false,"touches":{"read":[],"write":[root]},"resources":[],
  "operations":[{"type":"rpc","method":"machine.process.start_hidden","params":{"argv":["C:/Python314/python.exe","-c",code]}}]})
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
async fn cancellation_between_early_check_and_admission_cannot_start_a_process(){
 let root=tempfile::tempdir().unwrap();
 let runtime=NativeRuntime::qualification(root.path().to_path_buf(),1).unwrap();
 let pause=paused(&runtime);
 runtime.submit(&request(root.path(),"cancel-before-admission")).unwrap();
 let dispatch=runtime.clone();let ticking=tokio::spawn(async move{dispatch.tick().await});
 tokio::time::timeout(Duration::from_secs(5),pause.reached.notified()).await.unwrap();
 runtime.cancel("cancel-before-admission").unwrap();
 pause.release.notify_one();
 ticking.await.unwrap().unwrap();
 assert_eq!(runtime.wait("cancel-before-admission",Duration::from_secs(3)).await.unwrap()["status"],"cancelled");
 assert!(!root.path().join("must-not-start").exists());
 assert!(runtime.status()["retained_processes"]["processes"].as_array().unwrap().is_empty());
 runtime.shutdown().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
async fn shutdown_fences_dispatch_that_passed_the_early_stopping_check(){
 let root=tempfile::tempdir().unwrap();
 let runtime=NativeRuntime::qualification(root.path().to_path_buf(),1).unwrap();
 let pause=paused(&runtime);
 runtime.submit(&request(root.path(),"stop-before-admission")).unwrap();
 let dispatch=runtime.clone();let ticking=tokio::spawn(async move{dispatch.tick().await});
 tokio::time::timeout(Duration::from_secs(5),pause.reached.notified()).await.unwrap();
 let owner=runtime.clone();let shutdown=tokio::spawn(async move{owner.shutdown().await});
 tokio::time::timeout(Duration::from_secs(5),async{
  while !runtime.inner.stopping.load(Ordering::SeqCst){tokio::task::yield_now().await;}
 }).await.unwrap();
 assert!(!shutdown.is_finished(),"Shutdown must fence the already running dispatcher");
 pause.release.notify_one();
 ticking.await.unwrap().unwrap();shutdown.await.unwrap();
 assert!(!root.path().join("must-not-start").exists());
 assert!(runtime.status()["active_jobs"].as_array().unwrap().is_empty());
 assert!(runtime.status()["retained_processes"]["processes"].as_array().unwrap().is_empty());
}
