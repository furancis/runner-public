//! Explicit background starts belong to the existing resident, never to a
//! short-lived RPC adapter. Ordinary execution keeps its per-operation owner.
use crate::{platform::OwnedProcess,process_policy::ProcessLimits,Result};
use serde_json::{json,Value};
use std::{
 collections::BTreeMap,fs::File,io,path::PathBuf,
 sync::{Mutex,atomic::{AtomicBool,Ordering}},thread::JoinHandle,
};

const MAX_RETAINED_PROCESSES:usize=0;

pub(crate) struct StartSpec{
 pub executable:PathBuf,
 pub arguments:Vec<String>,
 pub cwd:PathBuf,
 pub limits:ProcessLimits,
}

pub(crate) struct StartContext<'a>{
 pub job_id:&'a str,
 pub operation:usize,
 pub owner_epoch:&'a str,
 pub resources:&'a Value,
}

struct ResidentProcess{
 owner:OwnedProcess,
 drains:Vec<JoinHandle<()>>,
 job_id:String,
 receipt:Value,
}
impl Drop for ResidentProcess{
 fn drop(&mut self){
  self.owner.terminate();
  for drain in self.drains.drain(..){let _=drain.join();}
 }
}

fn discard(mut stream:File)->JoinHandle<()>{
 std::thread::spawn(move||{let _=io::copy(&mut stream,&mut io::sink());})
}

pub(crate) struct ResidentProcesses{
 processes:Mutex<BTreeMap<String,ResidentProcess>>,
 limit:usize,
}
impl Default for ResidentProcesses{
 fn default()->Self{Self{processes:Mutex::new(BTreeMap::new()),limit:MAX_RETAINED_PROCESSES}}
}
impl ResidentProcesses{
 pub fn start(&self,spec:StartSpec,context:StartContext<'_>,cancel:&AtomicBool)->Result<Value>{
  self.reap()?;
  let mut processes=self.processes.lock().map_err(|_|"resident_process_registry_unavailable")?;
  if cancel.load(Ordering::SeqCst){return Err("cancelled".into())}
  let key=format!("{}:{}",context.job_id,context.operation);
  if processes.contains_key(&key){return Err("resident_process_start_already_owned".into())}
  if self.limit!=0&&processes.len()>=self.limit{return Err("resident_process_capacity_exhausted".into())}
  let mut environment:BTreeMap<String,String>=std::env::vars().collect();
  environment.insert("GIT_TERMINAL_PROMPT".into(),"0".into());
  environment.insert("GCM_INTERACTIVE".into(),"Never".into());
  // Resource exceptions do not change atomic ownership or kill-on-close.
  let mut owner=OwnedProcess::spawn_with_limits(&spec.executable,&spec.arguments,&environment,&spec.cwd,spec.limits)?;
  drop(owner.stdin.take());
  let stdout=owner.stdout.take().ok_or("resident_process_stdout_missing")?;
  let stderr=owner.stderr.take().ok_or("resident_process_stderr_missing")?;
  let receipt=json!({
   "pid":owner.pid,
   "started_at":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros,true),
   "hidden":true,
   "readiness_confirmed":false,
   "process_resources":owner.resource_usage()?,
   "ownership":{
    "implementation":"native-rust-resident","pid":std::process::id(),
    "owner_epoch":context.owner_epoch,"job_id":context.job_id,
    "operation":context.operation,"resources":context.resources,
    "lifetime":"resident",
   },
  });
  let retained=ResidentProcess{
   owner,drains:vec![discard(stdout),discard(stderr)],
   job_id:context.job_id.to_string(),receipt:receipt.clone(),
  };
  if cancel.load(Ordering::SeqCst){drop(retained);return Err("cancelled".into())}
  processes.insert(key,retained);
  Ok(receipt)
 }

 pub fn reap(&self)->Result<()>{
  let expired={
   let mut processes=self.processes.lock().map_err(|_|"resident_process_registry_unavailable")?;
   // A launcher can exit while its owned descendant remains. Retire a job
   // only when its entire tree is empty.
   let keys:Vec<String>=processes.iter().filter_map(|(key,p)|
    p.owner.tree_exited().then_some(key.clone())).collect();
   keys.into_iter().filter_map(|key|processes.remove(&key)).collect::<Vec<_>>()
  };
  drop(expired);
  Ok(())
 }

 pub fn stop_job(&self,job_id:&str)->usize{
  let stopped={
   let mut processes=self.processes.lock().unwrap_or_else(|poison|poison.into_inner());
   let keys:Vec<String>=processes.iter().filter_map(|(key,p)|
    (p.job_id==job_id).then_some(key.clone())).collect();
   keys.into_iter().filter_map(|key|processes.remove(&key)).collect::<Vec<_>>()
  };
  let count=stopped.len();
  drop(stopped);
  count
 }

 pub fn status(&self)->Value{
  match self.processes.lock(){
   Ok(processes)=>json!({
    "capacity":self.limit,
    "processes":processes.values().map(|p|{
     let mut value=p.receipt.clone();
     value["root_exited"]=json!(p.owner.exited());
     value["process_resources"]=p.owner.resource_usage().unwrap_or_else(|error|json!({"observation_error":error}));
     value
    }).collect::<Vec<_>>(),
   }),
   Err(_)=>json!({"error":"resident_process_registry_unavailable"}),
  }
 }

 pub fn shutdown(&self){
  let stopped={
   let mut processes=self.processes.lock().unwrap_or_else(|poison|poison.into_inner());
   std::mem::take(&mut *processes)
  };
  drop(stopped);
 }
}
impl Drop for ResidentProcesses{
 fn drop(&mut self){
  let processes=self.processes.get_mut().unwrap_or_else(|poison|poison.into_inner());
  processes.clear();
 }
}

#[cfg(all(test,windows))]
#[path="resident_processes_tests.rs"]
mod tests;
