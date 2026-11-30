//! A cell may reach a retained kernel only from a native driver actually launched
//! by the existing resident, with a matching admitted envelope. The pipe carries
//! a job ID, not caller-supplied replacement code or executable paths.
use crate::{config::Config,files::{atomic_json,hash_bytes},scheduler::{Scheduler,digest,checked_id},sessions::{Manager,Cell},Result};
use serde_json::{json,Value};
use std::{collections::HashMap,path::PathBuf,sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}}};
#[derive(Clone)]pub struct Pending{pub cell:Cell,pub envelope_hash:String,pub cancel:Arc<AtomicBool>}
#[derive(Clone)]pub struct Broker{pub config:Config,pub config_path:PathBuf,pub scheduler:Scheduler,pub manager:Manager,pub pipe:String,
    pending:Arc<Mutex<HashMap<String,Pending>>>,active:Arc<Mutex<HashMap<String,Arc<AtomicBool>>>>}
impl Broker{
 pub fn new(config:Config,config_path:PathBuf,scheduler:Scheduler,manager:Manager)->Self{
    #[cfg(target_os="linux")]
    let pipe=crate::unix_socket::channel("cell",&format!("{}-{}",std::process::id(),uuid::Uuid::new_v4()));
    #[cfg(not(target_os="linux"))]
    let pipe=format!(r"\\.\pipe\runner-mcp-{}-{}",std::process::id(),uuid::Uuid::new_v4());
    Self{config,config_path,scheduler,manager,pipe,pending:Arc::new(Mutex::new(HashMap::new())),active:Arc::new(Mutex::new(HashMap::new()))}
 }
 pub fn submit(&self,args:&Value)->Result<Value>{self.submit_with_metadata(args,&Value::Null)}
 pub fn submit_with_metadata(&self,args:&Value,metadata:&Value)->Result<Value>{
    #[cfg(target_os="linux")]
    if self.scheduler.requires_execution_authority(){return Err("dispatch_authority_requires_bounded_effect_lifecycle".into());}
    let id=checked_id(args["job_id"].as_str().ok_or("stable_job_id_required")?)?;
    let task=args["task"].as_str().filter(|s|!s.trim().is_empty()).ok_or("exact_human_instruction_required")?;
    let session=args["session_id"].as_str().ok_or("session_id_required")?;let task_id=args["task_id"].as_str().ok_or("task_id_required")?;
    let operation=args["operation"].as_str().unwrap_or("call");if !["describe","call","reset","release"].contains(&operation){return Err("invalid_repl_operation".into());}
    let timeout=args["timeout_seconds"].as_u64().unwrap_or(60);if !(1..=600).contains(&timeout){return Err("invalid_cell_deadline".into());}
    let sandbox_context=if operation=="call"{Some(crate::sessions::caller_sandbox_context(metadata)?)}else{None};
    let request_hash=if sandbox_context.is_some(){digest(&json!({"arguments":args,"caller_sandbox_context":sandbox_context}))?}else{digest(args)?};
    let journal=self.config.state_dir.join("cells").join(format!("{id}.registered.json"));
    if journal.exists(){let old:Value=serde_json::from_slice(&std::fs::read(&journal).map_err(|e|e.to_string())?).map_err(|_|"cell_journal_unreadable_no_replay")?;
        if old["request_hash"]!=request_hash{return Err("cell_id_already_bound_to_other_work".into());}
        return self.scheduler.result(id,None); // Never recreate lost pending work or replay a cell.
    }
    let exe=std::env::current_exe().map_err(|e|e.to_string())?;
    let admission=self.manager.admit(session,task_id,operation)?;
    let mut touches=args["touches"].clone();if !touches["read"].is_array()||!touches["write"].is_array(){return Err("complete_effect_claims_required_even_for_javascript".into());}
    // The shared runtime/state directory is NOT held as a broad lock. Slot handles
    // enforce host capacity, and each cell owns just its task session and journal.
    for p in [&exe,&self.config_path]{touches["read"].as_array_mut().unwrap().push(json!(p));}
    if admission.resolves_registration {
        for p in [&self.config.codex_config,&self.config.alias_identity]{touches["read"].as_array_mut().unwrap().push(json!(p));}
    }
    touches["write"].as_array_mut().unwrap().push(json!(self.config.state_dir.join("cells").join(format!("{id}.started.json"))));
    touches["write"].as_array_mut().unwrap().push(json!(self.config.state_dir.join("cells").join(format!("{id}.completed.json"))));
    touches["write"].as_array_mut().unwrap().push(json!(self.config.state_dir.join("cells").join(format!("{id}.ambiguous.json"))));
    touches["write"].as_array_mut().unwrap().push(json!(self.config.state_dir.join("results").join(format!("{id}.json"))));
    let checkpoint_path=crate::recovery::session_journal_path(&self.config.state_dir,session)?;
    for suffix in ["","-wal","-shm"] {
        touches["write"].as_array_mut().unwrap().push(json!(format!("{}{suffix}",checkpoint_path.display())));
    }
    // One guarded migration can touch the legacy database. Warm cells never
    // claim or reopen it, so independent session heaps can run concurrently.
    if admission.imports_legacy_checkpoint {
        for suffix in ["","-wal","-shm"] {
            touches["write"].as_array_mut().unwrap().push(json!(self.config.state_dir.join(format!("durable-state.sqlite{suffix}"))));
        }
    }
    touches["write"].as_array_mut().unwrap().push(json!(self.config.state_dir.join("session-leases").join(format!("{session}.lock"))));
    let mut resources=args["resources"].as_array().cloned().ok_or("complete_resource_domains_required")?;resources.push(json!(format!("runner-repl-session:{session}")));
    let envelope=json!({"version":3,"id":id,"task":task,"lane":args["lane"].as_str().unwrap_or("runner-repl"),
        "cwd":self.config.default_cwd,"read_only":false,"capture_git_state":false,"touches":touches,"resources":resources,
        "execution_intent":{"task_id":task_id,"session_id":session,"cell_request_sha256":request_hash,"repl_admission":admission.public()},
        "operations":[{"type":"exec","argv":[exe,"cell","--config",self.config_path,"--channel",self.pipe,"--job-id",id],"timeout_seconds":timeout+125}]});
    Scheduler::validate(&envelope)?;
    let cell=Cell{job_id:id.into(),session_id:session.into(),task_id:task_id.into(),turn_id:args["turn_id"].as_str().unwrap_or(id).into(),operation:operation.into(),
        tool:args["upstream_tool"].as_str().unwrap_or("js").into(),arguments:args.get("arguments").cloned().unwrap_or(json!({})),sandbox_context,timeout_seconds:timeout,request_hash:request_hash.clone(),admission};
    let work=Pending{cell,envelope_hash:digest(&envelope)?,cancel:Arc::new(AtomicBool::new(false))};
    let mut pending=self.pending.lock().map_err(|_|"pending_lock_poisoned")?;if pending.len()>=128{return Err("pending_cell_capacity_reached".into());}
    atomic_json(&journal,&json!({"job_id":id,"request_hash":request_hash,"envelope_hash":work.envelope_hash,"phase":"registered"}))?;
    pending.insert(id.into(),work);drop(pending);
    match self.scheduler.submit(&envelope){Ok(v)=>Ok(v),Err(e)=>{self.pending.lock().map_err(|_|"pending_lock_poisoned")?.remove(id);Err(format!("{e};registered_cell_not_replayed_automatically"))}}
 }
 fn take(&self,id:&str,peer:u32)->Result<Pending>{
    checked_id(id)?;
    #[cfg(any(windows,target_os="linux"))]crate::platform::verify_peer(peer,&std::env::current_exe().map_err(|e|e.to_string())?,self.scheduler.resident_pid()?)?;
    #[cfg(not(any(windows,target_os="linux")))]{let _=peer;return Err("native_ipc_unsupported".into());}
    #[allow(unreachable_code)]{
        let envelope=self.scheduler.envelope(id)?.ok_or("admitted_cell_envelope_not_found")?;
        let mut pending=self.pending.lock().map_err(|_|"pending_lock_poisoned")?;let p=pending.get(id).ok_or("cell_unavailable_or_already_claimed_no_replay")?;
        if digest(&envelope)?!=p.envelope_hash{return Err("admitted_cell_envelope_hash_mismatch".into());}
        let item=pending.remove(id).unwrap();self.active.lock().map_err(|_|"active_lock_poisoned")?.insert(id.into(),item.cancel.clone());Ok(item)
    }
 }
 pub fn cancel_all(&self){if let Ok(pending)=self.pending.lock(){for p in pending.values(){p.cancel.store(true,Ordering::SeqCst);}}if let Ok(active)=self.active.lock(){for token in active.values(){token.store(true,Ordering::SeqCst);}}}
 pub fn private_result(&self,id:&str)->Result<Option<Value>>{
    checked_id(id)?;let path=self.config.state_dir.join("results").join(format!("{id}.json"));
    let bytes=match std::fs::read(path){Ok(b)=>b,Err(e)if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.to_string())};
    if bytes.len()>8*1024*1024{return Err("private_cell_result_limit".into());}
    let value:Value=serde_json::from_slice(&bytes).map_err(|_|"private_cell_result_invalid")?;
    let envelope=self.scheduler.envelope(id)?.ok_or("private_result_source_envelope_missing")?;
    if value["job_id"]!=id||value["request_hash"]!=envelope["execution_intent"]["cell_request_sha256"]{return Err("private_result_source_mismatch".into());}
    Ok(Some(value["response"].clone()))
 }
 fn retain_result(&self,id:&str,response:&Value)->Result<Value>{
    let envelope=self.scheduler.envelope(id)?.ok_or("result_source_envelope_missing")?;
    let value=json!({"job_id":id,"request_hash":envelope["execution_intent"]["cell_request_sha256"],"response":response});
    atomic_json(&self.config.state_dir.join("results").join(format!("{id}.json")),&value)?;
    Ok(json!({"ok":response["ok"]==true&&response["result"]["upstream"]["isError"]!=true,"job_id":id,"result_sha256":hash_bytes(value.to_string().as_bytes()),"result_retained_locally":true,"private_result_via":"runner_job_result","error":response.get("error")}))
 }
 pub fn reap_pending(&self){if let Ok(mut pending)=self.pending.lock(){pending.retain(|id,p|match self.scheduler.result(id,None){Ok(v)if v["terminal"]==true=>{p.cancel.store(true,Ordering::SeqCst);false},_=>true});}}
}
#[cfg(windows)]mod win{
 use super::*;use std::os::windows::io::AsRawHandle;use tokio::{net::windows::named_pipe::{ServerOptions,ClientOptions},io::{AsyncReadExt,AsyncWriteExt}};
 const MAX:usize=8*1024*1024;
 async fn receive<T:tokio::io::AsyncRead+Unpin>(pipe:&mut T)->Result<Value>{let n=pipe.read_u32_le().await.map_err(|_|"cell_channel_closed")?as usize;
    if n==0||n>MAX{return Err("cell_channel_frame_limit".into());}let mut bytes=vec![0;n];pipe.read_exact(&mut bytes).await.map_err(|_|"cell_channel_closed")?;
    serde_json::from_slice(&bytes).map_err(|_|"cell_channel_invalid_json".into())}
 async fn send<T:tokio::io::AsyncWrite+Unpin>(pipe:&mut T,value:&Value)->Result<()>{let bytes=serde_json::to_vec(value).map_err(|e|e.to_string())?;
    if bytes.len()>MAX{return Err("cell_channel_output_limit".into());}pipe.write_u32_le(bytes.len()as u32).await.map_err(|_|"cell_channel_closed")?;
    pipe.write_all(&bytes).await.map_err(|_|"cell_channel_closed")?;pipe.flush().await.map_err(|_|"cell_channel_closed".into())}
 pub async fn serve(broker:Broker)->Result<()>{let mut server=ServerOptions::new().first_pipe_instance(true).reject_remote_clients(true).create(&broker.pipe).map_err(|e|format!("create_cell_channel:{e}"))?;
    loop{server.connect().await.map_err(|e|e.to_string())?;let mut connected=server;
        server=ServerOptions::new().reject_remote_clients(true).create(&broker.pipe).map_err(|e|e.to_string())?;
        let broker=broker.clone();tokio::spawn(async move{
            let result:Result<Value>=async{
                let peer=crate::platform::peer_pid(connected.as_raw_handle())?;
                let request=tokio::time::timeout(std::time::Duration::from_secs(5),receive(&mut connected)).await.map_err(|_|"cell_request_deadline")??;
                let id=request["job_id"].as_str().ok_or("job_id_required")?.to_owned();let pending=broker.take(&id,peer)?;
                let cancel=pending.cancel.clone();let manager=broker.manager.clone();
                let mut handle=tokio::task::spawn_blocking(move||manager.execute(&pending.cell,pending.cancel));
                let mut sentinel=[0u8;1];
                let result=tokio::select!{
                    result=&mut handle=>result.map_err(|_|"cell_worker_failed".to_string())?,
                    _=connected.read(&mut sentinel)=>{cancel.store(true,Ordering::SeqCst);let _=handle.await;Err("scheduled_cell_driver_disconnected_kernel_cancelled".into())}
                };
                if let Ok(mut active)=broker.active.lock(){active.remove(&id);}
                let response=match result{Ok(v)=>json!({"ok":true,"result":v}),Err(e)=>json!({"ok":false,"error":e})};
                broker.retain_result(&id,&response)
            }.await;
            let response=match result{Ok(v)=>v,Err(e)=>json!({"ok":false,"error":e})};let _=send(&mut connected,&response).await;
        });
    }
 }
 pub async fn drive(channel:&str,id:&str)->Result<Value>{checked_id(id)?;
    if !channel.starts_with(r"\\.\pipe\runner-mcp-")||channel.contains('/')||channel[9..].contains('\\'){return Err("invalid_local_runner_channel".into());}
    let mut pipe=ClientOptions::new().open(channel).map_err(|e|format!("existing_cell_channel_unavailable_no_replay:{e}"))?;
    send(&mut pipe,&json!({"job_id":id})).await?;
    tokio::time::timeout(std::time::Duration::from_secs(730),receive(&mut pipe)).await.map_err(|_|"cell_driver_deadline".to_string())?
 }
}
#[cfg(windows)]pub use win::{serve,drive};
#[cfg(target_os="linux")]
#[path="ipc_linux.rs"]
mod linux;
#[cfg(target_os="linux")]pub use linux::{serve,drive};
#[cfg(not(any(windows,target_os="linux")))]pub async fn serve(_:Broker)->Result<()>{Err("native_ipc_unsupported".into())}
#[cfg(not(any(windows,target_os="linux")))]pub async fn drive(_:&str,_:&str)->Result<Value>{Err("native_ipc_unsupported".into())}
