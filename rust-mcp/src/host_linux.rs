use super::*;
use rmcp::ServiceExt;
use std::{sync::{Arc,atomic::{AtomicBool,Ordering}},time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::UnixStream,task::JoinSet};
const HELLO_LIMIT:usize=4096;
#[derive(Clone)]
struct ReissueAdmission {
    owner:crate::linux_oauth_gateway::LocalClientReissuer,
    accepting:Arc<AtomicBool>,
}
struct ReissueLifetime(Arc<AtomicBool>);
impl Drop for ReissueLifetime {
    fn drop(&mut self){self.0.store(false,Ordering::SeqCst);}
}
async fn read_hello(pipe:&mut UnixStream)->Result<Value>{
    let count=pipe.read_u32_le().await.map_err(|_|"host_handshake_closed")?as usize;
    if count==0||count>HELLO_LIMIT{return Err("host_handshake_limit".into());}
    let mut bytes=vec![0;count];pipe.read_exact(&mut bytes).await.map_err(|_|"host_handshake_closed")?;
    serde_json::from_slice(&bytes).map_err(|_|"host_handshake_invalid".into())
}
async fn write_hello(pipe:&mut UnixStream,value:&Value)->Result<()>{
    let bytes=serde_json::to_vec(value).map_err(|e|e.to_string())?;
    if bytes.len()>HELLO_LIMIT{return Err("host_handshake_limit".into());}
    pipe.write_u32_le(bytes.len()as u32).await.map_err(|_|"host_handshake_closed")?;
    pipe.write_all(&bytes).await.map_err(|_|"host_handshake_closed")?;
    pipe.flush().await.map_err(|_|"host_handshake_closed".into())
}
async fn connection(mut pipe:UnixStream,app:App,expected:String,epoch:String,events:Option<crate::linux_events::LinuxEvents>,
    reissue:Option<ReissueAdmission>)->Result<()> {
    let executable=std::env::current_exe().map_err(|e|e.to_string())?;
    let peer=Arc::new(crate::unix_socket::verified_peer(&pipe,&executable)?);
    let hello=tokio::time::timeout(Duration::from_secs(5),read_hello(&mut pipe)).await.map_err(|_|"host_handshake_deadline")??;
    if hello["protocol"]!=1||hello["config_hash"]!=expected{return Err("host_configuration_or_protocol_mismatch".into());}
    peer.verify_current(&executable)?;
    if let Some(control)=hello.get("control") {
        if control.as_object().is_none_or(|value|value.len()!=2)
            || control["method"]!=crate::linux_oauth_gateway::LOCAL_REISSUE_CONTROL {
            return Err("native_host_control_invalid".into());
        }
        let request:crate::linux_oauth_gateway::LocalReissueRequest=serde_json::from_value(control["request"].clone())
            .map_err(|_|"native_host_control_invalid")?;
        request.validate()?;
        let reissue=reissue.ok_or("native_host_local_reissue_unavailable")?;
        if !reissue.accepting.load(Ordering::SeqCst){return Err("native_host_stopping".into());}
        write_hello(&mut pipe,&json!({"ok":true,"protocol":1,"epoch":epoch,"pid":std::process::id(),
            "config_hash":expected,"control":crate::linux_oauth_gateway::LOCAL_REISSUE_CONTROL})).await?;
        let result=reissue.owner.run(request,||{
            if !reissue.accepting.load(Ordering::SeqCst){return Err("native_host_stopping".into());}
            peer.verify_current(&executable)
        }).await;
        let reply=match result {
            Ok(value)=>json!({"ok":true,"control":crate::linux_oauth_gateway::LOCAL_REISSUE_CONTROL,"result":value}),
            Err(error)=>json!({"ok":false,"control":crate::linux_oauth_gateway::LOCAL_REISSUE_CONTROL,"error":error}),
        };
        // A lost reply ends only this wait. The operation is already durably
        // settled or retained for the same operation ID to reconcile.
        return write_hello(&mut pipe,&reply).await;
    }
    let event_connection=events.as_ref().map(|e|e.bind_socket_peer(peer.clone(),expected.clone()))
        .unwrap_or_else(crate::native_events::ConnectionEvents::unbound);
    write_hello(&mut pipe,&json!({"ok":true,"protocol":1,"epoch":epoch,"pid":std::process::id(),"config_hash":expected})).await?;
    let (read,write)=pipe.into_split();
    let transport=crate::native_events::EventTransport::new(
        crate::context_ingress::server_transport(read,write),event_connection.clone());
    let service=crate::linux_events::LinuxEventHandler{inner:Handler{app},events:event_connection}
        .serve(transport).await.map_err(|e|e.to_string())?;
    service.waiting().await.map(|_|()).map_err(|e|e.to_string())
}
pub async fn serve_host(app:App)->Result<()> {
    serve_host_runtime(app,None,None).await
}
pub async fn serve_host_with_events(app:App,events:crate::linux_events::LinuxEvents)->Result<()> {
    serve_host_runtime(app,Some(events),None).await
}
pub(crate) async fn serve_host_with_local_reissue(app:App,reissue:crate::linux_oauth_gateway::LocalClientReissuer)->Result<()> {
    serve_host_runtime(app,None,Some(reissue)).await
}
pub(crate) async fn serve_host_with_events_and_local_reissue(app:App,events:crate::linux_events::LinuxEvents,
    reissue:crate::linux_oauth_gateway::LocalClientReissuer)->Result<()> {
    serve_host_runtime(app,Some(events),Some(reissue)).await
}
async fn serve_host_runtime(app:App,events:Option<crate::linux_events::LinuxEvents>,
    reissue:Option<crate::linux_oauth_gateway::LocalClientReissuer>)->Result<()> {
    std::fs::create_dir_all(&app.config.state_dir).map_err(|e|e.to_string())?;
    let name=channel(&app.config)?;let expected=config_hash(&app.config)?;
    let listener=crate::unix_socket::Listener::bind(&name)?;
    let accepting=Arc::new(AtomicBool::new(true));
    let _reissue_lifetime=ReissueLifetime(accepting.clone());
    let reissue=reissue.map(|owner|ReissueAdmission{owner,accepting:accepting.clone()});
    let epoch=uuid::Uuid::new_v4().to_string();
    let status=app.config.state_dir.join("host.json");let stop=app.config.state_dir.join("host.stop");
    let mut runtime=RuntimeTasks::start(&app);
    let mut clients=JoinSet::new();
    let mut deliveries=JoinSet::new();
    let mut delivery_observation=std::time::Instant::now()-Duration::from_secs(10);
    let mut terminate=tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e|e.to_string())?;
    let mut interrupt=tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).map_err(|e|e.to_string())?;
    let self_identity=crate::linux_identity::observe(std::process::id(),&std::env::current_exe().map_err(|e|e.to_string())?)?;
    let ready=json!({"status":"ready","implementation":"native-rust-host","pid":std::process::id(),"epoch":epoch,
        "proc_pid":self_identity.proc_pid,"process_start_ticks":self_identity.start_ticks,
        "channel":name,"config_hash":expected,"frontend_loss_stops_jobs":false});
    if let Err(error)=crate::native::write_atomic(&status,ready.to_string().as_bytes()){runtime.shutdown(&app).await;return Err(error);}
    let mut timer=tokio::time::interval(Duration::from_millis(100));
    let result=loop {
        tokio::select!{
            accepted=listener.inner.accept()=>{
                let (connected,_)=match accepted{Ok(value)=>value,Err(error)=>break Err(error.to_string())};
                let app=app.clone();let expected=expected.clone();let epoch=epoch.clone();let events=events.clone();let reissue=reissue.clone();
                clients.spawn(async move{connection(connected,app,expected,epoch,events,reissue).await});
            },
            _=terminate.recv()=>break Ok(()),
            _=interrupt.recv()=>break Ok(()),
            _=timer.tick()=>{
                if app.config.runtime_root.join(".runner_supervisor_stop").exists(){break Ok(());}
                if let Ok(bytes)=std::fs::read(&stop){
                    if bytes.len()<=4096&&serde_json::from_slice::<Value>(&bytes).is_ok_and(|v|v["epoch"]==epoch){break Ok(());}
                }
                // Existing host cadence checks the shared durable outbox. It
                // creates no worker when there is no due callback and never
                // interprets callback acceptance as consumer execution.
                if deliveries.is_empty()&&(delivery_observation.elapsed()>=Duration::from_secs(10)
                    || events.as_ref().is_some_and(|events|events.delivery_requested())){
                    delivery_observation=std::time::Instant::now();
                    if let Some(events)=events.as_ref().filter(|e|e.delivery_due()).cloned(){
                        deliveries.spawn(async move{events.deliver_due().await});
                    }
                }
            },
            _=deliveries.join_next(),if !deliveries.is_empty()=>{},
            result=&mut runtime.execution=>break Err(format!("host_executor_stopped:{result:?}")),
            result=&mut runtime.ipc=>break Err(format!("host_cell_channel_stopped:{result:?}")),
            result=clients.join_next(),if !clients.is_empty()=>{
                if let Some(Err(error))=result{eprintln!("{}",json!({"event":"host_client_task_failed","error":error.to_string()}));}
            },
        }
    };
    accepting.store(false,Ordering::SeqCst);
    clients.abort_all();while clients.join_next().await.is_some(){}
    deliveries.abort_all();while deliveries.join_next().await.is_some(){}
    runtime.shutdown(&app).await;
    let _=crate::native::write_atomic(&status,json!({"status":"stopped","implementation":"native-rust-host",
        "pid":std::process::id(),"proc_pid":self_identity.proc_pid,"process_start_ticks":self_identity.start_ticks,
        "epoch":epoch,"error":result.as_ref().err()}).to_string().as_bytes());
    result
}
pub async fn proxy(config:&Config)->Result<()> {
    let name=channel(config)?;let expected=config_hash(config)?;
    let mut pipe=crate::unix_socket::connect(&name).await?;
    let executable=std::env::current_exe().map_err(|e|e.to_string())?;
    let peer=crate::unix_socket::verified_peer(&pipe,&executable)?;
    write_hello(&mut pipe,&json!({"protocol":1,"config_hash":expected})).await?;
    let accepted=tokio::time::timeout(Duration::from_secs(5),read_hello(&mut pipe)).await.map_err(|_|"host_handshake_deadline")??;
    peer.verify_current(&executable)?;
    if accepted["ok"]!=true||accepted["protocol"]!=1||accepted["config_hash"]!=expected||accepted["pid"]!=peer.pid{return Err("native_host_identity_mismatch".into());}
    let (mut read,mut write)=pipe.into_split();let mut input=tokio::io::stdin();let mut output=tokio::io::stdout();
    tokio::select!{
        result=tokio::io::copy(&mut input,&mut write)=>{result.map_err(|_|"frontend_input_closed")?;},
        result=tokio::io::copy(&mut read,&mut output)=>{result.map_err(|_|"frontend_output_closed")?;},
    }
    let _=output.flush().await;Ok(())
}

/// One explicit maintenance operation on the existing authenticated native IPC.
/// This is not an MCP method and cannot be selected through public HTTP input.
pub(crate) async fn local_client_reissue(config:&Config,request:crate::linux_oauth_gateway::LocalReissueRequest)->Result<Value> {
    request.validate()?;
    let name=channel(config)?;let expected=config_hash(config)?;
    let mut pipe=crate::unix_socket::connect(&name).await?;
    let executable=std::env::current_exe().map_err(|_|"native_host_executable_unavailable")?;
    let peer=crate::unix_socket::verified_peer(&pipe,&executable)?;
    write_hello(&mut pipe,&json!({"protocol":1,"config_hash":expected,
        "control":{"method":crate::linux_oauth_gateway::LOCAL_REISSUE_CONTROL,"request":request}})).await?;
    let accepted=tokio::time::timeout(Duration::from_secs(5),read_hello(&mut pipe)).await
        .map_err(|_|"host_handshake_deadline")??;
    peer.verify_current(&executable)?;
    if accepted["ok"]!=true||accepted["protocol"]!=1||accepted["config_hash"]!=expected
        ||accepted["pid"]!=peer.pid||accepted["control"]!=crate::linux_oauth_gateway::LOCAL_REISSUE_CONTROL {
        return Err("native_host_local_reissue_identity_mismatch".into());
    }
    let response=tokio::time::timeout(crate::linux_oauth_gateway::LOCAL_REISSUE_BUDGET+Duration::from_secs(5),read_hello(&mut pipe))
        .await.map_err(|_|"local_reissue_outcome_unknown_reconcile_same_operation")?
        .map_err(|_|"local_reissue_outcome_unknown_reconcile_same_operation")?;
    peer.verify_current(&executable)?;
    if response["control"]!=crate::linux_oauth_gateway::LOCAL_REISSUE_CONTROL {
        return Err("native_host_local_reissue_reply_invalid".into());
    }
    if response["ok"]==true {Ok(response["result"].clone())}
    else {Err(response["error"].as_str().unwrap_or("local_reissue_failed").to_owned())}
}

#[cfg(test)]
pub(crate) async fn test_local_reissue_connection(pipe:UnixStream,app:App,
    owner:crate::linux_oauth_gateway::LocalClientReissuer,accepting:Arc<AtomicBool>)->Result<()> {
    let expected=config_hash(&app.config)?;
    connection(pipe,app,expected,"fixture-epoch".into(),None,Some(ReissueAdmission{owner,accepting})).await
}
