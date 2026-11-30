//! A stable native task host and attach-only MCP frontend.
//! Transport disconnection ends that transport, not admitted jobs or task kernels.
use crate::{config::Config, files::hash_bytes, server::{App, Handler, RuntimeTasks}, Result};
use serde_json::{json, Value};

pub fn channel(config:&Config)->Result<String> {
    let state=config.state_dir.canonicalize().map_err(|_|"host_state_directory_unavailable")?;
    let root=config.runtime_root.canonicalize().map_err(|_|"host_runtime_directory_unavailable")?;
    let name=format!("{}|{}",state.display(),root.display());
    #[cfg(target_os="linux")]
    {Ok(crate::unix_socket::channel("host",&name))}
    #[cfg(not(target_os="linux"))]
    {let name=name.replace('\\',"/").to_lowercase();
    Ok(format!(r"\\.\pipe\runner-native-host-{}",&hash_bytes(name.as_bytes())[..32]))}
}
fn config_hash(config:&Config)->Result<String>{crate::scheduler::digest(&serde_json::to_value(config).map_err(|e|e.to_string())?)}

#[cfg(windows)]
mod windows {
    use super::*;
    use rmcp::ServiceExt;
    use std::{os::windows::io::AsRawHandle, time::Duration, sync::Arc};
    use tokio::{io::{AsyncReadExt, AsyncWriteExt},net::windows::named_pipe::{ServerOptions,ClientOptions,NamedPipeServer},sync::Semaphore,task::JoinSet};
    const HELLO_LIMIT:usize=4096;
    async fn read_hello<T:tokio::io::AsyncRead+Unpin>(pipe:&mut T)->Result<Value>{
        let count=pipe.read_u32_le().await.map_err(|_|"host_handshake_closed")? as usize;
        if count==0||count>HELLO_LIMIT{return Err("host_handshake_limit".into());}
        let mut bytes=vec![0;count];pipe.read_exact(&mut bytes).await.map_err(|_|"host_handshake_closed")?;
        serde_json::from_slice(&bytes).map_err(|_|"host_handshake_invalid".into())
    }
    async fn write_hello<T:tokio::io::AsyncWrite+Unpin>(pipe:&mut T,value:&Value)->Result<()> {
        let bytes=serde_json::to_vec(value).map_err(|e|e.to_string())?;
        if bytes.len()>HELLO_LIMIT{return Err("host_handshake_limit".into());}
        pipe.write_u32_le(bytes.len() as u32).await.map_err(|_|"host_handshake_closed")?;
        pipe.write_all(&bytes).await.map_err(|_|"host_handshake_closed")?;
        pipe.flush().await.map_err(|_|"host_handshake_closed".into())
    }
    async fn connection(mut pipe:NamedPipeServer,app:App,expected:String,epoch:String)->Result<()> {
        let peer=crate::platform::peer_pid(pipe.as_raw_handle())?;
        crate::platform::verify_local_peer(peer,&std::env::current_exe().map_err(|e|e.to_string())?)?;
        let hello=tokio::time::timeout(Duration::from_secs(5),read_hello(&mut pipe)).await.map_err(|_|"host_handshake_deadline")??;
        if hello["protocol"]!=1||hello["config_hash"]!=expected {return Err("host_configuration_or_protocol_mismatch".into());}
        write_hello(&mut pipe,&json!({"ok":true,"protocol":1,"epoch":epoch,"pid":std::process::id(),"config_hash":expected})).await?;
        let (read,write)=tokio::io::split(pipe);
        let service=Handler{app}.serve((read,write)).await.map_err(|e|e.to_string())?;
        service.waiting().await.map(|_|()).map_err(|e|e.to_string())
        // No task shutdown here. App and RuntimeTasks belong to the host, not this client.
    }
    fn create(name:&str,first:bool)->Result<NamedPipeServer>{
        let mut security=crate::platform::PipeSecurity::current_user()?;
        unsafe{ServerOptions::new().first_pipe_instance(first).reject_remote_clients(true).create_with_security_attributes_raw(name,security.raw())}.map_err(|e|format!("host_pipe_unavailable:{e}"))
    }
    pub async fn serve_host(app:App)->Result<()> {
        std::fs::create_dir_all(&app.config.state_dir).map_err(|e|e.to_string())?;
        let name=channel(&app.config)?;let expected=config_hash(&app.config)?;
        let mut listener=create(&name,true)?;
        let epoch=uuid::Uuid::new_v4().to_string();
        let status=app.config.state_dir.join("host.json");let stop=app.config.state_dir.join("host.stop");
        let mut runtime=RuntimeTasks::start(&app);
        let permits=Arc::new(Semaphore::new(8));let mut clients=JoinSet::new();
        let ready=json!({"status":"ready","implementation":"native-rust-host","pid":std::process::id(),"epoch":epoch,
            "channel":name,"config_hash":expected,"frontend_loss_stops_jobs":false});
        if let Err(error)=crate::native::write_atomic(&status,ready.to_string().as_bytes()){runtime.shutdown(&app).await;return Err(error);}
        let mut timer=tokio::time::interval(Duration::from_millis(100));
        let result=loop {
            tokio::select! {
                result=listener.connect()=>{
                    if let Err(e)=result {break Err(format!("host_accept_failed:{e}"));}
                    let connected=listener;
                    listener=match create(&name,false){Ok(p)=>p,Err(e)=>break Err(e)};
                    match permits.clone().try_acquire_owned(){
                        Ok(permit)=>{let app=app.clone();let expected=expected.clone();let epoch=epoch.clone();clients.spawn(async move{let _permit=permit;connection(connected,app,expected,epoch).await});},
                        Err(_)=>{drop(connected);}
                    }
                },
                _=timer.tick()=>{
                    if app.config.runtime_root.join(".runner_supervisor_stop").exists(){break Ok(());}
                    if let Ok(bytes)=std::fs::read(&stop){
                        if bytes.len()<=4096 && serde_json::from_slice::<Value>(&bytes).is_ok_and(|v|v["epoch"]==epoch){break Ok(());}
                    }
                },
                result=&mut runtime.execution=>{break Err(format!("host_executor_stopped:{result:?}"));},
                result=&mut runtime.ipc=>{break Err(format!("host_cell_channel_stopped:{result:?}"));},
                result=clients.join_next(), if !clients.is_empty()=>{
                    // A malformed or closed frontend is isolated from all others.
                    if let Some(Err(e))=result{eprintln!("{}",json!({"event":"host_client_task_failed","error":e.to_string()}));}
                },
            }
        };
        clients.abort_all();while clients.join_next().await.is_some(){}
        runtime.shutdown(&app).await;
        let stopped=json!({"status":"stopped","implementation":"native-rust-host","pid":std::process::id(),"epoch":epoch,"error":result.as_ref().err()});
        let _=crate::native::write_atomic(&status,stopped.to_string().as_bytes());result
    }

    /// Attach only. Never starts, discovers or replaces another host after a failed send.
    pub async fn proxy(config:&Config)->Result<()> {
        let name=channel(config)?;let expected=config_hash(config)?;
        let mut pipe=ClientOptions::new().open(&name).map_err(|e|format!("existing_native_host_unavailable_no_autostart:{e}"))?;
        let peer=crate::platform::server_peer_pid(pipe.as_raw_handle())?;
        crate::platform::verify_local_peer(peer,&std::env::current_exe().map_err(|e|e.to_string())?)?;
        write_hello(&mut pipe,&json!({"protocol":1,"config_hash":expected})).await?;
        let accepted=tokio::time::timeout(Duration::from_secs(5),read_hello(&mut pipe)).await.map_err(|_|"host_handshake_deadline")??;
        if accepted["ok"]!=true||accepted["protocol"]!=1||accepted["config_hash"]!=expected||accepted["pid"]!=peer{return Err("native_host_identity_mismatch".into());}
        let (mut read,mut write)=tokio::io::split(pipe);let mut input=tokio::io::stdin();let mut output=tokio::io::stdout();
        tokio::select!{
            r=tokio::io::copy(&mut input,&mut write)=>{r.map_err(|_|"frontend_input_closed")?;},
            r=tokio::io::copy(&mut read,&mut output)=>{r.map_err(|_|"frontend_output_closed")?;},
        }
        let _=output.flush().await;Ok(())
    }
}
#[cfg(windows)]pub use windows::{serve_host,proxy};
#[cfg(target_os="linux")]
#[path="host_linux.rs"]
mod linux;
#[cfg(target_os="linux")]pub use linux::{serve_host,proxy};
#[cfg(target_os="linux")]pub use linux::serve_host_with_events;
#[cfg(target_os="linux")]pub(crate) use linux::{serve_host_with_local_reissue,local_client_reissue};
#[cfg(target_os="linux")]pub(crate) use linux::serve_host_with_events_and_local_reissue;
#[cfg(all(target_os="linux",test))]pub(crate) use linux::test_local_reissue_connection;
#[cfg(not(any(windows,target_os="linux")))]pub async fn serve_host(_:App)->Result<()>{Err("native_host_unsupported".into())}
#[cfg(not(any(windows,target_os="linux")))]pub async fn proxy(_: &Config)->Result<()>{Err("native_host_unsupported".into())}
