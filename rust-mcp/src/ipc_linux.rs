use super::*;
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::UnixStream};
const MAX:usize=8*1024*1024;
async fn receive(pipe:&mut UnixStream)->Result<Value>{
    let n=pipe.read_u32_le().await.map_err(|_|"cell_channel_closed")?as usize;
    if n==0||n>MAX{return Err("cell_channel_frame_limit".into());}
    let mut bytes=vec![0;n];pipe.read_exact(&mut bytes).await.map_err(|_|"cell_channel_closed")?;
    serde_json::from_slice(&bytes).map_err(|_|"cell_channel_invalid_json".into())
}
async fn send(pipe:&mut UnixStream,value:&Value)->Result<()> {
    let bytes=serde_json::to_vec(value).map_err(|e|e.to_string())?;
    if bytes.len()>MAX{return Err("cell_channel_output_limit".into());}
    pipe.write_u32_le(bytes.len()as u32).await.map_err(|_|"cell_channel_closed")?;
    pipe.write_all(&bytes).await.map_err(|_|"cell_channel_closed")?;
    pipe.flush().await.map_err(|_|"cell_channel_closed".into())
}
pub async fn serve(broker:Broker)->Result<()> {
    let server=crate::unix_socket::Listener::bind(&broker.pipe)?;
    loop {
        let (mut connected,_)=server.inner.accept().await.map_err(|e|e.to_string())?;
        let broker=broker.clone();
        tokio::spawn(async move{
            let result:Result<Value>=async {
                let executable=std::env::current_exe().map_err(|e|e.to_string())?;
                let peer=crate::unix_socket::verified_peer(&connected,&executable)?;
                let request=tokio::time::timeout(std::time::Duration::from_secs(5),receive(&mut connected)).await.map_err(|_|"cell_request_deadline")??;
                let id=request["job_id"].as_str().ok_or("job_id_required")?.to_owned();
                peer.verify_current(&executable)?;
                let pending=broker.take(&id,peer.pid)?;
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
            let response=match result{Ok(v)=>v,Err(e)=>json!({"ok":false,"error":e})};
            let _=send(&mut connected,&response).await;
        });
    }
}
pub async fn drive(channel:&str,id:&str)->Result<Value>{
    checked_id(id)?;
    let mut pipe=crate::unix_socket::connect(channel).await?;
    let executable=std::env::current_exe().map_err(|e|e.to_string())?;
    let _peer=crate::unix_socket::verified_peer(&pipe,&executable)?;
    send(&mut pipe,&json!({"job_id":id})).await?;
    tokio::time::timeout(std::time::Duration::from_secs(730),receive(&mut pipe)).await.map_err(|_|"cell_driver_deadline".to_string())?
}
