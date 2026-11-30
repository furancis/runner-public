//! Attach-only stdio frontend; authenticates every HTTP request with issued OAuth.
use crate::Result;
use serde_json::Value;
use std::{fs, io::Write, os::unix::fs::OpenOptionsExt, path::Path};
use tokio::{io::{AsyncBufReadExt, AsyncWriteExt}, sync::watch};
use crate::local_credentials::{CredentialStore, Credentials};
#[cfg(test)]
use crate::local_credentials::{read, persist};
const REFRESH_UNCERTAIN:&str="local_oauth_refresh_outcome_unknown_reconnect_required";
// The loopback issuer only commits local state. Bound that exchange, without
// imposing this budget on potentially long MCP waits.
const REFRESH_TIMEOUT:std::time::Duration=std::time::Duration::from_secs(30);
async fn refresh(client:&reqwest::Client,base:&str,store:&CredentialStore,credentials:&mut Credentials)->Result<()> {
    let form=url::form_urlencoded::Serializer::new(String::new()).extend_pairs([("grant_type","refresh_token"),
        ("client_id",credentials.client_id.as_str()),("refresh_token",credentials.refresh_token.as_str())]).finish();
    credentials.refresh_pending=true;
    store.persist(credentials)?; // The caller holds this generation's existing credential flock.
    let response=match client.post(format!("{base}/token")).header("Content-Type","application/x-www-form-urlencoded")
        .timeout(REFRESH_TIMEOUT).body(form).send().await {
        Ok(response)=>response,
        // No connection was established, so the refresh token never left this
        // process and the issuer cannot have rotated. This is the reboot case:
        // the service and this frontend start together.
        Err(error) if error.is_connect()=>{
            credentials.refresh_pending=false;
            store.settle_refresh(credentials)?;
            return Err("local_runner_unavailable".into());
        }
        Err(_)=>return Err(REFRESH_UNCERTAIN.into()),
    };
    let status=response.status();
    let reply:Value=response.json().await.map_err(|_|REFRESH_UNCERTAIN)?;
    let refused=matches!((status,reply["error"].as_str()),
        (reqwest::StatusCode::UNAUTHORIZED,Some("invalid_client")) |
        (reqwest::StatusCode::BAD_REQUEST,Some("invalid_grant"|"invalid_request"|"invalid_target"|"unsupported_grant_type")));
    if refused {
        credentials.refresh_pending=false;
        store.settle_refresh(credentials)?;
        return Err("local_oauth_refresh_denied".into());
    }
    if status!=reqwest::StatusCode::OK || !reply["token_type"].as_str().is_some_and(|kind|kind.eq_ignore_ascii_case("Bearer"))
        || reply["scope"]!="ACCESS_VIEW_MANAGE_MCP_CONTENT" {return Err(REFRESH_UNCERTAIN.into());}
    let token=|name:&str|reply[name].as_str().filter(|value|!value.is_empty()&&value.len()<=4096&&value.bytes().all(|byte|byte.is_ascii_graphic()))
        .ok_or(REFRESH_UNCERTAIN).map(str::to_owned);
    let lifetime=reply["expires_in"].as_u64().filter(|seconds|(1..=3600).contains(seconds)).ok_or(REFRESH_UNCERTAIN)?;
    let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|REFRESH_UNCERTAIN)?.as_secs();
    let mut updated=credentials.clone();
    updated.access_token=token("access_token")?;updated.refresh_token=token("refresh_token")?;
    updated.expires_at=now.checked_add(lifetime).ok_or(REFRESH_UNCERTAIN)?;updated.refresh_pending=false;
    store.settle_refresh(&updated)?;
    *credentials=updated;
    Ok(())
}
async fn credentials_for_request(client:&reqwest::Client,base:&str,store:&CredentialStore,rejected:Option<&str>,cancelled:&watch::Receiver<bool>)->Result<Option<Credentials>> {
    // A waiting client must not block the async executor that holds the lock while refreshing.
    let lock=store.lock().await?;
    // A cancelled lock waiter must not start a new rotation. Once refresh has
    // started, keep this same tracked task alive through persistence.
    if *cancelled.borrow(){return Ok(None);}
    let mut credentials=store.read()?;
    if credentials.refresh_pending{return Err(REFRESH_UNCERTAIN.into());}
    let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|"clock_invalid")?.as_secs();
    if credentials.expires_at<=now || rejected.is_some_and(|token| token==credentials.access_token) {
        refresh(client,base,store,&mut credentials).await?;
    }
    drop(lock);
    Ok(Some(credentials))
}
/// Stateless (2026-07-28+) requests carry their own protocol in canonical `_meta`; that value, not the
/// session's initialize-negotiated one, is what the server checks against the header.
fn request_protocol(request:&Value,session:&str)->String {
    request.pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion").and_then(Value::as_str).unwrap_or(session).to_owned()
}
fn encode_header_value(value:&str)->String {
    use base64::{Engine,prelude::BASE64_STANDARD};
    let wrap=value.starts_with([' ','\t'])||value.ends_with([' ','\t'])||value.chars().any(|c|(c as u32)<0x20||(c as u32)>0x7E)
        ||(value.starts_with("=?base64?")&&value.ends_with("?="));
    if wrap&&!value.is_empty(){format!("=?base64?{}?=",BASE64_STANDARD.encode(value))}else{value.to_owned()}
}
/// SEP-2243 Mcp-Method / Mcp-Name, required from 2026-07-28 (rmcp `ProtocolVersion::STANDARD_HEADERS`).
fn standard_headers(request:&Value,version:&str)->Vec<(&'static str,String)> {
    let mut out=Vec::new();
    let Some(method)=request.get("method").and_then(Value::as_str) else {return out};
    if version<"2026-07-28"{return out;}
    out.push(("Mcp-Method",method.to_owned()));
    let key=match method {"tools/call"|"prompts/get"=>"name","resources/read"|"resources/subscribe"|"resources/unsubscribe"=>"uri","tasks/get"|"tasks/update"|"tasks/cancel"=>"taskId",_=>return out};
    if let Some(name)=request.pointer(&format!("/params/{key}")).and_then(Value::as_str){out.push(("Mcp-Name",encode_header_value(name)));}
    out
}
#[cfg(test)]
async fn forward(client:&reqwest::Client,base:&str,path:&Path,request:&Value,version:&str)->Result<Option<Value>> {
    let (_control,cancelled)=watch::channel(false);
    let store=CredentialStore::open(path)?;
    forward_controlled(client,base,&store,request,version,cancelled).await
}
#[cfg(test)]
pub(crate) async fn test_forward(client:&reqwest::Client,base:&str,path:&Path,request:&Value)->Result<Option<Value>> {
    forward(client,base,path,request,"2025-11-25").await
}
pub(crate) async fn forward_controlled(client:&reqwest::Client,base:&str,store:&CredentialStore,request:&Value,version:&str,mut cancelled:watch::Receiver<bool>)->Result<Option<Value>> {
    let version=request_protocol(request,version);
    let Some(mut credentials)=credentials_for_request(client,base,store,None,&cancelled).await? else{return Ok(None)};
    let send=|token:String| {
        let mut post=client.post(format!("{base}/mcp")).bearer_auth(token)
            .header("Accept","application/json, text/event-stream").header("MCP-Protocol-Version",version.as_str());
        for (name,value) in standard_headers(request,&version){post=post.header(name,value);}
        post.json(request).send()
    };
    if *cancelled.borrow(){return Ok(None);}
    store.check_current()?;
    let mut response=tokio::select! { biased;
        _=cancelled.wait_for(|value|*value)=>return Ok(None),
        response=send(credentials.access_token.clone())=>response.map_err(|_|"local_runner_unavailable")?,
    };
    if response.status()==reqwest::StatusCode::UNAUTHORIZED {
        let Some(current)=credentials_for_request(client,base,store,Some(&credentials.access_token),&cancelled).await? else{return Ok(None)};
        credentials=current;
        if *cancelled.borrow(){return Ok(None);}
        store.check_current()?;
        response=tokio::select! { biased;
            _=cancelled.wait_for(|value|*value)=>return Ok(None),
            response=send(credentials.access_token)=>response.map_err(|_|"local_runner_unavailable")?,
        };
    }
    if !response.status().is_success(){return Err(format!("local_runner_http_{}",response.status().as_u16()));}
    if request.get("id").is_none(){return Ok(None);}
    let body=tokio::select! { biased;
        _=cancelled.wait_for(|value|*value)=>return Ok(None),
        body=response.bytes()=>body.map_err(|_|"local_runner_response_unavailable")?,
    };
    Ok(Some(serde_json::from_slice(&body).map_err(|_|"local_runner_response_invalid")?))
}
pub async fn serve(path:&Path,port:u16)->Result<()> {
    let base=format!("http://127.0.0.1:{port}");
    let client=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().map_err(|_|"local_http_client_failed")?;
    serve_io(path,&base,&client,tokio::io::BufReader::new(tokio::io::stdin()),tokio::io::stdout()).await
}
async fn write_reply<W:tokio::io::AsyncWrite+Unpin>(stdout:&mut W,value:&Value)->Result<()> {
    stdout.write_all(value.to_string().as_bytes()).await.map_err(|_|"frontend_output_failed")?;
    stdout.write_all(b"\n").await.map_err(|_|"frontend_output_failed")?;
    stdout.flush().await.map_err(|_|"frontend_output_failed".into())
}
async fn serve_io<R:tokio::io::AsyncBufRead+Unpin,W:tokio::io::AsyncWrite+Unpin>(path:&Path,base:&str,client:&reqwest::Client,input:R,mut stdout:W)->Result<()> {
    let store=CredentialStore::open(path)?;
    let mut lines=input.lines();let mut protocol_version=String::from("2025-11-25");
    let mut tasks=tokio::task::JoinSet::new();let mut eof=false;
    let mut in_flight=std::collections::HashMap::<tokio::task::Id,(Option<Value>,watch::Sender<bool>)>::new();
    let result=async {
    loop {
        if eof && tasks.is_empty(){return Ok(());}
        tokio::select! {
            line=lines.next_line(), if !eof => {
                let Some(line)=line.map_err(|_|"frontend_input_failed")? else {eof=true;continue};
                if crate::context_ingress::validate(line.as_bytes()).is_err() {
                    write_reply(&mut stdout,&crate::context_ingress::invalid_request()).await?;continue;
                }
                let request:Value=match serde_json::from_str(&line){Ok(v)=>v,Err(_)=>{
                    write_reply(&mut stdout,&serde_json::json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}})).await?;continue;
                }};
                if request.get("method").and_then(Value::as_str)==Some("initialize") {
                    if let Some(version)=request.pointer("/params/protocolVersion").and_then(Value::as_str){protocol_version=version.to_owned();}
                    let (_control,cancelled)=watch::channel(false);
                    let result=forward_controlled(client,base,&store,&request,&protocol_version,cancelled).await;
                    let value=match result {Ok(v)=>v,Err(error)=>request.get("id").map(|id|serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":error}}))};
                    if let Some(value)=value {
                        if let Some(version)=value.pointer("/result/protocolVersion").and_then(Value::as_str){protocol_version=version.to_owned();}
                        write_reply(&mut stdout,&value).await?;
                    }
                    continue;
                }
                if request.get("method").and_then(Value::as_str)==Some("notifications/cancelled") {
                    if let Some(request_id)=request.pointer("/params/requestId") {
                        for (id,control) in in_flight.values() {
                            if id.as_ref()==Some(request_id) {let _=control.send(true);}
                        }
                    }
                }
                let request_id=request.get("id").cloned();
                let client=client.clone();let base=base.to_owned();let store=store.clone();let version=protocol_version.clone();
                let (control,cancelled)=watch::channel(false);
                let handle=tasks.spawn(async move {
                    match forward_controlled(&client,&base,&store,&request,&version,cancelled).await {
                        Ok(value)=>value,
                        Err(error)=>request.get("id").map(|id|serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":error}})),
                    }
                });
                in_flight.insert(handle.id(),(request_id,control));
            }
            result=tasks.join_next_with_id(), if !tasks.is_empty()=>{
                match result.ok_or("frontend_task_failed")? {
                    Ok((task_id,value))=>{
                        let cancelled=in_flight.remove(&task_id).is_some_and(|(_,control)|*control.borrow());
                        if !cancelled {if let Some(value)=value {write_reply(&mut stdout,&value).await?;}}
                    }
                    Err(error)=>{
                        in_flight.remove(&error.id());
                        return Err("frontend_task_failed".into());
                    }
                }
            }
        }
    }
    }.await;
    if result.is_err() {
        // Input/output failure ends frontend work but cannot erase a token pair
        // the issuer has already rotated. Stop MCP waits and drain rotations.
        for (_,control) in in_flight.values(){let _=control.send(true);}
        while tasks.join_next().await.is_some(){}
    }
    result
}

pub fn register_desktop(config:&Path,backup:&Path,executable:&Path,credentials:&Path)->Result<()> {
    let original=fs::read(config).map_err(|_|"desktop_config_unavailable")?;
    let mut value:Value=serde_json::from_slice(&original).map_err(|_|"desktop_config_invalid")?;
    if value.get("mcpServers").is_none(){value["mcpServers"]=serde_json::json!({});}
    let servers=value["mcpServers"].as_object_mut().ok_or("desktop_mcp_configuration_invalid")?;
    if servers.contains_key("runner-linux"){return Err("existing_desktop_runner_registration_preserved".into());}
    servers.insert("runner-linux".into(),serde_json::json!({"command":executable,"args":["local-proxy","--credentials",credentials,"--port","8798"]}));
    let mut backup_file=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(backup).map_err(|_|"desktop_backup_failed")?;
    backup_file.write_all(&original).and_then(|_|backup_file.sync_all()).map_err(|_|"desktop_backup_failed")?;
    if fs::read(config).map_err(|_|"desktop_config_unavailable")? != original {return Err("desktop_config_changed_retry_required".into());}
    let candidate=config.with_extension(format!("{}.tmp",uuid::Uuid::new_v4()));
    let mut output=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&candidate).map_err(|_|"desktop_config_write_failed")?;
    output.write_all(&serde_json::to_vec_pretty(&value).map_err(|_|"desktop_config_write_failed")?).and_then(|_|output.sync_all()).map_err(|_|"desktop_config_write_failed")?;
    fs::rename(&candidate,config).map_err(|_|"desktop_config_write_failed")?;
    if serde_json::from_slice::<Value>(&fs::read(config).map_err(|_|"desktop_readback_failed")?).map_err(|_|"desktop_readback_failed")? != value {
        return Err("desktop_readback_failed".into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "local_proxy_refresh_tests.rs"]
mod refresh_lifecycle;

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(flavor="multi_thread",worker_threads=2)]
    async fn independent_requests_and_rotation_survive_http_failures() {
        use axum::{extract::State,http::{HeaderMap,StatusCode},routing::post,Json,Router};
        use std::{future::IntoFuture,sync::{Arc,atomic::{AtomicUsize,Ordering}}};
        #[derive(Clone)] struct Fixture { entered:Arc<tokio::sync::Notify>, release:Arc<tokio::sync::Notify>, cancelled:Arc<tokio::sync::Notify>, refreshes:Arc<AtomicUsize> }
        async fn mcp(State(f):State<Fixture>,headers:HeaderMap,Json(v):Json<Value>)->(StatusCode,Json<Value>) {
            if headers.get("authorization").unwrap()=="Bearer stale" { return (StatusCode::UNAUTHORIZED,Json(Value::Null)); }
            match v["method"].as_str().unwrap() {
                "slow"=>{f.entered.notify_one();f.release.notified().await;},
                "fail"=>return (StatusCode::INTERNAL_SERVER_ERROR,Json(Value::Null)),
                "notifications/cancelled"=>f.cancelled.notify_one(),
                _=>{}
            }
            (StatusCode::OK,Json(serde_json::json!({"jsonrpc":"2.0","id":v["id"],"result":"ok"})))
        }
        async fn token(State(f):State<Fixture>)->Json<Value> {
            f.refreshes.fetch_add(1,Ordering::SeqCst);
            Json(serde_json::json!({"access_token":"current","refresh_token":"rotated","expires_in":3600,"token_type":"Bearer","scope":"ACCESS_VIEW_MANAGE_MCP_CONTENT"}))
        }
        let f=Fixture{entered:Arc::new(tokio::sync::Notify::new()),release:Arc::new(tokio::sync::Notify::new()),cancelled:Arc::new(tokio::sync::Notify::new()),refreshes:Arc::new(AtomicUsize::new(0))};
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let base=format!("http://{}",listener.local_addr().unwrap());
        let server=tokio::spawn(axum::serve(listener,Router::new().route("/mcp",post(mcp)).route("/token",post(token)).with_state(f.clone())).into_future());
        let root=tempfile::tempdir().unwrap();let path=root.path().join("client.json");
        persist(&path,&Credentials{client_id:"client".into(),access_token:"stale".into(),refresh_token:"refresh".into(),expires_at:u64::MAX,refresh_pending:false,reissue:None}).unwrap();
        let client=reqwest::Client::builder().no_proxy().build().unwrap();
        let slow=serde_json::json!({"jsonrpc":"2.0","id":1,"method":"slow"});
        let slow_call=forward(&client,&base,&path,&slow,"2025-11-25");
        let check=async {
            tokio::select! {
                _=f.entered.notified()=>{},
                _=tokio::time::sleep(std::time::Duration::from_secs(2))=>panic!("slow request never reached server after token rotation"),
            }
            let fast=serde_json::json!({"jsonrpc":"2.0","id":2,"method":"fast"});
            let response=forward(&client,&base,&path,&fast,"2025-11-25").await.unwrap().unwrap();
            assert_eq!(response["result"],"ok");f.release.notify_one();
        };
        let (first,())=tokio::join!(slow_call,check);assert_eq!(first.unwrap().unwrap()["result"],"ok");
        assert_eq!(f.refreshes.load(Ordering::SeqCst),1);assert_eq!(read(&path).unwrap().refresh_token,"rotated");
        let bad=serde_json::json!({"id":3,"method":"fail"});assert_eq!(forward(&client,&base,&path,&bad,"2025-11-25").await.unwrap_err(),"local_runner_http_500");
        let good=serde_json::json!({"id":4,"method":"fast"});assert_eq!(forward(&client,&base,&path,&good,"2025-11-25").await.unwrap().unwrap()["result"],"ok");
        let (mut input,server_input)=tokio::io::duplex(4096);let (server_output,output)=tokio::io::duplex(4096);
        let mut output=tokio::io::BufReader::new(output).lines();
        let frontend=serve_io(&path,&base,&client,tokio::io::BufReader::new(server_input),server_output);
        let exercise=async {
            input.write_all(b"invalid json\n").await.unwrap();
            let invalid:Value=serde_json::from_str(&output.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(invalid["error"]["code"],-32700);assert!(invalid["id"].is_null());
            input.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"slow\"}\n").await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2),f.entered.notified()).await.expect("slow request did not reach server");
            input.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":1}}\n").await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2),f.cancelled.notified()).await.expect("cancellation blocked behind request");
            input.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"fast\"}\n").await.unwrap();
            let fast=tokio::time::timeout(std::time::Duration::from_secs(2),output.next_line()).await.expect("frontend serialized requests").unwrap().unwrap();
            let fast:Value=serde_json::from_str(&fast).unwrap();assert_eq!(fast["id"],2);
            f.release.notify_one();
            input.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"fast\"}\n").await.unwrap();
            let reused:Value=serde_json::from_str(&output.next_line().await.unwrap().unwrap()).unwrap();assert_eq!(reused["id"],1);
            input.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"fail\"}\n").await.unwrap();
            let error:Value=serde_json::from_str(&output.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(error["id"],3);assert_eq!(error["error"]["code"],-32000);
            input.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"fast\"}\n").await.unwrap();
            let success:Value=serde_json::from_str(&output.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(success["id"],4);assert_eq!(success["result"],"ok");drop(input);
        };
        let (finished,())=tokio::join!(frontend,exercise);finished.unwrap();
        server.abort();
    }
    #[test]
    fn registration_preserves_existing_servers_and_refuses_overwrite() {
        let temp=tempfile::tempdir().unwrap();
        let config=temp.path().join("desktop.json");
        let original=serde_json::json!({"mcpServers":{"existing":{"command":"existing-command"}},"preferences":{"theme":"dark"}});
        fs::write(&config,original.to_string()).unwrap();
        let backup=temp.path().join("backup");
        register_desktop(&config,&backup,Path::new("/runner"),Path::new("/private-client")).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&fs::read(&backup).unwrap()).unwrap(),original);
        let result:Value=serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
        assert_eq!(result["mcpServers"]["existing"],original["mcpServers"]["existing"]);
        assert_eq!(result["preferences"],original["preferences"]);
        assert_eq!(result["mcpServers"]["runner-linux"]["command"],"/runner");
        assert!(register_desktop(&config,&temp.path().join("second-backup"),Path::new("/other"),Path::new("/other-client")).is_err());
        assert_eq!(serde_json::from_slice::<Value>(&fs::read(&config).unwrap()).unwrap(),result);
    }
}

#[cfg(test)] mod cancellation_proof {
 use super::*;
 use std::{sync::Arc,future::IntoFuture,time::Duration};
 use tokio::{io::{AsyncWriteExt,AsyncBufReadExt},sync::Notify};
 use rmcp::{ServerHandler,RoleServer,ErrorData,model::{CallToolRequestParams,CallToolResponse,CallToolResult},service::RequestContext,transport::streamable_http_server::{StreamableHttpService,StreamableHttpServerConfig,session::local::LocalSessionManager}};
 #[derive(Clone)] struct Handler { entered:Arc<Notify>, cancelled:Arc<Notify>, release:Arc<Notify> }
 impl ServerHandler for Handler {
  async fn call_tool(&self,request:CallToolRequestParams,ctx:RequestContext<RoleServer>)->std::result::Result<CallToolResponse,ErrorData>{
   if request.name=="fast" {return Ok(CallToolResult::success(vec![]).into())}
   self.entered.notify_one();tokio::select!{_ = ctx.ct.cancelled()=>{self.cancelled.notify_one();},_=self.release.notified()=>{}}
   Ok(CallToolResult::success(vec![]).into())
  }
 }
 async fn exercise_protocol(version:&'static str) {
  let h=Handler{entered:Arc::new(Notify::new()),cancelled:Arc::new(Notify::new()),release:Arc::new(Notify::new())};
  let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let port=listener.local_addr().unwrap().port();
  let cfg=StreamableHttpServerConfig::default().with_allowed_hosts([format!("127.0.0.1:{port}")]).enforce_origin_validation().with_legacy_session_mode(false).with_json_response(true).with_sse_keep_alive(None);
  let svc=StreamableHttpService::new({let h=h.clone();move||Ok(h.clone())},Arc::new(LocalSessionManager::default()),cfg);
  let server=tokio::spawn(axum::serve(listener,axum::Router::new().nest_service("/mcp",svc)).into_future());
  let temp=tempfile::tempdir().unwrap();let path=temp.path().join("credentials");persist(&path,&Credentials{client_id:"private-fixture".into(),access_token:"fixture".into(),refresh_token:"fixture".into(),expires_at:u64::MAX,refresh_pending:false,reissue:None}).unwrap();
  let client=reqwest::Client::builder().no_proxy().build().unwrap();let base=format!("http://127.0.0.1:{port}");
  let (mut tx,rx)=tokio::io::duplex(4096);let (out,read)=tokio::io::duplex(4096);let mut read=tokio::io::BufReader::new(read).lines();
  let front=serve_io(&path,&base,&client,tokio::io::BufReader::new(rx),out);
  let exercise=async {
   tx.write_all(format!("{}\n",serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":version,"capabilities":{},"clientInfo":{"name":"private-test","version":"1"}}})).as_bytes()).await.unwrap();
   let init:Value=serde_json::from_str(&read.next_line().await.unwrap().unwrap()).unwrap();assert_eq!(init["result"]["protocolVersion"],version);
   tx.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"wait\",\"arguments\":{}}}\n").await.unwrap();
   tokio::time::timeout(Duration::from_secs(2),h.entered.notified()).await.expect("handler absent");
   tx.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"fast\",\"arguments\":{}}}\n").await.unwrap();
   let independent:Value=serde_json::from_str(&tokio::time::timeout(Duration::from_secs(2),read.next_line()).await.unwrap().unwrap().unwrap()).unwrap();assert_eq!(independent["id"],5);
   tx.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":2}}\n").await.unwrap();
   tokio::time::timeout(Duration::from_secs(2),h.cancelled.notified()).await.expect("original handler cancellation was not observed");
   tx.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":999}}\n").await.unwrap();
   tx.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"fast\",\"arguments\":{}}}\n").await.unwrap();
   let reply:Value=serde_json::from_str(&tokio::time::timeout(Duration::from_secs(2),read.next_line()).await.unwrap().unwrap().unwrap()).unwrap();assert_eq!(reply["id"],4);
   tx.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fast\",\"arguments\":{}}}\n").await.unwrap();
   let reuse:Value=serde_json::from_str(&tokio::time::timeout(Duration::from_secs(2),read.next_line()).await.unwrap().unwrap().unwrap()).unwrap();assert_eq!(reuse["id"],2);
   assert!(tokio::time::timeout(Duration::from_millis(300),read.next_line()).await.is_err(),"cancelled request emitted a late reply");drop(tx);
  };
  let (r,())=tokio::join!(front,exercise);r.unwrap();
  let pending=tokio::spawn({let client=client.clone();let url=format!("{base}/mcp");async move{client.post(url).header("MCP-Protocol-Version",version.to_owned()).header("Accept","application/json, text/event-stream").json(&serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"wait","arguments":{}}})).send().await}});
  tokio::time::timeout(Duration::from_secs(2),h.entered.notified()).await.unwrap();pending.abort();
  tokio::time::timeout(Duration::from_secs(2),h.cancelled.notified()).await.expect("disconnect positive control failed");
  server.abort();println!("version={version}; notification_cancelled_original=true; disconnect_cancelled_original=true");
 }
 #[tokio::test(flavor="multi_thread",worker_threads=2)] async fn legacy(){exercise_protocol("2025-06-18").await}
 #[tokio::test(flavor="multi_thread",worker_threads=2)] async fn current_stdio(){exercise_protocol("2025-11-25").await}

}

#[cfg(test)] mod stateless_headers {
 use super::*;
 use axum::{extract::State,http::{HeaderMap,StatusCode},routing::post,Json,Router};
 use std::{future::IntoFuture,sync::{Arc,Mutex}};
 use tokio::io::{AsyncWriteExt,AsyncBufReadExt};
 type Seen=Arc<Mutex<Vec<(Value,Vec<Option<String>>)>>>;
 async fn mcp(State(seen):State<Seen>,h:HeaderMap,Json(v):Json<Value>)->(StatusCode,Json<Value>) {
  let g=|n:&str|h.get(n).map(|x|x.to_str().unwrap().to_owned());
  let version=g("mcp-protocol-version").unwrap();
  // Mirror the real gateway: header must equal canonical _meta protocol, and 2026 needs method(+name) headers.
  if let Some(m)=v.pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion").and_then(Value::as_str){
   if m!=version {return (StatusCode::BAD_REQUEST,Json(serde_json::json!({"error":{"code":-32020}})));}
   let method=v["method"].as_str().unwrap();
   if g("mcp-method").as_deref()!=Some(method){return (StatusCode::BAD_REQUEST,Json(Value::Null));}
  }
  seen.lock().unwrap().push((v.clone(),vec![Some(version),g("mcp-method"),g("mcp-name")]));
  let result=if v["method"]=="initialize"{serde_json::json!({"protocolVersion":"2025-11-25"})}else{serde_json::json!("ok")};
  (StatusCode::OK,Json(serde_json::json!({"jsonrpc":"2.0","id":v["id"],"result":result})))
 }
 #[tokio::test(flavor="multi_thread",worker_threads=2)]
 async fn stateless_requests_use_their_own_protocol_and_standard_headers() {
  let seen:Seen=Default::default();
  let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let base=format!("http://{}",listener.local_addr().unwrap());
  let server=tokio::spawn(axum::serve(listener,Router::new().route("/mcp",post(mcp)).with_state(seen.clone())).into_future());
  let temp=tempfile::tempdir().unwrap();let path=temp.path().join("c");
  persist(&path,&Credentials{client_id:"fixture".into(),access_token:"fixture".into(),refresh_token:"fixture".into(),expires_at:u64::MAX,refresh_pending:false,reissue:None}).unwrap();
  let client=reqwest::Client::builder().no_proxy().build().unwrap();
  let meta=serde_json::json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"x":1},"keep":"me"});
  let reqs=[
   serde_json::json!({"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"runner_ping","arguments":{"k":1},"_meta":meta}}),
   serde_json::json!({"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"skill://x/SKILL.md","_meta":meta}}),
   serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":meta}}),
   serde_json::json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9,"_meta":meta}}),
  ];
  let (mut tx,rx)=tokio::io::duplex(8192);let (out,read)=tokio::io::duplex(8192);let mut read=tokio::io::BufReader::new(read).lines();
  let front=serve_io(&path,&base,&client,tokio::io::BufReader::new(rx),out);
  let drive=async {
   for r in &reqs{tx.write_all(format!("{r}\n").as_bytes()).await.unwrap();}
   let mut ids=vec![];for _ in 0..3{let v:Value=serde_json::from_str(&read.next_line().await.unwrap().unwrap()).unwrap();assert_eq!(v["result"],"ok","{v}");ids.push(v["id"].clone());}
   assert!(ids.contains(&serde_json::json!("a"))&&ids.contains(&serde_json::json!(2))&&ids.contains(&serde_json::json!(3)));
   // legacy path: initialize negotiates 2025-11-25, later request has no _meta and sends no standard headers.
   tx.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}\n").await.unwrap();
   let init:Value=serde_json::from_str(&read.next_line().await.unwrap().unwrap()).unwrap();assert_eq!(init["result"]["protocolVersion"],"2025-11-25");
   tx.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"legacy\"}}\n").await.unwrap();
   let v:Value=serde_json::from_str(&read.next_line().await.unwrap().unwrap()).unwrap();assert_eq!(v["result"],"ok");
   drop(tx);
  };
  let (r,())=tokio::join!(front,drive);r.unwrap();
  let seen=seen.lock().unwrap();
  let find=|m:&str,id:Option<Value>|seen.iter().find(|(v,_)|v["method"]==m&&id.as_ref().map_or(true,|i|&v["id"]==i)).unwrap().clone();
  let (body,h)=find("tools/call",Some(serde_json::json!("a")));
  assert_eq!(h,vec![Some("2026-07-28".into()),Some("tools/call".into()),Some("runner_ping".into())]);
  assert_eq!(body["params"]["_meta"],meta);assert_eq!(body["params"]["arguments"],serde_json::json!({"k":1}));
  assert_eq!(find("resources/read",None).1,vec![Some("2026-07-28".into()),Some("resources/read".into()),Some("skill://x/SKILL.md".into())]);
  assert_eq!(find("tools/list",None).1,vec![Some("2026-07-28".into()),Some("tools/list".into()),None]);
  assert_eq!(find("notifications/cancelled",None).1[..2],[Some("2026-07-28".into()),Some("notifications/cancelled".into())]);
  assert_eq!(find("tools/call",Some(serde_json::json!(11))).1,vec![Some("2025-11-25".into()),None,None]);
  assert_eq!(encode_header_value("a b"),"a b");assert!(encode_header_value("é").starts_with("=?base64?"));
  server.abort();
 }

 #[tokio::test]
 async fn raw_stdio_context_duplicates_never_reach_http_and_legacy_continues() {
  use axum::{extract::State,routing::post,Json,Router};
  use std::path::PathBuf;
  async fn mcp(State(database):State<PathBuf>,Json(request):Json<Value>)->Json<Value> {
   rusqlite::Connection::open(database).unwrap().execute("INSERT INTO effects(name,payload) VALUES (?1,?2)",
    [request["params"]["name"].as_str().unwrap(),&request.to_string()]).unwrap();
   Json(serde_json::json!({"jsonrpc":"2.0","id":request["id"],"result":{}}))
  }
  let root=tempfile::tempdir().unwrap();let database=root.path().join("effects.db");
  rusqlite::Connection::open(&database).unwrap().execute("CREATE TABLE effects(name TEXT,payload TEXT)",[]).unwrap();
  let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let base=format!("http://{}",listener.local_addr().unwrap());
  let router=Router::new().route("/mcp",post(mcp)).with_state(database.clone());
  let server=tokio::spawn(async move{axum::serve(listener,router).await.unwrap()});
  let path=root.path().join("client.json");persist(&path,&Credentials{client_id:"ingress-fixture".into(),
   access_token:"synthetic-ingress-access".into(),refresh_token:"synthetic-ingress-refresh".into(),expires_at:u64::MAX,refresh_pending:false,reissue:None}).unwrap();
  let client=reqwest::Client::builder().no_proxy().build().unwrap();
  let (mut input,rx)=tokio::io::duplex(8192);let (tx,output)=tokio::io::duplex(8192);
  let front=serve_io(&path,&base,&client,tokio::io::BufReader::new(rx),tx);
  let drive=async {
   let mut lines=tokio::io::BufReader::new(output).lines();
   input.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"runner_rpc_call\",\"arguments\":{\"method\":\"runner.context.notify\",\"params\":{\"content\":{\"human_source_ref\":\"first\",\"human_source_ref\":\"second\"}}}}}\n").await.unwrap();
   let reply:Value=serde_json::from_str(&tokio::time::timeout(std::time::Duration::from_secs(5),lines.next_line()).await.unwrap().unwrap().unwrap()).unwrap();
   assert_eq!(reply["error"]["code"],-32600);
   assert_eq!(rusqlite::Connection::open(&database).unwrap().query_row("SELECT count(*) FROM effects",[],|r|r.get::<_,i64>(0)).unwrap(),0);
   input.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"runner_ping\",\"arguments\":{\"old\":1,\"old\":2}}}\n").await.unwrap();
   let reply:Value=serde_json::from_str(&tokio::time::timeout(std::time::Duration::from_secs(5),lines.next_line()).await.unwrap().unwrap().unwrap()).unwrap();
   assert_eq!(reply["id"],2);assert!(reply.get("result").is_some());drop(input);
  };
  let (result,())=tokio::join!(front,drive);result.unwrap();
  let connection=rusqlite::Connection::open(&database).unwrap();
  let (name,payload):(String,String)=connection.query_row("SELECT name,payload FROM effects",[],|row|Ok((row.get(0)?,row.get(1)?))).unwrap();
  assert_eq!(name,"runner_ping");assert_eq!(serde_json::from_str::<Value>(&payload).unwrap()["params"]["arguments"]["old"],2);
  assert_eq!(connection.query_row("SELECT count(*) FROM effects",[],|row|row.get::<_,i64>(0)).unwrap(),1);
  server.abort();
 }
}
