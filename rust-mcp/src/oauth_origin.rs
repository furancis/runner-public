//! Request-bound authentication for the maintained MCP HTTP transport.
use crate::{
    Result,
    linux_oauth_grants::LinuxOAuthGrantOwner,
    server::{App, Handler},
};
use axum::{
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::Response,
};
use rmcp::{
    RoleServer, ServerHandler,
    model::*,
    service::RequestContext,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use std::sync::Arc;

#[derive(Clone)]
struct EventDiscovery {
    grants:Arc<LinuxOAuthGrantOwner>,
    worker:Arc<crate::linux_events::NativeLinuxEventWorker>,
}

/// rmcp's typed capability has no Events field. Extend only the JSON discovery
/// response for this authenticated request, using the native bridge's exact
/// capability adapter. Tools, event results and streaming bodies are unchanged.
async fn advertise_events(State(state):State<EventDiscovery>,request:Request,next:Next)->Response {
    let Some(discovery)=request.extensions().get::<crate::context_ingress::DiscoveryRequest>().cloned()
        else {return next.run(request).await;};
    let Ok(authority)=state.grants.current_request() else {return next.run(request).await;};
    if !state.worker.oauth_events_available(&authority) {return next.run(request).await;}
    let response=next.run(request).await;
    if !response.status().is_success() || !response.headers().get("content-type")
        .and_then(|value|value.to_str().ok()).is_some_and(|value|value.starts_with("application/json")) {return response;}
    let (mut parts,body)=response.into_parts();
    let bytes=match axum::body::to_bytes(body,crate::native_events::AdapterLimits::default().max_result_bytes).await {
        Ok(bytes)=>bytes,
        Err(_)=>return Response::builder().status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(axum::body::Body::from("event_discovery_response_unavailable")).unwrap(),
    };
    let mut message=match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(value)=>value,
        Err(_)=>return Response::from_parts(parts,axum::body::Body::from(bytes)),
    };
    if message["id"]!=discovery.id || !message["result"].is_object()
        || !state.worker.oauth_events_available(&authority) {
        return Response::from_parts(parts,axum::body::Body::from(bytes));
    }
    match crate::native_events::add_events_capability(message["result"].take()) {
        Ok(result)=>message["result"]=result,
        Err(_)=>{message=serde_json::json!({"jsonrpc":"2.0","id":discovery.id,
            "error":{"code":-32603,"message":"event_discovery_response_invalid"}});},
    }
    let encoded = message.to_string();
    if encoded.len() > crate::native_events::AdapterLimits::default().max_result_bytes {
        return Response::builder().status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(axum::body::Body::from("event_discovery_response_unavailable")).unwrap();
    }
    parts.headers.remove("content-length");
    Response::from_parts(parts,axum::body::Body::from(encoded))
}

fn bearer(headers: &HeaderMap) -> Result<String> {
    let mut values = headers.get_all("authorization").iter();
    let value = values
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or("oauth_bearer_required")?;
    if values.next().is_some()
        || value.is_empty()
        || value.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err("oauth_bearer_required".into());
    }
    Ok(value.to_owned())
}

async fn authenticate(
    State(grants): State<Arc<LinuxOAuthGrantOwner>>,
    request: Request,
    next: Next,
) -> Response {
    let denied = || {
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("WWW-Authenticate", "Bearer")
            .header("Cache-Control", "no-store")
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let Ok(token) = bearer(request.headers()) else {
        return denied();
    };
    grants
        .with_bearer(&token, async { Ok(next.run(request).await) })
        .await
        .unwrap_or_else(|_| denied())
}

#[derive(Clone)]
struct AuthenticatedHandler {
    inner: Handler,
    grants: Arc<LinuxOAuthGrantOwner>,
    context_worker: Option<Arc<crate::linux_events::NativeLinuxEventWorker>>,
    pending_context: Option<Arc<crate::pending_context::PendingContextHost>>,
}
impl ServerHandler for AuthenticatedHandler {
    fn get_info(&self) -> ServerConfig {
        self.inner.get_info()
    }
    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.inner.get_tool(name)
    }
    async fn initialize(&self, request:InitializeRequestParams, context:RequestContext<RoleServer>) -> std::result::Result<InitializeResult,rmcp::ErrorData> {
        self.inner.initialize(request,context).await
    }
    async fn discover(&self, context:RequestContext<RoleServer>) -> std::result::Result<DiscoverResult,rmcp::ErrorData> {
        let token=request_token(&context)?;
        self.grants.with_bearer(&token,async {Ok(self.inner.discover(context).await)}).await
            .map_err(|_|rmcp::ErrorData::invalid_request("oauth_request_no_longer_current",None))?
    }
    async fn list_skills(&self, params:Option<PaginatedRequestParams>, context:RequestContext<RoleServer>) -> std::result::Result<ListSkillsResult,rmcp::ErrorData> {
        let token=request_token(&context)?;
        self.grants.with_bearer(&token,async {Ok(self.inner.list_skills(params,context).await)}).await
            .map_err(|_|rmcp::ErrorData::invalid_request("oauth_request_no_longer_current",None))?
    }
    async fn get_skill(&self, request:GetSkillRequestParams, context:RequestContext<RoleServer>) -> std::result::Result<GetSkillResult,rmcp::ErrorData> {
        let token=request_token(&context)?;
        self.grants.with_bearer(&token,async {Ok(self.inner.get_skill(request,context).await)}).await
            .map_err(|_|rmcp::ErrorData::invalid_request("oauth_request_no_longer_current",None))?
    }
    async fn read_resource(&self, request:ReadResourceRequestParams, context:RequestContext<RoleServer>) -> std::result::Result<ReadResourceResponse,rmcp::ErrorData> {
        let token=request_token(&context)?;
        self.grants.with_bearer(&token,async {Ok(self.inner.read_resource(request,context).await)}).await
            .map_err(|_|rmcp::ErrorData::invalid_request("oauth_request_no_longer_current",None))?
    }
    async fn list_tools(
        &self,
        params: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> std::result::Result<ListToolsResult, rmcp::ErrorData> {
        self.inner.list_tools(params, context).await
    }
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        mut context: RequestContext<RoleServer>,
    ) -> std::result::Result<CallToolResponse, rmcp::ErrorData> {
        // RMCP spawns its handler task: re-enter scope from this request's actual
        // HTTP Parts, never MCP metadata or a session-wide authentication flag.
        let token = context
            .extensions
            .get::<axum::http::request::Parts>()
            .ok_or_else(|| rmcp::ErrorData::invalid_request("oauth_http_request_required", None))
            .and_then(|parts| {
                bearer(&parts.headers)
                    .map_err(|_| rmcp::ErrorData::invalid_request("oauth_bearer_required", None))
            })?;
        self.grants
            .with_bearer(&token, async {
                if request.name == "runner_resident_repl" {
                    context.extensions.insert(self.grants.current_request()?);
                }
                let args = serde_json::Value::Object(request.arguments.clone().unwrap_or_default());
                let receive = match request.name.as_ref() {
                    "runner_context_receive" => Some(args.clone()),
                    "runner_rpc_call" if args["method"] == "runner.context.receive" =>
                        Some(args.get("params").cloned().unwrap_or_else(|| serde_json::json!({}))),
                    _ => None,
                };
                if let Some(params) = receive {
                    let Some(host) = &self.pending_context else {
                        return Ok(crate::agent_context::tool_response(Err("context_receiver_unbound".into())));
                    };
                    let authority = self.grants.current_request()?;
                    return Ok(match crate::context_receive::receive(&self.inner.app, host, authority, params, &context).await {
                        Ok(response) => Ok(response),
                        Err(error) => crate::agent_context::tool_response(Err(error)),
                    });
                }
                if let Some(worker) = &self.context_worker
                    && let Some((method, params)) = crate::agent_context::tool_request(&request.name, &args)
                {
                    let authority = self.grants.current_request()?;
                    let result = tokio::select! {
                        biased;
                        _ = context.ct.cancelled() => Err("context_call_cancelled_reconcile_same_message_id".into()),
                        result = worker.context_from_oauth(authority, method, params) => result,
                    };
                    return Ok(crate::agent_context::tool_response(result));
                }
                // Existing agents become discoverable while their actual
                // job-result call is pending. Failure to bind a receiver must
                // not change the ordinary result or steal another live wait.
                if request.name == "runner_job_result"
                    && args["wait_seconds"].as_f64().is_some_and(|wait| wait > 0.0)
                    && let (Some(host), Some(job_id)) = (&self.pending_context, args["job_id"].as_str())
                {
                    let pending = self.grants.current_request().ok().and_then(|authority|
                        crate::context_receive::begin_for_job(&self.inner.app, host, authority, job_id, &context).ok());
                    if let Some(pending) = pending {
                        let cancellation = context.ct.clone();
                        let result = tokio::select! {
                            biased;
                            _ = cancellation.cancelled() => Err(rmcp::ErrorData::internal_error("Runner result request cancelled", None)),
                            result = self.inner.call_tool(request, context) => result,
                        };
                        return Ok(result.map(|response| pending.seal_tool_response(response)));
                    }
                }
                Ok(self.inner.call_tool(request, context).await)
            })
            .await
            .map_err(|_| {
                rmcp::ErrorData::invalid_request("oauth_request_no_longer_current", None)
            })?
    }
    async fn on_custom_request(&self,request:CustomRequest,context:RequestContext<RoleServer>)
        ->std::result::Result<CustomResult,rmcp::ErrorData> {
        let Some(worker)=self.context_worker.as_ref().filter(|_|crate::native_events::EVENT_METHODS.contains(&request.method.as_str()))
            else {return Err(rmcp::ErrorData::new(rmcp::model::ErrorCode::METHOD_NOT_FOUND,"Event method not found",None));};
        let token=request_token(&context)?;
        self.grants.with_bearer(&token,async {
            let authority=self.grants.current_request()?;
            let result=tokio::select! {
                biased;
                _=context.ct.cancelled()=>Err(rmcp::ErrorData::internal_error("Event operation cancelled; reconcile before retrying",None)),
                result=worker.events_from_oauth(authority,&request.method,request.params)=>result,
            };
            Ok(result.map(CustomResult::new))
        }).await.map_err(|_|rmcp::ErrorData::invalid_request("oauth_request_no_longer_current",None))?
    }
}
fn request_token(context:&RequestContext<RoleServer>)->std::result::Result<String,rmcp::ErrorData> {
    context.extensions.get::<axum::http::request::Parts>()
        .ok_or_else(||rmcp::ErrorData::invalid_request("oauth_http_request_required",None))
        .and_then(|parts|bearer(&parts.headers).map_err(|_|rmcp::ErrorData::invalid_request("oauth_bearer_required",None)))
}

pub(crate) fn router(
    app: App,
    grants: Arc<LinuxOAuthGrantOwner>,
    port: u16,
    issuer: &str,
    public_hosts: &[String],
) -> Result<axum::Router> {
    router_inner(app, grants, port, issuer, public_hosts, None, None)
}

/// Host-only composition of the same Events worker and existing owner cadence.
/// This exposes subscription transport, not a receiving-agent binding or proof.
/// The ordinary production constructor remains unbound.
pub(crate) fn router_with_events(
    app: App,
    grants: Arc<LinuxOAuthGrantOwner>,
    port: u16,
    issuer: &str,
    public_hosts: &[String],
    events: &crate::linux_events::LinuxEvents,
) -> Result<axum::Router> {
    router_inner(app, grants, port, issuer, public_hosts, Some(events.context_worker()), None)
}

/// One installed worker and pending-response receiver, sharing the incumbent
/// delivery cadence. The receiver is created only by trusted host composition.
pub(crate) fn router_with_context(
    app: App, grants: Arc<LinuxOAuthGrantOwner>, port: u16, issuer: &str,
    public_hosts: &[String], events: &crate::linux_events::LinuxEvents,
    pending_context: Arc<crate::pending_context::PendingContextHost>,
) -> Result<axum::Router> {
    router_inner(app, grants, port, issuer, public_hosts, Some(events.context_worker()), Some(pending_context))
}

fn router_inner(
    app: App,
    grants: Arc<LinuxOAuthGrantOwner>,
    port: u16,
    issuer: &str,
    public_hosts: &[String],
    context_worker: Option<Arc<crate::linux_events::NativeLinuxEventWorker>>,
    pending_context: Option<Arc<crate::pending_context::PendingContextHost>>,
) -> Result<axum::Router> {
    let event_discovery=context_worker.clone().map(|worker|EventDiscovery{grants:grants.clone(),worker});
    let handler = AuthenticatedHandler {
        inner: Handler { app },
        grants: grants.clone(),
        context_worker,
        pending_context,
    };
    let issuer = url::Url::parse(issuer).map_err(|_| "oauth_issuer_invalid")?;
    let authority = issuer[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
    // Published gateway names can differ from the OAuth issuer, for example
    // when the edge proxy preserves the Tailscale Funnel Host header.
    let mut hosts = vec![
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        authority,
    ];
    let mut origins = vec![
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
        issuer.origin().ascii_serialization(),
    ];
    for host in public_hosts {
        let parsed = url::Url::parse(&format!("https://{host}"))
            .map_err(|_| "oauth_public_host_invalid")?;
        if parsed.host_str().is_none()
            || parsed.path() != "/"
            || host.contains(['/', '\\', '@', '?', '#', '*', '%'])
            || host.ends_with(':')
            || host.bytes().any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        {
            return Err("oauth_public_host_invalid".into());
        }
        hosts.push(host.clone());
        origins.push(parsed.origin().ascii_serialization());
    }
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(hosts)
        .with_allowed_origins(origins)
        .enforce_origin_validation()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(None);
    let max_request_body_bytes = config.max_request_body_bytes;
    let service = StreamableHttpService::new(
        move || Ok(handler.clone()),
        Arc::new(LocalSessionManager::default()),
        config,
    );
    let mut router=axum::Router::new().nest_service("/mcp",service);
    if let Some(state)=event_discovery {router=router.layer(middleware::from_fn_with_state(state,advertise_events));}
    Ok(router
        .layer(middleware::from_fn_with_state(max_request_body_bytes, crate::context_ingress::http))
        .layer(middleware::from_fn_with_state(grants, authenticate)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{fs, os::unix::fs::PermissionsExt};
    // Uses the canonical owner and native executor with a disposable Dispatch store.
    // The harness runs this only in the delegated Runner service cgroup.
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
    #[tokio::test(flavor="multi_thread",worker_threads=2)]
    #[ignore="requires canonical Control Plane source and delegated cgroup"]
    async fn authenticated_http_native_mutation_requires_request_scope_and_revocation() {
        http_write_roundtrip(false,false).await;
    }
    /// The EXACT production constructor (`App::production_with_authority`, NativeProduction, real queue dirs,
    /// canonical Dispatch store, owner, grant and epoch). No `human_source` is supplied: a valid grant writes
    /// and the bytes are read back independently; no bearer or a revoked grant leaves the file untouched.
    #[tokio::test(flavor="multi_thread",worker_threads=2)]
    #[ignore="requires canonical Control Plane source and delegated cgroup"]
    async fn production_constructor_admits_without_human_source_and_denies_missing_or_revoked_grant() {
        http_write_roundtrip(true,false).await;
    }
    #[tokio::test(flavor="multi_thread",worker_threads=4)]
    #[ignore="requires canonical Control Plane source and delegated cgroup"]
    async fn resident_repl_http_effects_and_stop() {
        http_write_roundtrip(true,true).await;
    }
    async fn http_write_roundtrip(production:bool,resident:bool) {
        let temp=tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(),fs::Permissions::from_mode(0o700)).unwrap();
        let control=std::path::PathBuf::from(std::env::var_os("RUNNER_DISPATCH_TEST_CONTROL_PLANE").unwrap());
        let output=std::process::Command::new("/usr/bin/python3").args(["-I","-B","-c",SETUP])
            .arg(&control).arg(temp.path().join("dispatch.db")).output().unwrap();
        assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        let context:Value=serde_json::from_slice(&output.stdout).unwrap();
        let state=temp.path().join("oauth.json");let token="synthetic-http-write-token";
        let key=hex::encode(Sha256::digest(token.as_bytes()));
        let other="synthetic-resident-other-token";
        let other_key=hex::encode(Sha256::digest(other.as_bytes()));
        let expires=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()+3600;
        let client_spec=json!({"redirects":["https://claude.ai/api/mcp/auth_callback"],"secret_hash":null,"auth_method":"none"});
        let database=json!({"owner_key":"synthetic-owner-key-for-http-test","clients":{"test-client":client_spec,"other-client":client_spec},
            "tokens":{(key):{"client":"test-client","kind":"access","family":"fixture","expires":expires},
                (other_key):{"client":"other-client","kind":"access","family":"other","expires":expires}},"passkeys":[]});
        fs::write(&state,database.to_string()).unwrap();fs::set_permissions(&state,fs::Permissions::from_mode(0o600)).unwrap();
        let grants=Arc::new(LinuxOAuthGrantOwner::from_host(state.clone(),"https://runner.example".into(),unsafe{libc::geteuid()}).unwrap());
        let task=context["snapshot"]["taskId"].as_str().unwrap().to_owned();
        let authority=crate::LinuxExecutionAuthority::from_host(temp.path().join("dispatch.db"),"/usr/bin/python3".into(),
            control.join("tools/claude-code-context-relay/pi-durable/owner_bridge.py"),task,Some("Harbour".into()),move||Ok(context.clone())).unwrap().with_provider(grants.clone());
        let authority=if resident{authority.pin_current().unwrap()}else{authority};
        let mode=if production{"native_production"}else{"native_qualification"};
        if production{for d in ["inbox","outbox","archive"]{fs::create_dir(temp.path().join(d)).unwrap();}}
        let config:crate::config::Config=serde_json::from_value(json!({"execution_mode":mode,"schema_version":1,
            "runtime_root":temp.path(),"state_dir":temp.path().join("state"),"default_cwd":temp.path(),
            "codex_config":temp.path().join("unused"),"alias_identity":temp.path().join("unused-alias"),
            "max_kernels":0,"idle_seconds":0,"kernel_memory_mib":128,"kernel_process_limit":16,
            "decision":{"base_url":"http://127.0.0.1:1","token_file":temp.path().join("unused-token"),"expected_implementation":"native-rust","timeout_ms":1000}})).unwrap();
        let app=if production{App::production_with_authority(config,temp.path().join("config"),authority).unwrap()}
            else{App::qualification_with_authority(config,temp.path().join("config"),authority).unwrap()};
        let scheduler=app.scheduler.clone();
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let port=listener.local_addr().unwrap().port();
        let router=router(app,grants,port,"https://runner.example",&[]).unwrap();
        let (stop,stopped)=tokio::sync::oneshot::channel();
        let server=tokio::spawn(async move {axum::serve(listener,router).with_graceful_shutdown(async {let _=stopped.await;}).await.unwrap();});
        let client=reqwest::Client::builder().no_proxy().build().unwrap();let url=format!("http://127.0.0.1:{port}/mcp");
        if resident {
            resident_roundtrip(&client,&url,temp.path(),&scheduler,token,other,&state,&database).await;
            stop.send(()).unwrap();server.await.unwrap();scheduler.shutdown_native().await;
            return;
        }
        let file=temp.path().join("effect.txt");
        let write=json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"machine_write_text","arguments":{"job_id":"oauth-http-write","task":"Exact file write","path":file,"content":"independent oauth effect","wait_seconds":5}}});
        let response=client.post(&url).bearer_auth(token).header("Accept","application/json, text/event-stream").header("MCP-Protocol-Version","2025-11-25").json(&write).send().await.unwrap();
        let status=response.status();let body:Value=response.json().await.unwrap();
        assert_eq!(status,StatusCode::OK,"{body}");assert!(body.to_string().contains(r#"\"success\":true"#),"{body}");
        assert_eq!(fs::read_to_string(&file).unwrap(),"independent oauth effect");
        let mut anon_write=write.clone();anon_write["params"]["arguments"]["job_id"]=json!("oauth-http-anonymous");anon_write["params"]["arguments"]["path"]=json!(temp.path().join("anonymous.txt"));
        let anon=client.post(&url).header("Accept","application/json, text/event-stream").header("MCP-Protocol-Version","2025-11-25").json(&anon_write).send().await.unwrap();
        assert_eq!(anon.status(),StatusCode::UNAUTHORIZED);assert!(!temp.path().join("anonymous.txt").exists());
        fs::write(&state,json!({"owner_key":"synthetic-owner-key-for-http-test","clients":database["clients"],"tokens":{},"passkeys":[]}).to_string()).unwrap();
        let mut denied_write=write.clone();denied_write["params"]["arguments"]["job_id"]=json!("oauth-http-denied");denied_write["params"]["arguments"]["content"]=json!("forbidden");
        let denied=client.post(&url).bearer_auth(token).header("Accept","application/json, text/event-stream").header("MCP-Protocol-Version","2025-11-25").json(&denied_write).send().await.unwrap();
        assert_eq!(denied.status(),StatusCode::UNAUTHORIZED);assert!(denied.bytes().await.unwrap().is_empty());
        assert_eq!(fs::read_to_string(&file).unwrap(),"independent oauth effect");
        stop.send(()).unwrap();server.await.unwrap();scheduler.shutdown_native().await;
    }
    async fn rpc_tool(client:&reqwest::Client,url:&str,token:Option<&str>,name:&str,args:Value)->(StatusCode,Value) {
        let body=json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}});
        let mut request=client.post(url).header("Accept","application/json, text/event-stream")
            .header("MCP-Protocol-Version","2025-11-25").json(&body);
        if let Some(token)=token {request=request.bearer_auth(token);}
        let response=request.send().await.unwrap();
        let status=response.status();
        let body:Value=response.json().await.unwrap_or(Value::Null);
        (status, body["result"]["structuredContent"].clone())
    }
    async fn resident_roundtrip(client:&reqwest::Client,url:&str,root:&std::path::Path,
        scheduler:&crate::scheduler::Scheduler,token:&str,other:&str,state:&std::path::Path,database:&Value) {
        let session=format!("bridge-{}",uuid::Uuid::new_v4());
        let eval=|principal,code:String| rpc_tool(client,url,principal,"runner_resident_repl",json!({"task":session,"code":code}));
        let write=json!({"job_id":"resident-write","task":"Write owned scratch file","path":root.join("effect.txt"),"content":"resident bridge"});
        let exec=json!({"job_id":"resident-exec","task":"Read owned scratch file through bounded command","cwd":root,
            "argv":["/usr/bin/cat",root.join("effect.txt")],"timeout_seconds":5,"read_only":true,
            "touches":{"read":[root.join("effect.txt")],"write":[]},"resources":[]});
        let code=format!("let marker=42; [runner.call('machine_write_text',{write}),runner.call('terminal_exec',{exec})]");
        assert_eq!(eval(None,code.clone()).await.0,StatusCode::UNAUTHORIZED);
        assert!(!root.join("effect.txt").exists());
        let (_,result)=eval(Some(token),code).await;
        assert_eq!(result["ok"],true,"{result}");
        assert_eq!(result["value"][0]["success"],true,"{result}");
        assert_eq!(result["value"][1]["receipt"]["operations"][0]["stdout"],"resident bridge");
        assert_eq!(fs::read_to_string(root.join("effect.txt")).unwrap(),"resident bridge");
        let db=rusqlite::Connection::open(root.join("dispatch.db")).unwrap();
        for id in ["resident-write","resident-exec"] {
            let count:i64=db.query_row("SELECT count(*) FROM execution_mutations WHERE call_id=?1",[format!("runner:{id}")],|row|row.get(0)).unwrap();
            assert_eq!(count,1,"no canonical Dispatch admission for {id}");
            assert_eq!(scheduler.result(id,None).unwrap()["success"],true);
        }
        drop(db);
        let (_,isolated)=eval(Some(other),"typeof marker".into()).await;
        assert_eq!(isolated["value"],"undefined");
        let (_,closed)=rpc_tool(client,url,Some(other),"runner_resident_repl",json!({"task":session,"operation":"close"})).await;
        assert_eq!(closed["closed"],true); // other principal had its own session
        assert_eq!(eval(Some(token),"marker".into()).await.1["value"],42);
        let (_,reuse)=eval(Some(other),format!("runner.call('machine_write_text',{write})")).await;
        assert_eq!(reuse["error"]["message"],"resident_repl_job_owner_mismatch","{reuse}");
        let mut undeclared=exec.clone();undeclared["job_id"]=json!("resident-undeclared");undeclared.as_object_mut().unwrap().remove("touches");
        let (_,missing)=eval(Some(token),format!("runner.call('terminal_exec',{undeclared})")).await;
        assert_eq!(missing["error"]["message"],"explicit_touches_required");
        assert_eq!(scheduler.result("resident-undeclared",None).unwrap()["status"],"not_found");
        let mut forged=write.clone();forged["job_id"]=json!("resident-forged");forged["execution_guard"]=json!({});
        assert_eq!(eval(Some(token),format!("runner.call('machine_write_text',{forged})")).await.1["error"]["message"],"dispatch_authority_caller_guard_forbidden");
        assert_eq!(scheduler.result("resident-forged",None).unwrap()["status"],"not_found");

        let long=json!({"job_id":"resident-running","task":"Stop owned resident command","cwd":root,
            "argv":["/usr/bin/sleep","20"],"timeout_seconds":25,"wait_seconds":25,
            "touches":{"read":[],"write":[]},"resources":[]});
        let mut late=write.clone();late["job_id"]=json!("resident-after-stop");late["path"]=json!(root.join("after-stop.txt"));
        let code=format!("runner.call('terminal_exec',{long}); runner.call('machine_write_text',{late})");
        let (cell,())=tokio::join!(eval(Some(token),code),async {
            tokio::time::timeout(std::time::Duration::from_secs(8),async {
                while scheduler.result("resident-running",None).unwrap()["status"]!="running" {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            }).await.unwrap();
            let stop=|p,id|rpc_tool(client,url,Some(p),"runner_job_cancel",json!({"job_id":id,"task":"Stop owned cell job","target_job_id":"resident-running"}));
            assert_eq!(stop(other,"resident-other-stop").await.1["error"],"dispatch_stop_denied");
            let (_,stopped)=stop(token,"resident-owner-stop").await;
            assert_eq!(stopped["success"],true,"{stopped}");
        });
        assert_eq!(scheduler.result("resident-running",None).unwrap()["status"],"cancelled");
        assert_eq!(cell.1["cancelled"],true,"{cell:?}");
        assert!(!root.join("after-stop.txt").exists());

        let mut denied=write;denied["job_id"]=json!("resident-revoked");denied["path"]=json!(root.join("revoked.txt"));
        let signal=root.join("release-cell.txt");
        fs::write(&signal,"wait").unwrap();
        let args=json!({"path":signal});
        let code=format!("while (runner.call('machine_read_text',{args}).text !== 'go') {{}}; runner.call('machine_write_text',{denied})");
        let revoked_session=format!("{session}-revoked");
        let request=rpc_tool(client,url,Some(token),"runner_resident_repl",json!({"task":revoked_session,"code":code}));
        let (result,())=tokio::join!(request,async {
            tokio::time::timeout(std::time::Duration::from_secs(8),async {
                loop {
                    let (_,list)=rpc_tool(client,url,Some(token),"runner_resident_repl",json!({"operation":"list"})).await;
                    if list["sessions"].as_array().is_some_and(|s|s.iter().any(|s|s["task"]==revoked_session)){break;}
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            }).await.unwrap();
            let mut revoked=database.clone();revoked["tokens"]=json!({});
            fs::write(state,revoked.to_string()).unwrap();
            fs::write(signal,"go").unwrap();
        });
        assert_eq!(result.1["error"]["message"],"linux_oauth_request_not_current_or_granted","{result:?}");
        assert_eq!(scheduler.result("resident-revoked",None).unwrap()["status"],"not_found");
        assert!(!root.join("revoked.txt").exists());
        fs::write(state,database.to_string()).unwrap();
        for task in [&session,&revoked_session] {
            rpc_tool(client,url,Some(token),"runner_resident_repl",json!({"operation":"close","task":task})).await;
        }
    }
    // This deliberately omits outer HTTP authentication to isolate the handler
    // boundary: every request still carries real HTTP Parts through RMCP.
    #[tokio::test]
    async fn handlers_recheck_the_actual_http_bearer_after_dispatch() {
        let temp=tempfile::tempdir().unwrap();fs::set_permissions(temp.path(),fs::Permissions::from_mode(0o700)).unwrap();
        let state=temp.path().join("oauth.json");let good="synthetic-handler-current";let expired="synthetic-handler-expired";
        let key=hex::encode(Sha256::digest(good.as_bytes()));let expired_key=hex::encode(Sha256::digest(expired.as_bytes()));
        let expires=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()+3600;
        let db=json!({"owner_key":"synthetic-handler-owner","clients":{"test-client":{"redirects":["https://claude.ai/api/mcp/auth_callback"],"secret_hash":null,"auth_method":"none"}},
            "tokens":{(key):{"client":"test-client","kind":"access","family":"current","expires":expires},(expired_key):{"client":"test-client","kind":"access","family":"expired","expires":0}},"passkeys":[]});
        fs::write(&state,db.to_string()).unwrap();fs::set_permissions(&state,fs::Permissions::from_mode(0o600)).unwrap();
        for name in ["inbox","outbox","archive"]{fs::create_dir(temp.path().join(name)).unwrap();}
        let config=serde_json::from_value(json!({"execution_mode":"external_resident","schema_version":1,"runtime_root":temp.path(),"state_dir":temp.path().join("state"),"default_cwd":temp.path(),"codex_config":temp.path().join("unused"),"alias_identity":temp.path().join("unused-alias"),"max_kernels":0,"idle_seconds":0,"kernel_memory_mib":0,"kernel_process_limit":0,"decision":{"base_url":"http://127.0.0.1:1","token_file":temp.path().join("unused-token"),"expected_implementation":"native-rust","timeout_ms":1000}})).unwrap();
        let app=App::new(config,temp.path().join("config")).unwrap();let grants=Arc::new(LinuxOAuthGrantOwner::from_host(state.clone(),"https://runner.example".into(),unsafe{libc::geteuid()}).unwrap());
        let handler=AuthenticatedHandler{inner:Handler{app},grants,context_worker:None,pending_context:None};
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let port=listener.local_addr().unwrap().port();
        let config=StreamableHttpServerConfig::default().with_allowed_hosts([format!("127.0.0.1:{port}")]).enforce_origin_validation().with_legacy_session_mode(false).with_json_response(true).with_sse_keep_alive(None);
        let service=StreamableHttpService::new(move||Ok(handler.clone()),Arc::new(LocalSessionManager::default()),config);
        let router=axum::Router::new().nest_service("/mcp",service);
        let (stop,stopped)=tokio::sync::oneshot::channel();let server=tokio::spawn(async move{axum::serve(listener,router).with_graceful_shutdown(async{let _=stopped.await;}).await.unwrap()});
        let client=reqwest::Client::builder().no_proxy().build().unwrap();let url=format!("http://127.0.0.1:{port}/mcp");
        let meta=json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}});
        let methods=[("tools/call",json!({"name":"runner_ping","arguments":{},"_meta":meta})),("server/discover",json!({"_meta":meta})),("skills/list",json!({"_meta":meta})),("skills/get",json!({"uri":"skill://missing/SKILL.md","_meta":meta})),("resources/read",json!({"uri":"skill://missing/SKILL.md","_meta":meta}))];
        for (method,params) in &methods {
            let request=json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
            for (token,valid) in [(good,true),(expired,false)] {
                let mut post=client.post(&url).bearer_auth(token).header("Accept","application/json, text/event-stream").header("MCP-Protocol-Version","2026-07-28").header("Mcp-Method",*method).json(&request);
                if *method=="tools/call"{post=post.header("Mcp-Name","runner_ping");}else if *method=="resources/read"{post=post.header("Mcp-Name","skill://missing/SKILL.md");}
                let response=post.send().await.unwrap();let status=response.status();let text=response.text().await.unwrap();assert_eq!(status,StatusCode::OK,"{method}: {text}");let body:Value=serde_json::from_str(&text).unwrap();
                if valid {if ["skills/list","skills/get","resources/read"].contains(method){assert_eq!(body["error"]["message"],"skills_extension_not_negotiated","{method}: {body}")}else{assert!(body.get("result").is_some(),"{method}: {body}")}}
                else {assert_eq!(body["error"]["message"],"oauth_request_no_longer_current","{method}: {body}");}
            }
        }
        let mut revoked=db;revoked["tokens"]=json!({});fs::write(&state,revoked.to_string()).unwrap();
        for (method,params) in &methods {
            let request=json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
            let mut post=client.post(&url).bearer_auth(good).header("Accept","application/json, text/event-stream").header("MCP-Protocol-Version","2026-07-28").header("Mcp-Method",*method).json(&request);
            if *method=="tools/call"{post=post.header("Mcp-Name","runner_ping");}else if *method=="resources/read"{post=post.header("Mcp-Name","skill://missing/SKILL.md");}
            let body:Value=post.send().await.unwrap().json().await.unwrap();assert_eq!(body["error"]["message"],"oauth_request_no_longer_current","{method}: {body}");
        }
        stop.send(()).unwrap();server.await.unwrap();
    }
    #[tokio::test]
    async fn actual_http_reads_require_current_bearer_and_ignore_claimed_metadata() {
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let state = temp.path().join("oauth.json");
        let token = "synthetic-http-access-token";
        let key = hex::encode(Sha256::digest(token.as_bytes()));
        let expired_token = "synthetic-http-expired-token";
        let expired_key = hex::encode(Sha256::digest(expired_token.as_bytes()));
        let expires = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let database = json!({"owner_key":"synthetic-owner-key-for-http-test", "clients":{"test-client":{"redirects":["https://claude.ai/api/mcp/auth_callback"],"secret_hash":null,"auth_method":"none"}},
            "tokens":{(key):{"client":"test-client","kind":"access","family":"synthetic-family","expires":expires},
                (expired_key):{"client":"test-client","kind":"access","family":"expired-family","expires":0}},"passkeys":[]});
        fs::write(&state, database.to_string()).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
        for name in ["inbox", "outbox", "archive"] {
            fs::create_dir(temp.path().join(name)).unwrap();
        }
        let file = temp.path().join("independent-result");
        fs::write(&file, "actual filesystem result 7639").unwrap();
        let config = serde_json::from_value(json!({"execution_mode":"external_resident","schema_version":1,
            "runtime_root":temp.path(),"state_dir":temp.path().join("state"),"default_cwd":temp.path(),
            "codex_config":temp.path().join("unused"),"alias_identity":temp.path().join("unused-alias"),
            "max_kernels":0,"idle_seconds":0,"kernel_memory_mib":0,"kernel_process_limit":0,
            "decision":{"base_url":"http://127.0.0.1:1","token_file":temp.path().join("unused-token"),"expected_implementation":"native-rust","timeout_ms":1000}})).unwrap();
        let app = App::new(config, temp.path().join("config")).unwrap();
        let grants = Arc::new(
            LinuxOAuthGrantOwner::from_host(
                state.clone(),
                "https://runner.example".into(),
                unsafe { libc::geteuid() },
            )
            .unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let router = router(app, grants, port, "https://runner.example", &[]).unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://127.0.0.1:{port}/mcp");
        // Exercise the production HTTP constructor at the original byte seam,
        // then continue with valid legacy and stateless requests below.
        let duplicate = r#"{"jsonrpc":"2.0","id":80,"method":"tools/call","params":{"name":"runner_context_notify","arguments":{"target":{"expected_turn_id":"first","expected_turn_id":"second"}}}}"#;
        let rejected = client.post(&url).bearer_auth(token)
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json")
            .header("MCP-Protocol-Version", "2025-11-25")
            .body(duplicate).send().await.unwrap();
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
        assert_eq!(rejected.json::<Value>().await.unwrap()["error"]["code"], -32600);
        for enabled in [false,true] {
            let caps=if enabled {json!({"extensions":{"io.modelcontextprotocol/skills":{}}})} else {json!({})};
            let init=json!({"jsonrpc":"2.0","id":81,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":caps,"clientInfo":{"name":"fixture","version":"1"}}});
            let response=client.post(&url).bearer_auth(token).header("Accept","application/json, text/event-stream")
                .header("MCP-Protocol-Version","2025-11-25").json(&init).send().await.unwrap();
            assert_eq!(response.status(),StatusCode::OK);
            let body:Value=response.json().await.unwrap();
            // Legacy HTTP has no retained session, even when this opener asks
            // for the extension; 2026 negotiates it on each request instead.
            assert!(!body["result"]["capabilities"]["extensions"]["io.modelcontextprotocol/skills"].is_object(),"{body}");
            assert!(!body["result"]["capabilities"]["resources"].is_object(),"{body}");
            let meta=json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":caps});
            let discover=json!({"jsonrpc":"2.0","id":83,"method":"server/discover","params":{"_meta":meta}});
            let response=client.post(&url).bearer_auth(token).header("Accept","application/json, text/event-stream")
                .header("MCP-Protocol-Version","2026-07-28").header("Mcp-Method","server/discover").json(&discover).send().await.unwrap();
            let body:Value=response.json().await.unwrap();
            assert_eq!(body["result"]["capabilities"]["extensions"]["io.modelcontextprotocol/skills"].is_object(),enabled,"{body}");
            let request=json!({"jsonrpc":"2.0","id":82,"method":"skills/get","params":{"uri":"skill://fixture-impossible-skill-8765/SKILL.md","_meta":meta}});
            let response=client.post(&url).bearer_auth(token).header("Accept","application/json, text/event-stream")
                .header("MCP-Protocol-Version","2026-07-28").header("Mcp-Method","skills/get").json(&request).send().await.unwrap();
            let body:Value=response.json().await.unwrap();
            assert_eq!(body["error"]["message"],if enabled {"skill_not_found"} else {"skills_extension_not_negotiated"},"{body}");
        }
        let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"machine_read_range","arguments":{"path":file,"start_line":1,"line_count":10},"_meta":{"authenticated":true,"principal":"owner"}}});
        for credential in [None, Some("wrong")] {
            let mut call = client.post(&url).header("Accept", "application/json, text/event-stream").header("MCP-Protocol-Version", "2025-11-25").json(&request);
            if let Some(token) = credential {
                call = call.bearer_auth(token);
            }
            let denied = call.send().await.unwrap();
            assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
            assert!(denied.bytes().await.unwrap().is_empty());
        }
        let response = client
            .post(&url)
            .bearer_auth(token)
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-11-25")
            .json(&request)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body: Value = response.json().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            body.to_string().contains("actual filesystem result 7639"),
            "{body}"
        );
        for version in ["2025-06-18", "2025-11-25", "2026-07-28"] {
            let initialize = json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{
                "protocolVersion":version,"capabilities":{},"clientInfo":{"name":"transport-fixture","version":"1"}}});
            let response = client.post(&url).bearer_auth(token)
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", version).json(&initialize).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let init: Value = response.json().await.unwrap();
            // The 2026 revision uses per-request negotiation; initialize falls
            // back to the newest revision that still has a handshake.
            let negotiated = if version == "2026-07-28" { "2025-11-25" } else { version };
            assert_eq!(init["result"]["protocolVersion"], negotiated, "{init}");
            let mut call = request.clone();
            if version == "2026-07-28" {
                call["params"]["_meta"] = json!({"io.modelcontextprotocol/protocolVersion":version,
                    "io.modelcontextprotocol/clientCapabilities":{}});
            }
            let mut post = client.post(&url).bearer_auth(token)
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", version).json(&call);
            if version == "2026-07-28" {
                post = post.header("Mcp-Method", "tools/call").header("Mcp-Name", "machine_read_range");
            }
            let response = post.send().await.unwrap();
            let status = response.status();
            let result: Value = response.json().await.unwrap();
            assert_eq!(status, StatusCode::OK, "{version}: {result}");
            assert!(result.to_string().contains("actual filesystem result 7639"), "{result}");
        }
        let denied = client.post(&url).bearer_auth(expired_token)
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-11-25").json(&request).send().await.unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        assert!(denied.bytes().await.unwrap().is_empty());
        let mut revoked = database;
        revoked["tokens"] = json!({});
        fs::write(&state, revoked.to_string()).unwrap();
        let denied = client.post(&url).bearer_auth(token)
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-11-25")
            .json(&request).send().await.unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        assert!(denied.bytes().await.unwrap().is_empty());
        stop.send(()).unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn published_host_reads_real_file_and_keeps_host_origin_and_bearer_checks() {
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let state = temp.path().join("oauth.json");
        let token = "synthetic-public-host-token";
        let key = hex::encode(Sha256::digest(token.as_bytes()));
        let expires = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 3600;
        fs::write(&state, json!({
            "owner_key": "synthetic-owner-key-for-http-test",
            "clients": {"test-client": {
                "redirects": ["https://claude.ai/api/mcp/auth_callback"],
                "secret_hash": null, "auth_method": "none"
            }},
            "tokens": {(key): {"client": "test-client", "kind": "access",
                "family": "synthetic-family", "expires": expires}},
            "passkeys": []
        }).to_string()).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
        for name in ["inbox", "outbox", "archive"] {
            fs::create_dir(temp.path().join(name)).unwrap();
        }
        let file = temp.path().join("published-host-result");
        let marker = format!("published-host-result-{}", uuid::Uuid::new_v4());
        fs::write(&file, &marker).unwrap();
        let config = serde_json::from_value(json!({
            "execution_mode": "external_resident", "schema_version": 1,
            "runtime_root": temp.path(), "state_dir": temp.path().join("state"),
            "default_cwd": temp.path(), "codex_config": temp.path().join("unused"),
            "alias_identity": temp.path().join("unused-alias"), "max_kernels": 0,
            "idle_seconds": 0, "kernel_memory_mib": 0, "kernel_process_limit": 0,
            "decision": {"base_url": "http://127.0.0.1:1",
                "token_file": temp.path().join("unused-token"),
                "expected_implementation": "native-rust", "timeout_ms": 1000}
        })).unwrap();
        let app = App::new(config, temp.path().join("config")).unwrap();
        let grants = Arc::new(LinuxOAuthGrantOwner::from_host(
            state, "https://runner.example".into(), unsafe { libc::geteuid() },
        ).unwrap());
        for invalid in [
            "", "bad/path", "user@host", "host?query", "host#fragment",
            "https://host", "*.example", "host:99999", "host:",
            "host:10000 ", "host\t:10000", "host\\path", "%65xample.com",
        ] {
            assert!(router(app.clone(), grants.clone(), 1, "https://runner.example",
                &[invalid.into()]).is_err(), "accepted invalid public host: {invalid:?}");
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let router = router(app, grants, port, "https://runner.example",
            &["box.tailnet.ts.net:10000".into()]).unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            axum::serve(listener, router).with_graceful_shutdown(async {
                let _ = stopped.await;
            }).await.unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://127.0.0.1:{port}/mcp");
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "machine_read_range",
                "arguments": {"path": file, "start_line": 1, "line_count": 10}}});
        let send = |host: &str, origin: Option<&str>, credential: Option<&str>| {
            let mut call = client.post(&url).header("Host", host)
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2025-11-25").json(&request);
            if let Some(origin) = origin { call = call.header("Origin", origin); }
            if let Some(token) = credential { call = call.bearer_auth(token); }
            call.send()
        };
        for (host, origin) in [
            ("box.tailnet.ts.net:10000", None),
            ("box.tailnet.ts.net:10000", Some("https://box.tailnet.ts.net:10000")),
            ("runner.example", None),
        ] {
            let response = send(host, origin, Some(token)).await.unwrap();
            let status = response.status();
            let body: Value = response.json().await.unwrap();
            assert_eq!(status, StatusCode::OK, "{body}");
            assert!(body.to_string().contains(&marker), "{body}");
        }
        for host in ["box.tailnet.ts.net:9999", "box.tailnet.ts.net",
            "box.tailnet.ts.net.attacker.example:10000", "evil.example"] {
            assert_eq!(send(host, None, Some(token)).await.unwrap().status(),
                StatusCode::FORBIDDEN, "host: {host}");
        }
        for origin in ["https://evil.example", "https://box.tailnet.ts.net:9999",
            "http://box.tailnet.ts.net:10000"] {
            assert_eq!(send("box.tailnet.ts.net:10000", Some(origin), Some(token))
                .await.unwrap().status(), StatusCode::FORBIDDEN, "origin: {origin}");
        }
        for credential in [None, Some("wrong")] {
            assert_eq!(send("box.tailnet.ts.net:10000", None, credential)
                .await.unwrap().status(), StatusCode::UNAUTHORIZED);
        }
        stop.send(()).unwrap();
        server.await.unwrap();
    }
}

#[cfg(test)]
#[path = "oauth_events_tests.rs"]
mod events_tests;
