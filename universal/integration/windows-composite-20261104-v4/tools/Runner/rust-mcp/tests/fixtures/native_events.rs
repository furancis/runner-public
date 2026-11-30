use super::*;
use std::{collections::BTreeMap, sync::{Mutex, atomic::{AtomicBool, Ordering}}, time::Duration};
use rmcp::{ServerHandler, ServiceExt, model::*, transport::async_rw::AsyncRwTransport};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

#[derive(Default)]
struct Policy { grants: Mutex<BTreeMap<u32, HostRouteGrant>> }
impl HostRouteResolver for Policy {
    fn bind(&self, peer: &AuthenticatedLocalPeer) -> Option<HostRouteGrant> {
        if peer.config_hash() != "verified-config" { return None; }
        self.grants.lock().unwrap().get(&peer.pid()).cloned()
    }
    fn is_current(&self, peer: &AuthenticatedLocalPeer, grant: &HostRouteGrant, method: &str) -> bool {
        self.bind(peer).is_some_and(|current| current.principal() == grant.principal()
            && current.route() == grant.route() && current.revision() == grant.revision()
            && current.permits(method))
    }
}

type Call = (String, String, Value);
#[derive(Default)]
struct Backend {
    calls: Mutex<Vec<Call>>,
    subscriptions: Mutex<BTreeMap<(String, String), String>>,
    fail: AtomicBool,
    after_call: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}
impl EventBackend for Backend {
    fn dispatch_with_authority<'a>(&'a self, authority: EventCallAuthority, method: &'a str, params: Value) -> BackendFuture<'a> {
        Box::pin(async move {
            if !authority.is_current(method) { return Err(denied()); }
            let principal = authority.principal();
            self.calls.lock().unwrap().push((principal.into(), method.into(), params.clone()));
            if self.fail.load(Ordering::SeqCst) {
                return Err(ErrorData::new(ErrorCode(-32015), "sensitive-backend-text",
                    Some(json!({"reason":"challenge_failed", "secret":"must-never-escape"}))));
            }
            let result = match method {
                "events/list" => json!({"events":[{"name":"job.changed", "owner":principal}]}),
                "events/subscribe" => {
                    let key = (principal.to_string(), params["arguments"].to_string());
                    let id = format!("subscription-for-{principal}");
                    self.subscriptions.lock().unwrap().insert(key, id.clone());
                    json!({"id":id,"refreshBefore":null,"cursor":null,"truncated":false})
                }
                "events/unsubscribe" => {
                    self.subscriptions.lock().unwrap().remove(&(principal.to_string(), params["arguments"].to_string()));
                    json!({})
                }
                _ => unreachable!(),
            };
            if let Some(after) = &*self.after_call.lock().unwrap() { after(); }
            Ok(result)
        })
    }
}

fn grant(principal: &str, revision: &str) -> HostRouteGrant {
    HostRouteGrant::new(principal.into(), format!("route-{principal}"), revision.into(),
        EVENT_METHODS.map(str::to_owned)).unwrap()
}
fn peer(pid: u32) -> AuthenticatedLocalPeer {
    AuthenticatedLocalPeer::after_host_verification(pid, "verified-config".into()).unwrap()
}
fn fixture() -> (EventBridge, Arc<Policy>, Arc<Backend>) {
    let policy = Arc::new(Policy::default());
    policy.grants.lock().unwrap().insert(10, grant("owner-a/tunnel", "rev1"));
    policy.grants.lock().unwrap().insert(20, grant("owner-b/route", "rev1"));
    let backend = Arc::new(Backend::default());
    let bridge = EventBridge::with_host_runtime(policy.clone(), backend.clone(), AdapterLimits::default()).unwrap();
    (bridge, policy, backend)
}
fn subscription() -> Value {
    json!({"name":"job.changed","arguments":{"task":"foreign-task-1"},
        "delivery":{"mode":"webhook","url":"https://example.invalid/callback","secret":"fixture-only"}})
}

#[tokio::test]
async fn default_unbound_and_gemini_route_are_denied_even_with_spoofed_metadata() {
    let (bridge, _, backend) = fixture();
    // Same host/config identity is deliberately insufficient: no grant for the
    // separate Gemini frontend's peer instance.
    for connection in [ConnectionEvents::unbound(), EventBridge::disabled().bind_verified_peer(peer(10)),
                       bridge.bind_verified_peer(peer(30))] {
        assert!(!connection.advertises_events());
        for method in EVENT_METHODS {
            let error = connection.dispatch(method, Some(json!({"_meta":{
                "principal":"owner-a/tunnel", "route":"route-owner-a/tunnel", "grant":"rev1"
            }}))).await.unwrap_err();
            assert_eq!(error.code.0, -32003);
        }
    }
    assert!(backend.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn metadata_never_crosses_backend_identity_boundary() {
    let (bridge, _, backend) = fixture();
    let result = bridge.bind_verified_peer(peer(10)).dispatch("events/list", Some(json!({
        "_meta":{"principal":"owner-b/route","authenticatedPrincipal":"spoof"},"cursor":null
    }))).await.unwrap();
    assert_eq!(result["events"][0]["owner"], "owner-a/tunnel");
    let calls = backend.calls.lock().unwrap();
    assert_eq!(calls[0], ("owner-a/tunnel".into(), "events/list".into(), json!({"cursor":null})));
}

#[tokio::test]
async fn explicit_principal_in_params_is_rejected_before_backend() {
    let (bridge, _, backend) = fixture();
    let error = bridge.bind_verified_peer(peer(10)).dispatch("events/list",
        Some(json!({"principal":"owner-b/route"}))).await.unwrap_err();
    assert_eq!(error.code.0, -32602);
    assert!(backend.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn two_interleaved_principals_cannot_unsubscribe_each_other() {
    let (bridge, _, backend) = fixture();
    let a = bridge.bind_verified_peer(peer(10));
    let b = bridge.bind_verified_peer(peer(20));
    let (ra, rb) = tokio::join!(a.dispatch("events/subscribe", Some(subscription())),
                              b.dispatch("events/subscribe", Some(subscription())));
    assert_ne!(ra.unwrap()["id"], rb.unwrap()["id"]);
    let mut stop = subscription(); stop["delivery"].as_object_mut().unwrap().remove("secret");
    stop["_meta"] = json!({"principal":"owner-b/route"});
    a.dispatch("events/unsubscribe", Some(stop)).await.unwrap();
    let active = backend.subscriptions.lock().unwrap();
    assert_eq!(active.len(), 1);
    assert!(active.keys().all(|(principal, _)| principal == "owner-b/route"));
}

#[tokio::test]
async fn revoked_existing_connection_denies_and_stops_advertisement() {
    let (bridge, policy, backend) = fixture();
    let connection = bridge.bind_verified_peer(peer(10));
    assert!(connection.advertises_events());
    connection.dispatch("events/list", None).await.unwrap();
    policy.grants.lock().unwrap().remove(&10);
    assert!(!connection.advertises_events());
    assert_eq!(connection.dispatch("events/list", None).await.unwrap_err().code.0, -32003);
    assert_eq!(backend.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn changed_revision_never_rebinds_an_existing_connection() {
    let (bridge, policy, _) = fixture();
    let old = bridge.bind_verified_peer(peer(10));
    policy.grants.lock().unwrap().insert(10, grant("owner-a/tunnel", "rev2"));
    assert!(!old.advertises_events());
    assert_eq!(old.dispatch("events/list", None).await.unwrap_err().code.0, -32003);
    assert!(bridge.bind_verified_peer(peer(10)).advertises_events());
}

#[derive(Default)]
struct AuthorityCapture { saved: Mutex<Vec<EventCallAuthority>> }
impl EventBackend for AuthorityCapture {
    fn dispatch_with_authority<'a>(&'a self, authority: EventCallAuthority,
                                  method: &'a str, _: Value) -> BackendFuture<'a> {
        Box::pin(async move {
            if !authority.is_current(method) { return Err(denied()); }
            self.saved.lock().unwrap().push(authority);
            Ok(json!({"events":[]}))
        })
    }
}

#[tokio::test]
async fn backend_authority_cannot_switch_to_newer_grant_with_same_principal() {
    let policy=Arc::new(Policy::default());policy.grants.lock().unwrap().insert(10,grant("owner-a/tunnel","r1"));
    let backend=Arc::new(AuthorityCapture::default());
    let bridge=EventBridge::with_host_runtime(policy.clone(),backend.clone(),AdapterLimits::default()).unwrap();
    bridge.bind_verified_peer(peer(10)).dispatch("events/list",None).await.unwrap();
    let old=backend.saved.lock().unwrap()[0].clone();
    assert_eq!(old.principal(),"owner-a/tunnel");assert!(old.is_current("events/list"));
    policy.grants.lock().unwrap().insert(10,grant("owner-a/tunnel","r2"));
    assert!(!old.is_current("events/list"));
    bridge.bind_verified_peer(peer(10)).dispatch("events/list",None).await.unwrap();
    let new=backend.saved.lock().unwrap()[1].clone();
    assert_eq!(new.principal(),old.principal());assert!(new.is_current("events/list"));
    assert!(!old.is_current("events/subscribe"));
}

#[tokio::test]
async fn retained_backend_authority_observes_live_revocation_and_unknown_method_denial() {
    let policy=Arc::new(Policy::default());policy.grants.lock().unwrap().insert(10,grant("owner-a/tunnel","r1"));
    let backend=Arc::new(AuthorityCapture::default());
    let bridge=EventBridge::with_host_runtime(policy.clone(),backend.clone(),AdapterLimits::default()).unwrap();
    bridge.bind_verified_peer(peer(10)).dispatch("events/list",None).await.unwrap();
    let authority=backend.saved.lock().unwrap()[0].clone();
    assert!(!authority.is_current("events/publish"));
    policy.grants.lock().unwrap().clear();
    for method in EVENT_METHODS { assert!(!authority.is_current(method)); }
}

#[tokio::test]
async fn post_dispatch_revocation_does_not_disclose_result_or_retry() {
    let (bridge, policy, backend) = fixture();
    *backend.after_call.lock().unwrap() = Some(Box::new(move || { policy.grants.lock().unwrap().remove(&10); }));
    assert_eq!(bridge.bind_verified_peer(peer(10)).dispatch("events/list", None).await.unwrap_err().code.0, -32003);
    assert_eq!(backend.calls.lock().unwrap().len(), 1);
}

#[test]
fn incomplete_method_grant_cannot_advertise_the_complete_protocol() {
    let (bridge, policy, _) = fixture();
    policy.grants.lock().unwrap().insert(10, HostRouteGrant::new("a".into(),"tunnel".into(),"1".into(),
        ["events/list".to_owned()]).unwrap());
    assert!(!bridge.bind_verified_peer(peer(10)).advertises_events());
}

#[tokio::test]
async fn wrong_config_and_unknown_method_fail_closed() {
    let (bridge, _, backend) = fixture();
    let wrong = AuthenticatedLocalPeer::after_host_verification(10,"different-config".into()).unwrap();
    assert!(!bridge.bind_verified_peer(wrong).advertises_events());
    let error = bridge.bind_verified_peer(peer(10)).dispatch("events/publish", None).await.unwrap_err();
    assert_eq!(error.code.0, -32601);
    assert!(backend.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn malformed_or_oversized_params_do_not_reach_backend() {
    let (bridge, _, backend) = fixture(); let connection = bridge.bind_verified_peer(peer(10));
    for params in [json!([]), json!(1), json!({"_meta":null}), json!({"unknown":true}),
                   json!({"cursor":"x".repeat(262_145)})] {
        assert_eq!(connection.dispatch("events/list",Some(params)).await.unwrap_err().code.0,-32602);
    }
    assert!(backend.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn backend_errors_expose_only_safe_code_message_and_reason() {
    let (bridge, _, backend) = fixture();backend.fail.store(true, Ordering::SeqCst);
    let error = bridge.bind_verified_peer(peer(10)).dispatch("events/list",None).await.unwrap_err();
    assert_eq!(serde_json::to_value(error).unwrap(), json!({"code":-32015,
        "message":"Callback endpoint verification failed","data":{"reason":"challenge_failed"}}));
}

#[test]
fn invalid_host_grants_and_zero_limits_are_rejected() {
    assert!(AuthenticatedLocalPeer::after_host_verification(0,"config".into()).is_err());
    assert!(HostRouteGrant::new("x\ny".into(),"r".into(),"1".into(), EVENT_METHODS.map(str::to_owned)).is_err());
    assert!(HostRouteGrant::new("x".into(),"r".into(),"1".into(), ["events/publish".into()]).is_err());
    assert!(EventBridge::with_host_runtime(Arc::new(Policy::default()),Arc::new(Backend::default()),
        AdapterLimits{max_request_bytes:0,max_result_bytes:1}).is_err());
}

#[test]
fn transport_error_debug_and_display_redact_inner_secret_canary() {
    let error = EventTransportError::Inner(std::io::Error::new(std::io::ErrorKind::Other,
        "secret-canary-whsec-not-for-logs"));
    let display = format!("{error}");
    let debug = format!("{error:?}");
    let pretty = format!("{error:#?}");
    for formatted in [display, debug, pretty] {
        assert!(!formatted.contains("secret-canary"));
        assert!(!formatted.contains("whsec"));
    }
}

#[test]
fn capability_extension_preserves_all_other_fields_and_refuses_conflicts() {
    let original = json!({"protocolVersion":"2025-03-26","capabilities":{
        "tools":{"listChanged":true},"experimental":{"something":{"v":3}},"extensions":{"example/x":{}}
    },"serverInfo":{"name":"original","version":"8"},"instructions":"original","_meta":{"x":[1,2]}});
    let mut actual = add_events_capability(original.clone()).unwrap();
    assert_eq!(actual["capabilities"]["events"],json!({}));
    actual["capabilities"].as_object_mut().unwrap().remove("events");assert_eq!(actual,original);
    for existing in [Value::Null,json!(false),json!({"unknown":true})] {
        let mut conflict=original.clone();conflict["capabilities"]["events"]=existing;
        assert_eq!(add_events_capability(conflict).unwrap_err(),CapabilityError::ConflictingDeclaration);
    }
    assert!(add_events_capability(json!({"capabilities":{"events":{}}})).is_ok());
    assert_eq!(add_events_capability(json!({})).unwrap_err(),CapabilityError::InvalidShape);
}

#[test]
fn custom_result_error_and_notification_are_not_rewritten() {
    let (bridge, _, _) = fixture();let connection=bridge.bind_verified_peer(peer(10));
    let custom=ServerJsonRpcMessage::response(ServerResult::CustomResult(CustomResult::new(
        json!({"capabilities":{"tools":{}},"private_custom":"preserved"}))),RequestId::String("custom-id".into()));
    let error=ServerJsonRpcMessage::error(ErrorData::new(ErrorCode(-32042),"custom error",
        Some(json!({"original":true}))),Some(RequestId::Number(17)));
    let notification:ServerJsonRpcMessage=serde_json::from_value(json!({"jsonrpc":"2.0",
        "method":"notifications/example","params":{"opaque":[1,2,3]}})).unwrap();
    for original in [custom,error,notification] {
        let expected=serde_json::to_value(&original).unwrap();
        assert_eq!(serde_json::to_value(augment_outbound(original,&connection).unwrap()).unwrap(),expected);
    }
}

struct Handler { events: ConnectionEvents }
impl ServerHandler for Handler {
    fn get_info(&self) -> ServerConfig {
        serde_json::from_value(json!({"protocolVersion":"2026-07-28","capabilities":{
            "tools":{"listChanged":true},"resources":{"subscribe":true},"experimental":{"preserve":{"x":1}}
        },"serverInfo":{"name":"fixture-native-handler","version":"1"},"instructions":"keep instructions"})).unwrap()
    }
    async fn list_tools(&self, _:Option<PaginatedRequestParams>, _:RequestContext<RoleServer>) -> Result<ListToolsResult,ErrorData> {
        serde_json::from_value(json!({"tools":[{"name":"fixture","description":"kept",
            "inputSchema":{"type":"object","properties":{}}}]}))
            .map_err(|_|ErrorData::internal_error("fixture",None))
    }
    async fn on_custom_request(&self, request:CustomRequest,context:RequestContext<RoleServer>) -> Result<CustomResult,ErrorData> {
        self.events.on_custom_request(request,context).await
    }
}

struct Wire {
    read: BufReader<ReadHalf<DuplexStream>>,
    write: WriteHalf<DuplexStream>,
    task: tokio::task::JoinHandle<Result<(),String>>,
}
impl Wire {
    fn start(events:ConnectionEvents) -> Self {
        let (client,server)=tokio::io::duplex(64*1024);
        let (read,write)=tokio::io::split(client);let (sr,sw)=tokio::io::split(server);
        let transport=EventTransport::new(AsyncRwTransport::new_server(sr,sw),events.clone());
        let task=tokio::spawn(async move{
            let running=Handler{events}.serve(transport).await.map_err(|e|format!("{e:?}"))?;
            running.waiting().await.map(|_|()).map_err(|e|format!("{e:?}"))
        });
        Self{read:BufReader::new(read),write,task}
    }
    async fn send(&mut self,value:Value) {
        let mut bytes=serde_json::to_vec(&value).unwrap();bytes.push(b'\n');
        self.write.write_all(&bytes).await.unwrap();self.write.flush().await.unwrap();
    }
    async fn read(&mut self) -> Value {
        let mut line=String::new();
        let count=tokio::time::timeout(Duration::from_secs(3),self.read.read_line(&mut line)).await.unwrap().unwrap();
        assert!(count>0);serde_json::from_str(&line).unwrap()
    }
    async fn initialize(&mut self) -> Value {
        self.send(json!({"jsonrpc":"2.0","id":"init-exact","method":"initialize","params":{
            "protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}
        }})).await;
        let result=self.read().await;
        self.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await;
        result
    }
    async fn finish(mut self) {
        self.write.shutdown().await.unwrap();drop(self.write);drop(self.read);
        tokio::time::timeout(Duration::from_secs(3),self.task).await.unwrap().unwrap().unwrap();
    }
}
fn inline_meta() -> Value {
    json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientCapabilities":{},
        "io.modelcontextprotocol/clientInfo":{"name":"fixture","version":"1"}})
}

#[tokio::test]
async fn actual_rmcp_initialize_negotiation_survives_outbound_extension_and_tools_still_work() {
    let (bridge, _, _) = fixture();let mut wire=Wire::start(bridge.bind_verified_peer(peer(10)));
    let result=wire.initialize().await;
    assert_eq!(result["id"],"init-exact");assert_eq!(result["jsonrpc"],"2.0");
    assert_eq!(result["result"]["protocolVersion"],"2025-03-26");
    assert_eq!(result["result"]["capabilities"]["events"],json!({}));
    assert_eq!(result["result"]["capabilities"]["tools"],json!({"listChanged":true}));
    assert_eq!(result["result"]["capabilities"]["experimental"]["preserve"],json!({"x":1}));
    assert_eq!(result["result"]["instructions"],"keep instructions");
    assert_eq!(result["result"]["serverInfo"]["name"],"fixture-native-handler");
    wire.send(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).await;
    let tools=wire.read().await;assert_eq!(tools["id"],2);assert_eq!(tools["result"]["tools"][0]["name"],"fixture");
    wire.send(json!({"jsonrpc":"2.0","id":"event-3","method":"events/list","params":{}})).await;
    let events=wire.read().await;assert_eq!(events["id"],"event-3");assert_eq!(events["result"]["events"][0]["owner"],"owner-a/tunnel");
    wire.finish().await;
}

#[tokio::test]
async fn actual_rmcp_discover_bootstrap_preserves_supported_versions_and_metadata_validation() {
    let (bridge, _, _) = fixture();let mut wire=Wire::start(bridge.bind_verified_peer(peer(10)));
    wire.send(json!({"jsonrpc":"2.0","id":4,"method":"server/discover","params":{"_meta":inline_meta()}})).await;
    let result=wire.read().await;assert_eq!(result["id"],4);
    assert_eq!(result["result"]["capabilities"]["events"],json!({}));
    assert_eq!(result["result"]["resultType"],"complete");
    assert!(result["result"]["supportedVersions"].as_array().unwrap().contains(&json!("2026-07-28")));
    assert_eq!(result["result"]["capabilities"]["tools"],json!({"listChanged":true}));
    // Enter the actual self-contained service loop after bootstrap discovery.
    wire.send(json!({"jsonrpc":"2.0","id":5,"method":"events/list","params":{"_meta":inline_meta()}})).await;
    assert_eq!(wire.read().await["result"]["events"][0]["owner"],"owner-a/tunnel");
    wire.send(json!({"jsonrpc":"2.0","id":6,"method":"events/list","params":{}})).await;
    let error=wire.read().await;assert_eq!(error["id"],6);assert_eq!(error["error"]["code"],-32602);
    wire.finish().await;
}

#[tokio::test]
async fn actual_wire_unbound_route_does_not_advertise_and_cannot_spoof_identity() {
    let mut wire=Wire::start(ConnectionEvents::unbound());let info=wire.initialize().await;
    assert!(info["result"]["capabilities"].get("events").is_none());
    wire.send(json!({"jsonrpc":"2.0","id":7,"method":"events/list","params":{
        "_meta":{"principal":"owner-a/tunnel","route":"tunnel","grant":"rev1"}
    }})).await;
    let error=wire.read().await;assert_eq!(error["id"],7);assert_eq!(error["error"]["code"],-32003);
    wire.finish().await;
}

#[tokio::test]
async fn actual_wire_existing_connection_is_revoked_without_changing_tools() {
    let (bridge,policy,_) = fixture();let mut wire=Wire::start(bridge.bind_verified_peer(peer(10)));
    wire.initialize().await;policy.grants.lock().unwrap().remove(&10);
    wire.send(json!({"jsonrpc":"2.0","id":8,"method":"events/list"})).await;
    assert_eq!(wire.read().await["error"]["code"],-32003);
    wire.send(json!({"jsonrpc":"2.0","id":9,"method":"tools/list"})).await;
    assert_eq!(wire.read().await["result"]["tools"][0]["name"],"fixture");
    wire.finish().await;
}

#[tokio::test]
async fn actual_wire_two_connections_keep_distinct_principals() {
    let (bridge,_,_) = fixture();let mut a=Wire::start(bridge.bind_verified_peer(peer(10)));
    let mut b=Wire::start(bridge.bind_verified_peer(peer(20)));
    let _=tokio::join!(a.initialize(),b.initialize());
    a.send(json!({"jsonrpc":"2.0","id":10,"method":"events/subscribe","params":subscription()})).await;
    b.send(json!({"jsonrpc":"2.0","id":10,"method":"events/subscribe","params":subscription()})).await;
    let (ra,rb)=tokio::join!(a.read(),b.read());
    assert_eq!(ra["id"],10);assert_eq!(rb["id"],10);assert_ne!(ra["result"]["id"],rb["result"]["id"]);
    tokio::join!(a.finish(),b.finish());
}

#[tokio::test]
async fn unsupported_inline_protocol_is_rejected_by_sdk_before_backend() {
    let (bridge,_,backend) = fixture();let mut wire=Wire::start(bridge.bind_verified_peer(peer(10)));
    wire.initialize().await;let mut meta=inline_meta();meta["io.modelcontextprotocol/protocolVersion"]=json!("2099-01-01");
    wire.send(json!({"jsonrpc":"2.0","id":11,"method":"events/list","params":{"_meta":meta}})).await;
    let error=wire.read().await;assert_eq!(error["id"],11);assert!(error.get("error").is_some());
    assert!(backend.calls.lock().unwrap().is_empty());wire.finish().await;
}
