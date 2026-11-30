//! Isolated host integration: real socket verification, owned compiled Python,
//! shared EventService and an independently persisted receiving-runtime fixture.
//! This does not qualify a Cloud/model receiver or touch an installed lane.
use crate::{agent_context::{ContextHost,ContextHostFuture,ContextOrigin,ContextQuery,PROTOCOL},
    linux_events::{HostEventAuthority,LinuxEventPolicy,LinuxEvents,NativeLinuxEventWorker},
    native_events::{AuthenticatedLocalPeer,HostRouteGrant,HostRouteResolver,EVENT_METHODS,CONTEXT_METHODS},
    Result};
use serde_json::{json,Value};
use std::{collections::BTreeMap,fs,os::unix::fs::PermissionsExt,path::{Path,PathBuf},
    sync::{Arc,Mutex,atomic::{AtomicBool,AtomicUsize,Ordering}},time::Duration};
use tokio::{io::{AsyncBufReadExt,AsyncReadExt,AsyncWriteExt,BufReader},net::UnixStream};

const SENDER:&str="isolated-context-sender";
const OWNER:&str="isolated-context-host";
const COMMISSION:&str="urn:fixture:original-commission";

fn read(path:&Path)->Value {serde_json::from_slice(&fs::read(path).unwrap()).unwrap()}
fn write(path:&Path,value:&Value){crate::native::write_atomic(path,value.to_string().as_bytes()).unwrap();}

#[derive(Clone)]
struct Authority {path:PathBuf}
impl Authority {
    fn current(&self)->bool {read(&self.path)["owner_current"]==true}
    fn grant(&self)->HostRouteGrant {
        HostRouteGrant::new(SENDER.into(),"isolated-native-socket".into(),
            read(&self.path)["revision"].as_str().unwrap().into(),
            EVENT_METHODS.into_iter().chain(CONTEXT_METHODS).map(str::to_owned)).unwrap()
    }
}
impl HostRouteResolver for Authority {
    fn bind(&self,peer:&AuthenticatedLocalPeer)->Option<HostRouteGrant>{
        let state=read(&self.path);
        (self.current()&&peer.pid()==std::process::id()&&state["config_hash"]==peer.config_hash())
            .then(||self.grant())
    }
    fn is_current(&self,peer:&AuthenticatedLocalPeer,grant:&HostRouteGrant,method:&str)->bool {
        self.bind(peer).is_some_and(|current|current==*grant&&current.permits(method))
    }
}
impl LinuxEventPolicy for Authority {
    fn allow(&self,principal:&str,method:&str,kind:&str,request:&Value)->bool {
        if !self.current(){return false;}
        let host=method.starts_with("host/");
        if principal!=if host{OWNER}else{SENDER}{return false;}
        match kind {
            "principal"=>request["method"]==method,
            "event" if method=="host/context-drain"=>request["subject"]==OWNER
                &&request["action"]=="context_drain"&&request["arguments"]==json!({"limit":100}),
            "event" if method=="host/deliver"=>request["action"]=="deliver",
            "event" if method=="context/notify"=>request["subject"]==SENDER
                &&request["arguments"]["origin"]["commission_ref"]==COMMISSION,
            "event" if method=="context/status"||method=="context/targets"=>request["subject"]==SENDER,
            "event" if method=="events/list"=>request["action"]=="discover",
            _=>false,
        }
    }
}

struct Receiver {
    path:PathBuf,lock:Mutex<()>,authority:Authority,offers:AtomicUsize,
    evidence_ready:AtomicBool,hold_reply:AtomicBool,offered:tokio::sync::Notify,
}
impl Receiver {
    fn binding(&self)->Value {
        let state=read(&self.path);
        json!({"target":{"binding_id":"fixture-binding","binding_revision":1,
            "expected_owner_generation":state["owner_generation"],"expected_execution_id":state["execution_id"],"expected_turn_id":state["native_turn_id"]},
            "recipient":{"lane_id":"fixture-lane","task_id":"fixture-task","owner_id":OWNER,
                "owner_generation":state["owner_generation"],"execution_id":state["execution_id"],"runtime_kind":"isolated-receiver-fixture",
                "native_session_id":state["native_session_id"],"native_turn_id":state["native_turn_id"],"identity_evidence_ref":"urn:fixture:receiver-record"},
            "adapter_id":"fixture-owned-context-port","mechanism":"next_model_boundary",
            "capability_ref":"urn:fixture:atomic-context-commit","capability_revision":1,
            "qualification_ref":"urn:fixture:isolated-qualification","max_payload_bytes":65536,
            "commit_fence":true,"no_new_turn":true})
    }
}
impl ContextHost for Receiver {
    fn query<'a>(&'a self,origin:&'a ContextOrigin,query:ContextQuery)->ContextHostFuture<'a>{
        Box::pin(async move {
            if !origin.is_current()||origin.principal()!=SENDER||!self.authority.current(){return Err("fixture_origin_denied".into());}
            if let Some(host)=origin.host_principal(){assert_eq!(host,OWNER);assert!(origin.route().is_none());}
            match query {
                ContextQuery::ResolveTargets{..}=>Ok(json!({"targets":[self.binding()],
                    "coverage":{"scope":"registered_qualified_bindings","complete":false,"reason":"isolated_fixture_only"}})),
                ContextQuery::InspectBinding{request,..}=>{
                    let binding=self.binding();
                    if request["origin"]["commission_ref"]!=COMMISSION{return Err("fixture_commission_denied".into());}
                    if read(&self.path)["active"]!=true||request["target"]!=binding["target"]{
                        return Ok(json!({"current":false,"reason":"target_ended"}));
                    }
                    Ok(json!({"current":true,"binding":binding,"sender":{"sender_id":SENDER,"kind":"agent",
                        "identity_evidence_ref":"urn:fixture:socket-origin","commission_ref":COMMISSION}}))
                },
                ContextQuery::Offer{offer,..}=>{
                    {
                        let _guard=self.lock.lock().unwrap();let mut state=read(&self.path);
                        for (field,fence) in [("owner_generation","expected_owner_generation"),("execution_id","expected_execution_id"),("native_turn_id","expected_turn_id")] {
                            if state[field]!=offer["target"][fence]{return Err("fixture_stale_commit".into());}
                        }
                        if state["active"]!=true||state["native_session_id"]!=offer["recipient"]["native_session_id"]{
                            return Err("fixture_inactive_commit".into());
                        }
                        let mut item=offer.clone();item["record_id"]=json!(format!("fixture-item-{}",uuid::Uuid::new_v4()));
                        item["observed_at"]=json!(chrono::Utc::now().to_rfc3339());
                        state["context"].as_array_mut().unwrap().push(item);
                        write(&self.path,&state);self.offers.fetch_add(1,Ordering::SeqCst);
                    }
                    self.offered.notify_one();
                    if self.hold_reply.load(Ordering::SeqCst){return std::future::pending::<Result<Value>>().await;}
                    Ok(json!({"outcome":"accepted","receipt_ref":"urn:fixture:accepted","evidence_ref":"urn:fixture:transport-only"}))
                },
                ContextQuery::Reconcile{offer,..}=>{
                    if !self.evidence_ready.load(Ordering::SeqCst){return Ok(json!({"outcome":"unknown"}));}
                    // Read the receiving record independently after Offer. A
                    // callback acknowledgement never supplies this evidence.
                    let state=read(&self.path);
                    let Some(item)=state["context"].as_array().unwrap().iter().find(|item|item["attempt_id"]==offer["attempt_id"]) else {
                        return Ok(json!({"outcome":"unknown"}));
                    };
                    Ok(json!({"outcome":"attached","evidence":{"kind":"runtime_model_context_event",
                        "record_id":item["record_id"],"authority_ref":"urn:fixture:receiver-commit-log","observed_at":item["observed_at"],
                        "payload_sha256":item["payload_sha256"],"attempt_id":item["attempt_id"],
                        "native_session_id":item["recipient"]["native_session_id"],"native_turn_id":item["recipient"]["native_turn_id"],
                        "execution_id":item["recipient"]["execution_id"],"owner_generation":item["recipient"]["owner_generation"]}}))
                },
            }
        })
    }
}

type Reader=BufReader<tokio::net::unix::OwnedReadHalf>;
async fn read_reply(read:&mut Reader,id:u64)->Value {
    let mut last_frame=None;
    let result=tokio::time::timeout(Duration::from_secs(8),async {
        loop {let mut line=String::new();assert_ne!(read.read_line(&mut line).await.unwrap(),0,"connection closed waiting for {id}");
            let value:Value=serde_json::from_str(&line).unwrap();
            last_frame=Some(json!({"id":value["id"],"method":value["method"]}));
            if value["id"]==id{return value;}}
    }).await;
    result.unwrap_or_else(|_|panic!("no response for request {id}; last frame {last_frame:?}"))
}
async fn request(read:&mut Reader,write:&mut tokio::net::unix::OwnedWriteHalf,id:u64,name:&str,args:Value)->Value {
    let packet=json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}});
    write.write_all(format!("{packet}\n").as_bytes()).await.unwrap();read_reply(read,id).await
}
async fn connect(ready:&Value)->(Reader,tokio::net::unix::OwnedWriteHalf) {
    let mut stream=UnixStream::connect(ready["channel"].as_str().unwrap()).await.unwrap();
    let hello=json!({"protocol":1,"config_hash":ready["config_hash"]}).to_string();
    stream.write_u32_le(hello.len() as u32).await.unwrap();stream.write_all(hello.as_bytes()).await.unwrap();
    let size=stream.read_u32_le().await.unwrap();let mut bytes=vec![0;size as usize];stream.read_exact(&mut bytes).await.unwrap();
    let ack:Value=serde_json::from_slice(&bytes).unwrap();assert_eq!(ack["ok"],true);
    let (read,mut write)=stream.into_split();let mut read=BufReader::new(read);
    write.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"context-fixture\",\"version\":\"1\"}}}\n").await.unwrap();
    assert!(read_reply(&mut read,0).await["result"].is_object());
    write.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n").await.unwrap();
    (read,write)
}
fn state(database:&Path,message:&str)->Option<String> {
    let db=rusqlite::Connection::open_with_flags(database,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    db.query_row("SELECT o.state FROM mcp_context_requests r JOIN mcp_event_outbox o ON o.event_id=r.event_id AND o.subscription_id=r.destination_id WHERE r.principal=?1 AND r.message_id=?2",
        rusqlite::params![SENDER,message],|row|row.get(0)).ok()
}
async fn until(mut check:impl FnMut()->bool,seconds:u64){
    tokio::time::timeout(Duration::from_secs(seconds),async {while !check(){tokio::time::sleep(Duration::from_millis(20)).await;}}).await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="requires the existing isolated delegated cgroup wrapper; no installed host or provider session"]
async fn real_host_context_worker_keeps_scope_drains_order_and_reconciles_cancelled_offer() {
    assert!(std::env::var_os("RUNNER_CGROUP_ROOT").is_some());
    let root=tempfile::tempdir().unwrap();fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
    for dir in ["inbox","outbox","archive","events"]{fs::create_dir(root.path().join(dir)).unwrap();}
    fs::set_permissions(root.path().join("events"),fs::Permissions::from_mode(0o700)).unwrap();
    let authority=Authority{path:root.path().join("authority.json")};
    write(&authority.path,&json!({"owner_current":true,"revision":"grant-1","config_hash":null}));
    let receiver=Arc::new(Receiver{path:root.path().join("receiver.json"),lock:Mutex::new(()),authority:authority.clone(),
        offers:AtomicUsize::new(0),evidence_ready:AtomicBool::new(false),hold_reply:AtomicBool::new(false),offered:Default::default()});
    write(&receiver.path,&json!({"active":true,"owner_generation":"generation-1","execution_id":"execution-1",
        "native_session_id":"session-1","native_turn_id":"turn-1","context":[]}));
    let database=root.path().join("events/events.sqlite");
    let python=fs::canonicalize("/usr/bin/python3").unwrap();
    let worker=NativeLinuxEventWorker::from_host_installation(&python,
        root.path().join("events"),json!({"database":database,"vault_namespace":"Runner.ContextFixture","definitions":[],
            "default_ttl_ms":60000,"http_timeout_seconds":1,"allowed_hosts":null}),BTreeMap::new(),Arc::new(authority.clone()),
        Duration::from_secs(10)).unwrap().with_context_host(receiver.clone()).unwrap();
    let owner_current=authority.clone();
    let events=LinuxEvents::with_host_runtime(Arc::new(authority.clone()),worker,
        HostEventAuthority::from_current_owner(OWNER.into(),Arc::new(move||owner_current.current())).unwrap()).unwrap();
    let config=serde_json::from_value(json!({"execution_mode":"external_resident","schema_version":1,
        "runtime_root":root.path(),"state_dir":root.path().join("state"),"default_cwd":root.path(),
        "codex_config":root.path().join("unused"),"alias_identity":root.path().join("unused-alias"),
        "max_kernels":0,"idle_seconds":0,"kernel_memory_mib":128,"kernel_process_limit":16,
        "decision":{"base_url":"http://127.0.0.1:1","token_file":root.path().join("unused-token"),"expected_implementation":"native-rust","timeout_ms":1000}})).unwrap();
    let app=crate::server::App::new(config,root.path().join("config.json")).unwrap();
    let server=tokio::spawn(crate::host::serve_host_with_events(app,events));
    let ready_path=root.path().join("state/host.json");until(||ready_path.is_file(),5).await;
    let ready=read(&ready_path);let mut owner=read(&authority.path);owner["config_hash"]=ready["config_hash"].clone();write(&authority.path,&owner);
    let (mut read_socket,mut write_socket)=connect(&ready).await;
    let targets=request(&mut read_socket,&mut write_socket,1,"runner_context_targets",json!({"protocol":PROTOCOL})).await;
    assert_ne!(targets["result"]["isError"],true,"{targets}");
    let target=targets["result"]["structuredContent"]["targets"][0]["target"].clone();assert!(target.is_object(),"{targets}");
    let notification=|id:&str|json!({"protocol":PROTOCOL,"message_id":id,"target":target,
        "content":{"kind":"agent_information","text":"Late dependency: é and 😀 stay intact.","references":[]},
        "origin":{"commission_ref":COMMISSION},"delivery":{"requirement":"same_active_turn","mechanism":"best_qualified","on_target_end":"fail"}});
    let first=request(&mut read_socket,&mut write_socket,2,"runner_context_notify",notification("ctx-a")).await;
    assert_ne!(first["result"]["isError"],true,"{first}");
    assert!(matches!(state(&database,"ctx-a").as_deref(),Some("context_adapter_accepted"|"context_delivery_unknown")));
    let second=request(&mut read_socket,&mut write_socket,3,"runner_rpc_call",json!({"method":"runner.context.notify","params":notification("ctx-b")})).await;
    assert_ne!(second["result"]["isError"],true,"{second}");
    assert_eq!(state(&database,"ctx-b").as_deref(),Some("context_queued"));assert_eq!(receiver.offers.load(Ordering::SeqCst),1);
    receiver.evidence_ready.store(true,Ordering::SeqCst);
    // The real host loop consumes the notify wake and advances both messages;
    // no caller status/poll/second send drives the queued successor.
    until(||state(&database,"ctx-a").as_deref()==Some("context_attached")&&state(&database,"ctx-b").as_deref()==Some("context_attached"),15).await;
    assert_eq!(receiver.offers.load(Ordering::SeqCst),2);
    let mut owner=read(&authority.path);owner["revision"]=json!("grant-2");write(&authority.path,&owner);
    let denied=request(&mut read_socket,&mut write_socket,4,"runner_context_targets",json!({"protocol":PROTOCOL})).await;
    assert_eq!(denied["result"]["isError"],true,"{denied}");drop(read_socket);drop(write_socket);
    let (mut read_socket,mut write_socket)=connect(&ready).await;
    receiver.evidence_ready.store(false,Ordering::SeqCst);receiver.hold_reply.store(true,Ordering::SeqCst);
    // Discard the earlier fixture notification permit before arming this one.
    let _=tokio::time::timeout(Duration::from_millis(1),receiver.offered.notified()).await;
    let packet=json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"runner_context_notify","arguments":notification("ctx-c")}});
    write_socket.write_all(format!("{packet}\n").as_bytes()).await.unwrap();
    until(||receiver.offers.load(Ordering::SeqCst)==3,5).await;
    write_socket.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":5,\"reason\":\"isolated cancellation after receiver commit\"}}\n").await.unwrap();
    // MCP cancellation does not promise a response to the cancelled request.
    // Independent worker cleanup, retained state and the next request establish
    // the effect boundary; any late cancelled reply is skipped by read_reply.
    // Observe cleanup before the outer fixture can kill its disposable cgroup.
    // This proves cancellation settled the owned Python tree itself.
    let cgroup=PathBuf::from(std::env::var_os("RUNNER_CGROUP_ROOT").unwrap());
    until(||fs::read_dir(&cgroup).unwrap().all(|entry|!entry.unwrap().file_name().to_string_lossy().starts_with("runner-job-")),5).await;
    receiver.hold_reply.store(false,Ordering::SeqCst);
    let unknown=request(&mut read_socket,&mut write_socket,6,"runner_context_status",json!({"protocol":PROTOCOL,"message_id":"ctx-c"})).await;
    assert!(matches!(unknown["result"]["structuredContent"]["state"].as_str(),Some("offering"|"delivery_unknown")),"{unknown}");
    // Observe the actual durable lease expire through the existing host cadence.
    // No shortened timeout, edited DB row or fabricated no-effect proof is used.
    until(||state(&database,"ctx-c").as_deref()==Some("context_delivery_unknown"),40).await;
    assert_eq!(receiver.offers.load(Ordering::SeqCst),3);
    receiver.evidence_ready.store(true,Ordering::SeqCst);
    until(||state(&database,"ctx-c").as_deref()==Some("context_attached"),15).await;
    let final_receiver=read(&receiver.path);assert_eq!(final_receiver["active"],true);assert_eq!(final_receiver["native_turn_id"],"turn-1");
    assert_eq!(final_receiver["context"].as_array().unwrap().len(),3);assert_eq!(receiver.offers.load(Ordering::SeqCst),3);
    drop(read_socket);drop(write_socket);
    write(&root.path().join("state/host.stop"),&json!({"epoch":ready["epoch"]}));
    tokio::time::timeout(Duration::from_secs(5),server).await.unwrap().unwrap().unwrap();
}
