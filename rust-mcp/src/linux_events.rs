//! Linux composition for the shared Events core. No new task or grant authority.
//!
//! The existing host supplies an independently resolved route, current external
//! grant decisions, and its current owner generation. JSON cannot construct any
//! of those callbacks. The ordinary CLI stays unbound until that integration is
//! supplied. Each Python call lives in the existing native cgroup owner and
//! imports the exact shared source bytes compiled into this Runner generation.
use crate::{native_events::{AdapterLimits, BackendFuture, EventBackend, EventBridge,
    EventCallAuthority, HostRouteResolver, CONTEXT_METHODS, EVENT_METHODS}, agent_context::{ContextHost, ContextOrigin},
    platform::OwnedProcess, process_policy::ProcessLimits, Result};
use rmcp::ErrorData;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs::{File, OpenOptions}, io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::{MetadataExt, OpenOptionsExt}}, path::{Path, PathBuf}, sync::{Arc,atomic::{AtomicBool,Ordering}},
    time::{Duration, SystemTime, UNIX_EPOCH}};
use tokio::io::unix::AsyncFd;

const FRAME_LIMIT: usize = 1_048_576;
const SCHEMA: &str = "runner.event-worker/1";

struct ContextWake<'a>(&'a AtomicBool);
impl Drop for ContextWake<'_> { fn drop(&mut self) { self.0.store(true,Ordering::Release); } }

/// Existing authority must check exact callback URL/filter/TTL, task scope,
/// revocation, and current task-owner generation. A signed event is not a grant.
pub trait LinuxEventPolicy: Send + Sync + 'static {
    fn allow(&self, principal: &str, method: &str, kind: &str, request: &Value) -> bool;
}

/// Host-originated authority is supplied independently of any client message.
/// The callback must read the current owner; a cached true value is insufficient.
#[derive(Clone)]
pub struct HostEventAuthority { principal: String, current: Arc<dyn Fn() -> bool + Send + Sync> }
impl HostEventAuthority {
    pub(crate) fn principal(&self) -> &str { &self.principal }
    pub(crate) fn is_current(&self) -> bool { (self.current)() }
    pub fn from_current_owner(principal: String, current: Arc<dyn Fn() -> bool + Send + Sync>) -> Result<Self> {
        if principal.is_empty() || principal.len() > 512 || principal.chars().any(char::is_control) || !current() {
            return Err("linux_events_current_host_authority_required".into());
        }
        Ok(Self { principal, current })
    }
}

pub struct NativeLinuxEventWorker {
    python: File, cwd: PathBuf, runtime: Value, environment: BTreeMap<String, String>,
    pub(crate) policy: Arc<dyn LinuxEventPolicy>, deadline: Duration,
    context_host: Option<Arc<dyn ContextHost>>,
    context_wake: AtomicBool,
}
fn private_directory(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|c|matches!(c,std::path::Component::ParentDir)) {
        return Err("linux_event_absolute_private_state_required".into());
    }
    for ancestor in path.ancestors() {
        if std::fs::symlink_metadata(ancestor).map_err(|_|"linux_event_state_unavailable")?.is_symlink() {
            return Err("linux_event_symlink_state_refused".into());
        }
    }
    let meta=std::fs::metadata(path).map_err(|_|"linux_event_state_unavailable")?;
    if !meta.is_dir() || meta.uid()!=unsafe{libc::geteuid()} || meta.mode()&0o077!=0 {
        return Err("linux_event_private_state_required".into());
    }
    Ok(())
}
impl NativeLinuxEventWorker {
    /// Trusted installation composition; never invoke this from MCP parameters.
    pub fn from_host_installation(python: &Path, cwd: PathBuf,
        runtime: Value, environment: BTreeMap<String,String>, policy: Arc<dyn LinuxEventPolicy>,
        deadline: Duration) -> Result<Self> {
        private_directory(&cwd)?;
        crate::linux_service::system_interpreter(python)?;
        if !python.is_absolute() || deadline.is_zero()
            || deadline>Duration::from_secs(300) { return Err("linux_event_runtime_identity_required".into()); }
        let mut file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC)
            .open(python).map_err(|_|"linux_event_python_unavailable")?;
        let meta=file.metadata().map_err(|_|"linux_event_python_unavailable")?;
        if !meta.is_file() || meta.len()>128*1024*1024 || meta.mode()&0o111==0 {
            return Err("linux_event_native_python_required".into());
        }
        let mut bytes=Vec::new();file.read_to_end(&mut bytes).map_err(|_|"linux_event_python_unavailable")?;
        if !bytes.starts_with(b"\x7fELF") {
            return Err("linux_event_python_identity_mismatch".into());
        }
        let database=runtime["database"].as_str().map(Path::new).ok_or("linux_event_database_required")?;
        if database.parent()!=Some(cwd.as_path()) || database.file_name().is_none()
            || std::fs::symlink_metadata(database).is_ok_and(|m|m.is_symlink()||!m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0) {
            return Err("linux_event_database_must_be_private_host_state".into());
        }
        if environment.keys().any(|k|!matches!(k.as_str(),"DBUS_SESSION_BUS_ADDRESS"|"XDG_RUNTIME_DIR"|"HOME"|"PATH"|"LANG")) {
            return Err("linux_event_environment_not_admitted".into());
        }
        Ok(Self{python:file,cwd,runtime,environment,policy,deadline,context_host:None,context_wake:AtomicBool::new(false)})
    }

    /// Host-only receiving-runtime composition. The ordinary installation stays
    /// unbound; no JSON configuration or request can construct this callback.
    pub fn with_context_host(mut self, host: Arc<dyn ContextHost>) -> Result<Self> {
        let definition=json!({"name":crate::agent_context::EVENT_NAME,
            "description":"Information for one qualified active agent turn",
            "input_schema":{"type":"object","additionalProperties":false,
                "required":["binding_id","binding_revision","expected_execution_id","expected_owner_generation","expected_turn_id"],
                "properties":{"binding_id":{"type":"string","minLength":1},
                    "binding_revision":{"type":"integer","minimum":0},
                    "expected_execution_id":{"type":"string","minLength":1},
                    "expected_owner_generation":{"type":"string","minLength":1},
                    "expected_turn_id":{"type":"string","minLength":1}}},
            "payload_schema":{"type":"object"}});
        let definitions=self.runtime["definitions"].as_array_mut().ok_or("context_event_definitions_required")?;
        if let Some(existing)=definitions.iter().find(|value|value["name"]==crate::agent_context::EVENT_NAME) {
            if *existing!=definition { return Err("context_event_definition_conflict".into()); }
        } else { definitions.push(definition); }
        // Event definitions are immutable. Preserve the native-turn definition
        // and register the exact pending-request fence under its own event name.
        let request_definition=json!({"name":crate::agent_context::REQUEST_EVENT_NAME,
            "description":"Information for one qualified pending Runner request",
            "input_schema":{"type":"object","additionalProperties":false,
                "required":["binding_id","binding_revision","expected_execution_id","expected_owner_generation","expected_request_id","fence_kind"],
                "properties":{"binding_id":{"type":"string","minLength":1},
                    "binding_revision":{"type":"integer","minimum":0},
                    "expected_execution_id":{"type":"string","minLength":1},
                    "expected_owner_generation":{"type":"string","minLength":1},
                    "expected_request_id":{"type":"string","minLength":1},
                    "fence_kind":{"const":"runner_request"}}},
            "payload_schema":{"type":"object"}});
        if let Some(existing)=definitions.iter().find(|value|value["name"]==crate::agent_context::REQUEST_EVENT_NAME) {
            if *existing!=request_definition { return Err("context_event_definition_conflict".into()); }
        } else { definitions.push(request_definition); }
        self.context_host = Some(host); Ok(self)
    }

    async fn invoke(&self, principal: String, method: String, params: Value,
        current: Arc<dyn Fn()->bool+Send+Sync>) -> Result<Value> {
        self.invoke_with_context(principal, method, params, current, None).await
    }

    /// The existing OAuth transport supplies its opaque request capability;
    /// local-peer grants and client metadata are never substituted for it.
    pub(crate) async fn context_from_oauth(&self, authority: crate::linux_oauth_grants::OAuthRequestAuthority,
        method: &str, params: Value) -> Result<Value> {
        if !CONTEXT_METHODS.contains(&method) { return Err("context_method_unknown".into()); }
        let origin=ContextOrigin::from_oauth(authority,method);
        let current=origin.clone();
        self.invoke_with_context(origin.principal().to_owned(),method.to_owned(),params,
            Arc::new(move||current.is_current()),Some(origin)).await
    }

    /// Transport capability only. Callback/receiver scope remains a separate
    /// policy check on every real event operation and supplies no turn proof.
    pub(crate) fn oauth_events_available(&self, authority:&crate::linux_oauth_grants::OAuthRequestAuthority)->bool {
        // All three methods are required. An absent subscription grant already
        // rules out this capability, so check it before listing: that permission
        // may perform a synchronous canonical owner observation during initialize.
        authority.is_current() && EVENT_METHODS[1..].iter().chain(EVENT_METHODS[..1].iter()).all(|method|
            self.policy.allow(authority.principal(),method,"principal",&json!({"method":method}))
                && authority.is_current())
    }

    pub(crate) async fn events_from_oauth(
        &self,
        authority: crate::linux_oauth_grants::OAuthRequestAuthority,
        method: &str,
        params: Option<Value>,
    ) -> std::result::Result<Value, ErrorData> {
        if !EVENT_METHODS.contains(&method) {
            return Err(ErrorData::new(rmcp::model::ErrorCode::METHOD_NOT_FOUND, "Event method not found", None));
        }
        let allowed = || authority.is_current()
            && self.policy.allow(authority.principal(), method, "principal", &json!({"method":method}))
            && authority.is_current();
        if !allowed() {
            return Err(ErrorData::new(rmcp::model::ErrorCode(-32003), "Event operation is not authorised", None));
        }
        let limits = AdapterLimits::default();
        let params = crate::native_events::clean_parameters(method, params, limits.max_request_bytes)?;
        let current = authority.clone();
        let result = self.invoke(authority.principal().to_owned(), method.to_owned(), params,
            Arc::new(move || current.is_current())).await
            .map_err(|_| ErrorData::internal_error("Native Linux event operation unavailable; reconcile before retrying", None))?;
        // Permission can change while the owned worker awaits. This withholds
        // stale results; it does not claim to undo an effect already committed.
        if !allowed() {
            return Err(ErrorData::new(rmcp::model::ErrorCode(-32003), "Event operation is not authorised", None));
        }
        if !result.is_object() || serde_json::to_vec(&result)
            .map_or(true, |bytes| bytes.len() > limits.max_result_bytes) {
            return Err(ErrorData::internal_error("Invalid event backend result", None));
        }
        Ok(result)
    }

    async fn invoke_with_context(&self, principal: String, method: String, params: Value,
        current: Arc<dyn Fn()->bool+Send+Sync>, origin: Option<ContextOrigin>) -> Result<Value> {
        // Also wakes the incumbent cadence after lost replies/cancellation. It
        // only prompts a durable due read; it never replays an offered message.
        let _wake=(method=="context/notify" && self.context_host.is_some()).then(||ContextWake(&self.context_wake));
        if !current(){return Err("linux_event_authority_not_current".into());}
        if CONTEXT_METHODS.contains(&method.as_str()) || method=="host/context-drain" {
            if !origin.as_ref().is_some_and(|origin| origin.principal() == principal && origin.is_current()) {
                return Err("context_connection_authority_required".into());
            }
            if self.context_host.is_none() { return crate::agent_context::unavailable(&method); }
        }
        // The held executable descriptor prevents pathname replacement from
        // switching the Python runtime after its independently supplied hash.
        let executable=PathBuf::from(format!("/proc/self/fd/{}",self.python.as_raw_fd()));
        let sources=compiled_sources();
        let source_bytes=serde_json::to_vec(&sources).map_err(|_|"linux_event_sources_invalid")?;
        let source_digest=crate::files::hash_bytes(&source_bytes);
        let args=vec!["-I".into(),"-B".into(),"-c".into(),BOOTSTRAP.into(),source_digest];
        let mut process=OwnedProcess::spawn_with_limits(&executable,&args,&self.environment,&self.cwd,ProcessLimits::default())?;
        let mut input=Pipe::new(process.stdin.take().ok_or("linux_event_pipe_unavailable")?)?;
        let mut output=Pipe::new(process.stdout.take().ok_or("linux_event_pipe_unavailable")?)?;
        let mut stderr=Pipe::new(process.stderr.take().ok_or("linux_event_pipe_unavailable")?)?;
        let call_id=uuid::Uuid::new_v4().simple().to_string();
        let exchange=async {
            input.write_frame(&sources).await?;
            input.write_frame(&json!({"schema":SCHEMA,"type":"call","call_id":call_id,
                "principal":principal,"method":method,"params":params,"runtime":self.runtime})).await?;
            let mut sequence=0u64;
            let mut principal_admitted=false;
            loop {
                let raw=output.read_frame().await?;
                let frame:ChildFrame=serde_json::from_slice(&raw).map_err(|_|"linux_event_frame_invalid")?;
                match frame {
                    ChildFrame::Policy{schema,call_id:received,sequence:next,kind,request}=>{
                        if schema!=SCHEMA || received!=call_id || Some(next)!=sequence.checked_add(1) {
                            return Err("linux_event_policy_correlation_failed".into());
                        }
                        sequence=next;
                        let allowed=current() && valid_policy_query(&principal,&method,&params,&self.runtime,&kind,&request)
                            && self.policy.allow(&principal,&method,&kind,&request) && current();
                        if kind == "principal" { principal_admitted = allowed; }
                        input.write_frame(&json!({"schema":SCHEMA,"type":"policy_result","call_id":call_id,
                            "sequence":sequence,"allowed":allowed})).await?;
                    },
                    ChildFrame::Context{schema,call_id:received,sequence:next,operation,request}=>{
                        if schema!=SCHEMA || received!=call_id || Some(next)!=sequence.checked_add(1) {
                            return Err("context_host_correlation_failed".into());
                        }
                        sequence=next;
                        let mut response=json!({"schema":SCHEMA,"type":"context_result","call_id":call_id,"sequence":sequence});
                        let result: Result<Value>=async {
                            let call_origin=origin.as_ref().ok_or("context_connection_authority_required")?;
                            let host=self.context_host.as_ref().ok_or("context_host_unavailable")?;
                            if !principal_admitted || !current() || !call_origin.is_current() {
                                return Err("context_host_authority_changed".into());
                            }
                            let mut query_request=request.clone();
                            let scoped_origin=if method=="host/context-drain" {
                                let subject=query_request.as_object_mut().and_then(|object|object.remove("subject"))
                                    .and_then(|value|value.as_str().map(str::to_owned)).ok_or("context_stored_subject_required")?;
                                if !self.stored_context_scope(&subject,&query_request,operation=="offer") { return Err("context_stored_scope_invalid".into()); }
                                call_origin.with_stored_subject(&subject).ok_or("context_host_authority_required")?
                            } else {
                                if (method=="context/status" || operation=="offer")
                                    && !self.stored_context_scope(&principal,&query_request,operation=="offer") {
                                    return Err("context_stored_scope_invalid".into());
                                }
                                call_origin.clone()
                            };
                            let (query_method,query_params)=if method=="host/context-drain" {
                                (if operation=="offer"{"context/notify"}else{"context/status"},
                                    if operation=="offer" {query_request["request"].clone()}else{json!({"protocol":crate::agent_context::PROTOCOL,"message_id":query_request["request"]["message_id"]})})
                            } else { (method.as_str(),params.clone()) };
                            let query=crate::agent_context::from_worker(scoped_origin.principal(),query_method,&query_params,&operation,&query_request)?;
                            let scope=json!({"subject":principal,"name":crate::agent_context::EVENT_NAME,
                                "arguments":params,"action":context_action(&method)});
                            if !self.policy.allow(&principal,&method,"event",&scope) || !current() || !scoped_origin.is_current() {
                                return Err("context_host_authority_changed".into());
                            }
                            let value=host.query(&scoped_origin,query).await?;
                            if !current() || !scoped_origin.is_current() { return Err("context_host_authority_changed".into()); }
                            if !value.is_object() { return Err("context_host_result_invalid".into()); }
                            Ok(value)
                        }.await;
                        match result {
                            Ok(value)=>response["result"]=value,
                            Err(error)=>response["error"]=json!(if error=="context_host_authority_changed" {
                                "context_host_authority_changed"
                            } else { "context_host_unavailable" }),
                        }
                        input.write_frame(&response).await?;
                    },
                    ChildFrame::Result{schema,call_id:received,result,error}=>{
                        if schema!=SCHEMA||received!=call_id||sequence==0||!current(){return Err("linux_event_result_not_current".into());}
                        return match (result,error){(Some(value),None) if value.is_object()=>Ok(value),
                            (None,Some(_))=>Err("linux_event_operation_refused_or_unavailable".into()),
                            _=>Err("linux_event_result_invalid".into())};
                    },
                }
            }
        };
        let discard_stderr=async {
            let mut count=0usize;
            loop {let chunk=stderr.read_chunk().await?;if chunk.is_empty(){return std::future::pending::<Result<Value>>().await;}
                count+=chunk.len();if count>65536{return Err("linux_event_stderr_limit".into());}}
        };
        let outcome=tokio::time::timeout(self.deadline,async {tokio::select!{
            value=exchange=>value,value=discard_stderr=>value,
        }}).await.map_err(|_|"linux_event_deadline_reconcile_before_retry".to_string()).and_then(|v|v);
        drop(input);drop(output);drop(stderr);
        if outcome.is_ok() {
            let until=tokio::time::Instant::now()+Duration::from_secs(2);
            while !process.exited() && tokio::time::Instant::now()<until {tokio::time::sleep(Duration::from_millis(10)).await;}
        }
        let clean=process.exited()&&process.tree_exited()&&process.exit_code()==Some(0);
        process.terminate();
        if !clean && outcome.is_ok(){return Err("linux_event_worker_cleanup_unproven".into());}
        if !current(){return Err("linux_event_authority_changed_reconcile_before_retry".into());}
        outcome
    }

    /// Independently bind private drain/status queries to the same canonical
    /// source and attempt. Neither the public request nor a worker field alone
    /// can supply an original sender or a replacement delivery payload.
    fn stored_context_scope(&self, subject:&str, query:&Value, before_offer:bool)->bool {
        let Some(path)=self.runtime["database"].as_str() else{return false;};
        let Some(message)=query["request"]["message_id"].as_str() else{return false;};
        let Ok(db)=rusqlite::Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) else{return false;};
        let row=db.query_row("SELECT r.request_sha256,s.data_json,r.event_id,o.lease_token,o.state,o.lease_until FROM mcp_context_requests r JOIN mcp_event_source s ON s.event_id=r.event_id JOIN mcp_event_outbox o ON o.event_id=r.event_id AND o.subscription_id=r.destination_id WHERE r.principal=?1 AND r.message_id=?2",
            rusqlite::params![subject,message],|row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,String>(2)?,row.get::<_,Option<String>>(3)?,row.get::<_,String>(4)?,row.get::<_,Option<f64>>(5)?)));
        let Ok((digest,data,event,attempt,state,lease_until))=row else{return false;};
        let Ok(data)=serde_json::from_str::<Value>(&data) else{return false;};
        let offering=if data["request"]["target"]["fence_kind"]=="runner_request" {"context_request_offering"} else {"context_offering"};
        if before_offer && (state!=offering || !lease_until.is_some_and(|until|
            until>SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64())) {return false;}
        if data["request"]!=query["request"] || crate::scheduler::digest(&query["request"]).ok().as_ref()!=Some(&digest)
            || data["sender"]["sender_id"]!=subject {return false;}
        if let Some(offer)=query.get("offer") {
            if offer["event_id"]!=event || offer["sender_id"]!=subject || offer["attempt_id"].as_str()!=attempt.as_deref()
                || ["payload","payload_sha256","recipient","delivery"].iter().any(|key|offer[*key]!=data[*key]) {return false;}
        }
        true
    }

    /// Read the existing EventService outbox only. No parallel delivery ledger.
    fn due(&self) -> bool {
        let Some(path)=self.runtime["database"].as_str() else{return false;};
        let Ok(db)=rusqlite::Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) else{return false;};
        let now=SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let http=db.query_row("SELECT EXISTS(SELECT 1 FROM mcp_event_outbox o JOIN mcp_event_subscriptions s ON s.id=o.subscription_id WHERE s.state='active' AND (s.expires_at IS NULL OR s.expires_at>?1) AND ((o.state IN ('pending','retry') AND o.next_attempt<=?1) OR (o.state='inflight' AND o.lease_until<=?1)))",
            [now],|r|r.get::<_,bool>(0)).unwrap_or(false);
        let context=self.context_host.is_some() && db.query_row("SELECT EXISTS(SELECT 1 FROM mcp_event_outbox o JOIN mcp_event_destinations d ON d.id=o.subscription_id WHERE d.kind='context' AND o.state IN ('context_queued','context_offering','context_adapter_accepted','context_delivery_unknown','context_request_queued','context_request_offering','context_request_adapter_accepted','context_request_delivery_unknown') AND (o.next_attempt<=?1 OR (o.state IN ('context_offering','context_adapter_accepted','context_request_offering','context_request_adapter_accepted') AND o.lease_until<=?1)))",
            [now],|r|r.get::<_,bool>(0)).unwrap_or(false);
        http || context
    }
}

fn context_action(method:&str)->&str {match method {
    "context/targets"=>"context_targets", "context/notify"=>"context_notify", "context/status"=>"context_status", "host/context-drain"=>"context_drain", _=>""}}

fn valid_policy_query(principal:&str,method:&str,params:&Value,runtime:&Value,kind:&str,request:&Value)->bool {
    let Some(object)=request.as_object() else{return false;};
    match kind {
        "principal"=>object.len()==1 && request["method"]==method,
        "subscription"=>object.len()==6 && request["method"]==method && request["name"]==params["name"]
            && request["arguments"]==params["arguments"] && request["callback_url"]==params["delivery"]["url"]
            && request["effective_ttl_ms"]==if method=="events/unsubscribe"{Value::Null}else{params.get("ttlMs").unwrap_or(&runtime["default_ttl_ms"]).clone()}
            && request["ttl_was_supplied"]==json!(params.get("ttlMs").is_some()),
        "event" if method.starts_with("events/")=>object.len()==3 && match method {
            "events/list"=>request["action"]=="discover" && request["arguments"]==json!({}),
            "events/subscribe"=>request["action"]=="subscribe" && request["name"]==params["name"] && request["arguments"]==params["arguments"],
            "events/unsubscribe"=>request["action"]=="unsubscribe" && request["name"]==params["name"] && request["arguments"]==params["arguments"],_=>false},
        "event" if CONTEXT_METHODS.contains(&method) || method=="host/context-drain"=>object.len()==4 && request["subject"]==principal
            && request["name"]==crate::agent_context::EVENT_NAME && request["arguments"]==*params
            && request["action"]==context_action(method),
        "event" if method=="host/publish"=>object.len()==4 && request["subject"]==principal && request["name"]==params["name"]
            && request["action"]=="publish" && request["arguments"]==json!({"data":params["data"],"task_ref":params["task_ref"]}),
        "event" if method=="host/deliver"=>object.len()==4 && request["subject"].is_string() && request["action"]=="deliver" && request["arguments"].is_object(),
        "event" if method=="host/status" || method=="host/acknowledge"=>object.len()==4 && request["subject"]==principal
            && request["arguments"]["event_id"]==params["event_id"] && request["arguments"]["subscription_id"]==params["subscription_id"]
            && (method!="host/acknowledge" || request["arguments"]["receipt_ref"]==params["receipt_ref"])
            && request["action"]==if method=="host/status"{"inspect"}else{"ack"},
        _=>false,
    }
}

struct Pipe{file:AsyncFd<File>,buffer:Vec<u8>}
impl Pipe {
    fn new(file:File)->Result<Self>{
        let flags=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_GETFL)};
        if flags<0||unsafe{libc::fcntl(file.as_raw_fd(),libc::F_SETFL,flags|libc::O_NONBLOCK)}<0{return Err("linux_event_nonblocking_pipe_required".into());}
        // SAFETY: AsyncFd takes this owned File; Pipe only borrows it for I/O and never
        // closes or replaces its descriptor. AsyncFd deregisters before dropping the File.
        Ok(Self{file:unsafe{AsyncFd::register(file)}.map_err(|_|"linux_event_pipe_unavailable")?,buffer:Vec::new()})
    }
    async fn read_chunk(&mut self)->Result<Vec<u8>>{
        loop{let mut ready=self.file.readable().await.map_err(|_|"linux_event_pipe_unavailable")?;
            let mut bytes=vec![0u8;4096];
            match ready.try_io(|inner|inner.get_ref().read(&mut bytes)) {
                Ok(Ok(n))=>{bytes.truncate(n);return Ok(bytes);},Ok(Err(_))=>return Err("linux_event_pipe_closed".into()),Err(_)=>{},
            }
        }
    }
    async fn read_frame(&mut self)->Result<Vec<u8>>{
        loop{if let Some(end)=self.buffer.iter().position(|b|*b==b'\n'){return Ok(self.buffer.drain(..=end).collect());}
            let bytes=self.read_chunk().await?;if bytes.is_empty(){return Err("linux_event_pipe_closed".into());}
            if self.buffer.len()+bytes.len()>FRAME_LIMIT{return Err("linux_event_frame_limit".into());}self.buffer.extend(bytes);}
    }
    async fn write_frame(&mut self,value:&Value)->Result<()> {
        let mut bytes=serde_json::to_vec(value).map_err(|_|"linux_event_frame_invalid")?;bytes.push(b'\n');
        if bytes.len()>FRAME_LIMIT{return Err("linux_event_frame_limit".into());}
        let mut offset=0;while offset<bytes.len(){let mut ready=self.file.writable().await.map_err(|_|"linux_event_pipe_unavailable")?;
            match ready.try_io(|inner|inner.get_ref().write(&bytes[offset..])) {
                Ok(Ok(0))|Ok(Err(_))=>return Err("linux_event_pipe_closed".into()),Ok(Ok(n))=>offset+=n,Err(_)=>{},
            }}Ok(())
    }
}

#[derive(Deserialize)]
#[serde(tag="type",deny_unknown_fields)]
enum ChildFrame {
    #[serde(rename="policy")] Policy{schema:String,call_id:String,sequence:u64,kind:String,request:Value},
    #[serde(rename="context")] Context{schema:String,call_id:String,sequence:u64,operation:String,request:Value},
    #[serde(rename="result")] Result{schema:String,call_id:String,result:Option<Value>,error:Option<Value>},
}

struct Backend{worker:Arc<NativeLinuxEventWorker>}
impl EventBackend for Backend {
    fn dispatch_with_authority<'a>(&'a self,authority:EventCallAuthority,method:&'a str,params:Value)->BackendFuture<'a>{
        Box::pin(async move{let bound=authority.clone();let check=method.to_owned();
            let origin=CONTEXT_METHODS.contains(&method).then(||ContextOrigin::from_connection(authority.clone(),method));
            let result=self.worker.invoke_with_context(authority.principal().to_owned(),method.to_owned(),params,
                Arc::new(move||bound.is_current(&check)),origin).await;
            result.map_err(|_|ErrorData::internal_error("Native Linux event operation unavailable; reconcile before retrying",None))})
    }
}

#[derive(Clone)]
pub struct LinuxEvents{pub bridge:EventBridge,resolver:Arc<dyn HostRouteResolver>,worker:Arc<NativeLinuxEventWorker>,host:HostEventAuthority}
impl LinuxEvents {
    /// The optional HTTP composition shares this exact worker and wake flag
    /// with the incumbent host cadence, never a second delivery owner.
    pub(crate) fn context_worker(&self)->Arc<NativeLinuxEventWorker>{self.worker.clone()}
    pub fn with_host_runtime(resolver:Arc<dyn HostRouteResolver>,worker:NativeLinuxEventWorker,
        host:HostEventAuthority)->Result<Self> {
        let worker=Arc::new(worker);
        let bridge=EventBridge::with_host_runtime(resolver.clone(),Arc::new(Backend{worker:worker.clone()}),AdapterLimits::default())
            .map_err(|_|"linux_event_bridge_invalid")?;
        Ok(Self{bridge,resolver,worker,host})
    }
    pub(crate) fn bind_socket_peer(&self, peer:Arc<crate::linux_identity::ProcessLease>, config_hash:String)
        ->crate::native_events::ConnectionEvents {
        let Ok(executable)=std::env::current_exe() else {return crate::native_events::ConnectionEvents::unbound();};
        let Ok(authenticated)=crate::native_events::AuthenticatedLocalPeer::after_host_verification(peer.pid,config_hash)
            else {return crate::native_events::ConnectionEvents::unbound();};
        let resolver=Arc::new(crate::linux_event_route::SocketRoutes{inner:self.resolver.clone(),peer,executable});
        let Ok(bridge)=EventBridge::with_host_runtime(resolver,Arc::new(Backend{worker:self.worker.clone()}),AdapterLimits::default())
            else {return crate::native_events::ConnectionEvents::unbound();};
        bridge.bind_verified_peer(authenticated)
    }
    pub async fn publish_from_host(&self,name:&str,data:Value,task_ref:&str,event_id:&str)->Result<Value>{
        self.worker.invoke(self.host.principal.clone(),"host/publish".into(),
            json!({"name":name,"data":data,"task_ref":task_ref,"event_id":event_id}),self.host.current.clone()).await
    }
    pub async fn deliver_due(&self)->Result<Value>{
        self.worker.context_wake.store(false,Ordering::Release);
        let http=self.worker.invoke(self.host.principal.clone(),"host/deliver".into(),json!({"limit":100}),self.host.current.clone()).await;
        if self.worker.context_host.is_none() { return http; }
        let context=self.worker.invoke_with_context(self.host.principal.clone(),"host/context-drain".into(),
            json!({"limit":100}),self.host.current.clone(),Some(ContextOrigin::from_host(self.host.clone()))).await;
        if !(self.host.current)() { return Err("linux_event_authority_changed_reconcile_before_retry".into()); }
        let mut result=http.unwrap_or_else(|_|json!({"deliveries":[],"http_status":"unavailable_reconcile_before_retry"}));
        match context {Ok(value)=>result["context"]=value,
            Err(_)=>result["context_error"]=json!("unavailable_reconcile_before_retry")}
        Ok(result)
    }
    pub async fn delivery_status_from_host(&self,event_id:&str,subscription_id:&str)->Result<Value>{
        self.worker.invoke(self.host.principal.clone(),"host/status".into(),
            json!({"event_id":event_id,"subscription_id":subscription_id}),self.host.current.clone()).await
    }
    pub async fn acknowledge_from_host(&self,event_id:&str,subscription_id:&str,receipt_ref:&str)->Result<Value>{
        // A reference is only consumer-reported evidence. The shared core never
        // promotes it to observed effect/completion without external readback.
        self.worker.invoke(self.host.principal.clone(),"host/acknowledge".into(),
            json!({"event_id":event_id,"subscription_id":subscription_id,"receipt_ref":receipt_ref}),self.host.current.clone()).await
    }
    pub fn delivery_due(&self)->bool{
        self.worker.context_wake.store(false,Ordering::Release);
        // Empty state requires only a read-only due query, not an external
        // owner observation at every cadence tick.
        self.worker.due() && (self.host.current)()
    }
    pub fn delivery_requested(&self)->bool{self.worker.context_wake.load(Ordering::Acquire)&&(self.host.current)()}
}

/// Context tools use the same verified connection as Events. Other tool calls
/// retain the existing handler, admission and cancellation behaviour.
#[derive(Clone)]
pub(crate) struct LinuxEventHandler {
    pub inner:crate::server::Handler,
    pub events:crate::native_events::ConnectionEvents,
}
impl rmcp::ServerHandler for LinuxEventHandler {
    fn get_info(&self)->rmcp::model::ServerConfig{rmcp::ServerHandler::get_info(&self.inner)}
    fn get_tool(&self,name:&str)->Option<rmcp::model::Tool>{rmcp::ServerHandler::get_tool(&self.inner,name)}
    async fn list_tools(&self,params:Option<rmcp::model::PaginatedRequestParams>,context:rmcp::service::RequestContext<rmcp::RoleServer>)
        ->std::result::Result<rmcp::model::ListToolsResult,ErrorData>{rmcp::ServerHandler::list_tools(&self.inner,params,context).await}
    async fn call_tool(&self,request:rmcp::model::CallToolRequestParams,context:rmcp::service::RequestContext<rmcp::RoleServer>)
        ->std::result::Result<rmcp::model::CallToolResponse,ErrorData>{
        let args=Value::Object(request.arguments.clone().unwrap_or_default());
        if let Some((method,params))=crate::agent_context::tool_request(&request.name,&args) {
            if !self.events.is_bound() { return crate::agent_context::tool_response(crate::agent_context::unavailable(method)); }
            let result=tokio::select! {
                biased;
                _=context.ct.cancelled()=>Err("context_call_cancelled_reconcile_same_message_id".into()),
                result=self.events.dispatch_context(method,params)=>result.map_err(|error|error.message.to_string()),
            };
            return crate::agent_context::tool_response(result);
        }
        rmcp::ServerHandler::call_tool(&self.inner,request,context).await
    }
    async fn on_custom_request(&self,request:rmcp::model::CustomRequest,context:rmcp::service::RequestContext<rmcp::RoleServer>)
        ->std::result::Result<rmcp::model::CustomResult,ErrorData>{self.events.on_custom_request(request,context).await}
}

fn compiled_sources()->Value {json!({"schema":"runner.linux-event-source/1","files":{
    "universal_runner/__init__.py":include_str!("../../universal/universal_runner/__init__.py"),
    "universal_runner/events.py":include_str!("../../universal/universal_runner/events.py"),
    "universal_runner/agent_context.py":include_str!("../../universal/universal_runner/agent_context.py"),
    "universal_runner/event_endpoint.py":include_str!("../../universal/universal_runner/event_endpoint.py"),
    "universal_runner/event_worker.py":include_str!("../../universal/universal_runner/event_worker.py"),
    "universal_runner/linux_events.py":include_str!("../../universal/universal_runner/linux_events.py"),
    "universal_runner/transport.py":include_str!("../../universal/universal_runner/transport.py"),
    "universal_runner/vaults.py":include_str!("../../universal/universal_runner/vaults.py")}})}

const BOOTSTRAP:&str=r#"import hashlib,importlib.abc,importlib.util,json,os,sys
if sys.platform!='linux':raise SystemExit(2)
os.nice(10)
raw=sys.stdin.buffer.readline(1048577)
if not raw.endswith(b'\n') or len(raw)>1048576 or hashlib.sha256(raw[:-1]).hexdigest()!=sys.argv[1]:raise SystemExit(2)
packet=json.loads(raw)
if set(packet)!={'schema','files'} or packet['schema']!='runner.linux-event-source/1':raise SystemExit(2)
class Loader(importlib.abc.MetaPathFinder,importlib.abc.Loader):
 def find_spec(self,name,path=None,target=None):
  key='universal_runner/__init__.py' if name=='universal_runner' else name.replace('.','/')+'.py'
  if key not in packet['files']:return None
  return importlib.util.spec_from_loader(name,self,is_package=name=='universal_runner')
 def create_module(self,spec):return None
 def exec_module(self,module):
  key='universal_runner/__init__.py' if module.__name__=='universal_runner' else module.__name__.replace('.','/')+'.py'
  module.__file__='runner-compiled-source/'+key
  exec(compile(packet['files'][key],module.__file__,'exec'),module.__dict__)
sys.meta_path.insert(0,Loader())
from universal_runner.linux_events import serve_once
output=sys.stdout.buffer
sys.stdout=sys.stderr
raise SystemExit(serve_once(sys.stdin.buffer,output))
"#;
