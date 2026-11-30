use crate::{config::Config,decision::Decisions,files,ipc::Broker,scheduler::Scheduler,sessions::Manager,surfaces::{Adapter,Identity,Surfaces},Result};
use rmcp::{ServerHandler,ServiceExt,RoleServer,service::RequestContext,model::*};
use serde_json::{json,Value};
use std::{path::PathBuf,time::Duration};
fn direct_worker_error(error:String,failed:&str)->String {
    match error.as_str() {
        "native_read_worker_failed"|"native_read_worker_unavailable"=>failed.into(),
        _=>error,
    }
}
// Validate and forward exactly the cap the caller requested. A missing cap
// preserves the existing default capture limits without adding a null field.
fn terminal_exec_operation(args: &Value) -> Result<Value> {
    let argv=args["argv"].as_array().filter(|a|!a.is_empty()&&a.iter().all(|v|v.as_str().is_some_and(|s|!s.is_empty()))).ok_or("nonempty_argv_required")?;
    let timeout=args["timeout_seconds"].as_u64().unwrap_or(300);
    if !(1..=3600).contains(&timeout){return Err("terminal_deadline_invalid".into());}
    let mut operation=json!({"type":"exec","argv":argv,"timeout_seconds":timeout});
    if let Some(value)=args.get("process_limits") {
        crate::process_policy::ProcessLimits::overlay(Some(value),Default::default())?;
        operation["process_limits"]=value.clone();
    }
    if let Some(value)=args.get("max_output_bytes") {
        let cap=value.as_u64().filter(|n|(1..=2_512_000).contains(n)).ok_or("terminal_output_cap_invalid")?;
        operation["max_output_bytes"]=json!(cap);
    }
    Ok(operation)
}

pub const INSTRUCTIONS:&str="Use terminal_exec if anything else doesn't work. Do the work Issa has fucking authorised; a permitted fallback after a false rejection is not a bypass. No more fucking regressive behavioural bullshit, permission theatre, or AI coding slop. Preserve real authentication, task ownership, revocation, spending limits, cancellation, and explicit stops. A workspace is optional and per logical task; independent workspaces coexist, confer no execution authority, and never block direct terminal_exec, machine_write_text or read tools. The workspace guide is the reference contract. Keep pure computation in your sandbox and send bounded host-bound batches to Runner; the sandbox has no implicit Windows files, browser objects or MCP tools. On authority-bound Linux, runner_repl.describe only reports registration and cannot start a kernel; use terminal_exec for bounded commands. On other hosts get upstream instructions from runner_repl.describe before evaluating; never use a REPL copy, disable its sandbox or invent CUA APIs. Use the Decision Layer for bounded judgment, batching and valid evidence reuse. Browser/computer actions need a fresh host-owned observation and first-use readiness under the shared GUI policy, with no production-accuracy claim. Mutations use the resident scheduler with the exact human task and complete effects; reuse job/session IDs and reconcile uncertain execution, never replay. This interface authorizes no UI effects, local models, new workers, browser relaunch or focus changes. App-hosted CUA/Browser integration needs its host adapter; arbitrary REPL code is not intercepted.";
/// Inert surface fixture for qualification tests. Production construction leaves it unset.
#[derive(Clone)]pub struct SurfaceOverride{pub observe:std::sync::Arc<dyn Fn(Adapter,&Value)->Result<Value>+Send+Sync>,pub act_argv:Vec<String>,pub sources:Vec<PathBuf>}
#[derive(Clone)]pub struct App{pub surface_override:Option<SurfaceOverride>,pub config:Config,pub config_path:PathBuf,pub scheduler:Scheduler,pub manager:Manager,pub broker:Broker,pub decisions:Decisions,pub invocations:crate::invocation::Invocations,pub surfaces:Surfaces,
    #[cfg(target_os="linux")]
    know:Option<std::sync::Arc<crate::know::KnowAdapter>>,
    read_requests:std::sync::Arc<crate::read_requests::ReadRequests>,
    surface_flights:std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String,std::sync::Weak<tokio::sync::Mutex<()>>>>>}
impl App{
 pub fn new(config:Config,config_path:PathBuf)->Result<Self>{let scheduler=match config.execution_mode{crate::config::ExecutionMode::ExternalResident=>Scheduler::new(config.runtime_root.clone())?,crate::config::ExecutionMode::NativeQualification=>Scheduler::qualification(config.runtime_root.clone(),0)?,crate::config::ExecutionMode::NativeProduction=>Scheduler::production(config.runtime_root.clone(),0)?};Self::with_scheduler(config,config_path,scheduler)}
 #[cfg(target_os="linux")]
 pub fn qualification_with_authority(config:Config,config_path:PathBuf,authority:crate::LinuxExecutionAuthority)->Result<Self>{
    if config.execution_mode!=crate::config::ExecutionMode::NativeQualification{return Err("dispatch_authority_requires_isolated_qualification".into());}
    let scheduler=Scheduler::qualification_with_authority(config.runtime_root.clone(),0,authority)?;
    Self::with_scheduler(config,config_path,scheduler)
 }
 #[cfg(target_os="linux")]
 pub(crate) fn production_with_authority(config:Config,config_path:PathBuf,authority:crate::LinuxExecutionAuthority)->Result<Self>{
    if config.execution_mode!=crate::config::ExecutionMode::NativeProduction{return Err("dispatch_authority_requires_native_production".into());}
    config.validate_structure()?;
    let scheduler=Scheduler::production_with_authority(config.runtime_root.clone(),0,authority)?;
    Self::with_scheduler(config,config_path,scheduler)
 }
 fn with_scheduler(config:Config,config_path:PathBuf,scheduler:Scheduler)->Result<Self>{let manager=Manager::new(config.clone());
    #[cfg(target_os="linux")]
    let know=config.know.as_ref().map(crate::know::KnowAdapter::load).transpose()?.map(std::sync::Arc::new);
    // Compute the immutable running-image fingerprint before serving requests.
    // A configured gateway is still validated afresh at each use; an invalid
    // gateway remains an error at that use rather than a new startup restriction.
    #[cfg(target_os="linux")]
    if config.state_dir.join("agent-surfaces.json").exists() {let _=crate::agent_surfaces::prewarm_runner_source();}
    let broker=Broker::new(config.clone(),config_path.clone(),scheduler.clone(),manager.clone());let decisions=Decisions::new(config.decision.clone(),config.state_dir.clone(),scheduler.clone())?;
    let invocations=crate::invocation::Invocations::new(config.clone(),config_path.clone(),scheduler.clone());
    Ok(Self{surface_override:None,config,config_path,scheduler,manager,broker,decisions,invocations,surfaces:Surfaces::new(),
        #[cfg(target_os="linux")] know,
        read_requests:Default::default(),
        surface_flights:Default::default()})}
 async fn native_read(&self,name:&str,args:Value)->Result<Value>{
    let args=if args.is_object(){args}else{json!({})};
    match name{
    "control_activity_snapshot"=>self.read_requests.run_async(async {Ok(json!({"kind":"value","value":crate::awareness::activity_snapshot(&self.config.runtime_root,&args).await?}))}).await,
    "browser_screenshot"=>{let png=crate::cdp_surface::screenshot_owned(&self.read_requests,&args).await?;Ok(image_value(&png,"image/png"))},
    #[cfg(target_os="linux")]
    "computer_windows"=>self.read_requests.run_async(crate::desktop_linux::observe()).await,
    #[cfg(windows)]
    "computer_windows"=>{let mut request=args;request["operation"]=json!("windows");
        self.read_requests.run(move |_|crate::uia_surface::dispatch(&request).map_err(|e|e.to_string())).await.map_err(|e|direct_worker_error(e,"native_surface_worker_failed"))},
    #[cfg(windows)]
    "machine_screenshot_capture"=>{let (png,mime)=self.read_requests.run(move |_|crate::rpc_native::screenshot_png(&args)).await.map_err(|e|direct_worker_error(e,"native_screenshot_worker_failed"))?;Ok(image_value(&png,mime))},
    #[cfg(target_os="linux")]
    "voice_state"=>crate::rpc_linux::voice_state(),
    _=>{let method=match name{"voice_state"=>"voice.state","dsh_host_describe"=>"dsh.host.describe","dsh_session_list"=>"dsh.session.list",
            "dsh_session_history"=>"dsh.session.history","dsh_subagent_list"=>"dsh.subagent.list",_=>return Err(format!("Unknown Runner tool: {name}"))};
        crate::native_rpc::read_owned(&self.read_requests,method,&args).await},
    }
 }
 async fn surface_read(&self,adapter:Adapter,args:Value)->Result<Value>{
    if args["native_only"]==false{return Err("interpreter_surface_adapters_retired".into());}
    if let Some(fixture)=&self.surface_override{return (fixture.observe)(adapter,&args).map_err(|e|files::redact(&e));}
    if adapter==Adapter::Cdp{return crate::cdp_surface::observe_owned(&self.read_requests,&args).await.map_err(|e|files::redact(&e));}
    #[cfg(windows)]
    {let mut request=if args.is_object(){args}else{json!({})};request["operation"]=json!("observe");
     self.read_requests.run(move |_|crate::uia_surface::dispatch(&request).map_err(|e|e.to_string())).await.map_err(|e|direct_worker_error(e,"native_surface_worker_failed"))}
    #[cfg(not(windows))]
    {let _=args;Err("windows_surface_unavailable".into())}
 }
 fn job(&self,args:&Value,operations:Value,touches:Value,resources:Value,read_only:bool)->Result<Value>{
    let mut job=json!({"version":3,"id":args["job_id"],"task":args["task"],"lane":args["lane"].as_str().unwrap_or("runner-terminal"),
        "cwd":args.get("cwd").cloned().unwrap_or(json!(self.config.default_cwd)),"read_only":read_only,"capture_git_state":false,
        "touches":touches,"resources":resources,"operations":operations});
    if let Some(source)=args.get("human_source"){job["human_source"]=source.clone();}
    Scheduler::validate(&job)?;Ok(job)
 }
 fn bounded_effect(&self,name:&str,args:&Value)->Result<Value>{
    match name {
        "machine_write_text"=>{
            let p=files::host_path(args["path"].as_str().ok_or("path_required")?)?;
            if !args["content"].is_string(){return Err("content_required".into());}
            self.job(args,json!([{"type":"write_file","path":p,"content":args["content"]}]),json!({"read":[],"write":[p]}),json!([]),false)
        },
        "terminal_exec"=>self.job(args,json!([terminal_exec_operation(args)?]),args["touches"].clone(),args["resources"].clone(),args["read_only"].as_bool().unwrap_or(false)),
        _=>Err("resident_repl_tool_not_callable".into()),
    }
 }
 async fn submit_wait(&self,job:&Value,wait:f64)->Result<Value>{
    if !wait.is_finite()||!(0.0..=30.0).contains(&wait){return Err("wait_seconds_must_be_0_to_30".into());}
    let result=self.scheduler.submit(job)?;
    if result["terminal"]==true||wait==0.0{return Ok(result);}self.scheduler.wait(job["id"].as_str().ok_or("job_id_required")?,wait).await
 }
 async fn repl_with_metadata(&self,args:Value,metadata:&Value)->Result<Value>{
    #[cfg(target_os="linux")]
    if self.scheduler.requires_execution_authority() && args["operation"]=="describe" {
        if args.get("execution_guard").is_some(){return Err("dispatch_authority_caller_guard_forbidden".into());}
        // Legacy describe starts a retained kernel. Observe registration only until
        // that lifetime has an authority owner; never mark instructions delivered.
        let session=match (args.get("session_id"),args.get("task_id")) {
            (None,None)=>None,
            (Some(id),Some(task))=>{
                let id=id.as_str().ok_or("session_id_required")?;
                let task=task.as_str().ok_or("task_id_required")?;
                self.manager.admit(id,task,"describe")?;
                Some((id.to_owned(),task.to_owned()))
            },
            _=>return Err("session_id_and_task_id_required_together".into()),
        };
        let registration=args["arguments"].get("registration").map(|v|v.as_str().map(str::to_owned)
            .ok_or("registration_must_be_a_string")).transpose()?;
        let config=self.config.clone();
        self.read_requests.run(move |_| {
            if registration.as_deref().is_some_and(|name| !["node_repl","cua_repl"].contains(&name)) {
                return Err("canonical_registration_must_be_node_repl_or_cua_repl".into());
            }
            let (canonical,status,reason)=match crate::canonical::Canonical::resolve_registration(&config,registration.as_deref()) {
                Ok(canonical)=>(canonical.public(),"registration_observed","dispatch_authority_requires_bounded_effect_lifecycle"),
                Err(error) if error=="canonical_registration_unavailable" =>
                    (Value::Null,"registration_unavailable","canonical_registration_unavailable"),
                Err(error)=>return Err(error),
            };
            let mut value=json!({"status":status,"executed":false,
                "runtime":{"canonical":canonical,"started":false,"persistent":false},
                "evaluation_available":false,"upstream_instructions_available":false,
                "reason":reason,
                "automatic_user_cell_replay":false,
                "note":"Registration metadata only; no upstream process started or instructions delivered. Call/reset/release remain unavailable on this authority-bound host."});
            if let Some((id,task))=session {value["session_id"]=json!(id);value["task_id"]=json!(task);}
            Ok(value)
        }).await
    } else {
        self.submit_repl_with_metadata(args,metadata).await
    }
    #[cfg(not(target_os="linux"))]
    self.submit_repl_with_metadata(args,metadata).await
 }
 async fn submit_repl_with_metadata(&self,args:Value,metadata:&Value)->Result<Value>{
    let wait=args["wait_seconds"].as_f64().unwrap_or(0.0);if !wait.is_finite()||!(0.0..=30.0).contains(&wait){return Err("wait_seconds_must_be_0_to_30".into());}
    let v=self.broker.submit_with_metadata(&args,metadata)?;
    if wait>0.0{self.scheduler.wait(args["job_id"].as_str().ok_or("job_id_required")?,wait).await}else{Ok(v)}
 }
 pub async fn call_with_metadata(&self,name:&str,args:Value,metadata:&Value)->Result<Value>{
    if name=="runner_repl"{return self.repl_with_metadata(args,metadata).await;}
    if name=="runner_rpc_call" && args["method"]=="runner.repl"{
        return self.repl_with_metadata(args.get("params").cloned().unwrap_or(json!({})),metadata).await;
    }
    self.call(name,args).await
 }
 /// Keep the replay bridge separate from the live, request-owned effect bridge.
 async fn resident_repl(&self,args:Value,
    #[cfg(target_os="linux")] authority:Option<crate::linux_oauth_grants::OAuthRequestAuthority>,
    request_cancelled:Option<crate::resident_repl::RequestCancelled>)->Result<Value>{
    use std::sync::Arc;
    let engine=crate::resident_repl::global();
    let task=args["task"].as_str().unwrap_or("");
    if task.contains('\0'){return Err("resident_repl_task_invalid".into());}
    #[cfg(target_os="linux")]
    let prefix=authority.as_ref().map(|a|format!("{}\0",a.principal())).unwrap_or_default();
    #[cfg(not(target_os="linux"))]
    let prefix=String::new();
    let key=format!("{prefix}{task}");
    match args["operation"].as_str().unwrap_or("eval"){
        "list"=>Ok(engine.list_for(&prefix)),
        "cancel"=>Ok(json!({"task":task,"cancelled":engine.cancel(&key)})),
        "close"=>Ok(json!({"task":task,"closed":engine.close(&key)})),
        "eval"=>{
            if task.is_empty(){return Err("resident_repl_task_required".into());}
            let code=args["code"].as_str().ok_or("resident_repl_code_required")?.to_string();
            let catalog=tools();
            let readable:Vec<Value>=catalog.iter().filter(|t|t["annotations"]["readOnlyHint"]==true).cloned().collect();
            let names:std::collections::HashSet<String>=readable.iter().filter_map(|t|t["name"].as_str().map(str::to_owned)).collect();
            let app=self.clone();
            let handle=tokio::runtime::Handle::current();
            #[cfg(target_os="linux")]
            let (effect_app,effect_handle,all_tools,read_tools)=(app.clone(),handle.clone(),catalog,readable.clone());
            let bridge:crate::resident_repl::Bridge=Arc::new(move|name:&str,args:Value|{
                if name=="__tools"{return Ok(json!(readable));}
                if !names.contains(name){return Err(format!("resident_repl_tool_not_read_only: {name}"));}
                handle.block_on(Box::pin(app.call(name,args))).map(files::public)
            });
            #[cfg(target_os="linux")]
            let effects=authority.filter(|_|self.scheduler.requires_execution_authority()).map(|authority| {
                let mut catalog=read_tools;
                catalog.extend(all_tools.into_iter().filter(|t|matches!(t["name"].as_str(),Some("machine_write_text"|"terminal_exec"))));
                let reads=bridge.clone();
                let effect:crate::resident_repl::EffectBridge=Arc::new(move |name,args,control| {
                    if name=="__tools"{return Ok(json!(catalog));}
                    if !matches!(name,"machine_write_text"|"terminal_exec"){return reads(name,args);}
                    effect_handle.block_on(effect_app.resident_effect(&authority,name,args,control)).map(files::public)
                });
                effect
            });
            #[cfg(not(target_os="linux"))]
            let effects=None;
            tokio::task::spawn_blocking(move||engine.eval_bridged(&key,&code,bridge,effects,request_cancelled)).await.map_err(|_|"resident_repl_join_failed")?
        },
        _=>Err("resident_repl_operation_invalid".into()),
    }
 }
 #[cfg(target_os="linux")]
 async fn resident_effect(&self,authority:&crate::linux_oauth_grants::OAuthRequestAuthority,
    name:&str,args:Value,control:&crate::resident_repl::CellControl)->Result<Value>{
    if args.get("execution_guard").is_some(){return Err("dispatch_authority_caller_guard_forbidden".into());}
    let wait=args.get("wait_seconds").map_or(Some(5.0),Value::as_f64)
        .filter(|n|(0.0..=30.0).contains(n)).ok_or("wait_seconds_must_be_0_to_30")?;
    let job=self.bounded_effect(name,&args)?;
    let id=job["id"].as_str().ok_or("job_id_required")?;
    let result=authority.with_request(async {
        if control.interrupted(){return Err("resident_repl_cell_interrupted".into());}
        self.scheduler.submit_resident_effect(&job,authority.principal())
    }).await?;
    let result=if result["terminal"]==true||wait==0.0 {result} else {
        tokio::select!{
            biased;
            _=async {while !control.interrupted(){tokio::time::sleep(Duration::from_millis(25)).await;}}=>{
                return Err(format!("resident_repl_wait_interrupted_reconcile_job:{id}"));
            },
            result=self.scheduler.wait(id,wait)=>result?,
        }
    };
    if result["status"]=="cancelled" {control.stop();}
    Ok(result)
 }
 pub async fn call(&self,name:&str,args:Value)->Result<Value>{
    // A generic App/REPL/RPC path has no verified context origin. Only the
    // per-connection Events handler can admit a targeted context message.
    if let Some((method,_))=crate::agent_context::tool_request(name,&args){return crate::agent_context::unavailable(method);}
    if name=="runner_resident_repl"{return self.resident_repl(args,#[cfg(target_os="linux")] None,None).await;}
    #[cfg(target_os="linux")]
    if name=="runner_continuation" {
        // An admitted canonical Store operation is drain-only. Its session lock
        // policy is unchanged, and stopped must wait for the actual call.
        return self.read_requests.run(move |_| crate::continuation::call(&args)).await.map_err(|e|direct_worker_error(e,"continuation_join_failed"));
    }
    #[cfg(target_os="linux")]
    if name=="dot_inventory" {
        return self.read_requests.run_async(async {
            let client=crate::dot_transport::Client::installed().map_err(String::from)?;
            let expected=args.get("expected_dot_id").and_then(Value::as_str);
            match args["operation"].as_str() {
                Some("binding")=>serde_json::to_value(client.binding(expected).await.map_err(String::from)?).map_err(|_|"dot_result_invalid".into()),
                Some("workers")=>{let inventory=client.workers(expected).await.map_err(String::from)?;Ok(json!({"binding":inventory.binding,"threads":inventory.threads,"observed_at":inventory.observed_at}))},
                _=>Err("dot_inventory_operation_required".into()),
            }
        }).await;
    }
    #[cfg(target_os="linux")]
    if name=="dot_human_source" {
        return self.read_requests.run_async(async {
            let field=|name:&str| args[name].as_str().filter(|s|!s.is_empty()).ok_or("dot_source_identity_required");
            let client=crate::dot_transport::Client::installed().map_err(String::from)?;
            let source=client.human_source(field("dot_id")?,field("room_id")?,field("message_id")?).await.map_err(String::from)?;
            serde_json::to_value(source).map_err(|_|"dot_result_invalid".into())
        }).await;
    }
    #[cfg(target_os="linux")]
    if matches!(name,"know_search"|"know_get") {
        return self.read_requests.run_async(async {
            self.know.as_ref().ok_or("know_not_configured")?.call(name,&args).await
        }).await;
    }
    #[cfg(target_os="linux")]
    if self.scheduler.requires_execution_authority() {
        if args.get("execution_guard").is_some(){return Err("dispatch_authority_caller_guard_forbidden".into());}
        if matches!(name,"runner_invoke"|"computer_action"|"computer_input")
            || (name=="runner_decision"&&!matches!(args["operation"].as_str(),Some("status"|"prepare"|"gui_identity"|"gui_select"))) {
            return Err("dispatch_authority_endpoint_lifecycle_unqualified".into());
        }
    }
    #[cfg(target_os="linux")]
    if matches!(name,"browser_tabs"|"browser_observe"|"computer_windows"|"computer_observe") {
        if let Some(observed)=crate::agent_surfaces::read_owned(&self.read_requests,self.config.state_dir.clone(),name.into(),args.clone()).await? {
            return Ok(observed);
        }
    }
match name{
    "runner_invoke"=>{let wait=args["wait_seconds"].as_f64().unwrap_or(0.0);if !wait.is_finite()||!(0.0..=30.0).contains(&wait){return Err("wait_seconds_must_be_0_to_30".into());}let v=self.invocations.submit(&args)?;if v["terminal"]==true||wait==0.0{Ok(v)}else{self.scheduler.wait(args["job_id"].as_str().ok_or("job_id_required")?,wait).await}},
    "runner_models"=>{
        let config=self.config.warden.as_ref().ok_or("native_warden_not_configured")?;
        let warden=crate::warden::Warden::load(config)?;
        match args["operation"].as_str().unwrap_or("list"){
            "list"=>Ok(self.invocations.annotate_discovery(warden.discovery())),
            "resolve"=>{let model=args["model"].as_str().ok_or("model_id_required")?;
                let route=warden.resolve(model)?;let adapter=self.invocations.route_eligible(&route);
                Ok(json!({"route":route,"policy_fingerprint":warden.fingerprint(),
                    "implementation":"native-rust-warden","provider_calls":0,"invocation_eligible":adapter.is_some(),"invocation_adapter":adapter,
                    "evidence":"configured_not_entitlement","note":"Resolution is not model invocation or a billing grant."}))},
            _=>Err("unknown_warden_operation".into())
        }
    },
    "runner_ping"=>self.rpc(json!({"method":"runner.ping"})).await,
    "runner_paths"=>self.rpc(json!({"method":"runner.paths"})).await,
    "machine_read_range"=>files::read_range(&args),
    "machine_read_many"=>files::read_many(&args),
    "machine_stat_many"=>files::stat_many(&args),
    "codex_task_read"=>self.rpc(json!({"method":"codex.task.read","params":args})).await,
    "dsh_session_steer"|"codex_task_send"=>{let method=if name=="dsh_session_steer"{"dsh.session.steer"}else{"codex.task.send"};let mut a=args.clone();a["method"]=json!(method);self.rpc(a).await},
    "runner_workspace"=>match args["operation"].as_str().unwrap_or(""){
        "open"=>{
            let task=args["task_id"].as_str().ok_or("task_id_required")?;
            // Logical workspaces confer no execution authority or kernel.
            // Actual effects keep their separate Dispatch admission.
            self.manager.open(task)
        },"status"=>Ok(self.manager.status()),
        "guide"=>{
            #[allow(unused_mut)]
            let mut value=json!({"contract":include_str!("../docs/REPL-CONTRACT.md"),"sandbox_client":include_str!("../client/workspace.mjs"),
                "surface_contract":include_str!("../docs/SURFACE-CONTRACT.md"),"surface_loop":include_str!("../client/surface-loop.mjs"),
                "runner_surface":include_str!("../client/runner-surface.mjs")});
            #[cfg(target_os="linux")]
            {value["continuation"]=crate::continuation::guide(&crate::continuation::state_dir());}
            Ok(value)
        },
        "prepare"=>{let mut v=files::read_many(&args)?;v["schema"]=json!("runner.workpack/v1");v["location"]=json!("caller-sandbox-data-copy");v["host_handles_exported"]=json!(false);Ok(v)},
        _=>Err("unknown_workspace_operation".into())},
    "runner_repl"=>self.repl_with_metadata(args,&Value::Null).await,
    "runner_decision"=>match args["operation"].as_str().unwrap_or(""){
        "status"=>self.read_requests.run_async(self.decisions.status()).await,"prepare"=>Decisions::prepare(&args),
        "select"|"gui_select"=>{
            let gui=args["operation"]=="gui_select";let decisions=self.decisions.clone();
            self.read_requests.run_retained(async move{
                if gui{decisions.gui_select(args).await}else{decisions.select(args).await}
            }).await
        },
        "gui_identity"=>self.read_requests.run_async(self.decisions.gui_identity()).await,
        "record_outcome"=>self.decisions.record_outcome(&args),_=>Err("unknown_decision_operation".into())},
    "machine_read_text"=>files::read_range(&json!({"path":args["path"],"offset":0,"max_bytes":args["max_bytes"].as_u64().unwrap_or(512000)})),
    "runner_job_result"=>self.scheduler.wait(args["job_id"].as_str().ok_or("job_id_required")?,args["wait_seconds"].as_f64().unwrap_or(0.0)).await,
    "runner_job_submit"=>self.submit_wait(&args["envelope"],args["wait_seconds"].as_f64().unwrap_or(0.0)).await,
    "runner_job_cancel"=>{
        #[cfg(target_os="linux")]
        let owned=self.scheduler.requires_execution_authority();
        #[cfg(not(target_os="linux"))]
        let owned=false;
        if owned && ["stop_guard","stop_verifier","stop_capability"].iter().any(|key|args.get(*key).is_some()) {
            return Err("dispatch_stop_denied".into());
        }
        let target=args["target_job_id"].as_str().ok_or(if owned{"dispatch_stop_denied"}else{"target_job_id_required"})?;
        // The native owner authenticates before looking up its immutable target.
        if !owned && self.scheduler.result(target,None)?["status"]=="not_found"{return Err("cancel_target_not_known".into());}
        let mut job=json!({"version":3,"id":args["job_id"],"task":args["task"],"lane":"_control","cwd":self.config.default_cwd,"read_only":false,
            "control":true,"control_action":"cancel","target_job_id":target,"capture_git_state":false,"touches":{"read":[],"write":[]},"resources":[format!("runner-job:{target}")],"operations":[]});
        if let Some(source)=args.get("human_source"){job["human_source"]=source.clone();}
        self.submit_wait(&job,args["wait_seconds"].as_f64().unwrap_or(5.0)).await},
    "machine_write_text"|"terminal_exec"=>{
        let job=self.bounded_effect(name,&args)?;
        self.submit_wait(&job,args["wait_seconds"].as_f64().unwrap_or(5.0)).await},
    "runner_rpc_call"=>self.rpc(args).await,
    // Native read-only observation, using an explicit endpoint or bounded
    // discovery without spawning or focusing a browser.
    "browser_tabs"=>self.read_requests.run_async(crate::browser::observe(&args)).await,
    #[cfg(windows)]
    "machine_snapshot"=>crate::snapshot::observe(&self.config.runtime_root),
    #[cfg(target_os="linux")]
    "machine_snapshot"=>crate::snapshot_linux::observe(&self.config.runtime_root),
    "machine_process_list"=>crate::process::observe(&args),
    #[cfg(target_os="linux")]
    "machine_window_list"=>self.read_requests.run_async(crate::rpc_linux::window_list(args["title_contains"].as_str().unwrap_or(""),args["limit"].as_u64().unwrap_or(100).clamp(1,500) as usize)).await,
    #[cfg(not(target_os="linux"))]
    "machine_window_list"=>crate::windows::list(
        args["title_contains"].as_str().unwrap_or(""),
        args["limit"].as_u64().unwrap_or(100).clamp(1,500) as usize),
    "browser_observe"|"computer_observe"=>self.read_requests.run_async(self.surface_observe(name,args)).await,
    "browser_action"|"computer_action"|"computer_input"=>{
        // Retain first-use selection after a caller disconnects, but carry
        // the verified OAuth request scope into that retained task. Raw bearer
        // credentials never enter the job or a spawned process.
        let app=self.clone();let name=name.to_string();
        #[cfg(target_os="linux")]
        if self.scheduler.requires_execution_authority() {
            let work=crate::linux_oauth_grants::retain_authenticated_request(
                async move {app.legacy_action(&name,args).await})?;
            return self.read_requests.run_retained(work).await;
        }
        self.read_requests.run_retained(async move{app.legacy_action(&name,args).await}).await
    },
    #[cfg(target_os="linux")]
    "runner_capabilities"=>Ok(json!({"platform":"linux","implementation":"native-rust",
        "native_mcp":{"version":"0.1.0-candidate","implementation":"rust",
            "scheduler":if self.scheduler.native_status().is_some(){"native-rust-resident"}else{"existing-resident-v3"},
            "native_execution_owner":self.scheduler.native_status(),"canonical_repl":"source-bound-upstream-client"},
        "native_core":["filesystem","process-observation","owned-processes","local-host","job-receipts","cancellation"],
        "process_containment":{"backend":"cgroup-v2","delegated_root_required":true,
            "configured":std::env::var_os("RUNNER_CGROUP_ROOT").is_some()},
        "sessions":self.manager.status(),"windows_desktop_adapters_available":false,
        "agent_surfaces":crate::agent_surfaces::status(&self.config.state_dir)?,
        "rpc":crate::rpc_linux::describe()?})),
    #[cfg(not(target_os="linux"))]
    "runner_capabilities"=>{let mut v=crate::capabilities::windows()?;v["native_mcp"]=json!({"version":"0.1.0-candidate","implementation":"rust",
        "scheduler":if self.scheduler.native_status().is_some(){"native-rust-resident"}else{"existing-resident-v3"},"canonical_repl":"lazy-source-bound-upstream-client","native_execution_owner":self.scheduler.native_status(),"qualified_legacy_host_adapters_retained":true});v["sessions"]=self.manager.status();Ok(v)},
    _=>self.native_read(name,args).await,
 }}
 async fn rpc(&self,args:Value)->Result<Value>{let method=args["method"].as_str().ok_or("method_required")?;let p=args.get("params").cloned().unwrap_or(json!({}));match method{
    "runner.capabilities"=>Box::pin(self.call("runner_capabilities",p)).await,
    "runner.invoke"=>Box::pin(self.call("runner_invoke",p)).await,
    "runner.models"=>Box::pin(self.call("runner_models",p)).await,
    "runner.workspace"=>Box::pin(self.call("runner_workspace",p)).await,
    "runner.repl"=>Box::pin(self.call("runner_repl",p)).await,
    "runner.decision"=>Box::pin(self.call("runner_decision",p)).await,
    "browser.tabs"=>Box::pin(self.call("browser_tabs",p)).await,
    "browser.observe"|"computer.observe"=>Box::pin(self.call(if method=="browser.observe"{"browser_observe"}else{"computer_observe"},p)).await,
    "browser.act"|"computer.act"|"computer.input"=>{
        let mut input=p;
        for key in ["job_id","task","lane","resources","wait_seconds"]{
            if let Some(value)=args.get(key){if input.get(key).is_some_and(|existing|existing!=value){return Err(format!("surface_rpc_{key}_conflict"));}input[key]=value.clone();}
        }
        let name=match method{"browser.act"=>"browser_action","computer.act"=>"computer_action",_=>"computer_input"};
        Box::pin(self.call(name,input)).await
    },
    #[cfg(windows)]
    "machine.snapshot"=>Box::pin(self.call("machine_snapshot",p)).await,
    #[cfg(target_os="linux")]
    "machine.snapshot"=>Box::pin(self.call("machine_snapshot",p)).await,
    #[cfg(target_os="linux")]
    "voice.state"|"voice.status"=>crate::rpc_linux::voice_call(method).ok_or_else(||"Unknown registered Runner method".to_string())?,
    "machine.process.list"=>Box::pin(self.call("machine_process_list",p)).await,
    "machine.window.list"=>Box::pin(self.call("machine_window_list",p)).await,
    "machine.fs.stat_many"=>files::stat_many(&p),
    "machine.fs.read_range"|"machine.fs.read_text"=>files::read_range(&p),"machine.fs.read_many"=>files::read_many(&p),
    "runner.ping"=>{let evidence=self.scheduler.executor_health();Ok(json!({"ok":true,"rpc_schema_version":"3.2.0","schema_version":"3.2.0","implementation":"native-rust-mcp","pid":std::process::id(),"resident_pid":self.scheduler.resident_pid().ok(),"executor_health_proven":evidence["proven"]==true,"executor_health_evidence":evidence,"native_executor":self.scheduler.native_status()}))},
    "runner.paths"=>Ok(json!({"runtime":self.config.runtime_root,"mcp_entrypoint":std::env::current_exe().ok(),"config":self.config_path,"state_dir":self.config.state_dir,"default_cwd":self.config.default_cwd,"mailbox_git_executable":self.config.mailbox_git_executable})),
    "runner.job.results"=>{let ids=p["job_ids"].as_array().filter(|a|!a.is_empty()&&a.len()<=32).ok_or("job_ids_1_to_32_required")?;let mut results=vec![];
        for id in ids{results.push(self.scheduler.result(id.as_str().ok_or("job_id_string_required")?,None)?);}Ok(json!({"results":results}))},
    _=>match crate::native_rpc::access(method){
         Some("read")=>crate::native_rpc::read_owned(&self.read_requests,method,&p).await,
         Some(_)=>{let job=self.job(&args,json!([{"type":"rpc","method":method,"params":p}]),args["touches"].clone(),args["resources"].clone(),false)?;
             self.submit_wait(&job,args["wait_seconds"].as_f64().unwrap_or(5.0)).await},
         #[cfg(target_os="linux")]
         None=>Err(crate::rpc_linux::unavailable_message(method)),
         #[cfg(not(target_os="linux"))]
         None=>Err(format!("Unknown registered Runner method: {method}"))}
 }}
  fn surface_sources(&self,_adapter:Adapter)->Result<Value>{
     // Both surface adapters are compiled into this executable; its hash is the source precondition.
     if let Some(fixture)=&self.surface_override{let mut sources=vec![];for path in &fixture.sources{let bytes=std::fs::read(path).map_err(|_|"surface_adapter_source_unavailable")?;sources.push(json!({"path":path,"sha256":files::hash_bytes(&bytes)}));}return Ok(json!(sources));}
     static SOURCE:std::sync::OnceLock<(PathBuf,String)>=std::sync::OnceLock::new();
     if SOURCE.get().is_none(){let path=std::env::current_exe().map_err(|_|"surface_adapter_source_unavailable")?;
         let bytes=std::fs::read(&path).map_err(|_|"surface_adapter_source_unavailable")?;let _=SOURCE.set((path,files::hash_bytes(&bytes)));}
     let (path,hash)=SOURCE.get().ok_or("surface_adapter_source_unavailable")?;
     Ok(json!([{"path":path,"sha256":hash}]))
  }
 async fn surface_identity(&self,adapter:Adapter)->Result<(Identity,Value,String)>{
    let owner=self.scheduler.native_status().ok_or("surface_contract_requires_existing_native_execution_owner")?;
    let epoch=owner["owner_epoch"].as_str().filter(|s|!s.is_empty()).ok_or("surface_execution_owner_identity_unavailable")?.to_owned();
    let sources=self.surface_sources(adapter)?;
    let decision=self.decisions.gui_identity().await?;
    Ok((Identity{source_sha256:files::hash_bytes(sources.to_string().as_bytes()),host_id:format!("runner-resident:{}:{epoch}",std::process::id()),
        decision_fingerprint:decision["fingerprint"].as_str().ok_or("surface_decision_identity_required")?.to_owned()},sources,epoch))
 }
 async fn surface_observe(&self,name:&str,args:Value)->Result<Value>{
    let adapter=if name=="browser_observe"{Adapter::Cdp}else{Adapter::Windows};
    let (identity,sources,_)=self.surface_identity(adapter).await?;
    let wrapped=self.surface_read(adapter,args).await?;
    if sources!=self.surface_sources(adapter)?{return Err("surface_adapter_changed_during_observation_reobserve".into());}
    let mut observed=if wrapped["kind"]=="value"{wrapped["value"].clone()}else{wrapped};
    let field=if adapter==Adapter::Cdp{"controls"}else{"elements"};
    if observed[field].as_array().is_some_and(|v|v.len()>512){
        observed["surface_contract"]=json!({"status":"needs_narrowing","actionable_receipt_issued":false,
            "reason":"More than 512 controls. Reobserve with explicit exact selectors or control_refs; no controls were silently discarded."});
        return Ok(observed);
    }
    self.surfaces.record_observation(adapter,&identity,observed)
 }
 fn surface_flight(&self,key:&str)->Result<std::sync::Arc<tokio::sync::Mutex<()>>>{
    let mut flights=self.surface_flights.lock().map_err(|_|"surface_first_use_coordination_unavailable")?;
    flights.retain(|_,value|value.strong_count()>0);
    if let Some(lock)=flights.get(key).and_then(std::sync::Weak::upgrade){return Ok(lock);}
    let lock=std::sync::Arc::new(tokio::sync::Mutex::new(()));flights.insert(key.to_owned(),std::sync::Arc::downgrade(&lock));Ok(lock)
 }
 fn surface_job(&self,name:&str,args:&Value,sources:&Value,epoch:&str,intent:&Value,request_hash:&str)->Result<Value>{
    let browser=name=="browser_action";
    let exe=std::env::current_exe().map_err(|_|"surface_adapter_source_unavailable")?;
    let mut request=json!({"operation":"act","expected":args["expected"],"action":args["action"],
        "value":args.get("value").cloned().unwrap_or(Value::Null),"allow_visible":args["allow_visible"].as_bool().unwrap_or(false)});
    if browser{request["selector"]=args.get("selector").cloned().unwrap_or(Value::Null);request["destination"]=args.get("destination").cloned().unwrap_or(Value::Null);}
    else{request["element"]=args["element"].clone();request["workspace_monitor"]=args.get("workspace_monitor").cloned().unwrap_or(Value::Null);}
    let mut reads=sources.as_array().ok_or("surface_sources_required")?.iter().map(|s|s["path"].clone()).collect::<Vec<_>>();let mut writes=vec![];
    if browser&&args["action"]=="upload"{for p in args["value"].as_array().ok_or("upload_paths_required")?{reads.push(json!(files::host_path(p.as_str().ok_or("upload_path_required")?)?));}}
    if browser&&args["action"]=="download"{writes.push(json!(files::host_path(args["value"].as_str().ok_or("download_path_required")?)?));reads.push(json!(format!("{}/**",std::env::temp_dir().display())));}
    let mut resources=args["resources"].as_array().cloned().unwrap_or_default();
    if browser{let port=args["expected"]["port"].as_u64().filter(|p|(1..=65535).contains(p)).ok_or("bound_browser_port_required")?;resources.push(json!(format!("browser-cdp:{port}")));}
    else{let hwnd=args["expected"]["hwnd"].as_u64().ok_or("bound_hwnd_required")?;resources.push(json!(format!("desktop-uia:{hwnd}")));}
    let mut envelope_args=args.clone();envelope_args["cwd"]=json!(self.config.runtime_root);
    let mut job=self.job(&envelope_args,json!([{"type":"exec","argv":match &self.surface_override{Some(f)=>{let mut a=f.act_argv.clone();a.push(request.to_string());json!(a)},None=>json!([exe,"surface-act",if browser{"cdp"}else{"uia"},request.to_string()])},"timeout_seconds":60}]),
        json!({"read":reads,"write":writes}),json!(resources),false)?;
    job["execution_intent"]=intent.clone();job["execution_intent"]["surface_request_sha256"]=json!(request_hash);
    job["surface_guard"]=json!({"schema":"runner.surface-execution-guard/v1","owner_epoch":epoch,"source_preconditions":sources,"observed_at":args["expected"]["observed_at"]});
    Ok(job)
 }
 fn surface_preflight(name:&str,args:&Value)->Result<()>{
    let visible=if name=="browser_action"{args["expected"]["headless"]!=true}else{args["expected"]["visible"]==true};
    if visible&&args["allow_visible"]!=true{return Err("surface_visible_effect_requires_current_task_permission".into());}
    let action=args["action"].as_str().ok_or("surface_action_required")?;
    if action=="launch" && (args["allow_visible"]!=true || args["workspace_monitor"]!="secondary"){return Err("surface_launch_requires_secondary_workspace_permission".into());}
    if name=="computer_action"&&action=="scroll"&&!args["value"].as_str().is_some_and(|v|["up","down","left","right"].contains(&v)){
        return Err("surface_scroll_direction_required".into());
    }
    if name=="browser_action"&&action=="scroll"&&!args["value"].as_array().is_some_and(|a|a.len()==2&&a.iter().all(|v|v.as_f64().is_some_and(f64::is_finite))){
        return Err("surface_scroll_two_finite_deltas_required".into());
    }
    if ["fill","press","set_value","set_range","select"].contains(&action)&&args.get("value").is_none_or(Value::is_null){
        return Err("surface_literal_input_required_and_withheld".into());
    }
    Ok(())
 }
 async fn legacy_action(&self,name:&str,args:Value)->Result<Value>{
    // Reconciliation precedes observation lookup: an admitted revision is consumed,
    // but polling the exact immutable job must remain possible after a restart.
    let id=args["job_id"].as_str().ok_or("job_id_required")?;crate::scheduler::checked_id(id)?;
    let wait=args["wait_seconds"].as_f64().unwrap_or(5.0);
    if !wait.is_finite()||!(0.0..=30.0).contains(&wait){return Err("wait_seconds_must_be_0_to_30".into());}
    let mut normalized=args.clone();normalized.as_object_mut().ok_or("surface_arguments_required")?.remove("wait_seconds");
    let request_hash=files::hash_bytes(json!({"name":name,"arguments":normalized}).to_string().as_bytes());
    let job_lock=self.surface_flight(&format!("job:{id}"))?;let job_guard=job_lock.lock().await;
    if let Some(existing)=self.scheduler.envelope(id)?{
        if existing["execution_intent"]["surface_request_sha256"]!=request_hash{return Err("surface_job_id_already_bound_to_different_work".into());}
        drop(job_guard);
        return self.scheduler.wait(id,wait).await;
    }
    if self.scheduler.result(id,None)?["status"]!="not_found"{return Err("surface_existing_job_without_bound_envelope_reconcile".into());}
    if name=="computer_input"{return Err("raw_input_requires_measured_mapping_and_qualified_adapter".into());}
    let adapter=if name=="browser_action"{Adapter::Cdp}else{Adapter::Windows};
    let (identity,sources,epoch)=self.surface_identity(adapter).await?;
    let observation=args["expected"]["_runner_surface"]["observation_sha256"].as_str().filter(|s|s.len()==64).ok_or("surface_first_use_observation_required")?;
    let observation_lock=self.surface_flight(&format!("observation:{observation}"))?;let observation_guard=observation_lock.lock().await;
    let mut prepared=self.surfaces.prepare_action(adapter,&identity,&args)?;
    // Validate the exact human task and mechanical envelope before paid selection.
    Self::surface_preflight(name,prepared.arguments())?;
    self.surface_job(name,prepared.arguments(),&sources,&epoch,&json!({}),&request_hash)?;
    if prepared.requires_decision(){
        let task=args["task_id"].as_str().ok_or("surface_actual_task_id_required")?;
        let session=args["session_id"].as_str().ok_or("surface_actual_session_id_required")?;
        let workspace=self.manager.open(task)?;
        if workspace["session_id"]!=session{return Err("surface_task_session_binding_mismatch".into());}
        let mut request=prepared.gui_request(args["goal"].as_str().ok_or("surface_goal_required")?,args["effect"].as_str().ok_or("surface_host_effect_required")?)?;
        request["task_id"]=json!(task);request["session_id"]=json!(session);
        let lock=self.surface_flight(prepared.calibration_id())?;
        {let _first_use=lock.lock().await;
            if !self.surfaces.has_semantic_readiness(&prepared)?{
                let evidence=self.decisions.gui_calibrate(request.clone()).await?;
                self.surfaces.record_semantic_readiness(&prepared,evidence)?;
            }
        }
        let decision=self.decisions.gui_select(request).await?;
        if decision["status"]!="selected"{return Ok(json!({"status":"needs_host","job_id":id,"admitted":false,"execution_performed":false,"decision":decision}));}
        prepared=prepared.selected_action(&decision)?;
    }
    let (fresh,fresh_sources,fresh_epoch)=self.surface_identity(adapter).await?;
    if fresh!=identity||fresh_sources!=sources||fresh_epoch!=epoch{return Err("surface_identity_changed_before_submission_reobserve".into());}
    let result=self.surfaces.submit(&prepared,id,|admission|{
        let job=self.surface_job(name,&admission.arguments,&sources,&epoch,&admission.execution_intent,&request_hash)?;
        self.scheduler.submit(&job)
    })?;
    drop(observation_guard);drop(job_guard);
    if result["terminal"]==true||wait==0.0{Ok(result)}else{self.scheduler.wait(id,wait).await}
 }
}
fn image_value(bytes:&[u8],mime:&str)->Value{use base64::Engine;json!({"kind":"image","mimeType":mime,"data":base64::engine::general_purpose::STANDARD.encode(bytes)})}
#[derive(Clone)]pub(crate) struct Handler{pub(crate) app:App}
#[cfg(all(test,target_os="linux"))]
#[path="agent_surface_tests.rs"]
pub(crate) mod agent_surface_tests;
fn tools()->Vec<Value>{
    let mut tools:Vec<Value>=serde_json::from_str(include_str!("tools.json")).expect("compiled tool schemas");
    tools.push(json!({"name":"runner_resident_repl","description":"Resident JavaScript REPL inside Runner: one QuickJS session per task, bindings kept between cells, no Node process per session. operation eval (default) runs code and returns console output and the last value; cancel interrupts the task's running cell; close drops its session; list shows sessions. runner.tools() lists callable tools. Authenticated Linux requests use principal-owned sessions and may call machine_write_text and terminal_exec with normal job IDs and declared effects; existing Scheduler/Dispatch admission applies. Other origins and restart replay are read-only. Calls are synchronous. Cell cancel/close interrupts JavaScript, not already-admitted jobs; explicitly Stop an owned job with runner_job_cancel, then reconcile its result.","inputSchema":{"type":"object","properties":{"operation":{"type":"string","enum":["eval","cancel","close","list"]},"task":{"type":"string","description":"Session name; reuse it to keep bindings."},"code":{"type":"string"}},"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}}));
    #[cfg(target_os="linux")]
    { linux_tool_descriptions(tools) }
    #[cfg(not(target_os="linux"))]
    { tools }
}
#[cfg(target_os="linux")]
const CANCEL_NOTE:&str="Request cancellation of one owned job and reconcile its durable terminal result. Use a stable job_id.";

#[cfg(target_os="linux")]
fn linux_tool_descriptions(mut tools:Vec<Value>)->Vec<Value>{
    tools.push(json!({"name":"runner_continuation","description":"Continuation protocol: context carries on in place, mechanically. operation guide (default) explains it and returns the exact hook shims for Claude Code and Codex; optimum computes when to relay from usage rows (cache-warm fork, integer EOQ); note returns a session's append-only record of Issa's words and each turn's recap; record appends a session's new entries from its transcript; hook runs one Claude Code hook event (payload, plus transcript_lines new since the caller's cursor) and returns its stdout; hook_exchange settles the durable interval emitted by runner-continuation-hook with replay recognition; compaction returns the uncapped 270K fallback plan.","inputSchema":{"type":"object","properties":{"operation":{"type":"string","enum":["guide","optimum","note","record","hook","hook_exchange","compaction"]},"session":{"type":"string"},"transcript_path":{"type":"string"},"observations":{"type":"object"},"payload":{"type":"object","description":"The hook JSON Claude Code passed on stdin."},"exchange":{"type":"object","description":"The exact durable exchange emitted by runner-continuation-hook; do not reconstruct or replace a pending identity."},"transcript_lines":{"type":"string","description":"Complete JSONL transcript lines added since the caller's cursor."}},"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}}));
    tools.extend(crate::know::tool_schemas());
    tools.push(json!({"name":"dot_inventory","description":"Read the installed Dot binding or worker inventory without sending messages.","inputSchema":{"type":"object","properties":{"operation":{"type":"string","enum":["binding","workers"]},"expected_dot_id":{"type":"string"}},"required":["operation"],"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}}));
    tools.push(json!({"name":"dot_human_source","description":"Read an exact human message from the installed Dot connection by its room and message identity. Only messages the human sender posted in the Dot room can be read; a Dot or worker message answers not_human_message. message_not_found means message_id is not a message of that room in its full form: pass the complete id exactly as the room lists it, never a shortened one. This read is optional context and grants nothing: terminal_exec, file reads and writes and job submission are admitted without it. A worker that was not given the full room id cannot derive it; on message_not_found continue from the brief as posted and do not report a Runner fault.","inputSchema":{"type":"object","properties":{"dot_id":{"type":"string","description":"The Dot profile id, e.g. dot_inventory binding.dot_id."},"room_id":{"type":"string","description":"The Dot room id, e.g. dot_inventory binding.room_id."},"message_id":{"type":"string","description":"The full room message id, of the form <room>~<room>~CalpicoMessage~Sentinel_<hex>. The bare Sentinel_<hex> part, a worker-thread message id or a job id is not found."}},"required":["dot_id","room_id","message_id"],"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}}));
    tools.retain(|tool|!matches!(tool["name"].as_str(),Some("computer_action"|"computer_input"|"machine_screenshot_capture")));
    let limits="Linux exec operations interpret memory_mib as cgroup charged memory in MiB and process_limit as cgroup tasks including threads. Missing values keep defaults; null removes only that local limit. Ancestor limits still apply.";
    for tool in &mut tools {
        if matches!(tool["name"].as_str(),Some("terminal_exec"|"machine_write_text"|"runner_job_cancel"|"runner_rpc_call")) {
            tool["inputSchema"]["properties"]["human_source"]=crate::work_source::schema();
            if tool["name"]=="runner_job_cancel" {
                let description=tool["description"].as_str().unwrap_or("");
                tool["description"]=json!(format!("{description} {CANCEL_NOTE}"));
            }
        }
        match tool["name"].as_str().unwrap_or("") {
            "terminal_exec"=>{
                let properties=&mut tool["inputSchema"]["properties"]["process_limits"]["properties"];
                properties["memory_mib"]["description"]=json!("Cgroup charged memory for the owned process tree, in MiB; null means no local memory ceiling. This is not Windows committed memory or GPU VRAM.");
                properties["process_limit"]["description"]=json!("Cgroup tasks in the owned tree, including threads; null means no local task ceiling.");
            },
            "runner_job_submit"=>{
                let original=tool["description"].as_str().unwrap_or("");
                tool["description"]=json!(format!("{original} {limits}"));
                tool["inputSchema"]["properties"]["envelope"]["properties"]["human_source"]=crate::work_source::schema();
                let envelope=&mut tool["inputSchema"]["properties"]["envelope"];
                let original=envelope["description"].as_str().unwrap_or("");
                envelope["description"]=json!(format!("{original} {limits}"));
            },
            "machine_process_list"=>tool["description"]=json!("List Linux processes natively from procfs. Optional command lines preserve argv boundaries for redaction; no adapter or child process. Unreadable command lines return an explicit status."),
            "computer_windows"=>tool["description"]=json!("Read native AT-SPI windows through the configured agent-desktop host binding; returns opaque Linux window IDs and application names. Without a CLI binding, retain existing read-only Hyprland IPC observation. No input or focus change. Configured CLI route does not accept limit."),
            "computer_observe"=>{
                tool["description"]=json!("Read an AT-SPI snapshot through the configured agent-desktop binding. Use an exact window_id returned by computer_windows. Preserves native snapshot refs; issues no mutation authority. No input or focus change.");
                tool["inputSchema"]=json!({"type":"object","properties":{"window_id":{"type":"string","minLength":1},"max_depth":{"type":"integer","minimum":0,"maximum":255}},"required":["window_id"],"additionalProperties":false});
            },
            "browser_tabs"|"browser_observe"=>{
                let original=tool["description"].as_str().unwrap_or("");
                tool["description"]=json!(format!("{original} A configured agent-browser binding uses the actual existing loopback CDP session with a host-qualified no-focus receipt; observations preserve native CLI refs and issue no mutation authority. That CLI route currently accepts no selectors or max_chars."));
            },
            _=>{},
        }
    }
    tools
}
impl ServerHandler for Handler{
 fn get_info(&self)->ServerConfig{let mut info=ServerConfig::default();info.server_info=serde_json::from_value(json!({"name":"runner-native-mcp","version":"0.1.0"})).expect("static server identity");
    #[cfg(target_os="linux")] {info.capabilities=ServerCapabilities::builder().enable_tools().enable_resources().enable_skills().build();}
    #[cfg(not(target_os="linux"))] {info.capabilities=ServerCapabilities::builder().enable_tools().build();}
    info.instructions=Some(INSTRUCTIONS.into());info}
 #[cfg(target_os="linux")]
 async fn initialize(&self,request:InitializeRequestParams,context:RequestContext<RoleServer>)->std::result::Result<InitializeResult,rmcp::ErrorData>{
    context.peer.set_peer_info(request.clone());let mut result=self.negotiate_initialize(&request)?;
    // Legacy HTTP is stateless, so initialize capabilities cannot authorize
    // later requests. The modern per-request lifecycle uses discover instead.
    if !crate::skills::enabled(&request.capabilities) || context.extensions.get::<axum::http::request::Parts>().is_some(){result.capabilities=ServerCapabilities::builder().enable_tools().build();}Ok(result)
 }
 #[cfg(target_os="linux")]
 async fn discover(&self,context:RequestContext<RoleServer>)->std::result::Result<DiscoverResult,rmcp::ErrorData>{
    let mut info=self.get_info();if !crate::skills::negotiated(&context){info.capabilities=ServerCapabilities::builder().enable_tools().build();}
    Ok(DiscoverResult::from_server_info(self.supported_protocol_versions().into_owned(),info))
 }
 #[cfg(target_os="linux")]
 async fn list_skills(&self,_:Option<PaginatedRequestParams>,context:RequestContext<RoleServer>)->std::result::Result<ListSkillsResult,rmcp::ErrorData>{
    crate::skills::require(&context)?;let skills=self.app.read_requests.run(|_|Ok(crate::skills::list())).await.map_err(|_|rmcp::ErrorData::internal_error("skills_catalog_unavailable",None))?;
    Ok(ListSkillsResult::with_all_items(skills))
 }
 #[cfg(target_os="linux")]
 async fn get_skill(&self,request:GetSkillRequestParams,context:RequestContext<RoleServer>)->std::result::Result<GetSkillResult,rmcp::ErrorData>{
    crate::skills::require(&context)?;let uri=request.uri;let skill=self.app.read_requests.run(move |_|Ok(crate::skills::get(&uri))).await.map_err(|_|rmcp::ErrorData::internal_error("skills_catalog_unavailable",None))?.ok_or_else(||rmcp::ErrorData::invalid_params("skill_not_found",None))?;
    Ok(GetSkillResult::new(skill))
 }
 #[cfg(target_os="linux")]
 async fn read_resource(&self,request:ReadResourceRequestParams,context:RequestContext<RoleServer>)->std::result::Result<ReadResourceResponse,rmcp::ErrorData>{
    crate::skills::require(&context)?;let uri=request.uri;let content=self.app.read_requests.run(move |_|crate::skills::read(&uri).map_err(|_|"skill_resource_unavailable".into())).await.map_err(|_|rmcp::ErrorData::internal_error("skill_resource_unavailable",None))?.ok_or_else(||rmcp::ErrorData::invalid_params("skill_resource_not_found",None))?;
    Ok(ReadResourceResult::new(vec![content]).into())
 }
 fn get_tool(&self,name:&str)->Option<Tool>{tools().into_iter().find(|t|t["name"]==name).and_then(|v|serde_json::from_value(v).ok())}
 async fn list_tools(&self,_:Option<PaginatedRequestParams>,_:RequestContext<RoleServer>)->std::result::Result<ListToolsResult,rmcp::ErrorData>{
    serde_json::from_value(json!({"tools":tools()})).map_err(|_|rmcp::ErrorData::internal_error("tool_schema_invalid",None))}
 async fn call_tool(&self,request:CallToolRequestParams,context:RequestContext<RoleServer>)->std::result::Result<CallToolResponse,rmcp::ErrorData>{
    let args=Value::Object(request.arguments.unwrap_or_default());let source_job=args.get("job_id").or_else(||args.get("params").and_then(|v|v.get("job_id"))).and_then(Value::as_str).map(str::to_owned);let include_receipt=args["include_receipt"]==true||args["params"]["include_receipt"]==true;let metadata=serde_json::to_value(&context.meta).map_err(|_|rmcp::ErrorData::invalid_request("native_request_metadata_invalid",None))?;
    #[cfg(windows)]
    let codex_read=request.name=="codex_task_read" || (request.name=="runner_rpc_call" && args["method"]=="codex.task.read");
    let call=async {
        if request.name=="runner_resident_repl" {
            #[cfg(target_os="linux")]
            let authority=context.extensions.get::<crate::linux_oauth_grants::OAuthRequestAuthority>().cloned();
            let cancellation=context.ct.child_token();
            let _cancel_on_drop=cancellation.clone().drop_guard();
            return self.app.resident_repl(args,#[cfg(target_os="linux")] authority,
                Some(std::sync::Arc::new(move||cancellation.is_cancelled()))).await;
        }
        self.app.call_with_metadata(&request.name,args,&metadata).await
    };
    #[cfg(windows)]
    let result=if codex_read {tokio::select!{
        biased;
        _=context.ct.cancelled()=>Err("codex_app_tools_cancelled_outcome_unknown".into()),
        result=call=>result,
    }}else{call.await};
    #[cfg(not(windows))]
    let result=call.await;
    let mut failed=result.is_err();
    let mut value=match result{Ok(v)=>files::public(v),Err(e)=>json!({"error":files::redact(&e)})};
    let mut upstream_content=None;
    if ["runner_repl","runner_job_result","runner_rpc_call"].contains(&request.name.as_ref()) && value["terminal"]==true {
        if let Some(id)=source_job.as_ref() {match self.app.broker.private_result(id){
            Ok(Some(mut result))=>{result=files::public(result);failed|=result["ok"]!=true||result["result"]["upstream"]["isError"]==true;
                if result["result"]["upstream"]["content"].is_array(){upstream_content=Some(result["result"]["upstream"]["content"].clone());result["result"]["upstream"]["content"]=json!({"returned_as_mcp_content":true});}
                if !include_receipt {let receipt=value["receipt"].clone();value["receipt"]=json!({"reference":format!("outbox/{id}.json"),"job_sha256":receipt["job_sha256"],"started_at":receipt["started_at"],"finished_at":receipt["finished_at"],"status":receipt["status"],"error":receipt["error"]});}
                value["cell_result"]=result;},Ok(None)=>{},Err(e)=>{failed=true;value["cell_result_error"]=json!(e);}}
        }
    }
    if value["terminal"]==true {
        failed|=value["success"]!=true;
        if let Some(id)=source_job.as_deref(){
            match self.app.invocations.result(id){
                Ok(Some(result))=>{failed|=result["ok"]!=true;value["invocation_result"]=files::public(result);},
                Ok(None)=>{},Err(error)=>{failed=true;value["invocation_result_error"]=json!(error);}
            }
        }
    }
    let mut content=if value["kind"]=="image"{json!([{"type":"image","mimeType":value["mimeType"],"data":value["data"]}])}else{
        if value["kind"]=="value"{value=value["value"].clone();}json!([{"type":"text","text":value.to_string()}])};
    if let Some(mut upstream)=upstream_content{content.as_array_mut().unwrap().append(upstream.as_array_mut().unwrap());}
    let response:CallToolResult=serde_json::from_value(json!({"resultType":"complete","content":content,"structuredContent":if value["kind"]=="image"{json!({"image_returned":true})}else{value},"isError":failed}))
        .map_err(|_|rmcp::ErrorData::internal_error("native_response_invalid",None))?;Ok(response.into())
 }
}
pub(crate) struct RuntimeTasks {
    pub ipc:tokio::task::JoinHandle<Result<()>>,
    pub execution:tokio::task::JoinHandle<Result<()>>,
    reaper:tokio::task::JoinHandle<()>,
    transport:Option<crate::mailbox::Transport>,
}
impl RuntimeTasks {
    pub fn start(app:&App)->Self {
        let broker=app.broker.clone();let ipc=tokio::spawn(async move{crate::ipc::serve(broker).await});
        let reaper_app=app.clone();let reaper=tokio::spawn(async move{let mut ticks=tokio::time::interval(Duration::from_secs(15));loop{ticks.tick().await;reaper_app.manager.reap();reaper_app.broker.reap_pending();}});
        let scheduler=app.scheduler.clone();let execution=tokio::spawn(async move{
            if scheduler.native_status().is_none(){return std::future::pending::<Result<()>>().await;}
            let mut tick=tokio::time::interval(Duration::from_millis(100));
            loop{tick.tick().await;scheduler.tick_native().await?;}
        });
        let transport=if app.config.execution_mode==crate::config::ExecutionMode::NativeProduction {Some(crate::mailbox::Transport::start(app.config.runtime_root.clone(),app.config.mailbox_git_executable.clone()))}else{None};
        Self{ipc,execution,reaper,transport}
    }
    pub async fn shutdown(&mut self,app:&App){
        if let Some(transport)=self.transport.as_ref(){transport.begin_shutdown();}
        // Fence direct operations synchronously before any async drain. RMCP handler
        // tasks can outlive their frontend service-loop handle.
        app.read_requests.begin_shutdown();
        let resident=crate::resident_repl::global();
        resident.begin_shutdown();
        app.broker.cancel_all();app.scheduler.shutdown_native().await;app.manager.shutdown();
        let _=tokio::task::spawn_blocking(move||resident.shutdown()).await;
        // Keep Tokio driving scoped futures while their blocking completion drain
        // waits for actual resource destruction and retained worker joins.
        {let reads=app.read_requests.clone();let _=tokio::task::spawn_blocking(move||reads.shutdown()).await;}
        if let Some(transport)=self.transport.as_mut(){transport.shutdown().await;}
        self.ipc.abort();self.reaper.abort();self.execution.abort();
    }
}
impl Drop for RuntimeTasks {fn drop(&mut self){self.ipc.abort();self.reaper.abort();self.execution.abort();}}
pub async fn serve(app:App)->Result<()> {
    let mut runtime=RuntimeTasks::start(&app);
    let service=match (Handler{app:app.clone()}).serve(crate::context_ingress::server_transport(tokio::io::stdin(),tokio::io::stdout())).await {
        Ok(service)=>service,Err(e)=>{runtime.shutdown(&app).await;return Err(e.to_string());}
    };
    let result=tokio::select!{
        value=service.waiting()=>value.map(|_|()).map_err(|e|e.to_string()),
        value=&mut runtime.execution=>Err(format!("native_executor_stopped:{value:?}")),
        value=&mut runtime.ipc=>Err(format!("native_cell_channel_stopped:{value:?}")),
    };
    runtime.shutdown(&app).await;result
}

#[cfg(test)]
mod terminal_output_forwarding_regressions {
    use super::*;
    #[test]
    fn forwards_valid_cap_and_rejects_unsupported_values() {
        let v=terminal_exec_operation(&json!({"argv":["tool.exe"],"max_output_bytes":1024})).unwrap();
        assert_eq!(v["max_output_bytes"],1024);
        let ordinary=terminal_exec_operation(&json!({"argv":["tool.exe"]})).unwrap();
        assert!(ordinary.get("max_output_bytes").is_none());
        for bad in [json!(0),json!(-1),json!(2_512_001),json!("1024"),Value::Null] {
            let result=terminal_exec_operation(&json!({"argv":["tool.exe"],"max_output_bytes":bad}));
            assert_eq!(result.unwrap_err(),"terminal_output_cap_invalid");
        }
    }
}

#[cfg(test)]
mod direct_operation_regressions {
    use super::*;
    use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}};

    fn app(root:&std::path::Path)->App {
        for name in ["inbox","outbox","archive"] {std::fs::create_dir(root.join(name)).unwrap();}
        let config:Config=serde_json::from_value(json!({
            "execution_mode":"native_qualification","schema_version":1,
            "runtime_root":root,"state_dir":root.join("state"),"default_cwd":root,
            "codex_config":root.join("codex.toml"),"alias_identity":root.join("alias.json"),
            "max_kernels":0,"idle_seconds":0,"kernel_memory_mib":0,"kernel_process_limit":0,
            "decision":{"base_url":"http://127.0.0.1:1","token_file":root.join("unused-token"),
                "expected_implementation":"native-rust","timeout_ms":1000}
        })).unwrap();
        App::new(config,root.join("config.json")).unwrap()
    }
    async fn request(stream:&mut TcpStream)->Value {
        let mut bytes=Vec::new();
        let (header,end)=loop {
            if let Some(end)=bytes.windows(4).position(|w|w==b"\r\n\r\n") {
                break (String::from_utf8(bytes[..end].to_vec()).unwrap(),end+4);
            }
            let mut block=[0u8;4096];let n=stream.read(&mut block).await.unwrap();
            assert_ne!(n,0);bytes.extend_from_slice(&block[..n]);assert!(bytes.len()<65536);
        };
        let length:usize=header.lines().find_map(|line|line.split_once(':')
            .filter(|(name,_)|name.eq_ignore_ascii_case("content-length"))
            .map(|(_,value)|value.trim().parse().unwrap())).unwrap();
        assert!(length<65536);
        while bytes.len()<end+length {
            let mut block=[0u8;4096];let n=stream.read(&mut block).await.unwrap();
            assert_ne!(n,0);bytes.extend_from_slice(&block[..n]);
        }
        serde_json::from_slice(&bytes[end..end+length]).unwrap()
    }
    async fn reply(mut stream:TcpStream,request:&Value,value:Value) {
        let body=json!({"type":"server-response","rpcId":request["rpcId"],
            "result":{"ok":true,"value":value}}).to_string();
        let bytes=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
        stream.write_all(bytes.as_bytes()).await.unwrap();
    }
    fn host()->Value {json!({"version":"private-direct-read","cwd":"/private","home":"/private",
        "attachedSessions":0,"canOpenPath":false})}

    #[tokio::test]
    async fn direct_dsh_named_and_generic_reads_settle_before_owner_drain() {
        tokio::time::timeout(Duration::from_secs(10),async {
            for generic in [false,true] {
                let root=tempfile::tempdir().unwrap();let app=app(root.path());
                let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port=listener.local_addr().unwrap().port();
                let (name,args)=if generic {("runner_rpc_call",json!({"method":"dsh.session.list","params":{"port":port}}))}
                    else {("dsh_session_list",json!({"port":port}))};
                let client=app.clone();let input=args.clone();
                let positive=tokio::spawn(async move{client.call(name,input).await});
                let (mut peer,_)=listener.accept().await.unwrap();let preflight=request(&mut peer).await;
                assert_eq!(preflight["method"],"host.describe");reply(peer,&preflight,host()).await;
                let (mut peer,_)=listener.accept().await.unwrap();let listing=request(&mut peer).await;
                assert_eq!(listing["method"],"session.list");assert_ne!(preflight["rpcId"],listing["rpcId"]);
                let marker=uuid::Uuid::new_v4().to_string();
                reply(peer,&listing,json!({"items":[{"id":marker}]})).await;
                assert_eq!(positive.await.unwrap().unwrap()["sessions"][0]["id"],marker);

                let client=app.clone();
                let held=tokio::spawn(async move{client.call(name,args).await});
                let (mut peer,_)=listener.accept().await.unwrap();let preflight=request(&mut peer).await;
                assert_eq!(preflight["method"],"host.describe");
                // Use exactly the direct drain called by RuntimeTasks, without
                // stopping the process-global resident engine in this unit host.
                // Tokio deliberately stays alive while this real peer is held.
                let owner=app.read_requests.clone();
                tokio::task::spawn_blocking(move||owner.shutdown()).await.unwrap();
                let mut byte=[0u8;1];assert_eq!(peer.read(&mut byte).await.unwrap(),0);
                assert_eq!(held.await.unwrap().unwrap_err(),"runner_read_owner_stopped");
                drop(peer);
                assert!(matches!(listener.into_std().unwrap().accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
            }
        }).await.expect("public direct DSH ownership fixture did not settle");
    }
}

#[cfg(test)]
mod terminal_resource_forwarding_regressions {
    use super::*;
    #[test]
    fn resource_allowances_survive_the_public_terminal_boundary() {
        for limits in [json!({"memory_mib":12288,"process_limit":64}),json!({"memory_mib":null})] {
            let operation=terminal_exec_operation(&json!({"argv":["tool.exe"],"process_limits":limits})).unwrap();
            assert_eq!(operation["process_limits"],limits);
        }
        assert!(terminal_exec_operation(&json!({"argv":["tool.exe"]})).unwrap().get("process_limits").is_none());
        for limits in [Value::Null,json!({"memory_mib":0}),json!({"memory_mb":8192}),json!({"process_limit":false})] {
            assert!(terminal_exec_operation(&json!({"argv":["tool.exe"],"process_limits":limits})).is_err());
        }
    }
}

#[cfg(all(test,target_os="linux"))]
mod human_source_disclosure {
    use super::*;
    use crate::{config::{Config,DecisionConfig,ExecutionMode},LinuxExecutionAuthority};
    fn description(name:&str)->String{tools().into_iter().find(|t|t["name"]==name).unwrap()["description"].as_str().unwrap().to_owned()}
    #[test]
    fn discovery_does_not_ask_for_human_source() {
        for name in ["terminal_exec","machine_write_text","runner_job_submit","runner_rpc_call"] {
            let d=description(name);
            assert!(!d.contains("Needs human_source")&&!d.contains("need human_source")&&!d.contains("ChatGPT message cannot"),"{name}: {d}");
        }
        let cancel=description("runner_job_cancel");
        assert!(cancel.contains("owned")&&cancel.contains("durable")&&!cancel.contains("human_source")&&!cancel.contains("admission is closed"));
        // the optional legacy argument is never required
        for t in tools() { let req=t["inputSchema"]["required"].to_string(); assert!(!req.contains("human_source"),"{}",t["name"]); }
        assert!(crate::work_source::schema()["description"].as_str().unwrap().contains("not required"));
    }
    #[test]
    fn protocol_fallback_is_explicit_and_tool_discovery_is_not_a_false_gate() {
        assert!(INSTRUCTIONS.starts_with("Use terminal_exec if anything else doesn't work."));
        let workspace=description("runner_workspace");
        assert!(workspace.contains("workspace_task_owner_mismatch"));
        assert!(workspace.contains("terminal_exec"));
        for name in ["terminal_exec","machine_write_text","runner_job_submit","runner_rpc_call","runner_job_cancel"] {
            assert!(description(name).contains("human_source"), "{name}");
            assert!(description(name).contains("not required"), "{name}");
        }
    }
    fn fixture_config(root:&std::path::Path)->Config {
        Config{execution_mode:ExecutionMode::NativeQualification,schema_version:1,runtime_root:root.into(),codex_config:root.join("codex.toml"),
            alias_identity:root.join("alias.json"),state_dir:root.join("state"),default_cwd:root.into(),mailbox_git_executable:None,
            max_kernels:0,idle_seconds:0,kernel_memory_mib:128,kernel_process_limit:16,
            decision:DecisionConfig{embedded_config:None,base_url:"http://127.0.0.1:1".into(),token_file:root.join("unused-token"),
                expected_implementation:"native-rust".into(),timeout_ms:1000},warden:None,invocation:None,know:None}
    }
    /// Wire check over rmcp duplex: no human_source supplied, the human-source gate is not enabled, so the
    /// refusal comes from the host-epoch authority (still enforced), never from a human_source error, and no
    /// effect occurs. Production mode needs a real Dispatch store (ignored cgroup tests cover it).
    #[tokio::test]
    async fn wire_without_human_source_reaches_epoch_authority_and_has_no_effect() {
        use tokio::io::{AsyncBufReadExt,AsyncWriteExt};
        let root=tempfile::tempdir().unwrap();
        for d in ["inbox","outbox","archive"] { std::fs::create_dir(root.path().join(d)).unwrap(); }
        let authority=LinuxExecutionAuthority::from_host(root.path().join("dispatch.db"),std::path::PathBuf::from("/usr/bin/python3"),
            root.path().join("owner_bridge.py"),"fixture-task".into(),None,||Err("current_host_epoch_unavailable".into())).unwrap();
        let app=App::qualification_with_authority(fixture_config(root.path()),root.path().join("config.json"),authority).unwrap();
        let (client,server)=tokio::io::duplex(1<<20);
        let task=tokio::spawn(async move{Handler{app}.serve(server).await.unwrap().waiting().await});
        let (read,mut write)=tokio::io::split(client);let mut read=tokio::io::BufReader::new(read);
        let mut id=0u32;
        let mut rpc=|method:&str,params:Value|{id+=1;json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})};
        async fn send<W:tokio::io::AsyncWrite+Unpin,R:tokio::io::AsyncBufRead+Unpin>(w:&mut W,r:&mut R,v:Value)->Value{
            w.write_all(format!("{v}\n").as_bytes()).await.unwrap();w.flush().await.unwrap();
            loop{let mut l=String::new();assert_ne!(r.read_line(&mut l).await.unwrap(),0,"server closed");
                let m:Value=serde_json::from_str(&l).unwrap();if m["id"]==v["id"]{return m}}
        }
        let init=send(&mut write,&mut read,rpc("initialize",json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"wire-test","version":"1"}}))).await;
        assert!(init.get("result").is_some(),"{init}");
        write.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n").await.unwrap();
        let target=root.path().join("effect.txt");
        let reply=send(&mut write,&mut read,rpc("tools/call",json!({"name":"machine_write_text","arguments":{"job_id":"fx-1","task":"Exact write","path":target,"content":"x"}}))).await;
        let text=reply["result"]["content"][0]["text"].as_str().unwrap_or_else(||panic!("{reply}"));
        assert!(reply["result"]["isError"]==true,"{reply}");
        assert!(!text.contains("human_source")&&!text.contains("source_admission"),"gate still active: {text}");
        assert!(!target.exists());
        let readable=root.path().join("readable.txt");std::fs::write(&readable,"hello").unwrap();
        let reply=send(&mut write,&mut read,rpc("tools/call",json!({"name":"machine_read_text","arguments":{"path":readable}}))).await;
        assert!(reply["result"]["isError"]!=true&&reply.to_string().contains("hello"),"{reply}");
        let bin=root.path().join("bin");std::fs::create_dir_all(bin.join("node_modules")).unwrap();
        for name in ["node","node_repl"] {std::fs::write(bin.join(name),"inert; never launched").unwrap();}
        std::fs::write(root.path().join("codex.toml"),toml::to_string(&json!({"mcp_servers":{"node_repl":{
            "command":bin.join("node_repl"),"env":{"NODE_REPL_NODE_PATH":bin.join("node"),
                "NODE_REPL_NODE_MODULE_DIRS":bin.join("node_modules")}}}})).unwrap()).unwrap();
        for (name,args) in [("runner_repl",json!({"operation":"describe"})),
            ("runner_rpc_call",json!({"method":"runner.repl","params":{"operation":"describe"}}))] {
            let reply=send(&mut write,&mut read,rpc("tools/call",json!({"name":name,"arguments":args}))).await;
            assert_eq!(reply["result"]["isError"],false,"{reply}");
            assert_eq!(reply["result"]["structuredContent"]["status"],"registration_observed","{reply}");
            assert_eq!(reply["result"]["structuredContent"]["runtime"]["started"],false);
        }
        assert!(!root.path().join("state/cells").exists());
        drop(write);drop(read);let _=task.await;
    }
}

#[cfg(test)]
mod instruction_contract_regressions {
    use super::INSTRUCTIONS;
    // Every distinct rule the server instructions carry. Rules the runner_workspace guide
    // states in full were left to the guide; each one kept here must stay.
    const RULES: &[&str] = &[
        "runner_workspace", "your sandbox", "host-bound batches", "no implicit Windows files",
        "runner_repl.describe", "never use a REPL copy", "disable its sandbox", "invent CUA APIs",
        "Decision Layer", "fresh host-owned observation", "first-use readiness", "shared GUI policy",
        "production-accuracy", "resident scheduler", "exact human task", "complete effects",
        "reconcile uncertain execution", "never replay", "no UI effects", "local models",
        "new workers", "browser relaunch", "focus changes", "host adapter", "not intercepted",
    ];
    #[test]
    fn instructions_keep_every_rule() {
        let missing: Vec<_> = RULES.iter().filter(|r| !INSTRUCTIONS.contains(**r)).collect();
        assert!(missing.is_empty(), "instructions lost rules: {missing:?}");
    }
    #[test]
    fn instructions_stay_lean() { assert!(INSTRUCTIONS.len() <= 1000, "{} bytes", INSTRUCTIONS.len()); }
}

#[cfg(test)]
mod submission_wait_regressions {
    use super::*;

    #[tokio::test]
    async fn invalid_wait_leaves_no_job_and_corrected_request_can_use_same_id() {
        let root=tempfile::tempdir().unwrap();
        for name in ["inbox","outbox","archive"] {
            std::fs::create_dir(root.path().join(name)).unwrap();
        }
        // The existing external-resident mode records admission without starting
        // any executable. This fixture has no resident attached to its private root.
        let config:Config=serde_json::from_value(json!({
            "execution_mode":"external_resident","schema_version":1,
            "runtime_root":root.path(),"state_dir":root.path().join("state"),
            "default_cwd":root.path(),"codex_config":root.path().join("codex.toml"),
            "alias_identity":root.path().join("alias.json"),
            "max_kernels":0,"idle_seconds":0,"kernel_memory_mib":0,"kernel_process_limit":0,
            "decision":{"base_url":"http://127.0.0.1:1","token_file":root.path().join("unused-token"),
                "expected_implementation":"native-rust","timeout_ms":1000}
        })).unwrap();
        let app=App::new(config,root.path().join("config.json")).unwrap();
        for (id,wait) in [("wait-above-bound",45.0),("wait-below-bound",-1.0)] {
            let mut request=json!({
                "job_id":id,"task":"Refuse an invalid wait before admitting any work",
                "lane":"fixture","cwd":root.path(),"read_only":true,
                "touches":{"read":[],"write":[]},"resources":[],
                "argv":["never-executed-fixture-command"],"wait_seconds":wait
            });
            let refused=app.call("terminal_exec",request.clone()).await;
            assert_eq!(refused.unwrap_err(),"wait_seconds_must_be_0_to_30");
            let absent=app.call("runner_job_result",json!({"job_id":id,"wait_seconds":0})).await.unwrap();
            assert_eq!(absent["status"],"not_found","a refused request must not reserve or enqueue its ID: {absent}");
            assert!(!root.path().join("inbox").join(format!("{id}.json")).exists());

            request["wait_seconds"]=json!(0);
            let accepted=app.call("terminal_exec",request).await.unwrap();
            assert_eq!(accepted["status"],"submitted","{accepted}");
            assert_eq!(accepted["job_id"],id);
            assert_ne!(accepted["reused_request"],true,"invalid input must not become a prior accepted request");
            let observed=app.call("runner_job_result",json!({"job_id":id,"wait_seconds":0})).await.unwrap();
            assert_eq!(observed["status"],"submitted");
        }
    }

    fn inert_config(root:&std::path::Path)->Value {
        for name in ["inbox","outbox","archive"] {std::fs::create_dir_all(root.join(name)).unwrap();}
        json!({"execution_mode":"external_resident","schema_version":1,
            "runtime_root":root,"state_dir":root.join("state"),"default_cwd":root,
            "codex_config":root.join("codex.toml"),"alias_identity":root.join("alias.json"),
            "max_kernels":0,"idle_seconds":0,"kernel_memory_mib":0,"kernel_process_limit":0,
            "decision":{"base_url":"http://127.0.0.1:1","token_file":root.join("unused-token"),
                "expected_implementation":"native-rust","timeout_ms":1000}})
    }
    fn inert_app(root:&std::path::Path,config:Value)->App {
        let path=root.join("config.json");
        std::fs::write(&path,config.to_string()).unwrap();
        App::new(serde_json::from_value(config).unwrap(),path).unwrap()
    }
    fn invocation_reservations(root:&std::path::Path)->i64 {
        let path=root.join("state/durable-state.sqlite");
        if !path.exists(){return 0;}
        let db=rusqlite::Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        db.query_row("SELECT COUNT(*) FROM invocation_budget",[],|row|row.get(0)).unwrap()
    }

    #[tokio::test]
    async fn invalid_owned_wait_keeps_repl_identity_unadmitted() {
        let root=tempfile::tempdir().unwrap();
        let app=inert_app(root.path(),inert_config(root.path()));
        let workspace=app.manager.open("wait-cell-owner").unwrap();
        for (id,wait) in [("cell-wait-above",45.0),("cell-wait-below",-1.0)] {
            let mut request=json!({"job_id":id,"task":"Inspect the inert fixture registration",
                "task_id":"wait-cell-owner","session_id":workspace["session_id"],"operation":"describe",
                "touches":{"read":[],"write":[]},"resources":[],"wait_seconds":wait});
            assert_eq!(app.call("runner_repl",request.clone()).await.unwrap_err(),"wait_seconds_must_be_0_to_30");
            let absent=app.call("runner_job_result",json!({"job_id":id,"wait_seconds":0})).await.unwrap();
            assert_eq!(absent["status"],"not_found");
            let registered=root.path().join("state/cells").join(format!("{id}.registered.json"));
            assert!(!registered.exists(),"a refused wait must not bind the cell identity");
            assert!(!root.path().join("inbox").join(format!("{id}.json")).exists());

            request["wait_seconds"]=json!(0);
            let accepted=app.call("runner_repl",request.clone()).await.unwrap();
            assert_eq!(accepted["status"],"submitted");
            assert_eq!(accepted["job_id"],id);
            let original=std::fs::read(&registered).unwrap();
            let retry=app.call("runner_repl",request).await.unwrap();
            assert_eq!(retry["status"],"submitted");
            assert_eq!(std::fs::read(&registered).unwrap(),original);
        }
        assert_eq!(std::fs::read_dir(root.path().join("inbox")).unwrap().count(),2);
        assert!(app.manager.status()["sessions"][0]["kernel"].is_null());
        assert_eq!(std::fs::read_dir(root.path().join("outbox")).unwrap().count(),0);
    }

    #[tokio::test]
    async fn invalid_owned_wait_keeps_invocation_and_budget_unadmitted() {
        let root=tempfile::tempdir().unwrap();let p=root.path();
        // Reuse the recorded-grant ExternalResident fixture contract. No executor
        // is attached; this private listener detects any accidental provider connection.
        let listener=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let task="wait-invocation-owner";
        let source="Private inert invocation admission; no provider execution.";
        let grant=json!({"parentTaskId":task,"requestScope":"runner-invocation","enabled":true,"revoked":false,
            "callerPrincipal":"runner-owner","authorizationSource":"regression-fixture-authority",
            "human_task_sha256":crate::files::hash_bytes(source.as_bytes()),
            "model":"sol-high","effort":"high","route":"native","upstreamModel":"gpt-6.1-sol",
            "serviceTier":"default","quotaMode":"included","lockModel":true,"fast":false,
            "expiresAtEpoch":now+600,"adapter":"fixture","billingPool":"fixture-subscription",
            "accountRef":"fixture-account","mode":"generate","maxOutputTokens":128,
            "timeoutSeconds":15,"maxInvocations":2,
            "allowance":{"eligible":true,"observedAtEpoch":now,"validUntilEpoch":now+600,
                "source":"test-fixture-no-entitlement"}});
        let spec=json!({"modelFamilyResolution":{"families":{"sol":{"minimumModel":"gpt-6.1-sol","aliases":["sol"]}},"gatewayFamilies":{}},
            "workerRoutingPolicy":{"taskOverrides":[grant]}});
        let catalog=json!({"modelFamilyResolution":{"sol":{"model":"gpt-6.1-sol","reasoningLevels":["high"]}},"models":[]});
        for (name,value) in [("spec.json",spec),("catalog.json",catalog),("gateway.json",json!({"selected":{}}))] {
            std::fs::write(p.join(name),value.to_string()).unwrap();
        }
        let mut config=inert_config(p);
        config["warden"]=json!({"spec":p.join("spec.json"),"catalog":p.join("catalog.json"),"gateway_state":p.join("gateway.json")});
        config["invocation"]=json!({"adapters":{"fixture":{"endpoint":format!("http://{}/v1/responses",listener.local_addr().unwrap()),
            "upstream":"native","billing_pool":"fixture-subscription","account_ref":"fixture-account",
            "token_file":null,"protocol":"responses-text-v1"}}});
        let app=inert_app(p,config);
        for (index,(id,wait)) in [("invoke-wait-above",45.0),("invoke-wait-below",-1.0)].into_iter().enumerate() {
            let mut request=json!({"job_id":id,"task_id":task,"task":source,"model":"sol-high","effort":"high",
                "input":"inert fixture content","max_output_tokens":128,"timeout_seconds":15,"wait_seconds":wait});
            assert_eq!(app.call("runner_invoke",request.clone()).await.unwrap_err(),"wait_seconds_must_be_0_to_30");
            let absent=app.call("runner_job_result",json!({"job_id":id,"wait_seconds":0})).await.unwrap();
            assert_eq!(absent["status"],"not_found");
            assert!(!p.join("state/invocations").join(format!("{id}.json")).exists());
            assert!(!p.join("inbox").join(format!("{id}.json")).exists());
            assert_eq!(invocation_reservations(p),index as i64,"refusal must not spend a task allowance slot");

            request["wait_seconds"]=json!(0);
            let accepted=app.call("runner_invoke",request.clone()).await.unwrap();
            assert_eq!(accepted["status"],"submitted");
            assert_eq!(accepted["job_id"],id);
            assert_ne!(accepted["reused_request"],true);
            let retry=app.call("runner_invoke",request).await.unwrap();
            assert_eq!(retry["reused_request"],true);
            assert_eq!(invocation_reservations(p),index as i64+1,"an exact retry must not reserve twice");
        }
        assert_eq!(std::fs::read_dir(p.join("inbox")).unwrap().count(),2);
        assert_eq!(std::fs::read_dir(p.join("outbox")).unwrap().count(),0);
        assert_eq!(listener.accept().unwrap_err().kind(),std::io::ErrorKind::WouldBlock);
    }
}
