#![cfg_attr(windows, windows_subsystem = "windows")]
use runner_mcp::{config::Config,server::{App,serve},Result};
use serde_json::json;
use std::path::PathBuf;
fn parameter(args:&[String],key:&str)->Result<String>{args.iter().position(|a|a==key).and_then(|i|args.get(i+1)).cloned().ok_or(format!("missing_{key}"))}
// Surface actions use a synchronous CDP executor that owns its own short-lived
// network runtime. Dispatch them before constructing the long-lived Tokio host.
fn main() {
    let args:Vec<_>=std::env::args().skip(1).collect();
    if args.first().map(String::as_str)==Some("surface-act") {
        surface_act(&args);
        return;
    }
    async_main();
}
#[tokio::main(flavor="multi_thread",worker_threads=2)]
async fn async_main(){let result=run().await;if let Err(e)=result{eprintln!("{}",json!({"error":e}));std::process::exit(1);}}
async fn run()->Result<()>{let args:Vec<_>=std::env::args().skip(1).collect();
    #[cfg(target_os="linux")]
    if args.first().map(String::as_str)==Some("register-desktop") {
        runner_mcp::local_proxy::register_desktop(&PathBuf::from(parameter(&args,"--desktop-config")?),
            &PathBuf::from(parameter(&args,"--backup")?),&PathBuf::from(parameter(&args,"--executable")?),
            &PathBuf::from(parameter(&args,"--credentials")?))?;
        println!("{}",json!({"desktop_registered":true,"client_restart_observed":false}));return Ok(());
    }
    #[cfg(target_os="linux")]
    if args.first().map(String::as_str)==Some("local-proxy") {
        let port=parameter(&args,"--port")?.parse::<u16>().map_err(|_|"local_port_invalid")?;
        return runner_mcp::local_proxy::serve(&PathBuf::from(parameter(&args,"--credentials")?),port).await;
    }
    #[cfg(target_os="linux")]
    if args.first().map(String::as_str)==Some("local-client-reissue") {
        println!("{}",runner_mcp::linux_service::reissue_local_client(&args).await?);return Ok(());
    }
    #[cfg(target_os="linux")]
    if args.first().map(String::as_str)==Some("linux-install") {
        println!("{}",runner_mcp::linux_install::install(&args)?); return Ok(());
    }
    #[cfg(target_os="linux")]
    if args.first().map(String::as_str)==Some("linux-oauth-prune") {
        let removed=runner_mcp::linux_oauth_gateway::prune_idle_clients(&PathBuf::from(parameter(&args,"--state")?))?;
        println!("{{\"removed_idle_clients\":{removed}}}"); return Ok(());
    }
    #[cfg(target_os="linux")]
    if args.first().map(String::as_str)==Some("linux-service") {
        return runner_mcp::linux_service::serve(PathBuf::from(parameter(&args,"--installation")?)).await;
    }
    #[cfg(target_os="linux")]
    if args.first().map(String::as_str)==Some("linux-desktop-observe"){
        println!("{}",runner_mcp::desktop_linux::observe().await?);return Ok(());
    }
    if args.first().map(String::as_str)==Some("--version"){println!("runner-mcp 0.1.0 native-rust candidate");return Ok(());}
    let config_path=PathBuf::from(parameter(&args,"--config")?);
    let loaded=Config::load(&config_path);
    #[cfg(target_os="linux")]
    if matches!(loaded.as_ref(),Err(error) if error=="linux_native_production_external_authority_unbound") {
        match args.first().map(String::as_str) {
            Some("host"|"validate-config")=>{
                let bound=runner_mcp::linux_host_binding::LinuxHostBinding::load(config_path)?;
                if args[0]=="validate-config" {
                    println!("{}",json!({"valid":true,"implementation":"native-rust","canonical_kernel_started":false,
                        "host_sources_current":true,"request_grants_checked_at_admission_and_effect":true}));
                    return Ok(());
                }
                return runner_mcp::host::serve_host(bound.into_app()?).await;
            },
            Some("proxy")=>{
                let config=runner_mcp::linux_host_binding::LinuxHostBinding::proxy_config(&config_path)?;
                return runner_mcp::host::proxy(&config).await;
            },
            _=>{},
        }
    }
    let config=loaded?;
    #[cfg(target_os="linux")]
    if args.first().map(String::as_str)==Some("loopback-read-only") {
        if config.execution_mode!=runner_mcp::config::ExecutionMode::ExternalResident {
            return Err("loopback_read_only_requires_explicit_external_resident_configuration".into());
        }
        let port=if args.iter().any(|s|s=="--port") { parameter(&args,"--port")?.parse::<u16>()
            .map_err(|_|"loopback_origin_port_invalid")? }else{runner_mcp::loopback_origin::DEFAULT_PORT};
        let token_file=PathBuf::from(parameter(&args,"--local-read-token-file")?);
        return runner_mcp::loopback_origin::serve(App::new(config,config_path)?,port,&token_file,async {
            let _=tokio::signal::ctrl_c().await;
        }).await;
    }
    match args.first().map(String::as_str).unwrap_or(""){
        "cell"=>{let result=runner_mcp::ipc::drive(&parameter(&args,"--channel")?,&parameter(&args,"--job-id")?).await?;
            println!("{}",runner_mcp::files::public(result.clone()));
            if result["ok"]!=true||result["result"]["upstream"]["isError"]==true{return Err("scheduled_repl_cell_failed".into());}Ok(())},
        "invoke"=>{let id=parameter(&args,"--job-id")?;let scheduler=runner_mcp::scheduler::Scheduler::new(config.runtime_root.clone())?;
            let runtime=runner_mcp::invocation::Invocations::new(config,config_path,scheduler);let result=runtime.execute(&id).await?;
            println!("{}",json!({"ok":result["ok"]==true,"job_id":id,"result_retained_locally":true}));
            if result["ok"]!=true{return Err("plan_invocation_failed_result_retained".into());}Ok(())},
        "canonical-status"=>{println!("{}",runner_mcp::canonical::Canonical::resolve(&config)?.public());Ok(())},
        "validate-config"=>{println!("{}",json!({"valid":true,"implementation":"native-rust","canonical_kernel_started":false}));Ok(())},
        "probe"=>{let manager=runner_mcp::sessions::Manager::new(config);let session=manager.open("runner-canonical-probe")?;
            let cell=runner_mcp::sessions::Cell{job_id:"canonical-probe".into(),session_id:session["session_id"].as_str().unwrap().into(),task_id:"runner-canonical-probe".into(),turn_id:"canonical-probe".into(),operation:"describe".into(),tool:"js".into(),arguments:json!({}),sandbox_context:None,timeout_seconds:15,request_hash:"describe-only".into(),admission:manager.admit(session["session_id"].as_str().unwrap(),"runner-canonical-probe","describe")?};
            let result=manager.execute(&cell,std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)));manager.shutdown();println!("{}",json!({"probe":result.as_ref().ok(),"error":result.as_ref().err(),"cleanup_requested":true,"orphan_free_runtime_proof":false}));result.map(|_|())},
        "host"=>runner_mcp::host::serve_host(App::new(config,config_path)?).await,
        "proxy"=>runner_mcp::host::proxy(&config).await,
        "serve"|"--config"=>serve(App::new(config,config_path)?).await,
        _=>Err("use_serve_cell_canonical-status_validate-config_or_probe".into())
    }
}

/// Scheduled surface action: one native attempt inside the resident job, typed JSON on stdout.
fn surface_act(args:&[String])->!{
    let outcome:std::result::Result<serde_json::Value,serde_json::Value>=(||{
        let request:serde_json::Value=serde_json::from_str(args.get(2).map(String::as_str).unwrap_or(""))
            .map_err(|_|json!({"type":"ValueError","message":"surface_request_json_required"}))?;
        #[cfg(windows)]
        {let kind=args.get(1).cloned().unwrap_or_default();
         std::thread::spawn(move||match kind.as_str(){
            "cdp"=>runner_mcp::cdp_surface::act(&request).map_err(|e|e.to_json()),
            "uia"=>runner_mcp::uia_surface::dispatch(&request).map_err(|e|e.to_json()),
            _=>Err(json!({"type":"ValueError","message":"surface_adapter_cdp_or_uia_required"})),
         }).join().map_err(|_|json!({"type":"RuntimeError","message":"surface_action_worker_failed"}))?}
        #[cfg(target_os="linux")]
        {if args.get(1).map(String::as_str)!=Some("cdp"){
            Err(json!({"type":"RuntimeError","message":"linux_native_uia_unavailable"}))
         }else{runner_mcp::cdp_surface::act(&request)
            .map_err(|e|json!({"type":e.kind,"message":e.message}))}}
        #[cfg(not(any(windows,target_os="linux")))]
        {let _=request;Err(json!({"type":"RuntimeError","message":"windows_surface_unavailable"}))}
    })();
    match outcome{
        Ok(result)=>{println!("{}",json!({"ok":true,"result":result}));std::process::exit(0)},
        Err(error)=>{println!("{}",json!({"ok":false,"error":error}));std::process::exit(1)},
    }
}
