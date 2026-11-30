//! Explicit one-shot installation; ordinary service startup never bootstraps authority.
use crate::{Result, files::hash_bytes};
use serde_json::{Value, json};
use std::{fs, io::Write, os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt}, path::{Path, PathBuf}, process::{Command, Stdio}};

fn argument(args: &[String], name: &str) -> Result<PathBuf> {
    args.iter().position(|arg| arg == name).and_then(|i| args.get(i+1)).map(PathBuf::from).ok_or_else(|| format!("missing_{name}"))
}
fn private_directory(path: &Path) -> Result<()> {
    if !path.exists() { fs::DirBuilder::new().recursive(true).mode(0o700).create(path).map_err(|_| "installation_directory_create_failed")?; }
    let metadata = fs::symlink_metadata(path).map_err(|_| "installation_directory_unavailable")?;
    if !metadata.is_dir() || metadata.is_symlink() || metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
        return Err("installation_private_directory_required".into());
    }
    Ok(())
}
fn create(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file=fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_| "installation_destination_exists_or_unavailable")?;
    file.write_all(bytes).and_then(|_| file.sync_all()).map_err(|_| "installation_write_failed".into())
}

// The existing canonical Python owner is reused through its public API. This
// shim creates the actual human intake and epoch; it never fabricates a permit.
const BOOTSTRAP: &str = r#"
import json,sys
from pathlib import Path
request=json.load(sys.stdin)
root=Path(request['control_plane'])
sys.path.insert(0,str(root/'master-kanban'))
sys.path.insert(0,str(root/'tools'/'Context Fabric'))
from dispatch.store import DispatchStore
from dispatch.execution import ExecutionEpochs
from context_fabric_core.adapters.dispatch import read_execution_snapshot
store=DispatchStore(Path(request['database'])); store.initialize()
task=store.ingest({'source_type':'direct_intake','source_ref':request['source_ref'],
 'source_item_id':'runner-e2e','runtime':'codex','kind':'task','title':'Make Runner work end to end on this Linux PC',
 'body':Path(request['instruction']).read_text(),'status':'in_progress','priority':1,'metadata':{'owner':'runner-e2e','project':'Runner'}}).task_id
owner=ExecutionEpochs(store,lambda conn,task:read_execution_snapshot(conn,task,'Runner'));owner.initialize()
with store.connection() as conn:
 conn.execute('BEGIN'); snapshot=read_execution_snapshot(conn,task,'Runner')
epoch={'epoch':1,'conversationId':request['conversation_id']}
permit=owner.transfer({'taskId':task,'expectedRevision':snapshot['revision'],'operationId':'runner-linux-initial-install',
 'from':None,'to':epoch})
if not isinstance(permit,dict) or 'permitId' not in permit: raise RuntimeError('canonical owner refused initial transfer')
print(json.dumps({'task_id':task,'expected_epoch':epoch}))
"#;

pub fn install(args: &[String]) -> Result<Value> {
    let state=argument(args,"--state-dir")?;
    let control=argument(args,"--control-plane")?.canonicalize().map_err(|_| "control_plane_missing")?;
    let instruction=argument(args,"--instruction")?;
    let source=argument(args,"--oauth-source")?;
    let issuer=args.iter().position(|arg|arg=="--issuer").and_then(|i|args.get(i+1)).ok_or("missing_issuer")?;
    let conversation=args.iter().position(|arg|arg=="--conversation-id").and_then(|i|args.get(i+1)).ok_or("missing_conversation_id")?;
    if !state.is_absolute() || !instruction.is_file() { return Err("absolute_state_and_original_instruction_required".into()); }
    private_directory(&state)?;
    if state.join("installation.json").exists() || state.join("dispatch.db").exists() { return Err("existing_installation_preserved".into()); }
    for name in ["runtime","runtime/inbox","runtime/archive","runtime/outbox","state","bin"] { private_directory(&state.join(name))?; }
    let python=Path::new("/usr/bin/python3").canonicalize().map_err(|_| "python_owner_runtime_missing")?;
    let bridge=control.join("tools/claude-code-context-relay/pi-durable/owner_bridge.py");
    let database=state.join("dispatch.db");
    let mut child=Command::new(&python).args(["-I","-B","-c",BOOTSTRAP]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().map_err(|_| "canonical_owner_start_failed")?;
    let request=json!({"control_plane":control,"database":database,"instruction":instruction,
        "source_ref":format!("codex-session:{conversation}"),"conversation_id":conversation});
    child.stdin.take().ok_or("canonical_owner_input_failed")?.write_all(request.to_string().as_bytes()).map_err(|_| "canonical_owner_input_failed")?;
    let output=child.wait_with_output().map_err(|_| "canonical_owner_failed")?;
    if !output.status.success() { return Err("canonical_owner_initial_install_refused".into()); }
    let binding: Value=serde_json::from_slice(&output.stdout).map_err(|_| "canonical_owner_reply_invalid")?;
    fs::set_permissions(&database,fs::Permissions::from_mode(0o600)).map_err(|_| "canonical_owner_permissions_failed")?;
    let oauth=state.join("oauth-state.json");
    crate::linux_oauth_gateway::migrate_state(&source,&oauth)?;
    crate::linux_oauth_gateway::create_local_client(&oauth,&state.join("local-client.json"))?;
    let mut config:Value=serde_json::from_slice(&fs::read(argument(args,"--base-config")?).map_err(|_| "base_config_missing")?)
        .map_err(|_| "base_config_invalid")?;
    config["execution_mode"]=json!("native_production"); config["runtime_root"]=json!(state.join("runtime"));
    config["state_dir"]=json!(state.join("state")); config["default_cwd"]=json!(std::env::current_dir().map_err(|_| "cwd_missing")?);
    config["max_kernels"]=json!(0); config["idle_seconds"]=json!(0); config["kernel_memory_mib"]=json!(0); config["kernel_process_limit"]=json!(0);
    let config_path=state.join("config.json"); let bytes=serde_json::to_vec_pretty(&config).map_err(|_| "config_encoding_failed")?;
    create(&config_path,&bytes)?;
    let installed=json!({"schema":"runner.user-installation/v1","config":config_path,"config_sha256":hash_bytes(&bytes),
        "database":database,"python":python,"python_sha256":hash_bytes(&fs::read(&python).map_err(|_| "python_missing")?),
        "owner_bridge":bridge,"owner_bridge_sha256":hash_bytes(&fs::read(&bridge).map_err(|_| "owner_bridge_missing")?),
        "task_id":binding["task_id"],"project":"Runner","expected_epoch":binding["expected_epoch"],
        "oauth_state":oauth,"issuer":issuer,"passkey_origins":[issuer],"port":8798});
    create(&state.join("installation.json"),&serde_json::to_vec_pretty(&installed).map_err(|_| "installation_encoding_failed")?)?;
    Ok(json!({"installed":true,"state":state,"task_id":binding["task_id"],"credentials_printed":false,
        "public_route_changed":false,"service_started":false}))
}
