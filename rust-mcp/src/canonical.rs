//! Resolve the installed registration without replacing the canonical evaluator.
use crate::{config::Config, files::hash_bytes, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::{Path, PathBuf}};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Canonical {
    pub registration: String,
    pub registration_source: PathBuf,
    pub launch_kind: String,
    pub command: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub env_vars: Vec<String>,
    pub enabled_tools: Option<Vec<String>>,
    pub disabled_tools: Vec<String>,
    pub generation: String,
    pub app_version: Option<String>,
    pub runtime_bin: PathBuf,
    pub source_sha256: String,
    pub command_sha256: String,
    pub startup_timeout_seconds: u64,
}
fn hash_file(path: &Path) -> Result<String> {
    std::fs::read(path).map(|b| hash_bytes(&b)).map_err(|e| format!("canonical_file_unavailable:{}:{e}",path.display()))
}
#[cfg(not(target_os="linux"))]
fn normalized(path: &Path) -> String { path.to_string_lossy().replace('\\', "/").trim_end_matches('/').to_lowercase() }
#[cfg(target_os="linux")]
fn normalized(path: &Path) -> String { path.to_string_lossy().trim_end_matches('/').to_owned() }
#[cfg(target_os="linux")]
const NODE_EXECUTABLE: &str = "node";
#[cfg(not(target_os="linux"))]
const NODE_EXECUTABLE: &str = "node.exe";
#[cfg(target_os="linux")]
const REPL_EXECUTABLE: &str = "node_repl";
#[cfg(not(target_os="linux"))]
const REPL_EXECUTABLE: &str = "node_repl.exe";
fn path_eq(a: &Path, b: &Path) -> bool { normalized(a) == normalized(b) }
fn usable(value: &Value) -> bool {
    value.get("enabled").and_then(Value::as_bool) != Some(false)
        && value.get("command").and_then(Value::as_str).is_some_and(|s| !s.is_empty())
}
fn strings(value: Option<&Value>, error: &str) -> Result<Vec<String>> {
    match value {
        None => Ok(vec![]),
        Some(Value::Array(items)) => items.iter().map(|v| v.as_str().map(str::to_owned).ok_or_else(||error.to_owned())).collect(),
        _ => Err(error.into()),
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnedLauncher {
    kind: String,
    path: PathBuf,
    files: BTreeMap<String, String>,
    worker_path: PathBuf,
    worker_files: BTreeMap<String, String>,
    worker_arguments: Vec<String>,
}
fn validate_publish_files(executable: &Path, files: &BTreeMap<String,String>, stem: &str) -> Result<()> {
    let directory = executable.parent().ok_or("canonical_owned_launcher_directory_missing")?;
    let expected = ["exe","dll","deps.json","runtimeconfig.json"].map(|ext| format!("{stem}.{ext}"));
    if files.len()!=expected.len() || expected.iter().any(|name|!files.contains_key(name)) {
        return Err("canonical_owned_launcher_dependency_set_invalid".into());
    }
    for name in expected {
        if !files[&name].eq_ignore_ascii_case(&hash_file(&directory.join(name))?) {
            return Err("canonical_owned_launcher_dependency_changed_run_existing_updater".into());
        }
    }
    Ok(())
}
fn validate_alias(config: &Config, command: &Path, source: &Path, env: &BTreeMap<String,String>) -> Result<Option<String>> {
    if path_eq(command, source) { return Ok(None); }
    let manifest: Value = serde_json::from_slice(&std::fs::read(&config.alias_identity).map_err(|_| "canonical_alias_manifest_missing")?)
        .map_err(|_| "canonical_alias_manifest_invalid")?;
    if !path_eq(&PathBuf::from(manifest["source_path"].as_str().unwrap_or("")), source)
        || !manifest["source_sha256"].as_str().unwrap_or("").eq_ignore_ascii_case(&hash_file(source)?)
        || manifest["source_signature"] != "Valid" {
        return Err("canonical_alias_and_app_generation_disagree_wait_for_existing_updater".into());
    }
    if path_eq(&PathBuf::from(manifest["path"].as_str().unwrap_or("")), command) {
        if !manifest["alias_sha256"].as_str().unwrap_or("").eq_ignore_ascii_case(&hash_file(command)?) {
            return Err("canonical_alias_and_app_generation_disagree_wait_for_existing_updater".into());
        }
        return Ok(None);
    }
    // The existing identity updater owns this typed chain. Do not recognize wrappers
    // by filename alone, bypass source-generation checks, or mint trust at runtime.
    let launcher: OwnedLauncher = serde_json::from_value(manifest.get("host_launcher").cloned()
        .ok_or("canonical_owned_launcher_identity_missing_run_existing_updater")?)
        .map_err(|_|"canonical_owned_launcher_identity_invalid")?;
    if launcher.kind!="codex-node-repl-host/v1" || !path_eq(&launcher.path,command)
        || !launcher.path.is_absolute() || !launcher.worker_path.is_absolute()
        || launcher.path.file_name().and_then(|v|v.to_str())!=Some("Codex Node REPL.exe")
        || launcher.worker_path.file_name().and_then(|v|v.to_str())!=Some("hidden-exec.exe")
        || launcher.worker_arguments!=["--background-desktop","--cwd-arg","--"] {
        return Err("canonical_owned_launcher_contract_mismatch".into());
    }
    validate_publish_files(&launcher.path,&launcher.files,"Codex Node REPL")?;
    validate_publish_files(&launcher.worker_path,&launcher.worker_files,"hidden-exec")?;
    if let Some(configured) = env.get("NODE_REPL_WORKER_WRAPPER").filter(|v|!v.trim().is_empty()) {
        let arguments:Vec<String> = serde_json::from_str(configured).map_err(|_|"canonical_owned_worker_wrapper_invalid")?;
        if arguments.len()!=4 || !path_eq(Path::new(&arguments[0]),&launcher.worker_path)
            || arguments[1..]!=launcher.worker_arguments {
            return Err("canonical_owned_worker_wrapper_contract_mismatch".into());
        }
    }
    Ok(Some(hash_bytes(&serde_json::to_vec(&launcher).map_err(|e|e.to_string())?)))
}
fn select(config: &Config, doc: &Value, requested: Option<&str>) -> Result<(String, Value, PathBuf)> {
    if requested.is_some_and(|name| !["node_repl","cua_repl"].contains(&name)) {
        return Err("canonical_registration_must_be_node_repl_or_cua_repl".into());
    }
    let servers = &doc["mcp_servers"];
    let name = requested.or_else(|| ["cua_repl","node_repl"].into_iter().find(|name| usable(&servers[*name]))).unwrap_or("cua_repl");
    if let Some(value) = servers.get(name) {
        if !usable(value) { return Err(format!("canonical_registration_disabled_or_incomplete:{name}")); }
        return Ok((name.into(), value.clone(), config.codex_config.clone()));
    }
    if name != "cua_repl" { return Err(format!("canonical_registration_unavailable:{name}")); }
    if doc["plugins"]["unified-computer-use@openai-bundled"]["enabled"] != true {
        return Err("current_cua_plugin_is_not_enabled".into());
    }
    let version = servers["node_repl"]["env"]["BROWSER_USE_CODEX_APP_VERSION"].as_str()
        .filter(|v| v.len()<=128 && v.as_bytes().first().is_some_and(u8::is_ascii_digit)
            && v.bytes().all(|b|b.is_ascii_alphanumeric() || b"._-".contains(&b)))
        .ok_or("current_cua_plugin_version_unavailable_no_directory_guessing")?;
    let source = config.codex_config.parent().ok_or("canonical_config_directory_missing")?
        .join("plugins/cache/openai-bundled/unified-computer-use").join(version).join(".mcp.json");
    let plugin: Value = serde_json::from_slice(&std::fs::read(&source).map_err(|_|"current_cua_plugin_manifest_unavailable")?)
        .map_err(|_|"current_cua_plugin_manifest_invalid")?;
    let value = &plugin["mcpServers"]["cua_repl"];
    if !usable(value) || value["env"]["BROWSER_USE_CODEX_APP_VERSION"] != version {
        return Err("current_cua_plugin_registration_disabled_or_generation_mismatch".into());
    }
    Ok((name.into(),value.clone(),source))
}
impl Canonical {
    pub fn resolve(config: &Config) -> Result<Self> { Self::resolve_registration(config,None) }
    pub fn resolve_registration(config: &Config, requested: Option<&str>) -> Result<Self> {
        let text = std::fs::read_to_string(&config.codex_config).map_err(|_| "canonical_registration_unavailable")?;
        let parsed: toml::Value = toml::from_str(text.trim_start_matches('\u{feff}')).map_err(|_| "canonical_registration_parse_failed")?;
        let doc = serde_json::to_value(parsed).map_err(|_|"canonical_registration_parse_failed")?;
        let (registration,value,registration_source) = select(config,&doc,requested)?;
        let command = PathBuf::from(value["command"].as_str().ok_or("canonical_command_missing")?);
        if !command.is_absolute() || !command.is_file() { return Err("canonical_command_must_be_existing_absolute_path_not_template_node".into()); }
        let args = strings(value.get("args"),"invalid_canonical_argument")?;
        if args.iter().any(|a| ["--disable-sandbox", "--no-sandbox", "--dangerously-bypass-approvals-and-sandbox"].contains(&a.as_str())) {
            return Err("canonical_registration_requests_unsupported_sandbox_downgrade".into());
        }
        let env: BTreeMap<String, String> = value.get("env").and_then(Value::as_object).ok_or("canonical_environment_missing")?.iter()
            .map(|(k,v)|v.as_str().map(|s|(k.clone(),s.to_owned())).ok_or("invalid_canonical_environment".to_string())).collect::<Result<_>>()?;
        let env_vars = strings(value.get("env_vars"),"invalid_canonical_environment_allowlist")?;
        let enabled_tools = value.get("enabled_tools").map(|v|strings(Some(v),"invalid_canonical_enabled_tools")).transpose()?;
        let disabled_tools = strings(value.get("disabled_tools"),"invalid_canonical_disabled_tools")?;
        let dirs = env.get("NODE_REPL_NODE_MODULE_DIRS").ok_or("canonical_module_directories_missing")?;
        #[cfg(not(target_os="linux"))]
        let module_dir = PathBuf::from(dirs.split(';').next().ok_or("canonical_module_directory_empty")?);
        #[cfg(target_os="linux")]
        let module_dir = std::env::split_paths(dirs).next().ok_or("canonical_module_directory_empty")?;
        let runtime_bin = module_dir.parent().ok_or("canonical_runtime_directory_missing")?.to_path_buf();
        if !module_dir.is_absolute() || !module_dir.is_dir() || !runtime_bin.join(NODE_EXECUTABLE).is_file() { return Err("canonical_runtime_generation_incomplete".into()); }
        let kernel_path = PathBuf::from(env.get("NODE_REPL_NODE_PATH").ok_or("canonical_kernel_launcher_missing")?);
        if !kernel_path.is_absolute() || !kernel_path.is_file() { return Err("canonical_kernel_launcher_unavailable".into()); }
        let source = runtime_bin.join(REPL_EXECUTABLE);
        let source_sha256 = hash_file(&source)?;
        let command_sha256 = hash_file(&command)?;
        let app_hosted_cua = registration=="cua_repl" && path_eq(&command,&runtime_bin.join(NODE_EXECUTABLE));
        let launch_kind = if app_hosted_cua {"app_hosted_cua"} else {"direct_repl"}.to_owned();
        let launcher_hash = if app_hosted_cua {
            let launcher = module_dir.join("@oai/cua-repl/bin/cua-repl.mjs");
            if !path_eq(&command,&runtime_bin.join(NODE_EXECUTABLE)) || args.len()!=1 || !path_eq(Path::new(&args[0]),&launcher) {
                return Err("canonical_cua_launcher_must_match_installed_generation".into());
            }
            let inner = PathBuf::from(env.get("CUA_REPL_NODE_REPL_PATH").ok_or("canonical_cua_inner_repl_missing")?);
            if !inner.is_absolute() || !inner.is_file() { return Err("canonical_cua_inner_repl_unavailable".into()); }
            let host_identity = validate_alias(config,&inner,&source,&env)?;
            Some(hash_bytes(&serde_json::to_vec(&json!([hash_file(&launcher)?,host_identity])).map_err(|e|e.to_string())?))
        } else { validate_alias(config,&command,&source,&env)? };
        let generation = hash_bytes(serde_json::to_vec(&json!({"registration":registration,"registration_source":registration_source,
            "command":command,"args":args,"env":env,"env_vars":env_vars,"enabled_tools":enabled_tools,"disabled_tools":disabled_tools,
            "source":source_sha256,"alias":command_sha256,"kernel":hash_file(&kernel_path)?,"launcher":launcher_hash}))
            .map_err(|e|e.to_string())?.as_slice());
        Ok(Self {registration,registration_source,launch_kind,command,args,app_version:env.get("BROWSER_USE_CODEX_APP_VERSION").cloned(),env,env_vars,
            enabled_tools,disabled_tools,generation,runtime_bin,source_sha256,command_sha256,
            startup_timeout_seconds:value.get("startup_timeout_sec").and_then(Value::as_i64).unwrap_or(30).clamp(5,120) as u64})
    }
    pub fn startup_constraint(&self) -> Option<&'static str> {
        // The app launcher adds a child spawn that this native host has not qualified.
        (self.launch_kind=="app_hosted_cua").then_some("app_hosted_cua_requires_qualified_descendant_launch_and_native_host;no_process_started")
    }
    pub fn allows_tool(&self, name: &str) -> bool {
        self.enabled_tools.as_ref().is_none_or(|names|names.iter().any(|n|n==name))
            && !self.disabled_tools.iter().any(|n|n==name)
    }
    pub fn environment(&self) -> BTreeMap<String,String> {
        let mut env = BTreeMap::new();
        // Preserve only launch essentials and explicitly registered inherited values.
        for key in ["SystemRoot","WINDIR","USERPROFILE","LOCALAPPDATA","APPDATA","TEMP","TMP","PATH","PATHEXT","COMSPEC","HOMEDRIVE","HOMEPATH","NUMBER_OF_PROCESSORS","PROCESSOR_ARCHITECTURE"] {
            if let Ok(v)=std::env::var(key) {env.insert(key.into(),v);}
        }
        #[cfg(target_os="linux")]
        for key in ["HOME","TMPDIR","LANG","LC_ALL","XDG_CONFIG_HOME","XDG_RUNTIME_DIR"] {
            if let Ok(v)=std::env::var(key) {env.insert(key.into(),v);}
        }
        for key in &self.env_vars {if let Ok(v)=std::env::var(key){env.insert(key.clone(),v);}}
        env.extend(self.env.clone());env
    }
    pub fn public(&self) -> Value {json!({"registration":self.registration,"registration_source":self.registration_source,
        "launch_kind":self.launch_kind,"startup_constraint":self.startup_constraint(),
        "configured_enabled_tools":self.enabled_tools,"configured_disabled_tools":self.disabled_tools,
        "command":self.command,"generation":self.generation,"app_version":self.app_version,"runtime_bin":self.runtime_bin,
        "source_sha256":self.source_sha256,"command_sha256":self.command_sha256,"sandbox_disabled":false,
        "update_policy":"follow-installed-registration-for-new-or-reset-sessions; never hot-swap active kernels",
        "signature_evidence":"direct installed executable or existing updater manifest with freshly matched hashes; not a new Authenticode verification"})}
}
