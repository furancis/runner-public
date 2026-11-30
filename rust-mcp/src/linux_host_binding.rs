//! Trusted installation placement for the ordinary CLI, never a caller grant.
use crate::{config::{Config, ExecutionMode}, dispatch_mutation::LinuxJobGrantSource,
    files::hash_bytes, native::execute_process, server::App, LinuxExecutionAuthority, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{fs, io::Read, os::unix::fs::{MetadataExt, OpenOptionsExt}, path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool}};

pub const INSTALLATION: &str = "/etc/runner/host-binding.json";
const PROVIDER_UNAVAILABLE: &str = "linux_native_production_provider_authority_unavailable";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Installation {
    schema: String, config_sha256: String, database: PathBuf,
    python: PathBuf, python_sha256: String, owner_bridge: PathBuf, owner_bridge_sha256: String,
    task_id: String, project: Option<String>, expected_epoch: Value,
    provider_bridge: PathBuf, provider_bridge_sha256: String,
}

// Root installs the locator and code. Writable state remains with the real owner;
// its database and live grant decisions, not this descriptor, supply authority.
fn protected_bytes(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err("linux_host_installation_path_invalid".into());
    }
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| "linux_host_installation_unavailable")?;
        if meta.is_symlink() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err("linux_host_installation_must_be_root_protected".into());
        }
    }
    let mut file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path).map_err(|_| "linux_host_installation_unavailable")?;
    let meta = file.metadata().map_err(|_| "linux_host_installation_unavailable")?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.len() > maximum {
        return Err("linux_host_installation_file_invalid".into());
    }
    let mut bytes = Vec::new();
    file.by_ref().take(maximum + 1).read_to_end(&mut bytes).map_err(|_| "linux_host_installation_unavailable")?;
    if bytes.len() as u64 > maximum { return Err("linux_host_installation_file_invalid".into()); }
    Ok(bytes)
}

fn pinned_source(path: &Path, expected: &str, maximum: u64) -> Result<()> {
    if expected.len() != 64 || !expected.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        || hash_bytes(&protected_bytes(path, maximum)?) != expected {
        return Err("linux_host_installation_source_changed".into());
    }
    Ok(())
}

fn read_installation(config_path: &Path) -> Result<(Installation, Config)> {
    let bytes = protected_bytes(Path::new(INSTALLATION), 65536).map_err(|error|
        if error == "linux_host_installation_unavailable" { crate::config::LINUX_PRODUCTION_AUTHORITY_UNBOUND.to_owned() } else { error })?;
    let installation: Installation = serde_json::from_slice(&bytes).map_err(|_| "linux_host_installation_invalid")?;
    let config_bytes = fs::read(config_path).map_err(|_| "configuration_unavailable")?;
    if installation.schema != "runner.linux-host-installation/v1"
        || installation.config_sha256 != hash_bytes(&config_bytes) {
        return Err("linux_host_installation_configuration_mismatch".into());
    }
    let config: Config = serde_json::from_slice(&config_bytes).map_err(|_| "configuration_invalid")?;
    if config.execution_mode != ExecutionMode::NativeProduction { return Err("linux_host_binding_requires_native_production".into()); }
    config.validate_structure()?;
    Ok((installation, config))
}

struct InstalledProvider { python: PathBuf, python_hash: String, bridge: PathBuf, bridge_hash: String,
    config_hash: String, task: String, source: Value }
impl InstalledProvider {
    fn call(&self, action: &str, arguments: Value) -> Result<Value> {
        protected_bytes(&self.python, 128 * 1024 * 1024)?;
        pinned_source(&self.bridge, &self.bridge_hash, 1024 * 1024)?;
        let request = json!({"schema":"runner.provider-owner-bridge/v1","op":action,"args":arguments});
        let argv = vec![self.python.to_string_lossy().into_owned(), "-I".into(), "-B".into(), self.bridge.to_string_lossy().into_owned()];
        let reply = execute_process(&argv, self.bridge.parent().ok_or(PROVIDER_UNAVAILABLE)?,
            Some(serde_json::to_vec(&request).map_err(|_| PROVIDER_UNAVAILABLE)?), 30, &AtomicBool::new(false))
            .map_err(|_| PROVIDER_UNAVAILABLE)?;
        if !reply["error"].is_null() || reply["exit_code"] != 0 || reply["stdout_truncated"] == true {
            return Err(PROVIDER_UNAVAILABLE.into());
        }
        let result: Value = serde_json::from_str(reply["stdout"].as_str().ok_or(PROVIDER_UNAVAILABLE)?)
            .map_err(|_| PROVIDER_UNAVAILABLE)?;
        if result["schema"] != "runner.provider-owner-bridge/v1" || result["ok"] != true {
            return Err(PROVIDER_UNAVAILABLE.into());
        }
        Ok(result["result"].clone())
    }
    fn source_valid(&self, source: &Value) -> bool {
        source.as_object().is_some_and(|o| o.len() == 4) && source["task_id"] == self.task
            && source["config_sha256"] == self.config_hash && ["source_id", "revision"].iter().all(|key|
                source[*key].as_str().is_some_and(|s| !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control)))
    }
}
impl LinuxJobGrantSource for InstalledProvider {
    fn authorize(&self, task: &str, job: &Value, previous: Option<&Value>) -> Result<Value> {
        if task != self.task { return Err(PROVIDER_UNAVAILABLE.into()); }
        let reply = self.call("runner.provider.authorize", json!({"source":self.source,"task_id":task,
            "job_id":job["id"],"envelope":job,"request_hash":crate::scheduler::digest(job)?,
            "phase":if previous.is_some(){"before_effect"}else{"admission"},"previous":previous}))?;
        if reply["source"] != self.source || !self.source_valid(&reply["source"]) {
            return Err(PROVIDER_UNAVAILABLE.into());
        }
        Ok(reply["grant"].clone())
    }
}

pub struct LinuxHostBinding { config: Config, path: PathBuf, authority: LinuxExecutionAuthority }
impl LinuxHostBinding {
    /// Reads a fixed root-installed locator and the actual current owner sources.
    /// No flag, environment variable or Runner configuration creates a grant.
    pub fn load(path: PathBuf) -> Result<Self> {
        let (installed, config) = read_installation(&path)?;
        protected_bytes(&installed.python, 128 * 1024 * 1024)?;
        pinned_source(&installed.owner_bridge, &installed.owner_bridge_sha256, 1024 * 1024)?;
        let mut provider = InstalledProvider { python:installed.python.clone(), python_hash:installed.python_sha256,
            bridge:installed.provider_bridge, bridge_hash:installed.provider_bridge_sha256,
            config_hash:installed.config_sha256, task:installed.task_id.clone(), source:Value::Null };
        let source = provider.call("runner.provider.source", json!({"task_id":provider.task,"config_sha256":provider.config_hash}))
            .map_err(|_| PROVIDER_UNAVAILABLE)?;
        if !provider.source_valid(&source) { return Err(PROVIDER_UNAVAILABLE.into()); }
        provider.source = source;
        let python = installed.python.clone(); let python_hash = provider.python_hash.clone();
        let bridge = installed.owner_bridge.clone(); let bridge_hash = installed.owner_bridge_sha256;
        let authority = LinuxExecutionAuthority::from_canonical_owner(installed.database, installed.python,
            installed.owner_bridge, installed.task_id, installed.project, installed.expected_epoch)?
            .with_source_check(move || { let _ = &python_hash; protected_bytes(&python, 128 * 1024 * 1024)?;
                pinned_source(&bridge, &bridge_hash, 1024 * 1024) })
            .with_provider(Arc::new(provider)).pin_current()?;
        authority.require_production_binding()?;
        Ok(Self { config, path, authority })
    }
    pub fn into_app(self) -> Result<App> { App::production_with_authority(self.config, self.path, self.authority) }
    /// Attach-only clients cannot construct an executor; the live host verifies
    /// its own config and kernel peer before accepting any request.
    pub fn proxy_config(path: &Path) -> Result<Config> { read_installation(path).map(|(_, config)| config) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn caller_files_and_links_cannot_supply_an_installation() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("binding.json"); fs::write(&file, b"{}").unwrap();
        assert!(protected_bytes(&file, 65536).is_err());
        let link = root.path().join("link"); std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(protected_bytes(&link, 65536).is_err());
        assert!(protected_bytes(Path::new("relative.json"), 65536).is_err());
    }
    #[test]
    fn source_ready_is_scoped_identity_and_never_a_boolean_grant() {
        let provider = InstalledProvider { python:"/not-executed".into(), python_hash:String::new(),
            bridge:"/not-executed".into(), bridge_hash:String::new(), config_hash:"configuration".into(),
            task:"task-a".into(), source:Value::Null };
        let source = json!({"source_id":"real-app-owner","revision":"generation-1","task_id":"task-a","config_sha256":"configuration"});
        assert!(provider.source_valid(&source));
        for bad in [json!(true), json!({"ready":true}), json!({"source_id":"owner","revision":"1","task_id":"task-b","config_sha256":"configuration"}),
            json!({"source_id":"owner","revision":"1","task_id":"task-a","config_sha256":"other"})] {
            assert!(!provider.source_valid(&bad));
        }
    }
}
