use crate::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[cfg(target_os="linux")]
pub(crate) const LINUX_PRODUCTION_AUTHORITY_UNBOUND: &str =
    "linux_native_production_external_authority_unbound";

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all="snake_case")]
pub enum ExecutionMode {
    #[default]
    ExternalResident,
    /// Isolated OS-temp fixture, never a production cutover switch.
    NativeQualification,
    /// Existing deployed queue, fenced against the incumbent execution owner.
    /// Linux requires independently current installed owner and provider authority.
    NativeProduction,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub execution_mode: ExecutionMode,
    pub schema_version: u32,
    pub runtime_root: PathBuf,
    pub codex_config: PathBuf,
    pub alias_identity: PathBuf,
    pub state_dir: PathBuf,
    pub default_cwd: PathBuf,
    /// Optional absolute Git executable for the internal mailbox only.
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub mailbox_git_executable: Option<PathBuf>,
    /// Zero leaves capacity to the OS and disables idle retirement.
    #[serde(default)]
    pub max_kernels: usize,
    #[serde(default)]
    pub idle_seconds: u64,
    #[serde(default)]
    pub kernel_memory_mib: usize,
    #[serde(default)]
    pub kernel_process_limit: u32,
    pub decision: DecisionConfig,
    #[serde(default)]
    pub warden: Option<crate::warden::WardenConfig>,
    #[serde(default)]
    pub invocation: Option<crate::invocation::InvocationConfig>,
    #[cfg(target_os="linux")]
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub know: Option<crate::know::KnowConfig>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionConfig {
    #[serde(default)]
    pub embedded_config: Option<PathBuf>,
    pub base_url: String,
    pub token_file: PathBuf,
    pub expected_implementation: String,
    pub timeout_ms: u64,
}
impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|e| format!("configuration_unavailable:{e}"))?;
        let config: Self = serde_json::from_slice(&bytes).map_err(|e| format!("configuration_invalid:{e}"))?;
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1 { return Err("configuration_version_not_supported".into()); }
        // Transport identity and a queue lock do not establish current external
        // grants or task-owner generation. Only the trusted installed CLI path
        // can compose the independently current owner and provider sources.
        #[cfg(target_os="linux")]
        if self.execution_mode == ExecutionMode::NativeProduction {
            return Err(LINUX_PRODUCTION_AUTHORITY_UNBOUND.into());
        }
        self.validate_structure()
    }
    pub(crate) fn validate_structure(&self) -> Result<()> {
        if self.schema_version != 1 { return Err("configuration_version_not_supported".into()); }
        #[cfg(target_os="linux")]
        if let Some(know) = &self.know { know.validate()?; }
        crate::process_policy::ProcessLimits::configured(self.kernel_memory_mib,self.kernel_process_limit)?;
        if let Some(executable) = &self.mailbox_git_executable {
            if !executable.is_absolute() || !executable.is_file() || executable.to_str().is_none() {
                return Err("mailbox_git_executable_requires_existing_absolute_file".into());
            }
        }
        for name in ["inbox", "outbox", "archive"] {
            if !self.runtime_root.join(name).is_dir() { return Err(format!("existing_runner_directory_missing:{name}")); }
        }
        let url = reqwest::Url::parse(&self.decision.base_url).map_err(|_| "invalid_decision_url")?;
        if url.scheme() != "http" || !matches!(url.host_str(), Some("127.0.0.1") | Some("[::1]"))
            || !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
            return Err("decision_transport_requires_credential_free_loopback_url".into());
        }
        if self.decision.expected_implementation != "native-rust" || !(100..=30000).contains(&self.decision.timeout_ms) {
            return Err("decision_rust_identity_and_bounded_deadline_required".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mailbox_git_override_is_optional_and_rejects_unusable_paths() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        for name in ["inbox", "outbox", "archive"] { std::fs::create_dir(root.join(name)).unwrap(); }
        let value = serde_json::json!({
            "schema_version":1,"runtime_root":root,"codex_config":root.join("codex.toml"),
            "alias_identity":root.join("identity.json"),"state_dir":root.join("state"),
            "default_cwd":root,"max_kernels":1,"idle_seconds":60,
            "kernel_memory_mib":256,"kernel_process_limit":4,
            "decision":{"base_url":"http://127.0.0.1:1","token_file":root.join("token"),
                "expected_implementation":"native-rust","timeout_ms":1000}
        });
        let mut config:Config = serde_json::from_value(value).unwrap();
        assert!(config.mailbox_git_executable.is_none());
        config.validate().unwrap();
        let executable = root.join("qualified-git");
        std::fs::write(&executable,b"configuration path fixture; never executed").unwrap();
        config.mailbox_git_executable=Some(executable);
        config.validate().unwrap();
        for unusable in [PathBuf::from("relative-git"),root.join("missing-git"),root.to_path_buf()] {
            config.mailbox_git_executable=Some(unusable);
            assert_eq!(config.validate().unwrap_err(),"mailbox_git_executable_requires_existing_absolute_file");
        }
    }
}
