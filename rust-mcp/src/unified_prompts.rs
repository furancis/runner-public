//! Linux reads the installed generated standing text directly; no compiler or model routing here.
use serde::Deserialize;
use std::{collections::BTreeMap, fs::File, io::Read, path::{Path, PathBuf}};

const STANDING_LIMIT: usize = 16 * 1024;
const BINDINGS_LIMIT: usize = 32 * 1024;

#[derive(Deserialize)]
struct Bindings {
    version: u64,
    aliases: BTreeMap<String, String>,
    runtimes: Vec<String>,
}

fn artifact(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let mut file = File::open(path)
        .map_err(|_| format!("unified_prompts_artifact_unavailable:{}", path.display()))?;
    let mut bytes = Vec::new();
    file.by_ref().take(limit as u64 + 1).read_to_end(&mut bytes)
        .map_err(|_| format!("unified_prompts_artifact_unreadable:{}", path.display()))?;
    if bytes.len() > limit {
        return Err(format!("unified_prompts_artifact_exceeds_limit:{}", path.display()));
    }
    Ok(bytes)
}

fn safe_canonical(value: &str) -> bool {
    !value.is_empty() && value.len() <= 120
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !value.contains("..")
}

pub(super) fn load(selector: Option<&str>) -> Result<String, String> {
    load_from_root(&installed_root()?, selector)
}

pub(super) fn installed_root() -> Result<PathBuf, String> {
    let root = match std::env::var_os("AGENT_PROMPTS_ROOT") {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        Some(_) => return Err("unified_prompts_root_empty".into()),
        None => PathBuf::from(std::env::var_os("HOME").filter(|v| !v.is_empty())
            .ok_or("unified_prompts_home_unavailable")?).join(".local/share/agent-prompts"),
    };
    Ok(root)
}

pub(super) fn load_from_root(root: &Path, selector: Option<&str>) -> Result<String, String> {
    let bindings: Bindings = serde_json::from_slice(&artifact(&root.join("bindings.json"), BINDINGS_LIMIT)?)
        .map_err(|_| "unified_prompts_bindings_invalid")?;
    if bindings.version != 1 || !bindings.runtimes.iter().any(|r| r == "runner-worker")
        || bindings.aliases.values().any(|canonical| !safe_canonical(canonical)) {
        return Err("unified_prompts_bindings_invalid".into());
    }
    // Only the exact explicit request selector is evidence. Unknown identities use shared text.
    let canonical = selector.and_then(|s| bindings.aliases.get(s)).map(String::as_str).unwrap_or("shared");
    let path = root.join("composed/runner-worker").join(format!("{canonical}.md"));
    let text = String::from_utf8(artifact(&path, STANDING_LIMIT)?)
        .map_err(|_| "unified_prompts_standing_invalid_utf8")?;
    if text.trim().is_empty() { return Err("unified_prompts_standing_empty".into()); }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(super) fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("composed/runner-worker")).unwrap();
        std::fs::write(dir.path().join("bindings.json"), json!({"version":1,
            "aliases":{"explicit":"canonical-model"},"runtimes":["runner-worker"]}).to_string()).unwrap();
        std::fs::write(dir.path().join("composed/runner-worker/canonical-model.md"), "standing sentinel 92c8\n").unwrap();
        std::fs::write(dir.path().join("composed/runner-worker/shared.md"), "shared sentinel f1ab\n").unwrap();
        dir
    }

    #[test]
    fn exact_selector_and_unknown_use_distinct_installed_artifacts() {
        let dir = fixture();
        assert_eq!(load_from_root(dir.path(), Some("explicit")).unwrap(), "standing sentinel 92c8\n");
        for selector in [None, Some("EXPLICIT"), Some("provider/explicit"), Some("unlisted")] {
            assert_eq!(load_from_root(dir.path(), selector).unwrap(), "shared sentinel f1ab\n");
        }
    }

    #[test]
    fn missing_invalid_and_oversize_artifacts_fail_closed() {
        let dir = fixture();
        let standing = dir.path().join("composed/runner-worker/shared.md");
        std::fs::remove_file(&standing).unwrap();
        assert!(load_from_root(dir.path(), None).unwrap_err().contains("unavailable"));
        for content in [vec![b'x'; STANDING_LIMIT + 1], vec![0xff], vec![b' '; 2]] {
            std::fs::write(&standing, content).unwrap();
            assert!(load_from_root(dir.path(), None).is_err());
        }
        std::fs::write(&standing, "restored").unwrap();
        let binding = dir.path().join("bindings.json");
        for content in [vec![b' '; BINDINGS_LIMIT + 1], b"{}".to_vec(),
            br#"{"version":2,"aliases":{},"runtimes":["runner-worker"]}"#.to_vec(),
            br#"{"version":1,"aliases":{},"runtimes":[]}"#.to_vec()] {
            std::fs::write(&binding, content).unwrap();
            assert!(load_from_root(dir.path(), None).is_err());
        }
        std::fs::remove_file(binding).unwrap();
        assert!(load_from_root(dir.path(), None).unwrap_err().contains("unavailable"));
    }

    #[test]
    fn canonical_paths_cannot_escape_even_for_unknown_selectors() {
        let dir = fixture();
        for canonical in ["../escape", "/absolute", "a/b", "a\\b", "..", ""] {
            std::fs::write(dir.path().join("bindings.json"), json!({"version":1,
                "aliases":{"malicious":canonical},"runtimes":["runner-worker"]}).to_string()).unwrap();
            assert_eq!(load_from_root(dir.path(), Some("unlisted")).unwrap_err(), "unified_prompts_bindings_invalid");
        }
    }
}
