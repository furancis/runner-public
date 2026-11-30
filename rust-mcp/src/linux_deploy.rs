//! Immutable, versioned owner-source deployments for the installed Linux Runner.
//!
//! The resident never executes the mutable control-plane checkout. An owner
//! transaction (`runner-config-upgrade deploy`) materialises one committed
//! revision of canonical `main` from Git objects (never the working tree) into
//! `<installation dir>/deploy/<commit12>-<content12>/`, makes it read-only,
//! records a manifest of every file hash, probes it against the live Dispatch
//! owner, and then atomically repoints `installation.json` at it. Production
//! authority is the verified generation named by the installation, so an edit
//! in the development checkout no longer changes (or strands) the running code,
//! while a tampered, unlisted, symlinked or uncommitted file is still refused.
use crate::{files::hash_bytes, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub const SCHEMA: &str = "runner.source-deployment/v1";
pub const JOURNAL_SCHEMA: &str = "runner.deploy-journal/v1";
/// The canonical Dispatch bridge, relative to the control-plane root. The bridge
/// derives its owner paths from `parents[3]`, so the layout is preserved.
pub const BRIDGE: &str = "tools/claude-code-context-relay/pi-durable/owner_bridge.py";
/// Every tracked file under these prefixes is code the bridge can import or read.
const PREFIXES: &[&str] = &["master-kanban/dispatch/", "tools/Context Fabric/", "tools/Routing Warden/", BRIDGE];
/// Live data the code addresses relative to its root (the evidence CAS). These are
/// the only links allowed in a generation; each is listed with its exact target.
const DATA_LINKS: &[&str] = &["objects"];
const GIT: &str = "/usr/bin/git";
const MAIN: &str = "refs/heads/main";

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Deployment {
    pub version: String,
    pub manifest_sha256: String,
    pub commit: String,
    pub repository: PathBuf,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    version: String,
    commit: String,
    repository: PathBuf,
    files: BTreeMap<String, String>,
    data_links: BTreeMap<String, PathBuf>,
}

pub fn deploy_root(installation: &Path) -> Result<PathBuf> {
    Ok(installation.parent().ok_or("linux_installation_parent_required")?.join("deploy"))
}
pub fn bridge_path(installation: &Path, version: &str) -> Result<PathBuf> {
    Ok(deploy_root(installation)?.join(version).join("control-plane").join(BRIDGE))
}
fn journal_dir(installation: &Path) -> Result<PathBuf> {
    Ok(installation.parent().ok_or("linux_installation_parent_required")?.join(".upgrade"))
}
pub fn journal_path(installation: &Path) -> Result<PathBuf> { Ok(journal_dir(installation)?.join("deploy-journal.json")) }

fn version_valid(v: &str) -> bool {
    v.len() == 25 && v.as_bytes()[12] == b'-'
        && v.bytes().enumerate().all(|(i, c)| i == 12 || c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn owned(meta: &fs::Metadata) -> bool { meta.uid() == unsafe { libc::geteuid() } }

/// Verifies the generation named by `deployment` exactly: owned, read-only,
/// every file listed with its hash, nothing unlisted, links only as declared.
/// Returns the bridge bytes' hash.
pub fn verify(installation: &Path, deployment: &Deployment) -> Result<String> {
    const CHANGED: &str = "linux_installation_deployment_invalid";
    if !version_valid(&deployment.version) { return Err(CHANGED.into()); }
    let root = deploy_root(installation)?;
    let generation = root.join(&deployment.version);
    for dir in [&root, &generation] {
        let meta = fs::symlink_metadata(dir).map_err(|_| "linux_installation_deployment_missing")?;
        if meta.is_symlink() || !meta.is_dir() || !owned(&meta) || meta.mode() & 0o022 != 0 {
            return Err(CHANGED.into());
        }
    }
    let manifest_path = generation.join("manifest.json");
    let meta = fs::symlink_metadata(&manifest_path).map_err(|_| CHANGED)?;
    if !meta.is_file() || !owned(&meta) || meta.mode() & 0o222 != 0 || meta.nlink() != 1 { return Err(CHANGED.into()); }
    let bytes = read_nofollow(&manifest_path)?;
    if hash_bytes(&bytes) != deployment.manifest_sha256 { return Err(CHANGED.into()); }
    let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|_| CHANGED)?;
    if manifest.schema != SCHEMA || manifest.version != deployment.version || manifest.commit != deployment.commit
        || manifest.repository != deployment.repository || content_version(&manifest.commit, &manifest.files) != deployment.version
        || manifest.data_links.keys().any(|k| !DATA_LINKS.contains(&k.as_str()))
        || manifest.data_links.iter().any(|(k, t)| *t != deployment.repository.join(k)) {
        return Err(CHANGED.into());
    }
    let tree = generation.join("control-plane");
    let mut seen = 0usize;
    let mut stack = vec![tree.clone()];
    while let Some(dir) = stack.pop() {
        let meta = fs::symlink_metadata(&dir).map_err(|_| CHANGED)?;
        if !meta.is_dir() || !owned(&meta) || meta.mode() & 0o222 != 0 { return Err(CHANGED.into()); }
        for entry in fs::read_dir(&dir).map_err(|_| CHANGED)? {
            let path = entry.map_err(|_| CHANGED)?.path();
            let rel = path.strip_prefix(&tree).map_err(|_| CHANGED)?.to_str().ok_or(CHANGED)?.to_owned();
            let meta = fs::symlink_metadata(&path).map_err(|_| CHANGED)?;
            if meta.is_symlink() {
                let target = fs::read_link(&path).map_err(|_| CHANGED)?;
                if manifest.data_links.get(&rel) != Some(&target) { return Err(CHANGED.into()); }
            } else if meta.is_dir() {
                stack.push(path);
            } else {
                let want = manifest.files.get(&rel).ok_or(CHANGED)?;
                if !meta.is_file() || !owned(&meta) || meta.mode() & 0o222 != 0 || meta.nlink() != 1
                    || hash_bytes(&read_nofollow(&path)?) != *want {
                    return Err(CHANGED.into());
                }
                seen += 1;
            }
        }
    }
    if seen != manifest.files.len() { return Err(CHANGED.into()); }
    manifest.files.get(BRIDGE).cloned().ok_or_else(|| CHANGED.into())
}

fn read_nofollow(path: &Path) -> Result<Vec<u8>> {
    let mut file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path).map_err(|_| "linux_installation_deployment_invalid")?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| "linux_installation_deployment_invalid")?;
    Ok(bytes)
}

fn content_version(commit: &str, files: &BTreeMap<String, String>) -> String {
    let content = hash_bytes(&serde_json::to_vec(files).unwrap_or_default());
    format!("{}-{}", &commit[..commit.len().min(12)], &content[..12])
}

fn git(repository: &Path, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut child = Command::new(GIT).arg("-C").arg(repository).args(args)
        .env_clear().env("PATH", "/usr/bin:/bin").env("HOME", std::env::var_os("HOME").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1").env("LC_ALL", "C")
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_| "deploy_git_unavailable")?;
    if let Some(input) = input {
        let mut stdin = child.stdin.take().ok_or("deploy_git_unavailable")?;
        let bytes = input.to_vec();
        std::thread::spawn(move || { let _ = stdin.write_all(&bytes); });
    }
    let out = child.wait_with_output().map_err(|_| "deploy_git_unavailable")?;
    if !out.status.success() { return Err(format!("deploy_git_failed:{}", args.first().copied().unwrap_or(""))); }
    Ok(out.stdout)
}

/// Resolves `revision` to a commit that canonical `main` contains, and reads the
/// owner sources from that commit's Git objects. Uncommitted edits never enter.
fn materialise(repository: &Path, revision: &str) -> Result<(String, BTreeMap<String, Vec<u8>>)> {
    if revision.starts_with('-') || revision.is_empty() { return Err("deploy_revision_invalid".into()); }
    let commit = String::from_utf8(git(repository, &["rev-parse", "--verify", "--end-of-options", &format!("{revision}^{{commit}}")], None)?)
        .map_err(|_| "deploy_revision_invalid")?.trim().to_owned();
    if commit.len() != 40 || !commit.bytes().all(|c| c.is_ascii_hexdigit()) { return Err("deploy_revision_invalid".into()); }
    git(repository, &["merge-base", "--is-ancestor", &commit, MAIN], None).map_err(|_| "deploy_revision_not_on_canonical_main")?;
    let mut args = vec!["ls-tree", "-r", "-z", "--full-tree", commit.as_str(), "--"];
    args.extend(PREFIXES.iter().copied());
    let listing = git(repository, &args, None)?;
    let mut blobs = Vec::new();
    for record in listing.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let record = std::str::from_utf8(record).map_err(|_| "deploy_tree_invalid")?;
        let (head, path) = record.split_once('\t').ok_or("deploy_tree_invalid")?;
        let mut parts = head.split(' ');
        let (mode, kind, object) = (parts.next(), parts.next(), parts.next());
        if kind != Some("blob") || !matches!(mode, Some("100644" | "100755")) {
            return Err(format!("deploy_tree_entry_refused:{path}"));
        }
        if path.split('/').any(|c| c.is_empty() || c == "." || c == "..") { return Err("deploy_tree_invalid".into()); }
        blobs.push((path.to_owned(), object.ok_or("deploy_tree_invalid")?.to_owned()));
    }
    if !blobs.iter().any(|(p, _)| p == BRIDGE) { return Err("deploy_bridge_missing_from_revision".into()); }
    let mut files = BTreeMap::new();
    for (path, object) in blobs {
        files.insert(path, git(repository, &["cat-file", "blob", &object], None)?);
    }
    Ok((commit, files))
}

fn fsync_dir(dir: &Path) -> Result<()> {
    fs::File::open(dir).and_then(|f| f.sync_all()).map_err(|_| "deploy_sync_failed".into())
}
fn private_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() && !m.is_symlink() && owned(&m) && m.mode() & 0o077 == 0 => Ok(()),
        Ok(_) => Err("deploy_directory_not_private".into()),
        Err(_) => fs::DirBuilder::new().mode(0o700).create(dir).map_err(|_| "deploy_directory_create_failed".into()),
    }
}
/// Atomic private single-file replacement (temp, fsync, rename, fsync dir).
pub fn put(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().ok_or("parent_required")?;
    let tmp = dir.join(format!(".{}.tmp{}", path.file_name().ok_or("name_required")?.to_string_lossy(), std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW)
        .open(&tmp).map_err(|_| "deploy_temp_create_failed")?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|_| "deploy_temp_write_failed")?;
    fs::rename(&tmp, path).map_err(|_| "deploy_rename_failed")?;
    fsync_dir(dir)
}

/// Writes the generation in a private stage, seals it read-only and renames it
/// into place in one step. An existing identical generation is reused.
fn install_generation(installation: &Path, repository: &Path, commit: &str, files: &BTreeMap<String, Vec<u8>>) -> Result<Deployment> {
    let hashes: BTreeMap<String, String> = files.iter().map(|(p, b)| (p.clone(), hash_bytes(b))).collect();
    let version = content_version(commit, &hashes);
    let data_links: BTreeMap<String, PathBuf> = DATA_LINKS.iter().map(|k| (k.to_string(), repository.join(k))).collect();
    let manifest = serde_json::to_vec_pretty(&Manifest { schema: SCHEMA.into(), version: version.clone(), commit: commit.into(),
        repository: repository.into(), files: hashes, data_links: data_links.clone() }).map_err(|e| e.to_string())?;
    let deployment = Deployment { version: version.clone(), manifest_sha256: hash_bytes(&manifest), commit: commit.into(), repository: repository.into() };
    let root = deploy_root(installation)?;
    private_dir(&root)?;
    let target = root.join(&version);
    if fs::symlink_metadata(&target).is_ok() {
        verify(installation, &deployment)?;
        return Ok(deployment);
    }
    let stage = root.join(format!(".stage-{}-{}", std::process::id(), &version));
    if fs::symlink_metadata(&stage).is_ok() { remove_stage(&stage)?; }
    let tree = stage.join("control-plane");
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&tree).map_err(|_| "deploy_stage_failed")?;
    for (rel, bytes) in files {
        let path = tree.join(rel);
        fs::DirBuilder::new().recursive(true).mode(0o700).create(path.parent().ok_or("deploy_stage_failed")?).map_err(|_| "deploy_stage_failed")?;
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW)
            .open(&path).map_err(|_| "deploy_stage_failed")?;
        f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|_| "deploy_stage_failed")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).map_err(|_| "deploy_stage_failed")?;
    }
    for (name, target) in &data_links {
        std::os::unix::fs::symlink(target, tree.join(name)).map_err(|_| "deploy_stage_failed")?;
    }
    let manifest_path = stage.join("manifest.json");
    fs::write(&manifest_path, &manifest).map_err(|_| "deploy_stage_failed")?;
    fs::File::open(&manifest_path).and_then(|f| f.sync_all()).map_err(|_| "deploy_stage_failed")?;
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o400)).map_err(|_| "deploy_stage_failed")?;
    seal(&tree)?;
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o555)).map_err(|_| "deploy_stage_failed")?;
    fs::rename(&stage, &target).map_err(|_| "deploy_generation_rename_failed")?;
    fsync_dir(&root)?;
    verify(installation, &deployment)?;
    Ok(deployment)
}
fn seal(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir).map_err(|_| "deploy_stage_failed")? {
        let path = entry.map_err(|_| "deploy_stage_failed")?.path();
        let meta = fs::symlink_metadata(&path).map_err(|_| "deploy_stage_failed")?;
        if meta.is_dir() { seal(&path)?; }
    }
    fs::File::open(dir).and_then(|f| f.sync_all()).map_err(|_| "deploy_stage_failed")?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o555)).map_err(|_| "deploy_stage_failed".into())
}
/// Removes only an abandoned private stage of this tool (never a generation).
fn remove_stage(stage: &Path) -> Result<()> {
    if !stage.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(".stage-")) { return Err("deploy_stage_invalid".into()); }
    fn open(dir: &Path) -> Result<()> {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        for entry in fs::read_dir(dir).map_err(|_| "deploy_stage_cleanup_failed")? {
            let path = entry.map_err(|_| "deploy_stage_cleanup_failed")?.path();
            let meta = fs::symlink_metadata(&path).map_err(|_| "deploy_stage_cleanup_failed")?;
            if meta.is_dir() { open(&path)?; fs::remove_dir(&path) } else { fs::remove_file(&path) }
                .map_err(|_| "deploy_stage_cleanup_failed")?;
        }
        Ok(())
    }
    open(stage)?;
    fs::remove_dir(stage).map_err(|_| "deploy_stage_cleanup_failed".into())
}

/// Installation fields a source deployment may change; every other key is identity.
pub const DEPLOYMENT_KEYS: &[&str] = &["owner_bridge", "owner_bridge_sha256", "deployment", "python_sha256"];
pub fn same_identity(a: &Value, b: &Value) -> bool {
    let strip = |v: &Value| { let mut v = v.clone(); if let Some(o) = v.as_object_mut() { for k in DEPLOYMENT_KEYS { o.remove(*k); } } v };
    a.is_object() && strip(a) == strip(b)
}

fn read_private(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|_| "deploy_source_missing")?;
    if meta.is_symlink() || !meta.is_file() || !owned(&meta) || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
        return Err("deploy_private_owned_file_required".into());
    }
    read_nofollow(path)
}

fn journal(installation: &Path) -> Result<Option<Value>> {
    let path = journal_path(installation)?;
    if fs::symlink_metadata(&path).is_err() { return Ok(None); }
    let j: Value = serde_json::from_slice(&read_private(&path)?).map_err(|_| "deploy_journal_invalid")?;
    if j["schema"] != JOURNAL_SCHEMA { return Err("deploy_journal_invalid".into()); }
    Ok(Some(j))
}
/// The deploy journal's state and the installation hash that state leaves live,
/// for the service's start and source gates.
pub fn journal_state(installation: &Path) -> Result<Option<(String, String)>> {
    Ok(journal(installation)?.map(|j| {
        let state = j["state"].as_str().unwrap_or("").to_owned();
        // The installation hash the settled state leaves live.
        let side = if state == "committed" || state == "committing" { "proposed" } else { "prior" };
        let hash = j[side]["installation"].as_str().unwrap_or("").to_owned();
        (state, hash)
    }))
}
fn set_state(installation: &Path, j: &mut Value, state: &str) -> Result<()> {
    j["state"] = json!(state);
    put(&journal_path(installation)?, j.to_string().as_bytes())
}
fn lock(installation: &Path) -> Result<fs::File> {
    use std::os::unix::io::AsRawFd;
    let f = fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW)
        .open(installation.parent().ok_or("parent_required")?.join(".upgrade.lock")).map_err(|_| "lock_unavailable")?;
    for _ in 0..200 {
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 { return Ok(f); }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err("another_upgrade_holds_lock".into())
}

/// Test-only interruption points; production passes `None`.
pub type Fault = Option<&'static str>;
fn at(fault: Fault, point: &str) -> Result<()> {
    if fault == Some(point) { Err(format!("fault_injected:{point}")) } else { Ok(()) }
}

/// The repository a deployment is drawn from: the recorded provenance, or for a
/// legacy installation the checkout that held its bridge. Never caller-selected.
fn repository_of(installed: &Value) -> Result<PathBuf> {
    if let Some(repo) = installed["deployment"]["repository"].as_str() { return Ok(PathBuf::from(repo)); }
    let bridge = installed["owner_bridge"].as_str().ok_or("installation_owner_bridge_missing")?;
    bridge.strip_suffix(BRIDGE).map(|r| PathBuf::from(r.trim_end_matches('/'))).filter(|r| r.is_absolute())
        .ok_or_else(|| "installation_owner_bridge_not_canonical".into())
}

/// Stage, probe and commit one source deployment. The probe receives the new
/// bridge and must prove the live owner accepts it before anything is repointed.
pub fn deploy(installation: &Path, revision: &str, probe: &dyn Fn(&Value, &Path) -> Result<()>, fault: Fault) -> Result<Value> {
    let _lock = lock(installation)?;
    if let Some(j) = journal(installation)? {
        if matches!(j["state"].as_str(), Some("committing" | "rolling_back")) { return Err("deploy_interrupted_run_deploy_recover".into()); }
    }
    let prior = read_private(installation)?;
    let installed: Value = serde_json::from_slice(&prior).map_err(|_| "installation_invalid")?;
    if installed["schema"] != "runner.user-installation/v1" { return Err("installation_schema_unsupported".into()); }
    let repository = repository_of(&installed)?;
    let (commit, files) = materialise(&repository, revision)?;
    let deployment = install_generation(installation, &repository, &commit, &files)?;
    let bridge = bridge_path(installation, &deployment.version)?;
    let bridge_sha = verify(installation, &deployment)?;
    at(fault, "after_generation")?;
    probe(&installed, &bridge)?;
    let mut proposed = installed.clone();
    proposed["owner_bridge"] = json!(bridge);
    proposed["owner_bridge_sha256"] = json!(bridge_sha);
    proposed["deployment"] = serde_json::to_value(&deployment).map_err(|e| e.to_string())?;
    if !same_identity(&installed, &proposed) { return Err("deploy_changed_installation_identity".into()); }
    let proposed = serde_json::to_vec_pretty(&proposed).map_err(|e| e.to_string())?;
    if proposed == prior { return Ok(json!({"state":"already_deployed","deployment":deployment})); }
    let dir = journal_dir(installation)?;
    private_dir(&dir)?;
    let saved = dir.join("deploy");
    private_dir(&saved)?;
    put(&saved.join("prior.json"), &prior)?;
    put(&saved.join("proposed.json"), &proposed)?;
    let mut j = json!({"schema":JOURNAL_SCHEMA,"state":"staged","deployment":deployment,
        "prior":{"installation":hash_bytes(&prior)},"proposed":{"installation":hash_bytes(&proposed)}});
    put(&journal_path(installation)?, j.to_string().as_bytes())?;
    set_state(installation, &mut j, "committing")?;
    at(fault, "after_journal_committing")?;
    put(installation, &proposed)?;
    at(fault, "after_installation_rename")?;
    set_state(installation, &mut j, "committed")?;
    Ok(j)
}

fn saved(installation: &Path, j: &Value, name: &str, key: &str) -> Result<Vec<u8>> {
    let bytes = read_private(&journal_dir(installation)?.join("deploy").join(name))?;
    if Some(hash_bytes(&bytes).as_str()) != j[key]["installation"].as_str() { return Err("deploy_backup_hash_mismatch".into()); }
    Ok(bytes)
}

/// Restores the exact prior installation of a committed deployment.
pub fn rollback(installation: &Path, fault: Fault) -> Result<Value> {
    let _lock = lock(installation)?;
    let mut j = journal(installation)?.ok_or("nothing_to_roll_back")?;
    if j["state"] != "committed" { return Err("deploy_not_committed".into()); }
    let (prior, proposed) = (saved(installation, &j, "prior.json", "prior")?, saved(installation, &j, "proposed.json", "proposed")?);
    if read_private(installation)? != proposed { return Err("live_installation_differs_from_committed_deployment".into()); }
    set_state(installation, &mut j, "rolling_back")?;
    at(fault, "rollback_after_journal")?;
    put(installation, &prior)?;
    set_state(installation, &mut j, "rolled_back")?;
    Ok(j)
}

/// Settles an interrupted transaction from authoritative live bytes. Live bytes
/// that are neither the recorded prior nor the recorded proposal are refused.
pub fn recover(installation: &Path) -> Result<Value> {
    let _lock = lock(installation)?;
    if let Ok(root) = deploy_root(installation) {
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with(".stage-") { remove_stage(&entry.path())?; }
            }
        }
    }
    let Some(mut j) = journal(installation)? else { return Ok(json!({"state":"none"})) };
    let state = j["state"].as_str().unwrap_or("").to_owned();
    if !matches!(state.as_str(), "committing" | "rolling_back") { return Ok(j); }
    let (prior, proposed) = (saved(installation, &j, "prior.json", "prior")?, saved(installation, &j, "proposed.json", "proposed")?);
    let live = read_private(installation)?;
    let deployment: Deployment = serde_json::from_value(j["deployment"].clone()).map_err(|_| "deploy_journal_invalid")?;
    if live == proposed && state == "committing" {
        verify(installation, &deployment)?;
        set_state(installation, &mut j, "committed")?;
    } else if live == prior {
        set_state(installation, &mut j, if state == "committing" { "aborted" } else { "rolled_back" })?;
    } else if live == proposed {
        put(installation, &prior)?;
        set_state(installation, &mut j, "rolled_back")?;
    } else {
        return Err("live_installation_unknown_refusing_to_overwrite".into());
    }
    Ok(j)
}

#[cfg(test)]
#[path = "linux_deploy_tests.rs"]
mod tests;

/// The production probe: the new generation must install its additive Dispatch
/// schema with the deployed modules and read the exact epoch binding the running
/// generation reads for the installed task. Nothing is repointed unless it does.
pub fn probe_owner(installed: &Value, bridge: &Path) -> Result<()> {
    use crate::LinuxExecutionAuthority;
    let text = |k: &str| installed[k].as_str().map(PathBuf::from).ok_or_else(|| format!("installation_{k}_missing"));
    let (database, python, current) = (text("database")?, text("python")?, text("owner_bridge")?);
    let task = installed["task_id"].as_str().ok_or("installation_task_id_missing")?.to_owned();
    let project = installed["project"].as_str().map(str::to_owned);
    let root = bridge.ancestors().nth(4).ok_or("deploy_bridge_layout_invalid")?;
    const SCHEMA_PROBE: &str = "import sys\nfrom pathlib import Path\nroot=Path(sys.argv[1])\nsys.path[:0]=[str(root/'master-kanban'),str(root/'tools'/'Context Fabric')]\nfrom dispatch.store import DispatchStore\nfrom dispatch.execution import ExecutionEpochs\nimport dispatch.execution as m\nassert Path(m.__file__).resolve().is_relative_to(root.resolve()), m.__file__\nExecutionEpochs(DispatchStore(Path(sys.argv[2])), lambda conn, task: None).initialize()\nprint('ok')\n";
    let out = Command::new(&python).args(["-I", "-B", "-c", SCHEMA_PROBE]).arg(root).arg(&database)
        .stdin(Stdio::null()).output().map_err(|_| "deploy_probe_python_unavailable")?;
    if !out.status.success() || out.stdout != b"ok\n" {
        return Err(format!("deploy_probe_schema_failed:{}", String::from_utf8_lossy(&out.stderr).lines().last().unwrap_or("")));
    }
    let binding = |b: PathBuf| LinuxExecutionAuthority::from_canonical_owner(database.clone(), python.clone(), b,
        task.clone(), project.clone(), installed["expected_epoch"].clone())?.current_binding();
    let new = binding(bridge.to_path_buf()).map_err(|e| format!("deploy_probe_binding_failed:{e}"))?;
    if current.is_file() {
        if let Ok(old) = binding(current) { if old != new { return Err("deploy_probe_binding_differs".into()); } }
    }
    Ok(())
}
