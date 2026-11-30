//! User-owned installed host composition, sharing one scheduler across transports.
#[cfg(test)]
#[path="oauth_context_tests.rs"]
mod oauth_context_tests;
use crate::{
    LinuxExecutionAuthority, Result,
    config::{Config, ExecutionMode},
    files::hash_bytes,
    linux_oauth_grants::LinuxOAuthGrantOwner,
    server::App,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Installation {
    schema: String,
    config: PathBuf,
    config_sha256: String,
    database: PathBuf,
    python: PathBuf,
    #[allow(dead_code)] python_sha256: String,
    owner_bridge: PathBuf,
    owner_bridge_sha256: String,
    /// The immutable owner-source generation the bridge is executed from
    /// (`runner-config-upgrade deploy`). Absent only on a legacy installation,
    /// whose bridge is still pinned by content in the development checkout.
    #[serde(default)]
    deployment: Option<crate::linux_deploy::Deployment>,
    task_id: String,
    project: Option<String>,
    expected_epoch: Value,
    oauth_state: PathBuf,
    issuer: String,
    passkey_origins: Vec<String>,
    /// Published gateway authorities (host or host:port).
    #[serde(default)]
    public_hosts: Vec<String>,
    port: u16,
}

fn regular(path: &Path, private: bool) -> Result<Vec<u8>> {
    if !path.is_absolute() {
        return Err("linux_installation_absolute_path_required".into());
    }
    for ancestor in path.ancestors() {
        if fs::symlink_metadata(ancestor)
            .map_err(|_| "linux_installation_source_missing")?
            .is_symlink()
        {
            return Err("linux_installation_symlink_refused".into());
        }
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "linux_installation_source_missing")?;
    let metadata = file
        .metadata()
        .map_err(|_| "linux_installation_source_missing")?;
    if !metadata.is_file()
        || private
            && (metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o077 != 0
                || metadata.nlink() != 1)
    {
        return Err("linux_installation_private_owned_file_required".into());
    }
    use std::io::Read;
    let mut bytes = Vec::new();
    (&file)
        .read_to_end(&mut bytes)
        .map_err(|_| "linux_installation_source_unreadable")?;
    Ok(bytes)
}
/// The interpreter is a package-managed system binary: package updates replace its bytes.
/// Its authority is root ownership and non-writability, never a recorded content hash.
pub(crate) fn system_interpreter(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err("linux_installation_interpreter_untrusted".into());
    }
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| "linux_installation_source_missing")?;
        if meta.is_symlink() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err("linux_installation_interpreter_untrusted".into());
        }
    }
    let meta = fs::symlink_metadata(path).map_err(|_| "linux_installation_source_missing")?;
    if !path.is_absolute() || !meta.is_file() || meta.uid() != 0
        || meta.mode() & 0o022 != 0 || meta.mode() & 0o111 == 0
    {
        return Err("linux_installation_interpreter_untrusted".into());
    }
    Ok(())
}
fn pinned(path: &Path, hash: &str, private: bool) -> Result<Vec<u8>> {
    let bytes = regular(path, private)?;
    if hash_bytes(&bytes) != hash {
        return Err("linux_installation_source_changed".into());
    }
    Ok(bytes)
}

/// Start/upgrade lock shared by canonical service startup and the owner config-upgrade tool
/// (`runner-config-upgrade`). The resident takes it SHARED before it reads the installation,
/// config or pin, and holds it for its whole lifetime. The tool takes it EXCLUSIVE only around
/// pair writes, so it cannot rewrite a pair a resident is running on, and no new resident can
/// start (read) mid-write. Read-only verification never takes this lock.
pub fn start_lock_path(installation: &Path) -> Result<PathBuf> {
    Ok(installation.parent().ok_or("linux_installation_parent_required")?.join(".runner-start.lock"))
}
pub struct StartLock(fs::File);
fn start_lock(installation: &Path, mode: libc::c_int) -> Result<StartLock> {
    use std::os::unix::io::AsRawFd;
    let dir = installation.parent().ok_or("linux_installation_parent_required")?;
    let parent = fs::symlink_metadata(dir).map_err(|_| "linux_installation_parent_required")?;
    if !parent.is_dir() || parent.uid() != unsafe { libc::geteuid() } || parent.mode() & 0o077 != 0 {
        return Err("linux_installation_private_directory_required".into());
    }
    let file = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(start_lock_path(installation)?)
        .map_err(|_| "linux_start_lock_unavailable")?;
    // Bounded wait for a short pair write by the owner tool; never blocks forever.
    let attempts = if mode == libc::LOCK_SH { 100 } else { 10 };
    for _ in 0..attempts {
        if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } == 0 { return Ok(StartLock(file)); }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err(if mode == libc::LOCK_SH { "linux_start_blocked_by_config_upgrade" } else { "linux_start_lock_held_by_running_service_or_upgrade" }.into())
}
/// Shared guard for the resident's lifetime; acquire BEFORE reading config or pin.
pub fn acquire_start_guard(installation: &Path) -> Result<StartLock> { start_lock(installation, libc::LOCK_SH) }
/// Exclusive guard for the owner tool's pair writes; fails while a resident (or another writer) holds it.
pub fn acquire_upgrade_guard(installation: &Path) -> Result<StartLock> { start_lock(installation, libc::LOCK_EX) }

/// Startup gate for the owner config-upgrade tool's transaction. A pair whose hashes agree is NOT enough:
/// a journal left in `committing` or `rolling_back` means a pair write was interrupted, so the pair is
/// refused until the owner's `recover` settles it. No journal (a clean installation), or a settled one
/// (`staged`, `committed`, `rolled_back`, `aborted`), changes nothing. Call under the shared start guard.
pub fn upgrade_state_refusal(installation: &Path) -> Result<()> {
    let up = installation.parent().ok_or("linux_installation_parent_required")?.join(".upgrade");
    match fs::symlink_metadata(&up) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()), // clean installation
        Err(_) => return Err("linux_start_refused_upgrade_journal_unreadable".into()),
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => return Err("linux_start_refused_upgrade_directory_not_private".into()),
        Ok(_) => {}
    }
    let journal = up.join("journal.json");
    match fs::symlink_metadata(&journal) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return deploy_state_refusal(installation), // no config journal
        Err(_) => return Err("linux_start_refused_upgrade_journal_unreadable".into()),
        Ok(_) => {}
    }
    let value = serde_json::from_slice::<Value>(&regular(&journal, true)
        .map_err(|_| "linux_start_refused_upgrade_journal_unreadable")?)
        .map_err(|_| "linux_start_refused_upgrade_journal_invalid")?;
    // Schema written by the owner tool (runner-config-upgrade: stage()).
    if value["schema"].as_str() != Some("runner.upgrade-journal/v2") {
        return Err("linux_start_refused_upgrade_journal_invalid".into());
    }
    match value["state"].as_str() {
        Some("staged" | "committed" | "rolled_back" | "aborted") => {}
        Some("committing" | "rolling_back") => return Err("linux_start_refused_upgrade_interrupted_run_recover".into()),
        _ => return Err("linux_start_refused_upgrade_journal_invalid".into()),
    }
    deploy_state_refusal(installation)
}
/// The source-deployment transaction (`runner-config-upgrade deploy`) gates start the same way.
fn deploy_state_refusal(installation: &Path) -> Result<()> {
    match crate::linux_deploy::journal_state(installation).map_err(|_| "linux_start_refused_deploy_journal_invalid")? {
        Some((state, _)) if matches!(state.as_str(), "committing" | "rolling_back") =>
            Err("linux_start_refused_deploy_interrupted_run_deploy_recover".into()),
        _ => Ok(()),
    }
}

fn load(path: &Path) -> Result<(Installation, Config, Vec<u8>)> {
    let parent = fs::symlink_metadata(path.parent().ok_or("linux_installation_parent_required")?)
        .map_err(|_| "linux_installation_parent_required")?;
    if !parent.is_dir() || parent.uid() != unsafe { libc::geteuid() } || parent.mode() & 0o077 != 0
    {
        return Err("linux_installation_private_directory_required".into());
    }
    let bytes = regular(path, true)?;
    let installed: Installation =
        serde_json::from_slice(&bytes).map_err(|_| "linux_installation_invalid")?;
    if installed.schema != "runner.user-installation/v1" || installed.port == 0 {
        return Err("linux_installation_invalid".into());
    }
    let config: Config =
        serde_json::from_slice(&pinned(&installed.config, &installed.config_sha256, true)?)
            .map_err(|_| "linux_installation_config_invalid")?;
    if config.execution_mode != ExecutionMode::NativeProduction {
        return Err("linux_service_native_production_required".into());
    }
    config.validate_structure()?;
    system_interpreter(&installed.python)?;
    bridge_current(path, &installed)?;
    Ok((installed, config, bytes))
}

/// The bridge the resident executes is current: a deployed generation verifies
/// exactly and is the one named, or a legacy checkout bridge matches its pin.
fn bridge_current(path: &Path, installed: &Installation) -> Result<()> {
    match &installed.deployment {
        Some(deployment) => {
            let sha = crate::linux_deploy::verify(path, deployment)?;
            if installed.owner_bridge != crate::linux_deploy::bridge_path(path, &deployment.version)?
                || sha != installed.owner_bridge_sha256 {
                return Err("linux_installation_deployment_invalid".into());
            }
            Ok(())
        }
        None => pinned(&installed.owner_bridge, &installed.owner_bridge_sha256, false).map(|_| ()),
    }
}

/// Per-command source gate for a running resident started from `startup`.
/// Unchanged installation bytes re-verify everything. Changed bytes are accepted
/// only when a settled owner deploy transaction produced exactly those bytes and
/// kept every identity key (task, database, credentials, config, port); the code
/// this resident actually runs (its startup bridge) must still verify as well.
/// Any other change, or a tampered generation, is refused.
fn source_current(path: &Path, startup: &[u8]) -> Result<()> {
    const CHANGED: &str = "linux_installation_source_changed";
    let live = regular(path, true)?;
    if live == startup { return load(path).map(|_| ()); }
    let settled = matches!(crate::linux_deploy::journal_state(path).map_err(|_| CHANGED)?,
        Some((state, hash)) if matches!(state.as_str(), "committed" | "rolled_back" | "aborted") && hash == hash_bytes(&live));
    let (a, b): (Value, Value) = (serde_json::from_slice(startup).map_err(|_| CHANGED)?, serde_json::from_slice(&live).map_err(|_| CHANGED)?);
    if !settled || !crate::linux_deploy::same_identity(&a, &b) { return Err(CHANGED.into()); }
    load(path)?;
    let running: Installation = serde_json::from_slice(startup).map_err(|_| CHANGED)?;
    bridge_current(path, &running)
}

struct InstalledHost {
    app: App,
    grants: Arc<LinuxOAuthGrantOwner>,
    installation: Installation,
    events: crate::linux_events::LinuxEvents,
    pending: Arc<crate::pending_context::PendingContextHost>,
}

/// The installed OAuth request owns client context operations. The incumbent
/// host alone owns drain/reconciliation. No request can choose a callback grant.
struct ContextPolicy {
    grants: Arc<LinuxOAuthGrantOwner>,
    authority: LinuxExecutionAuthority,
    host_principal: String,
}
impl crate::linux_events::LinuxEventPolicy for ContextPolicy {
    fn allow(&self, principal: &str, method: &str, kind: &str, request: &Value) -> bool {
        let host = matches!(method, "host/deliver" | "host/context-drain")
            && principal == self.host_principal;
        let client = matches!(method, "context/targets" | "context/notify" | "context/status" | "events/list")
            && self.grants.current_request().is_ok_and(|current|
                current.principal() == principal && current.is_current());
        if !(host || client) || self.authority.current_binding().is_err() { return false; }
        match kind {
            "principal" => request == &json!({"method":method}),
            "event" if method == "events/list" => request["action"] == "discover"
                && [crate::agent_context::EVENT_NAME, crate::agent_context::REQUEST_EVENT_NAME]
                    .iter().any(|name| request["name"] == *name),
            "event" if method == "host/deliver" => request["action"] == "deliver",
            "event" => request["subject"] == principal
                && request["name"] == crate::agent_context::EVENT_NAME
                && request["action"] == match method {
                    "context/targets" => "context_targets", "context/notify" => "context_notify",
                    "context/status" => "context_status", "host/context-drain" => "context_drain", _ => return false,
                },
            // A webhook subscription is a separate receiving-runtime grant. An
            // authenticated tool call alone cannot manufacture that authority.
            _ => false,
        }
    }
}

fn installed_context(config: &Config, installed: &Installation, authority: &LinuxExecutionAuthority,
    grants: Arc<LinuxOAuthGrantOwner>)
    -> Result<(crate::linux_events::LinuxEvents, Arc<crate::pending_context::PendingContextHost>)> {
    use crate::linux_events::{HostEventAuthority, LinuxEvents, NativeLinuxEventWorker};
    let state = config.state_dir.join("events");
    // The compiled worker verifies ownership, mode and every existing ancestor.
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&state).map_err(|e| e.to_string())?;
    let principal = format!("runner-host:{}", crate::scheduler::digest(&json!([
        installed.task_id, installed.expected_epoch, installed.config_sha256]))?);
    let policy = Arc::new(ContextPolicy { grants, authority: authority.clone(), host_principal: principal.clone() });
    let environment = ["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "HOME", "PATH", "LANG"].into_iter()
        .filter_map(|name| std::env::var(name).ok().map(|value| (name.to_owned(), value)))
        .collect::<BTreeMap<_,_>>();
    let worker = NativeLinuxEventWorker::from_host_installation(&installed.python,
        state.clone(), json!({"database":state.join("events.sqlite"),"vault_namespace":"runner_events",
            "definitions":[],"default_ttl_ms":3600000,"http_timeout_seconds":30,"allowed_hosts":null}),
        environment, policy, Duration::from_secs(60))?;
    let pending = crate::pending_context::PendingContextHost::new(state.join("responses"))?;
    let worker = worker.with_context_host(pending.clone())?;
    let current = authority.clone();
    let host = HostEventAuthority::from_current_owner(principal, Arc::new(move || current.current_binding().is_ok()))?;
    // HTTP calls carry their verified OAuth origin. Unix peers remain unbound
    // until their actual frontend supplies a retained remote-principal grant.
    let routes = Arc::new(crate::linux_event_route::LinuxRouteResolver::new(Vec::new())?);
    Ok((LinuxEvents::with_host_runtime(routes, worker, host)?, pending))
}

fn composition(path: &Path) -> Result<InstalledHost> {
    let (installed, config, bytes) = load(path)?;
    crate::dispatch::bind_snapshot_database(installed.database.clone())?;
    let grants = Arc::new(LinuxOAuthGrantOwner::from_host(
        installed.oauth_state.clone(),
        installed.issuer.clone(),
        unsafe { libc::geteuid() },
    )?);
    let authority = LinuxExecutionAuthority::from_canonical_owner(
        installed.database.clone(),
        installed.python.clone(),
        installed.owner_bridge.clone(),
        installed.task_id.clone(),
        installed.project.clone(),
        installed.expected_epoch.clone(),
    )?
    .with_provider(grants.clone());
    let path = path.to_owned();
    let authority = authority
        .with_source_check(move || {
            source_current(&path, &bytes)
        })
        .pin_current()?;
    let (events, pending) = installed_context(&config, &installed, &authority, grants.clone())?;
    let app = App::production_with_authority(config, installed.config.clone(), authority)?;
    Ok(InstalledHost { app, grants, installation: installed, events, pending })
}

/// Uses only this service's delegated subtree, never a parent or another process.
pub fn prepare_delegation() -> Result<()> {
    let membership =
        fs::read_to_string("/proc/self/cgroup").map_err(|_| "linux_service_cgroup_unavailable")?;
    let relative = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or("linux_service_cgroup_unavailable")?;
    let leaf = Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/'));
    let root = leaf
        .parent()
        .ok_or("linux_service_delegated_subgroup_required")?;
    if leaf.file_name().and_then(|v| v.to_str()) != Some("runner-supervisor")
        || root.file_name().and_then(|v| v.to_str()) != Some("runner-linux.service")
        || fs::metadata(root)
            .map_err(|_| "linux_service_delegation_unavailable")?
            .uid()
            != unsafe { libc::geteuid() }
        || !fs::read_to_string(root.join("cgroup.procs"))
            .map_err(|_| "linux_service_delegation_unavailable")?
            .trim()
            .is_empty()
    {
        return Err("linux_service_delegated_subgroup_required".into());
    }
    fs::write(root.join("cgroup.subtree_control"), "+memory +pids")
        .map_err(|_| "linux_service_controllers_unavailable")?;
    // Startup only, before constructing or spawning any Runner child.
    unsafe {
        std::env::set_var("RUNNER_CGROUP_ROOT", root);
    }
    Ok(())
}

/// Continue polling the protected listener while its private frontend drains
/// an admitted refresh. Keeping an unpolled future is not a live token gateway.
pub(crate) async fn drain_local_http(
    local_http: impl std::future::Future<Output = Result<()>>,
    gateway: impl std::future::Future<Output = Result<()>>,
    shutdown: Arc<tokio::sync::Notify>,
) -> Result<()> {
    tokio::pin!(local_http, gateway);
    let (local_result, gateway_result) = tokio::select! {
        local_result = &mut local_http => {
            shutdown.notify_one();
            (local_result, gateway.await)
        },
        gateway_result = &mut gateway => (local_http.await, gateway_result),
    };
    local_result?; gateway_result
}

pub async fn serve(path: PathBuf) -> Result<()> {
    // Before any read of the installation, config or pin; held until this process exits.
    let _start_guard = acquire_start_guard(&path)?;
    upgrade_state_refusal(&path)?; // same lock epoch as the config/pin reads below: no TOCTOU
    prepare_delegation()?;
    let InstalledHost { app, grants, installation: installed, events, pending } = composition(&path)?;
    let shutdown = Arc::new(tokio::sync::Notify::new());
    let gateway_shutdown = shutdown.clone();
    let gateway = crate::linux_oauth_gateway::Gateway::prepare_with_context(
        app.clone(),
        grants,
        installed.issuer,
        installed.passkey_origins,
        installed.public_hosts,
        installed.port,
        &events,
        pending,
    )?;
    let scheduler = app.scheduler.clone();
    let task = installed.task_id;
    let local_client = path.parent().ok_or("linux_installation_parent_required")?.join("local-client.json");
    // The same resident owns this private concurrent frontend. Bind before the
    // native runtime starts; no frontend can create a second execution owner.
    let local_http = crate::local_proxy_http::Gateway::prepare(&local_client, installed.port)?;
    let (local_stop, local_stopped) = tokio::sync::oneshot::channel();
    let local_http = local_http.serve(async { let _ = local_stopped.await; });
    tokio::pin!(local_http);
    let reissue = gateway.local_reissuer(local_client, move || scheduler.require_workspace_task(&task))?;
    let gateway = gateway.serve(async move { gateway_shutdown.notified().await });
    tokio::pin!(gateway);
    let host = crate::host::serve_host_with_events_and_local_reissue(app, events, reissue);
    tokio::pin!(host);
    tokio::select! {
        result = &mut host => {
            let _ = local_stop.send(());
            // An admitted credential rotation must settle while its existing
            // token gateway is still alive, even after the caller disconnects.
            drain_local_http(local_http, gateway, shutdown).await?;
            result
        },
        result = &mut gateway => {
            let _ = local_stop.send(());
            local_http.await?;
            result?; Err("linux_gateway_stopped".into())
        },
        result = &mut local_http => {
            // serve has already cancelled waits and drained refresh workers.
            shutdown.notify_one(); gateway.await?;
            result?; Err("linux_private_http_stopped".into())
        },
    }
}

/// Explicit local recovery attaches to the installed resident. It does not
/// create an OAuth owner, scheduler, registration, or replacement installation.
pub async fn reissue_local_client(args: &[String]) -> Result<Value> {
    let argument = |name: &str| args.iter().position(|arg| arg == name)
        .and_then(|index| args.get(index + 1)).cloned().ok_or_else(|| format!("missing_{name}"));
    let path = PathBuf::from(argument("--installation")?);
    let _start_guard = acquire_start_guard(&path)?;
    upgrade_state_refusal(&path)?;
    let (_, config, _) = load(&path)?;
    let predecessor = args.iter().position(|arg| arg == "--supersedes").is_some();
    let digest = args.iter().position(|arg| arg == "--predecessor-sha256").is_some();
    if predecessor != digest { return Err("local_reissue_complete_predecessor_required".into()); }
    let supersedes = if predecessor {
        Some(crate::linux_oauth_gateway::LocalReissuePredecessor {
            operation_id: argument("--supersedes")?, outcome_sha256: argument("--predecessor-sha256")?,
        })
    } else { None };
    let credentials = path.parent().ok_or("linux_installation_parent_required")?.join("local-client.json");
    let request = crate::linux_oauth_gateway::local_reissue_request_for(&credentials, argument("--operation-id")?, supersedes).await?;
    crate::host::local_client_reissue(&config, request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_installation_refuses_links_and_changed_source() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        fs::write(&source, b"source").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            pinned(&source, &hash_bytes(b"source"), true).unwrap(),
            b"source"
        );
        fs::write(&source, b"changed").unwrap();
        assert!(pinned(&source, &hash_bytes(b"source"), true).is_err());
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(&source, &link).unwrap();
        assert!(regular(&link, true).is_err());
        fs::set_permissions(&source, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(regular(&source, true).is_err());
    }

    #[test]
    fn installation_accepts_published_hosts_and_older_descriptors() {
        let mut descriptor = serde_json::json!({
            "schema": "runner.user-installation/v1",
            "config": "/config", "config_sha256": "config-pin",
            "database": "/dispatch.db",
            "python": "/python", "python_sha256": "python-pin",
            "owner_bridge": "/bridge", "owner_bridge_sha256": "bridge-pin",
            "task_id": "task", "project": null, "expected_epoch": {},
            "oauth_state": "/oauth.json", "issuer": "https://runner.example",
            "passkey_origins": ["https://runner.example"], "port": 8765
        });
        let older: Installation = serde_json::from_value(descriptor.clone()).unwrap();
        assert!(older.public_hosts.is_empty());
        descriptor["public_hosts"] = serde_json::json!(["box.tailnet.ts.net:10000"]);
        let published: Installation = serde_json::from_value(descriptor.clone()).unwrap();
        assert_eq!(published.public_hosts, ["box.tailnet.ts.net:10000"]);
        descriptor["public_hosts"] = serde_json::json!("box.tailnet.ts.net:10000");
        assert!(serde_json::from_value::<Installation>(descriptor).is_err());
    }

    /// Regression for `linux_installation_source_changed` after an authorised
    /// update: a resident started on a deployment keeps command access through a
    /// development edit and a later committed deploy, while unexplained or
    /// untrusted changes stay refused.
    #[test]
    fn legitimate_source_update_keeps_command_access_and_untrusted_change_is_refused() {
        use crate::linux_deploy::{deploy, put, BRIDGE};
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command, Stdio};
        let git = |dir: &Path, args: &[&str]| assert!(Command::new("/usr/bin/git").arg("-C").arg(dir).args(args)
            .env("GIT_AUTHOR_NAME", "t").env("GIT_AUTHOR_EMAIL", "t@t").env("GIT_COMMITTER_NAME", "t").env("GIT_COMMITTER_EMAIL", "t@t")
            .stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap().success());
        let temp = tempfile::tempdir().unwrap();
        let (root, repo) = (temp.path().join("state"), temp.path().join("control-plane"));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::create_dir_all(repo.join(Path::new(BRIDGE).parent().unwrap())).unwrap();
        fs::write(repo.join(BRIDGE), b"v1\n").unwrap();
        git(&repo, &["init", "-q", "-b", "main"]); git(&repo, &["add", "-A"]); git(&repo, &["commit", "-qm", "v1"]);
        fs::write(root.join("know"), b"").unwrap();
        for d in ["inbox", "outbox", "archive"] { fs::create_dir_all(root.join("runtime").join(d)).unwrap(); }
        let config = serde_json::to_vec_pretty(&json!({"execution_mode":"native_production","schema_version":1,
            "runtime_root":root.join("runtime"),"codex_config":root.join("c.toml"),"alias_identity":root.join("a.json"),"state_dir":root.join("s"),
            "default_cwd":root,"max_kernels":0,"idle_seconds":0,"kernel_memory_mib":0,"kernel_process_limit":0,
            "decision":{"base_url":"http://127.0.0.1:1","expected_implementation":"native-rust","timeout_ms":1000,"token_file":root.join("t")},
            "know":{"cwd":root,"environment":{"LANG":"C.UTF-8"},"executable":root.join("know"),"executable_sha256":hash_bytes(b""),"max_output_bytes":1048576,"prefix_arguments":["--config",root.join("know.toml")],"timeout_ms":15000}})).unwrap();
        put(&root.join("config.json"), &config).unwrap();
        let path = root.join("installation.json");
        put(&path, &serde_json::to_vec_pretty(&json!({"schema":"runner.user-installation/v1","config":root.join("config.json"),
            "config_sha256":hash_bytes(&config),"database":root.join("dispatch.db"),"python":"/usr/bin/python3.14","python_sha256":"00".repeat(32),
            "owner_bridge":repo.join(BRIDGE),"owner_bridge_sha256":hash_bytes(b"v1\n"),"task_id":"tsk_fixture","project":"Runner",
            "expected_epoch":{"epoch":1},"oauth_state":root.join("oauth.json"),"issuer":"https://runner.example",
            "passkey_origins":["https://runner.example"],"port":8798})).unwrap()).unwrap();
        let legacy = fs::read(&path).unwrap();
        source_current(&path, &legacy).expect("legacy pinned installation loads");
        // The original defect: a development edit strands a legacy resident.
        fs::write(repo.join(BRIDGE), b"v2\n").unwrap();
        assert_eq!(source_current(&path, &legacy).unwrap_err().to_string(), "linux_installation_source_changed");
        git(&repo, &["commit", "-qam", "v2"]);
        let ok = |_: &Value, _: &Path| -> Result<()> { Ok(()) };
        deploy(&path, "main", &ok, None).unwrap();
        upgrade_state_refusal(&path).unwrap();
        let started = fs::read(&path).unwrap();
        source_current(&path, &started).expect("deployed installation loads");
        // A development edit no longer touches what the resident executes.
        fs::write(repo.join(BRIDGE), b"v3 uncommitted\n").unwrap();
        source_current(&path, &started).expect("dev edit does not strand command access");
        // A later legitimate deploy while running is reconciled automatically.
        git(&repo, &["commit", "-qam", "v3"]);
        deploy(&path, "main", &ok, None).unwrap();
        source_current(&path, &started).expect("committed redeploy keeps command access");
        // An unexplained installation change (identity or authority) is refused.
        let mut forged: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        forged["task_id"] = json!("tsk_other");
        put(&path, &serde_json::to_vec_pretty(&forged).unwrap()).unwrap();
        assert!(source_current(&path, &started).is_err());
        forged["task_id"] = json!("tsk_fixture"); forged["owner_bridge_sha256"] = json!("11".repeat(32));
        put(&path, &serde_json::to_vec_pretty(&forged).unwrap()).unwrap();
        assert!(source_current(&path, &started).is_err(), "bytes not produced by the journal");
        // A tampered running generation is refused even with unchanged bytes.
        put(&path, &started).unwrap();
        let running: Installation = serde_json::from_slice(&started).unwrap();
        let bridge = running.owner_bridge.clone();
        let dir = bridge.parent().unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&bridge, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&bridge, b"evil\n").unwrap();
        fs::set_permissions(&bridge, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o555)).unwrap();
        assert!(source_current(&path, &started).is_err());
        fn open(p: &Path) { if fs::symlink_metadata(p).map(|m| m.is_dir()).unwrap_or(false) {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
            for e in fs::read_dir(p).into_iter().flatten().flatten() { open(&e.path()); } } }
        open(temp.path());
    }

    #[test]
    #[ignore = "reads installed private source pins; requires RUNNER_TEST_INSTALLATION"]
    fn installed_descriptor_matches_current_private_source_pins() {
        let path = PathBuf::from(
            std::env::var_os("RUNNER_TEST_INSTALLATION")
                .expect("RUNNER_TEST_INSTALLATION is required"),
        );
        upgrade_state_refusal(&path).expect("installed upgrade journal must permit startup");
        load(&path).expect("installed descriptor and pinned sources must load");
    }
}
