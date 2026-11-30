//! Read-only native CLI gateway. No task authorization or action receipts are issued here.
//! All Runner instances sharing the state directory serialize CLI commands with flock.
use crate::{Result, files, read_requests::ReadRequests};
use agent_surfaces_adapter::{Binding, Invocation, decode, plan, validate_preflight};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

fn check_running(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::SeqCst) {
        Err("agent_surface_read_cancelled".into())
    } else {
        Ok(())
    }
}

fn lock_exclusive(lock: &File, cancel: &AtomicBool) -> Result<()> {
    loop {
        check_running(cancel)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return check_running(cancel);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() != std::io::ErrorKind::WouldBlock {
            return Err("agent_surface_lock_unavailable".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Executable {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Browser {
    executable: Executable,
    configuration: PathBuf,
    configuration_sha256: String,
    session: String,
    port: u16,
    target_id: String,
    /// Receipt is produced by the host's no-focus qualification, never a tool argument.
    no_focus_receipt: PathBuf,
    no_focus_receipt_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Desktop {
    executable: Executable,
    session: String,
    /// Optional exact agent-owned Wayland socket name (e.g. a nested headless compositor).
    /// Absent: use the single existing socket in the runtime directory, never a guess.
    #[serde(default)]
    wayland_display: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    schema: String,
    browser: Option<Browser>,
    desktop: Option<Desktop>,
}

struct Gateway {
    config: Configuration,
    sources: Vec<Value>,
}
/// Documented agent-desktop error codes (its Linux troubleshooting/bus references, plus
/// WINDOW_NOT_FOUND/ELEMENT_NOT_FOUND observed in the CLI). Anything else is withheld.
const KNOWN_UPSTREAM_CODES: &[&str] = &[
    "ACTION_FAILED",
    "ACTION_NOT_SUPPORTED",
    "AMBIGUOUS_TARGET",
    "APP_NOT_FOUND",
    "APP_UNRESPONSIVE",
    "ELEMENT_NOT_FOUND",
    "INTERNAL",
    "INVALID_ARGS",
    "PERM_DENIED",
    "PLATFORM_NOT_SUPPORTED",
    "POLICY_DENIED",
    "STALE_REF",
    "TIMEOUT",
    "WINDOW_NOT_FOUND",
];
/// Upstream failures disclose only an allow-listed code, never message text or user data.
fn failure_code(detail: &str) -> String {
    let code = serde_json::from_str::<Value>(detail)
        .ok()
        .and_then(|v| v["upstream"]["code"].as_str().map(str::to_owned))
        .filter(|c| KNOWN_UPSTREAM_CODES.contains(&c.as_str()));
    match code {
        Some(code) => format!("agent_surface_cli_failed:{code}"),
        None => "agent_surface_cli_failed".into(),
    }
}
/// Same identity rules as desktop_linux.rs: absolute, no symlink in the path or its
/// ancestors, a directory owned by this user with no group/other access.
fn private_runtime_dir(runtime: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !runtime.is_absolute() {
        return Err("agent_surface_runtime_dir_must_be_absolute".into());
    }
    // Walk literal components: Path::ancestors() normalizes a trailing `.`, hiding a symlink.
    let mut prefix = PathBuf::new();
    for component in runtime.components() {
        match component {
            std::path::Component::CurDir | std::path::Component::ParentDir => {
                return Err("agent_surface_runtime_dir_symlink_refused".into());
            }
            other => prefix.push(other),
        }
        let meta = fs::symlink_metadata(&prefix)
            .map_err(|_| "agent_surface_runtime_dir_unavailable")?;
        if meta.file_type().is_symlink() {
            return Err("agent_surface_runtime_dir_symlink_refused".into());
        }
    }
    let meta = fs::metadata(runtime).map_err(|_| "agent_surface_runtime_dir_unavailable")?;
    if !meta.is_dir()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.permissions().mode() & 0o077 != 0
    {
        return Err("agent_surface_private_owned_runtime_dir_required".into());
    }
    Ok(())
}
/// A live compositor holds a lock on `<socket>.lock`; a socket file whose lock is free is
/// a stale endpoint. A shared non-blocking probe never disturbs the holder.
fn endpoint_live(runtime: &Path, name: &str) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let owned_socket = name.starts_with("wayland-")
        && !name.ends_with(".lock")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && fs::symlink_metadata(runtime.join(name)).is_ok_and(|m| {
            m.file_type().is_socket() && m.uid() == unsafe { libc::geteuid() }
        });
    if !owned_socket {
        return false;
    }
    let Ok(lock) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(runtime.join(format!("{name}.lock")))
    else {
        return false;
    };
    let free = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0;
    !free // lock still held by the compositor => live
}
/// Display binding for the CLI child. An explicit configured or inherited choice that is
/// invalid is an error; discovery happens only when neither exists.
fn desktop_env(pinned: Option<&str>) -> Result<Vec<(&'static str, std::ffi::OsString)>> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .ok_or("agent_surface_runtime_dir_unavailable")?;
    let inherited = std::env::var("WAYLAND_DISPLAY").ok();
    let mut env = desktop_env_in(&runtime, pinned, inherited.as_deref())?;
    if let Some(bus) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS") {
        env.push(("DBUS_SESSION_BUS_ADDRESS", bus));
    }
    Ok(env)
}
fn desktop_env_in(
    runtime: &Path,
    pinned: Option<&str>,
    inherited: Option<&str>,
) -> Result<Vec<(&'static str, std::ffi::OsString)>> {
    private_runtime_dir(runtime)?;
    let display = match (pinned, inherited) {
        (Some(name), _) if endpoint_live(runtime, name) => name.to_owned(),
        (Some(_), _) => return Err("agent_surface_wayland_display_pin_unavailable".into()),
        (None, Some(name)) if endpoint_live(runtime, name) => name.to_owned(),
        (None, Some(_)) => return Err("agent_surface_wayland_display_inherited_invalid".into()),
        (None, None) => {
            let found: Vec<String> = fs::read_dir(runtime)
                .map_err(|_| "agent_surface_runtime_dir_unavailable")?
                .filter_map(|e| e.ok()?.file_name().into_string().ok())
                .filter(|n| endpoint_live(runtime, n))
                .collect();
            match found.as_slice() {
                [one] => one.clone(),
                [] => return Err("agent_surface_wayland_display_missing".into()),
                _ => return Err("agent_surface_wayland_display_ambiguous_pin_required".into()),
            }
        }
    };
    Ok(vec![
        ("XDG_RUNTIME_DIR", runtime.into()),
        ("WAYLAND_DISPLAY", display.into()),
    ])
}
fn fingerprint(path: &Path) -> Result<Value> {
    if !path.is_absolute() || !path.is_file() {
        return Err("agent_surface_absolute_source_required".into());
    }
    let bytes = fs::read(path).map_err(|_| "agent_surface_source_unavailable")?;
    Ok(json!({"path":path,"sha256":files::hash_bytes(&bytes)}))
}
fn pinned_source(path: &Path, hash: &str) -> Result<Value> {
    let source = fingerprint(path)?;
    if hash.len() != 64 || source["sha256"] != hash {
        return Err("agent_surface_source_hash_mismatch".into());
    }
    Ok(source)
}
fn runner_source() -> Result<Value> {
    // Hash the image actually mapped into this process, even after replacement.
    static SOURCE: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    if let Some(source) = SOURCE.get() {
        return Ok(source.clone());
    }
    let source = fingerprint(Path::new(&format!("/proc/{}/exe", std::process::id())))?;
    let _ = SOURCE.set(source.clone());
    Ok(source)
}
pub(crate) fn prewarm_runner_source() -> Result<()> {
    runner_source().map(|_| ())
}
impl Gateway {
    fn load(state: &Path) -> Result<Option<Self>> {
        let path = state.join("agent-surfaces.json");
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("agent_surface_configuration_unavailable".into()),
        };
        let config: Configuration =
            serde_json::from_slice(&bytes).map_err(|_| "agent_surface_configuration_invalid")?;
        if config.schema != "runner.agent-surfaces/v1" {
            return Err("agent_surface_configuration_schema_invalid".into());
        }
        let mut sources = vec![
            json!({"path":path,"sha256":files::hash_bytes(&bytes)}),
            runner_source()?,
        ];
        if let Some(browser) = &config.browser {
            sources.push(pinned_source(
                &browser.configuration,
                &browser.configuration_sha256,
            )?);
            sources.push(pinned_source(
                &browser.executable.path,
                &browser.executable.sha256,
            )?);
            sources.push(pinned_source(
                &browser.no_focus_receipt,
                &browser.no_focus_receipt_sha256,
            )?);
            let receipt: Value = serde_json::from_slice(
                &fs::read(&browser.no_focus_receipt)
                    .map_err(|_| "agent_surface_focus_receipt_unavailable")?,
            )
            .map_err(|_| "agent_surface_focus_receipt_invalid")?;
            if receipt["schema"] != "runner.agent-browser-no-focus/v1"
                || receipt["qualified"] != true
                || receipt["executable_sha256"] != browser.executable.sha256
                || receipt["session"] != browser.session
                || receipt["port"] != browser.port
                || receipt["target_id"] != browser.target_id
            {
                return Err("agent_surface_focus_receipt_binding_mismatch".into());
            }
        }
        if let Some(desktop) = &config.desktop {
            sources.push(pinned_source(
                &desktop.executable.path,
                &desktop.executable.sha256,
            )?);
        }
        Ok(Some(Self { config, sources }))
    }
    fn status(&self) -> Value {
        json!({"configured":true,"protocol":"runner.agent-surfaces/v1","browser":self.config.browser.is_some(),
            "desktop":self.config.desktop.is_some(),"read_only":true,"actionable_receipt_issued":false,"sources":self.sources})
    }
    fn run(executable: &Executable, command: &Invocation, display: Option<&str>, cancel: &AtomicBool) -> Result<Value> {
        check_running(cancel)?;
        pinned_source(&executable.path, &executable.sha256)?;
        // The adapter's executable name is replaced only by the host-pinned absolute path.
        // No shell, stdin, focus command, browser launch, or user-controlled executable.
        let mut process = std::process::Command::new(&executable.path);
        if command.program == "agent-browser" {
            for (key, _) in std::env::vars_os() {
                if key
                    .to_str()
                    .is_some_and(|key| key.starts_with("AGENT_BROWSER_"))
                {
                    process.env_remove(key);
                }
            }
        }
        if command.program == "agent-desktop" {
            // The resident service has no display variables; the CLI then answers
            // PLATFORM_NOT_SUPPORTED. Bind the display explicitly, read-only discovery.
            for (key, value) in desktop_env(display)? {
                process.env(key, value);
            }
        }
        check_running(cancel)?;
        // The App retains and joins this worker. An already-running finite CLI
        // settles before owner shutdown is acknowledged; its daemon is not ours.
        let output = process
            .args(&command.argv)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| "agent_surface_cli_unavailable")?;
        check_running(cancel)?;
        pinned_source(&executable.path, &executable.sha256)?;
        decode(output.status.code().unwrap_or(-1), &output.stdout)
            .map_err(|e| failure_code(&e.to_string()))
    }
    fn invoke(
        &self,
        tool: &str,
        args: &Value,
        binding: &Binding,
        executable: &Executable,
        display: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Value> {
        let mut mapped = plan(tool, args, binding, None).map_err(|e| e.to_string())?;
        if matches!(binding, Binding::Browser { .. }) {
            let browser = self
                .config
                .browser
                .as_ref()
                .ok_or("agent_browser_host_binding_missing")?;
            let config = browser
                .configuration
                .to_str()
                .ok_or("agent_browser_configuration_path_invalid")?;
            let prefix = ["--config".to_owned(), config.to_owned()];
            mapped.command.argv.splice(0..0, prefix.clone());
            if let Some(preflight) = &mut mapped.preflight {
                preflight.argv.splice(0..0, prefix);
            }
        }
        if let Some(preflight) = &mapped.preflight {
            let tabs = Self::run(executable, preflight, display, cancel)?;
            validate_preflight(&mapped, &tabs).map_err(|e| e.to_string())?;
        }
        let result = Self::run(executable, &mapped.command, display, cancel)?;
        if mapped.preflight.is_some() {
            let tabs = Self::run(executable, mapped.preflight.as_ref().unwrap(), display, cancel)?;
            validate_preflight(&mapped, &tabs).map_err(|e| e.to_string())?;
        }
        Ok(result)
    }
    fn read(&self, name: &str, args: &Value, cancel: &AtomicBool) -> Result<Value> {
        check_running(cancel)?;
        if !matches!(
            name,
            "browser_tabs" | "browser_observe" | "computer_windows" | "computer_observe"
        ) {
            return Err("agent_surface_read_only_tool_required".into());
        }
        let result = if name.starts_with("browser_") {
            let browser = self
                .config
                .browser
                .as_ref()
                .ok_or("agent_browser_host_binding_missing")?;
            let binding = Binding::Browser {
                session: browser.session.clone(),
                port: browser.port,
                target_id: browser.target_id.clone(),
                controls: vec![],
                no_focus_qualified: true,
            };
            self.invoke(name, args, &binding, &browser.executable, None, cancel)?
        } else {
            let desktop = self
                .config
                .desktop
                .as_ref()
                .ok_or("agent_desktop_host_binding_missing")?;
            // Listing needs no existing window. These inert placeholders never reach CLI argv.
            let mut binding = Binding::Desktop {
                session: desktop.session.clone(),
                app: "window-list".into(),
                window_id: "window-list".into(),
                snapshot_id: "readonly".into(),
                controls: vec![],
            };
            if name == "computer_observe" {
                if args.get("hwnd").is_some() {
                    return Err("linux_at_spi_window_id_required_not_hwnd".into());
                }
                let id = args["window_id"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("linux_at_spi_window_id_required")?;
                let windows = self.invoke(
                    "computer_windows",
                    &json!({}),
                    &binding,
                    &desktop.executable,
                    desktop.wayland_display.as_deref(),
                    cancel,
                )?;
                let matches: Vec<_> = windows["data"]
                    .as_array()
                    .ok_or("agent_desktop_window_list_invalid")?
                    .iter()
                    .filter(|w| w["id"] == id)
                    .collect();
                if matches.len() != 1 {
                    return Err("agent_desktop_window_missing_or_ambiguous".into());
                }
                let app = matches[0]["app_name"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("agent_desktop_application_identity_missing")?;
                binding = Binding::Desktop {
                    session: desktop.session.clone(),
                    app: app.into(),
                    window_id: id.into(),
                    snapshot_id: "readonly".into(),
                    controls: vec![],
                };
            }
            let snapshot = self.invoke(
                name,
                args,
                &binding,
                &desktop.executable,
                desktop.wayland_display.as_deref(),
                cancel,
            )?;
            if name == "computer_observe"
                && (snapshot["data"]["window"]["id"] != args["window_id"]
                    || snapshot["data"]["snapshot_id"]
                        .as_str()
                        .is_none_or(str::is_empty))
            {
                return Err("agent_desktop_snapshot_binding_mismatch".into());
            }
            snapshot
        };
        // Preserve native snapshot IDs/refs. This is observation data, never a fabricated
        // Windows/CDP binding or the existing mutation admission's _runner_surface receipt.
        Ok(
            json!({"adapter":if name.starts_with("browser_"){"agent-browser"}else{"agent-desktop-at-spi"},
            "protocol":"runner.agent-surfaces/v1","observation":result,
            "surface_contract":{"status":"read_only_observation","actionable_receipt_issued":false},"sources":self.sources}),
        )
    }
}

pub fn status(state: &Path) -> Result<Value> {
    Ok(match Gateway::load(state)? {
        Some(g) => g.status(),
        None => json!({"configured":false,"read_only":true,"actionable_receipt_issued":false}),
    })
}
/// None preserves the existing native observation route when no CLI host binding exists.
pub async fn read(state: PathBuf, name: String, args: Value) -> Result<Option<Value>> {
    let requests = ReadRequests::default();
    read_owned(&requests, state, name, args).await
}

pub(crate) async fn read_owned(requests: &ReadRequests, state: PathBuf, name: String, args: Value) -> Result<Option<Value>> {
    requests.run(move |cancel| {
        check_running(cancel)?;
        if !state.join("agent-surfaces.json").exists() {
            return Ok(None);
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(state.join("agent-surfaces.lock"))
            .map_err(|_| "agent_surface_lock_unavailable")?;
        lock_exclusive(&lock, cancel)?;
        // File descriptor closure releases only our lock. It sends no process signals.
        let gateway = Gateway::load(&state)?.ok_or("agent_surface_configuration_disappeared")?;
        // An omitted browser binding deliberately selects Runner's native exact-target
        // CDP observer. Keep the independently configured agent-desktop adapter live.
        // A present but broken browser pin must still fail rather than fall back.
        if name.starts_with("browser_") && gateway.config.browser.is_none() {
            return Ok(None);
        }
        let result = gateway.read(&name, &args, cancel)?;
        check_running(cancel)?;
        let fresh = Gateway::load(&state)?.ok_or("agent_surface_configuration_disappeared")?;
        if gateway.sources != fresh.sources {
            return Err("agent_surface_sources_changed_reobserve".into());
        }
        check_running(cancel)?;
        Ok(Some(result))
    })
    .await
}

#[cfg(test)]
mod display_binding_tests {
    use super::*;
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};

    /// Private runtime dir whose sockets look like a running compositor (lock held).
    struct Fixture {
        dir: tempfile::TempDir,
        held: Vec<(UnixListener, fs::File)>,
    }
    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            Self { dir, held: vec![] }
        }
        fn path(&self) -> &Path {
            self.dir.path()
        }
        fn live(&mut self, name: &str) {
            let l = UnixListener::bind(self.path().join(name)).unwrap();
            let lock = fs::File::create(self.path().join(format!("{name}.lock"))).unwrap();
            assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
            self.held.push((l, lock));
        }
        fn stale(&self, name: &str) {
            // Socket file with no listener and a lock nobody holds.
            drop(UnixListener::bind(self.path().join(name)).unwrap());
            fs::write(self.path().join(format!("{name}.lock")), b"").unwrap();
        }
    }
    fn display(env: &[(&str, std::ffi::OsString)]) -> Option<String> {
        env.iter()
            .find(|(n, _)| *n == "WAYLAND_DISPLAY")
            .map(|(_, v)| v.to_string_lossy().into_owned())
    }
    fn err(r: Result<Vec<(&'static str, std::ffi::OsString)>>) -> String {
        r.unwrap_err().to_string()
    }

    #[test]
    fn failure_code_discloses_only_known_codes() {
        let known = json!({"upstream":{"code":"PLATFORM_NOT_SUPPORTED","message":"secret text"}}).to_string();
        assert_eq!(failure_code(&known), "agent_surface_cli_failed:PLATFORM_NOT_SUPPORTED");
        // Well-formed but arbitrary (could carry user data): withheld.
        for arbitrary in ["SECRET_WINDOW_TITLE", "BANK_ACCOUNT_1234", "PLATFORM_NOT_SUPPORTED_X", "platform_not_supported"] {
            let v = json!({"upstream":{"code":arbitrary}}).to_string();
            assert_eq!(failure_code(&v), "agent_surface_cli_failed", "{arbitrary}");
        }
        assert_eq!(failure_code("not json"), "agent_surface_cli_failed");
    }

    #[test]
    fn binds_the_only_live_socket_and_refuses_guessing() {
        let mut f = Fixture::new();
        f.live("wayland-1");
        assert_eq!(display(&desktop_env_in(f.path(), None, None).unwrap()).as_deref(), Some("wayland-1"));
        f.live("wayland-2");
        assert_eq!(err(desktop_env_in(f.path(), None, None)), "agent_surface_wayland_display_ambiguous_pin_required");
        assert_eq!(display(&desktop_env_in(f.path(), Some("wayland-2"), Some("wayland-1")).unwrap()).as_deref(), Some("wayland-2"));
        assert_eq!(display(&desktop_env_in(f.path(), None, Some("wayland-2")).unwrap()).as_deref(), Some("wayland-2"));
    }

    #[test]
    fn invalid_explicit_pin_never_switches_compositor() {
        let mut f = Fixture::new();
        f.live("wayland-1");
        f.stale("wayland-3");
        // Configured pin: missing, stale, traversal. Live wayland-1 must not be substituted.
        for pin in ["wayland-9", "wayland-3", "../etc", "wayland-1.lock"] {
            assert_eq!(err(desktop_env_in(f.path(), Some(pin), Some("wayland-1"))), "agent_surface_wayland_display_pin_unavailable", "{pin}");
        }
        // Inherited choice invalid: no fallback scan either.
        for inherited in ["wayland-9", "wayland-3", "/tmp/x"] {
            assert_eq!(err(desktop_env_in(f.path(), None, Some(inherited))), "agent_surface_wayland_display_inherited_invalid", "{inherited}");
        }
    }

    #[test]
    fn stale_endpoint_is_not_live() {
        let f = Fixture::new();
        f.stale("wayland-1");
        assert_eq!(err(desktop_env_in(f.path(), None, None)), "agent_surface_wayland_display_missing");
    }

    #[test]
    fn runtime_directory_must_be_private_owned_and_unsymlinked() {
        let mut f = Fixture::new();
        f.live("wayland-1");
        fs::set_permissions(f.path(), fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(err(desktop_env_in(f.path(), None, None)), "agent_surface_private_owned_runtime_dir_required");
        fs::set_permissions(f.path(), fs::Permissions::from_mode(0o700)).unwrap();
        // Symlinked leaf and symlinked ancestor.
        let holder = tempfile::tempdir().unwrap();
        let link = holder.path().join("link");
        std::os::unix::fs::symlink(f.path(), &link).unwrap();
        assert_eq!(err(desktop_env_in(&link, None, None)), "agent_surface_runtime_dir_symlink_refused");
        assert_eq!(err(desktop_env_in(&link.join("."), None, None)), "agent_surface_runtime_dir_symlink_refused");
        assert_eq!(err(desktop_env_in(Path::new("relative"), None, None)), "agent_surface_runtime_dir_must_be_absolute");
        assert_eq!(err(desktop_env_in(&holder.path().join("missing"), None, None)), "agent_surface_runtime_dir_unavailable");
    }
}
