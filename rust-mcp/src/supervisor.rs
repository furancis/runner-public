//! Native Runner service owners: the scheduled-task supervisor and watchdog for
//! the resident runner-mcp host. Ports runner_service_bootstrap.py,
//! runner_supervisor.py, runner_watchdog.py and runner_attention.py onto the
//! same files, mutexes, heartbeats and handover contracts, with no Python.
use crate::Result;
use serde_json::{Value, json};
#[cfg(test)]
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, GetLastError, HANDLE},
    System::Threading::{
        CreateMutexW, GetExitCodeProcess, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
        TerminateProcess, WaitForSingleObject,
    },
};

#[path = "qualified_handover.rs"]
mod qualified_handover;

const SUPERVISOR_MUTEX: &str = r"Local\ChatGPTRunnerSupervisor";
const WATCHDOG_MUTEX: &str = r"Local\ChatGPTRunnerWatchdog";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SPAWN_FLAGS: u32 = CREATE_NO_WINDOW | 0x0000_0200 | 0x0000_0020;
const ERROR_ALREADY_EXISTS: u32 = 183;
const WAIT_TIMEOUT: u32 = 0x102;
const PROCESS_ACCESS: u32 = 0x0010_0000 | 0x1000 | 0x0001;
const MAX_BACKOFF_SECONDS: u64 = 30;
const POLL: Duration = Duration::from_secs(2);
const STABLE_RUN: Duration = Duration::from_secs(300);
/// Exit code asking the scheduled task owner to start the updated supervisor.
pub const EXIT_HANDOVER: i32 = 75;
const ATTENTION_CONFIG: &str = "D:/Dev/Control Plane/tools/Non-Terminal Continuation Guard/generation/work-status-config.json";
const ATTENTION_RENDER: &str = "D:/Dev/Control Plane/dashboard/work-status/render.cjs";
const ATTENTION_ID: &str = "runner-transport-stall";
const HIDDEN_EXEC: &str = "C:/Users/User/.local/bin/hidden-exec/publish/hidden-exec.exe";

#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub heartbeat_timeout: f64,
    pub startup_grace: f64,
    pub transport_stall: f64,
    pub max_stall_restarts_per_hour: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self { heartbeat_timeout: 180.0, startup_grace: 60.0, transport_stall: 600.0, max_stall_restarts_per_hour: 3 }
    }
}

/// Facts the restart policy decides on, all measured against the current child.
#[derive(Clone, Copy, Debug)]
pub struct Observation {
    pub runtime: f64,
    pub heartbeat_age: Option<f64>,
    pub active_jobs: usize,
    pub transport_age: f64,
    pub stall_restarts_last_hour: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Healthy,
    Restart(&'static str),
    TransportStalled(&'static str),
}

/// Restart policy. The host heartbeat proves the process is alive; the transport
/// state file proves the mailbox loop is still cycling. The transport repairs and
/// retries its own errors, so only a loop that stops cycling is a stall.
pub fn judge(s: &Settings, o: &Observation) -> Verdict {
    if o.runtime < s.startup_grace {
        return Verdict::Healthy;
    }
    match o.heartbeat_age {
        None => return Verdict::Restart("runner_heartbeat_missing"),
        Some(age) if age > s.heartbeat_timeout => return Verdict::Restart("runner_heartbeat_stale"),
        _ => {}
    }
    if o.transport_age <= s.transport_stall {
        return Verdict::Healthy;
    }
    if o.active_jobs > 0 {
        Verdict::TransportStalled("waiting_for_active_jobs")
    } else if o.stall_restarts_last_hour >= s.max_stall_restarts_per_hour {
        Verdict::TransportStalled("fail_closed_restart_budget_exhausted")
    } else {
        Verdict::TransportStalled("child_restart")
    }
}

fn now_epoch() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn iso_epoch(value: &Value) -> Option<f64> {
    chrono::DateTime::parse_from_rfc3339(value.as_str()?).ok().map(|d| d.timestamp_millis() as f64 / 1000.0)
}

fn mtime_epoch(path: &Path) -> Option<f64> {
    fs::metadata(path).ok()?.modified().ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs_f64())
}

fn read_json(path: &Path) -> Option<Value> {
    let bytes = fs::read(path).ok()?;
    let body = bytes.strip_prefix(b"\xEF\xBB\xBF".as_slice()).unwrap_or(&bytes);
    serde_json::from_slice(body).ok()
}

fn norm_path(value: &str) -> String {
    let mut text = value.replace('/', "\\");
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        text = rest.to_string();
    }
    text.to_lowercase()
}

fn same_path(a: &Path, b: &Path) -> bool {
    norm_path(&a.to_string_lossy()) == norm_path(&b.to_string_lossy())
}

/// Windows command-line quoting, identical to Python subprocess.list2cmdline.
pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut slashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(slashes));
                slashes = 0;
                out.push(c);
            }
        }
    }
    out.push_str(&"\\".repeat(slashes * 2));
    out.push('"');
    out
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Holds the named mutex for the life of the process; false if another owner runs.
fn acquire_mutex(name: &str) -> bool {
    let name = wide(name);
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return false;
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(handle) };
        return false;
    }
    true
}

struct Log {
    path: PathBuf,
    max_bytes: u64,
}

impl Log {
    fn new(file: &str, max_bytes: u64) -> Self {
        let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        Self { path: base.join("ChatGPTRunner").join("logs").join(file), max_bytes }
    }

    fn write(&self, event: &str, extra: Value) {
        let mut row = json!({"timestamp": now_iso(), "event": event, "pid": std::process::id()});
        if let (Some(target), Value::Object(fields)) = (row.as_object_mut(), extra) {
            target.extend(fields);
        }
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::metadata(&self.path).map(|m| m.len() > self.max_bytes).unwrap_or(false) {
            let _ = fs::rename(&self.path, self.path.with_extension("previous.jsonl"));
        }
        if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = writeln!(file, "{row}");
        }
    }
}

/// An owned handle to one exact process instance (the handle pins the pid).
struct Proc(HANDLE);

unsafe impl Send for Proc {}

impl Drop for Proc {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

impl Proc {
    fn open(pid: u32) -> Option<Self> {
        let handle = unsafe { OpenProcess(PROCESS_ACCESS, 0, pid) };
        (!handle.is_null()).then_some(Self(handle))
    }

    fn running(&self) -> bool {
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_TIMEOUT }
    }

    fn wait(&self, timeout: Duration) -> bool {
        let ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
        unsafe { WaitForSingleObject(self.0, ms) != WAIT_TIMEOUT }
    }

    fn exit_code(&self) -> Option<u32> {
        let mut code = 0u32;
        (unsafe { GetExitCodeProcess(self.0, &mut code) } != 0).then_some(code)
    }

    fn image(&self) -> Option<PathBuf> {
        let mut buffer = vec![0u16; 32768];
        let mut size = buffer.len() as u32;
        if unsafe { QueryFullProcessImageNameW(self.0, 0, buffer.as_mut_ptr(), &mut size) } == 0 {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(&buffer[..size as usize])))
    }

    /// Creation time as Unix epoch seconds.
    fn created(&self) -> Option<f64> {
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
        if unsafe { GetProcessTimes(self.0, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
            return None;
        }
        let ticks = ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64;
        Some(ticks.checked_sub(116_444_736_000_000_000)? as f64 / 10_000_000.0)
    }

    fn terminate(&self) {
        unsafe { TerminateProcess(self.0, 1) };
    }
}

fn kill_tree(pid: u32) {
    let _ = Command::new("taskkill.exe")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

/// Runs a console tool with no window, bounded by a timeout that kills its tree.
fn run_hidden(program: &Path, args: &[String], timeout: Duration) -> Result<(Option<i32>, String)> {
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", program.display()))?;
    let pid = child.id();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(out)) => Ok((out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())),
        Ok(Err(e)) => Err(format!("wait {}: {e}", program.display())),
        Err(_) => {
            kill_tree(pid);
            Err(format!("timeout {}", program.display()))
        }
    }
}

/// Runtime file layout shared with the host and the Python owners it replaces.
#[derive(Clone, Debug)]
pub struct Paths {
    pub runtime: PathBuf,
    pub launch: PathBuf,
    pub host_heartbeat: PathBuf,
    pub supervisor_heartbeat: PathBuf,
    pub transport: PathBuf,
    pub stop: PathBuf,
    pub pending: PathBuf,
    pub diagnostic: PathBuf,
    pub tunnel: PathBuf,
}

impl Paths {
    pub fn new(runtime: &Path) -> Self {
        let r = runtime.to_path_buf();
        Self {
            launch: r.join(".runner_native_launch.json"),
            host_heartbeat: r.join(".runner_heartbeat.json"),
            supervisor_heartbeat: r.join(".runner_supervisor_heartbeat.json"),
            transport: r.join(".runner_native_transport.json"),
            stop: r.join(".runner_supervisor_stop"),
            pending: r.join("native-mcp").join("pending-qualified.json"),
            diagnostic: r.join(".runner_stall_diagnostic.json"),
            tunnel: r.join("control").join("runner_tunnel_recovery.json"),
            runtime: r,
        }
    }
}

pub use qualified_handover::Launch;

impl Launch {
    fn state_dir(&self) -> Option<PathBuf> {
        read_json(&self.config)?["state_dir"].as_str().map(PathBuf::from)
    }
}

fn write_supervisor_heartbeat(paths: &Paths, child_pid: Option<u32>, state: &str) {
    let body = json!({"supervisor_pid": std::process::id(), "child_pid": child_pid, "state": state,
        "updated_at": now_iso(), "implementation": "native-rust"});
    let _ = crate::native::write_atomic(&paths.supervisor_heartbeat, body.to_string().as_bytes());
}

struct Child {
    proc: Proc,
    pid: u32,
    started: f64,
    _owned: Option<std::process::Child>,
}

/// Adopts a surviving host only when its heartbeat names this exact instance.
fn adopt(paths: &Paths, launch: &Launch) -> Option<Child> {
    let heartbeat = read_json(&paths.host_heartbeat)?;
    let updated = iso_epoch(&heartbeat["updated_at"])?;
    let age = now_epoch() - updated;
    if !(-5.0..=45.0).contains(&age) {
        return None;
    }
    let pid = u32::try_from(heartbeat["pid"].as_u64()?).ok()?;
    let proc = Proc::open(pid)?;
    let created = proc.created()?;
    if !proc.running() || !same_path(&proc.image()?, &launch.exe) || created > updated + 1.0 {
        return None;
    }
    Some(Child { proc, pid, started: created, _owned: None })
}

fn spawn(paths: &Paths, launch: &Launch) -> Result<Child> {
    // Keep bounded diagnostic history: an exit code alone cannot explain a failed host.
    let stderr_path = paths.runtime.join("logs").join("private").join("native-host.stderr.log");
    let _ = fs::create_dir_all(stderr_path.parent().unwrap());
    if fs::metadata(&stderr_path).is_ok_and(|m| m.len() > 2 * 1024 * 1024) {
        let previous = stderr_path.with_file_name("native-host.stderr.previous.log");
        let _ = fs::remove_file(&previous);
        let _ = fs::rename(&stderr_path, previous);
    }
    let stderr = fs::OpenOptions::new().create(true).append(true).open(&stderr_path)
        .map(Stdio::from).unwrap_or_else(|_| Stdio::null());
    let owned = Command::new(&launch.exe)
        .arg("host")
        .arg("--config")
        .arg(&launch.config)
        .current_dir(&paths.runtime)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr)
        .creation_flags(SPAWN_FLAGS)
        .spawn()
        .map_err(|e| format!("spawn_failed: {e}"))?;
    let pid = owned.id();
    let proc = Proc::open(pid).ok_or("spawned_child_unopenable")?;
    let started = proc.created().unwrap_or_else(now_epoch);
    Ok(Child { proc, pid, started, _owned: Some(owned) })
}

/// Graceful stop through the host's epoch-bound stop file, then the process tree.
fn stop_child(launch: &Launch, child: &Child, log: &Log, reason: &str) {
    let mut graceful = false;
    if let Some(state_dir) = launch.state_dir() {
        if let Some(host) = read_json(&state_dir.join("host.json")) {
            if host["pid"].as_u64() == Some(child.pid as u64) {
                if let Some(epoch) = host["epoch"].as_str() {
                    let stop = json!({"epoch": epoch}).to_string();
                    graceful = crate::native::write_atomic(&state_dir.join("host.stop"), stop.as_bytes()).is_ok();
                }
            }
        }
    }
    let exited = graceful && child.proc.wait(Duration::from_secs(10));
    if !exited {
        kill_tree(child.pid);
        if !child.proc.wait(Duration::from_secs(5)) {
            child.proc.terminate();
            child.proc.wait(Duration::from_secs(5));
        }
    }
    log.write("child_stopped", json!({"child_pid": child.pid, "reason": reason, "graceful": exited}));
}

fn own_signature() -> Option<(u64, SystemTime)> {
    let meta = fs::metadata(std::env::current_exe().ok()?).ok()?;
    Some((meta.len(), meta.modified().ok()?))
}

/// Stops only attach-only tunnel proxies of this executable so its image can be replaced.
fn stop_tunnel_proxies(paths: &Paths, executable: &Path, log: &Log) {
    let Some(client) = read_json(&paths.tunnel).and_then(|v| v["client"].as_str().map(PathBuf::from)) else { return };
    let Ok(listing) = crate::process::list("runner-mcp", 256) else { return };
    for row in listing["processes"].as_array().into_iter().flatten() {
        let (Some(pid), Some(parent)) = (row["pid"].as_u64(), row["parent_pid"].as_u64()) else { continue };
        let Some(proc) = Proc::open(pid as u32) else { continue };
        if !proc.image().is_some_and(|image| same_path(&image, executable)) {
            continue;
        }
        let parent_is_client = Proc::open(parent as u32)
            .and_then(|p| p.image())
            .is_some_and(|image| same_path(&image, &client));
        if parent_is_client {
            proc.terminate();
            proc.wait(Duration::from_secs(10));
            log.write("tunnel_proxy_stopped_for_handover", json!({"pid": pid}));
        }
    }
}

/// The file transaction must settle before the existing supervisor can launch
/// its child. A recoverable rejection and unresolved recovery are distinct.
fn start_child(paths: &Paths, log: &Log) -> Result<(Launch, Child)> {
    qualified_handover::start(&paths.runtime, &paths.pending,
        |executable| stop_tunnel_proxies(paths, executable, log), |outcome, launch| {
            match outcome {
                qualified_handover::Outcome::Unchanged => {},
                qualified_handover::Outcome::Applied(detail) => log.write("pending_qualified_applied", detail),
                qualified_handover::Outcome::Rejected { error, record } => {
                    log.write("pending_qualified_rejected", json!({"error": error, "moved_to": record,
                        "handover_settled":true}));
                }
            }
            spawn(paths, launch)
        })
}

fn attention_record() -> Option<PathBuf> {
    read_json(Path::new(ATTENTION_CONFIG))?["record"].as_str().map(PathBuf::from)
}

fn render_attention() -> String {
    if !Path::new(ATTENTION_RENDER).exists() || !Path::new(HIDDEN_EXEC).exists() {
        return "render_missing".into();
    }
    // NO_POPUPS: node starts under hidden-exec, the required first process.
    match run_hidden(Path::new(HIDDEN_EXEC), &["node".to_string(), ATTENTION_RENDER.to_string()], Duration::from_secs(60)) {
        Ok((Some(0), _)) => "rendered".into(),
        Ok((code, _)) => format!("render_exit_{}", code.unwrap_or(-1)),
        Err(e) => format!("render_failed_{e}"),
    }
}

/// Same lock, compare and rename protocol as lane-gates.cjs persistAppToolReceipt.
fn upsert_attention(entry: Value, resolve_only: bool) -> String {
    let Some(path) = attention_record().filter(|p| p.exists()) else { return "record_unavailable".into() };
    let mut lock_name = path.clone().into_os_string();
    lock_name.push(".app-tool-receipt.lock");
    let lock = PathBuf::from(lock_name);
    if fs::OpenOptions::new().write(true).create_new(true).open(&lock).is_err() {
        return "record_locked".into();
    }
    let mut temp_name = path.clone().into_os_string();
    temp_name.push(format!(".runner-attention-{}.tmp", std::process::id()));
    let temp = PathBuf::from(temp_name);
    let outcome = (|| -> std::result::Result<bool, String> {
        let original = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        let mut record: Value = serde_json::from_str(&original).map_err(|e| e.to_string())?;
        let rows: Vec<Value> = record["attention"].as_array().cloned().unwrap_or_default();
        let previous = rows.iter().find(|r| r["id"] == ATTENTION_ID).cloned();
        let entry = if resolve_only {
            let Some(mut prior) = previous.filter(|p| p["state"] != "resolved") else { return Ok(false) };
            prior["state"] = json!("resolved");
            prior["status"] = json!("Recovered · mailbox processing resumed");
            prior["updated_at"] = entry["updated_at"].clone();
            prior["next_action"] = json!("No action needed.");
            prior
        } else {
            if previous.is_some_and(|p| p["state"] == entry["state"] && p["action"] == entry["action"]) {
                return Ok(false);
            }
            entry
        };
        let mut next: Vec<Value> = rows.into_iter().filter(|r| r["id"] != ATTENTION_ID).collect();
        record["updated_at"] = entry["updated_at"].clone();
        next.push(entry);
        record["attention"] = Value::Array(next);
        let body = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())? + "\n";
        fs::write(&temp, body).map_err(|e| e.to_string())?;
        if fs::read_to_string(&path).map_err(|e| e.to_string())? != original {
            return Err("record_changed_concurrently".into());
        }
        fs::rename(&temp, &path).map_err(|e| e.to_string())?;
        Ok(true)
    })();
    let _ = fs::remove_file(&temp);
    let _ = fs::remove_file(&lock);
    match outcome {
        Ok(true) => format!("written_{}", render_attention()),
        Ok(false) => if resolve_only { "nothing_to_resolve".into() } else { "unchanged".into() },
        Err(e) => format!("write_failed_{e}"),
    }
}

fn raise_stall(diagnostic: &Value, diagnostic_path: &Path) -> String {
    let action = diagnostic["action"].as_str().unwrap_or_default();
    let status = match action {
        "child_restart" => "Mailbox stalled · auto-restarting resident",
        "waiting_for_active_jobs" => "Mailbox stalled · jobs still running, restart deferred",
        "fail_closed_restart_budget_exhausted" => "Mailbox stalled · auto-recovery exhausted, needs repair",
        _ => "Mailbox stalled",
    };
    let next_action = if action == "child_restart" {
        "Nothing"
    } else {
        "Open the diagnostic and repair the transport; jobs are preserved, none replayed."
    };
    upsert_attention(json!({"id": ATTENTION_ID, "title": "ChatGPT Runner Mailbox", "state": "open", "action": action,
        "status": status, "owner_thread": "runner-supervisor", "updated_at": now_iso(),
        "summary": format!("No mailbox progress for {}s: {}", diagnostic["stalled_seconds"], diagnostic["last_transport_error"]),
        "next_action": next_action,
        "assets": [{"label": "Open the Diagnostic", "local_path": diagnostic_path}]}), false)
}

fn resolve_stall() -> String {
    upsert_attention(json!({"updated_at": now_iso()}), true)
}

enum Outcome {
    Exited(Option<u32>),
    Stop,
    Handover,
    Qualified,
    Restart(&'static str),
}

struct Monitor {
    settings: Settings,
    restarts: Vec<Instant>,
    attention: Option<&'static str>,
}

impl Monitor {
    fn observe(&mut self, paths: &Paths, child: &Child) -> (Observation, Value) {
        let now = now_epoch();
        let heartbeat = read_json(&paths.host_heartbeat).unwrap_or(Value::Null);
        let ours = heartbeat["pid"].as_u64() == Some(child.pid as u64);
        let runtime = (now - child.started).max(0.0);
        let transport = read_json(&paths.transport).unwrap_or(Value::Null);
        let transport_age = mtime_epoch(&paths.transport).map(|m| (now - m).max(0.0)).unwrap_or(f64::INFINITY).min(runtime);
        self.restarts.retain(|t| t.elapsed() < Duration::from_secs(3600));
        let observation = Observation {
            runtime,
            heartbeat_age: if ours { iso_epoch(&heartbeat["updated_at"]).map(|u| now - u) } else { None },
            active_jobs: if ours { heartbeat["active_job_ids"].as_array().map_or(0, Vec::len) } else { 0 },
            transport_age,
            stall_restarts_last_hour: self.restarts.len(),
        };
        (observation, transport)
    }

    fn run(&mut self, paths: &Paths, child: &Child, signature: &Option<(u64, SystemTime)>, log: &Log) -> Outcome {
        loop {
            write_supervisor_heartbeat(paths, Some(child.pid), "running");
            if !child.proc.running() {
                return Outcome::Exited(child.proc.exit_code());
            }
            if paths.stop.exists() {
                return Outcome::Stop;
            }
            let (observation, transport) = self.observe(paths, child);
            if observation.active_jobs == 0 && signature.is_some() && own_signature() != *signature {
                return Outcome::Handover;
            }
            if observation.active_jobs == 0 && (paths.pending.exists() || qualified_handover::needs_recovery(&paths.runtime)) {
                return Outcome::Qualified;
            }
            match judge(&self.settings, &observation) {
                Verdict::Healthy => {
                    let settled = observation.runtime >= self.settings.startup_grace;
                    if settled && (self.attention.is_some() || paths.diagnostic.exists()) {
                        let _ = fs::remove_file(&paths.diagnostic);
                        let result = resolve_stall();
                        log.write("stall_recovered", json!({"attention": result}));
                        self.attention = None;
                    }
                }
                Verdict::Restart(reason) => return Outcome::Restart(reason),
                Verdict::TransportStalled(action) => {
                    let diagnostic = json!({"updated_at": now_iso(), "child_pid": child.pid, "action": action,
                        "stalled_seconds": observation.transport_age.round(),
                        "active_jobs": observation.active_jobs,
                        "stall_restarts_last_hour": observation.stall_restarts_last_hour,
                        "last_transport_error": transport["last_transport_error"],
                        "publication_backlog_pending": transport["publication_backlog_pending"]});
                    let _ = crate::native::write_atomic(&paths.diagnostic, diagnostic.to_string().as_bytes());
                    if self.attention != Some(action) {
                        let result = raise_stall(&diagnostic, &paths.diagnostic);
                        log.write("transport_stalled", json!({"action": action, "attention": result}));
                        if !result.starts_with("record_locked") && !result.starts_with("write_failed") {
                            self.attention = Some(action);
                        }
                    }
                    if action == "child_restart" {
                        self.restarts.push(Instant::now());
                        return Outcome::Restart("transport_stalled");
                    }
                }
            }
            std::thread::sleep(POLL);
        }
    }
}

/// The scheduled-task supervisor loop. Returns the process exit code.
pub fn supervise(runtime: &Path, settings: Settings) -> i32 {
    if !acquire_mutex(SUPERVISOR_MUTEX) {
        return 0;
    }
    let paths = Paths::new(runtime);
    let log = Log::new("supervisor.jsonl", 5 * 1024 * 1024);
    let signature = own_signature();
    let mut monitor = Monitor { settings, restarts: Vec::new(), attention: None };
    let mut backoff = 1u64;
    log.write("supervisor_started", json!({"runtime": paths.runtime, "implementation": "native-rust"}));
    loop {
        if paths.stop.exists() {
            write_supervisor_heartbeat(&paths, None, "stopped");
            log.write("supervisor_stopped", json!({"reason": "supervisor_stop_requested"}));
            return 0;
        }
        // An active handover was admitted with no running child. Recover its
        // retained identity before trusting launch metadata it may have changed.
        let adopted = if qualified_handover::needs_recovery(&paths.runtime) { None } else {
            Launch::read(&paths.launch).ok()
                .and_then(|launch| adopt(&paths, &launch).map(|child| (launch, child)))
        };
        let (launch, child) = match adopted {
            Some((launch, child)) => {
                log.write("child_adopted", json!({"child_pid": child.pid}));
                (launch, child)
            }
            None => match start_child(&paths, &log) {
                Ok((launch, child)) => {
                    log.write("child_started", json!({"child_pid": child.pid, "executable": launch.exe}));
                    (launch, child)
                }
                Err(error) => {
                    let unresolved = qualified_handover::needs_recovery(&paths.runtime) || paths.pending.exists();
                    let state = if unresolved { "handover_unresolved" } else { "start_failed" };
                    let event = if unresolved { "qualified_handover_launch_refused" }
                        else if error.starts_with("native_launch_") { "launch_invalid" }
                        else { "child_start_failed" };
                    write_supervisor_heartbeat(&paths, None, state);
                    log.write(event, json!({"error":error,"backoff_seconds":backoff}));
                    std::thread::sleep(Duration::from_secs(backoff));
                    backoff = (backoff * 2).min(MAX_BACKOFF_SECONDS);
                    continue;
                }
            },
        };
        let began = Instant::now();
        match monitor.run(&paths, &child, &signature, &log) {
            Outcome::Stop => {
                stop_child(&launch, &child, &log, "supervisor_stop_requested");
                write_supervisor_heartbeat(&paths, None, "stopped");
                log.write("supervisor_stopped", json!({"reason": "supervisor_stop_requested"}));
                return 0;
            }
            Outcome::Handover => {
                write_supervisor_heartbeat(&paths, Some(child.pid), "handover");
                log.write("supervisor_handover", json!({"child_pid": child.pid}));
                return EXIT_HANDOVER;
            }
            Outcome::Qualified => {
                stop_child(&launch, &child, &log, "qualified_handover");
                backoff = 1;
                continue;
            }
            Outcome::Exited(code) => {
                // The next host overwrites host.json. Preserve only a terminal record
                // belonging to this exact exited PID before starting its replacement.
                let terminal = launch.state_dir().and_then(|p| read_json(&p.join("host.json")))
                    .filter(|v| v["pid"].as_u64() == Some(child.pid as u64) && v["status"] == "stopped")
                    .map(|v| json!({"epoch":v["epoch"],"error":v["error"]}));
                log.write("child_exited", json!({"child_pid": child.pid, "exit_code": code,
                    "terminal":terminal,"stderr_path":paths.runtime.join("logs/private/native-host.stderr.log")}));
            },
            Outcome::Restart(reason) => {
                log.write("child_restart_requested", json!({"child_pid": child.pid, "reason": reason}));
                stop_child(&launch, &child, &log, reason);
            }
        }
        if began.elapsed() >= STABLE_RUN {
            backoff = 1;
        } else {
            write_supervisor_heartbeat(&paths, None, "backoff");
            std::thread::sleep(Duration::from_secs(backoff));
            backoff = (backoff * 2).min(MAX_BACKOFF_SECONDS);
        }
    }
}

/// Watchdog health rule: a running supervisor whose heartbeat is fresh.
pub fn supervisor_health(heartbeat: Option<&Value>, max_age: f64, now: f64) -> (bool, String) {
    let Some(data) = heartbeat else { return (false, "supervisor_heartbeat_missing".into()) };
    if data["state"] != "running" {
        return (false, format!("supervisor_state_{}", data["state"].as_str().unwrap_or("unknown")));
    }
    let Some(updated) = iso_epoch(&data["updated_at"]) else { return (false, "supervisor_heartbeat_unparseable".into()) };
    let age = now - updated;
    if age < -5.0 {
        return (false, "supervisor_heartbeat_future".into());
    }
    if age > max_age {
        return (false, "supervisor_heartbeat_stale".into());
    }
    (true, "healthy".into())
}

/// Reconnects the existing managed tunnel when it is definitely stopped.
// Health checks never read credentials, follow redirects, or leave numeric loopback.
// Do not launch the large client-status command every minute when this cheap probe works.
const TUNNEL_RESPONSE_LIMIT: usize = 65536;
fn loopback_address(base: &str) -> Result<SocketAddr> {
    let port = base.trim().strip_prefix("http://127.0.0.1:").ok_or("health_requires_numeric_loopback")?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) { return Err("health_invalid_port".into()); }
    let port: u16 = port.parse().map_err(|_| "health_invalid_port")?;
    if port == 0 { return Err("health_invalid_port".into()); }
    Ok(SocketAddr::from(([127,0,0,1],port)))
}
fn decode_health_response(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > TUNNEL_RESPONSE_LIMIT { return Err("health_response_too_large".into()); }
    let split = bytes.windows(4).position(|w|w==b"\r\n\r\n").ok_or("health_invalid_http")?;
    let header = std::str::from_utf8(&bytes[..split]).map_err(|_|"health_invalid_header")?;
    let first = header.lines().next().ok_or("health_missing_status")?;
    if !(first.starts_with("HTTP/1.1 200 ") || first.starts_with("HTTP/1.0 200 ") || first.starts_with("HTTP/1.1 503 ")) {
        return Err("health_http_not_available".into());
    }
    let mut body = bytes[split+4..].to_vec();
    if header.lines().any(|l|l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked")) {
        let mut tail=body.as_slice();let mut decoded=Vec::new();
        loop {
            let i=tail.windows(2).position(|w|w==b"\r\n").ok_or("health_invalid_chunk")?;
            let size=std::str::from_utf8(&tail[..i]).map_err(|_|"health_invalid_chunk")?.split(';').next().unwrap_or("");
            let n=usize::from_str_radix(size.trim(),16).map_err(|_|"health_invalid_chunk")?;
            tail=&tail[i+2..];
            if n==0 { break; }
            if n>TUNNEL_RESPONSE_LIMIT || tail.len()<n+2 || &tail[n..n+2]!=b"\r\n" || decoded.len()+n>TUNNEL_RESPONSE_LIMIT { return Err("health_invalid_chunk".into()); }
            decoded.extend_from_slice(&tail[..n]);tail=&tail[n+2..];
        }
        body=decoded;
    }
    serde_json::from_slice(&body).map_err(|_|"health_invalid_json".into())
}
fn local_tunnel_health(file: &Path) -> Result<Value> {
    let base=fs::read_to_string(file).map_err(|_|"health_url_file_unavailable")?;
    if base.len()>128 {return Err("health_url_too_large".into());}
    let address=loopback_address(&base)?;
    let mut stream=TcpStream::connect_timeout(&address,Duration::from_millis(750)).map_err(|_|"health_connect_unavailable")?;
    stream.set_read_timeout(Some(Duration::from_millis(1000))).map_err(|e|e.to_string())?;
    stream.set_write_timeout(Some(Duration::from_millis(500))).map_err(|e|e.to_string())?;
    write!(stream,"GET /health?details=true HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n").map_err(|_|"health_write_failed")?;
    let mut bytes=Vec::new();stream.take((TUNNEL_RESPONSE_LIMIT+1) as u64).read_to_end(&mut bytes).map_err(|_|"health_read_failed")?;
    decode_health_response(&bytes)
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum TunnelHealth { Healthy, Starting, Retrying, Stalled, Unknown }
fn tunnel_health(snapshot: &Value, now: f64) -> TunnelHealth {
    if snapshot["schema_version"]!=1 || snapshot["runtime"]["instance_id"].as_str().is_none() {return TunnelHealth::Unknown;}
    let age=iso_epoch(&snapshot["snapshot_at"]).map(|x|now-x);
    if age.is_none_or(|x|!(-5.0..=10.0).contains(&x)){return TunnelHealth::Unknown;}
    let started=iso_epoch(&snapshot["runtime"]["started_at"]);
    let cp=&snapshot["components"]["control-plane"]["details"];
    let success=iso_epoch(&cp["last_success"]);
    if snapshot["live"]==true && snapshot["ready"]==true && success.is_some_and(|x|(-5.0..=90.0).contains(&(now-x))){return TunnelHealth::Healthy;}
    if started.is_some_and(|x|(-5.0..90.0).contains(&(now-x))){return TunnelHealth::Starting;}
    // Active retries indicate connectivity/provider failure, not a dead process.
    // Let the client retry; do not churn the connection or create new credentials.
    if iso_epoch(&cp["last_attempt"]).is_some_and(|x|(-5.0..=90.0).contains(&(now-x))) {return TunnelHealth::Retrying;}
    if started.is_some_and(|x|now-x>=90.0) {TunnelHealth::Stalled}else{TunnelHealth::Unknown}
}
// The client's status CLI can itself wait on a frozen health server. Its private
// managed registry is a fallback observation, never authority without live PID/image/time checks.
fn managed_tunnel_state(registry:&Path, alias:&str, tunnel_id:&str, client:&Path)->Option<Value>{
    if fs::metadata(registry).ok()?.len()>65536{return None;}
    let all=read_json(registry)?;let row=&all[alias];
    if row["alias"]!=alias||row["tunnel_id"]!=tunnel_id||row["profile_name"]!=alias||row["mode"]!="process" {return None;}
    let pid=u32::try_from(row["pid"].as_u64()?).ok()?;
    if pid==0{return None;}
    let process=match Proc::open(pid){Some(p)=>p,None=>{if unsafe{GetLastError()}==87{return Some(json!({"process_running":false,"tunnel_id":tunnel_id,"process":row}));}return None;}};
    if !process.running(){return Some(json!({"process_running":false,"tunnel_id":tunnel_id,"process":row}));}
    if !same_path(&process.image()?,client)||(iso_epoch(&row["started_at"])?-process.created()?).abs()>=3.0{return None;}
    Some(json!({"process_running":true,"tunnel_id":tunnel_id,"process":row}))
}

fn tunnel_recovery(paths: &Paths, log: &Log) {
    let Some(config) = read_json(&paths.tunnel) else { return };
    if config["enabled"] != Value::Bool(true) || paths.stop.exists() { return; }
    if let Some(marker)=config["pause_marker"].as_str(){if paths.runtime.join(marker).exists(){return;}}
    let alias=config["alias"].as_str().unwrap_or_default();let tunnel_id=config["tunnel_id"].as_str().unwrap_or_default();
    if alias!="runner-direct-mcp" || !tunnel_id.starts_with("tunnel_") || tunnel_id.len()!=39 {log.write("tunnel_recovery_bad_identity",json!({}));return;}
    let client=PathBuf::from(config["client"].as_str().unwrap_or_default());
    let profile_dir=PathBuf::from(config["profile_dir"].as_str().unwrap_or_default());
    let runtime_key=PathBuf::from(config["runtime_key"].as_str().unwrap_or_default());
    let launch=match Launch::read(&paths.launch){Ok(x)=>x,Err(e)=>{log.write("tunnel_recovery_native_launch_invalid",json!({"error":e}));return;}};
    if !client.is_absolute() || !client.is_file() || !runtime_key.is_file() || !profile_dir.join(format!("{alias}.yaml")).is_file(){log.write("tunnel_recovery_existing_files_missing",json!({}));return;}
    let state_path=paths.runtime.join("control/runner_tunnel_health.json");
    let prior=read_json(&state_path).unwrap_or(Value::Null);let now=now_epoch();
    let health_file=config["health_url_file"].as_str().map(PathBuf::from)
        .or_else(||std::env::var_os("USERPROFILE").map(|h|PathBuf::from(h).join(".local/state/tunnel-client/health").join(format!("{alias}.url"))));
    let snapshot=health_file.as_ref().and_then(|p|local_tunnel_health(p).ok());
    let verdict=snapshot.as_ref().map(|v|tunnel_health(v,now)).unwrap_or(TunnelHealth::Unknown);
    let instance=snapshot.as_ref().and_then(|v|v["runtime"]["instance_id"].as_str()).unwrap_or("");
    if matches!(verdict,TunnelHealth::Healthy|TunnelHealth::Starting|TunnelHealth::Retrying){
        let record=json!({"schema":1,"at":now_iso(),"alias":alias,"state":format!("{verdict:?}"),"instance_id":instance,"failures":0,
            "last_success":snapshot.as_ref().map(|v|v["components"]["control-plane"]["details"]["last_success"].clone()),"large_status_process_started":false});
        let _=crate::native::write_atomic(&state_path,record.to_string().as_bytes());return;
    }
    let args=["runtimes","status",alias,"--json"].map(String::from).to_vec();
    let registry=std::env::var_os("USERPROFILE").map(|h|PathBuf::from(h).join(".local/state/tunnel-client/processes.yaml"));
    let known=registry.as_ref().and_then(|p|managed_tunnel_state(p,alias,tunnel_id,&client));
    let state=if let Some(state)=known{state}else{match run_hidden(&client,&args,Duration::from_secs(12)){
        Ok((Some(0),stdout))=>match serde_json::from_str::<Value>(&stdout){Ok(x)=>x,Err(_)=>{log.write("tunnel_status_invalid",json!({}));return;}},
        _=>{log.write("tunnel_status_unavailable",json!({}));return;}
    }};
    if !(state["tunnel_id"].is_null() || state["tunnel_id"]==tunnel_id){log.write("tunnel_recovery_identity_mismatch",json!({}));return;}
    if state["process_running"]==true {
        let row=&state["process"];
        let Some(pid)=row["pid"].as_u64().filter(|p|*p<=u32::MAX as u64).map(|p|p as u32)else{return;};
        let Some(process)=Proc::open(pid)else{return;};
        let exact=process.image().is_some_and(|p|same_path(&p,&client))
            && row["alias"]==alias && row["tunnel_id"]==tunnel_id
            && row["profile_name"]==alias
            && iso_epoch(&row["started_at"]).zip(process.created()).is_some_and(|(a,b)|(a-b).abs()<3.0);
        if !exact {log.write("tunnel_recovery_process_identity_unverified",json!({"pid":pid}));return;}
        let same=prior["pid"].as_u64()==Some(pid as u64) && prior["started_at"]==row["started_at"];
        let failures=if same {prior["failures"].as_u64().unwrap_or(0).saturating_add(1)} else {1};
        let first=if same {prior["first_failure"].as_f64().unwrap_or(now)}else{now};
        let last_recovery=prior["last_recovery"].as_f64().unwrap_or(0.0);
        let record=json!({"schema":1,"at":now_iso(),"alias":alias,"state":format!("{verdict:?}"),"pid":pid,"started_at":row["started_at"],"failures":failures,"first_failure":first,"last_recovery":last_recovery});
        let _=crate::native::write_atomic(&state_path,record.to_string().as_bytes());
        if failures<2 || now-first<15.0 || now-last_recovery<120.0 {return;}
        if let Some(s)=&snapshot {
            let active=s["components"]["dispatcher"]["details"]["active"].as_u64().unwrap_or(0);
            if active>0 && now-first<180.0 {log.write("tunnel_recovery_inflight_deferred",json!({"pid":pid}));return;}
        }
        // End only this identity-verified transport process. The resident owns jobs,
        // which are never cancelled/replayed by loss or recovery of this frontend.
        process.terminate();process.wait(Duration::from_secs(5));
        log.write("tunnel_stalled_process_recovered",json!({"pid":pid,"observations":failures,"reason":format!("{verdict:?}")}));
        let record=json!({"schema":1,"at":now_iso(),"alias":alias,"state":"recovering","last_recovery":now,"failures":0});
        let _=crate::native::write_atomic(&state_path,record.to_string().as_bytes());
        let stopped=registry.as_ref().and_then(|p|managed_tunnel_state(p,alias,tunnel_id,&client))
            .or_else(||run_hidden(&client,&args,Duration::from_secs(12)).ok().and_then(|(c,s)|if c==Some(0){serde_json::from_str::<Value>(&s).ok()}else{None}));
        if stopped.as_ref().is_none_or(|v|v["process_running"]!=false){return;}
    } else if state["process_running"]!=false {return;}
    let slash=|p:&Path|p.to_string_lossy().replace('\\',"/");
    let mcp_command=[slash(&launch.exe),"proxy".into(),"--config".into(),slash(&launch.config)].iter().map(|a|quote_arg(a)).collect::<Vec<_>>().join(" ");
    let connect_args=vec!["runtimes".into(),"connect".into(),"--alias".into(),alias.into(),"--tunnel-id".into(),tunnel_id.into(),
        "--admin-profile".into(),"default".into(),"--profile".into(),alias.into(),"--profile-dir".into(),slash(&profile_dir),
        "--runtime-api-key".into(),format!("file:{}",slash(&runtime_key)),"--mcp-command".into(),mcp_command];
    let result=run_hidden(&client,&connect_args,Duration::from_secs(45));
    log.write("tunnel_recovery_connect",json!({"result":match result {Ok((code,_))=>json!({"exit_code":code}),Err(e)=>json!({"error":e})}}));
}

/// The scheduled watchdog: restarts the service task when the supervisor is unhealthy.
pub fn watchdog(runtime: &Path, task_name: &str, max_age_seconds: f64) -> i32 {
    if !acquire_mutex(WATCHDOG_MUTEX) {
        return 0;
    }
    let paths = Paths::new(runtime);
    let log = Log::new("watchdog.jsonl", 2 * 1024 * 1024);
    if paths.stop.exists() {
        log.write("operator_pause_noop", json!({}));
        return 0;
    }
    let max_age = max_age_seconds.max(30.0);
    let (healthy, reason) = supervisor_health(read_json(&paths.supervisor_heartbeat).as_ref(), max_age, now_epoch());
    if healthy {
        log.write("healthy_noop", json!({}));
        tunnel_recovery(&paths, &log);
        return 0;
    }
    let started = run_hidden(Path::new("schtasks.exe"), &["/Run".into(), "/TN".into(), task_name.into()], Duration::from_secs(30));
    log.write("service_task_started", json!({"reason": reason, "task": task_name, "result": match &started {
        Ok((code, _)) => json!({"exit_code": code}),
        Err(error) => json!({"error": error}),
    }}));
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(1));
        if paths.stop.exists() {
            log.write("operator_pause_during_recovery", json!({}));
            return 0;
        }
        if supervisor_health(read_json(&paths.supervisor_heartbeat).as_ref(), max_age, now_epoch()).0 {
            log.write("recovered", json!({}));
            return 0;
        }
    }
    log.write("recovery_unconfirmed", json!({}));
    0
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn number(args: &[String], name: &str, default: f64) -> f64 {
    flag(args, name).and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// runner-supervisor [--version | supervise --runtime R [...] | watchdog --runtime R --task-name T --max-age-seconds N]
pub fn cli(args: &[String]) -> i32 {
    let default_runtime = || {
        std::env::current_exe().ok().and_then(|exe| exe.parent()?.parent().map(Path::to_path_buf)).unwrap_or_default()
    };
    let runtime = flag(args, "--runtime").map(PathBuf::from).unwrap_or_else(default_runtime);
    match args.first().map(String::as_str) {
        Some("--version") => {
            println!("runner-supervisor {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Some("supervise") => {
            let d = Settings::default();
            supervise(&runtime, Settings {
                heartbeat_timeout: number(args, "--heartbeat-timeout-seconds", d.heartbeat_timeout),
                startup_grace: number(args, "--startup-grace-seconds", d.startup_grace),
                transport_stall: number(args, "--transport-stall-seconds", d.transport_stall),
                max_stall_restarts_per_hour: number(args, "--max-stall-restarts-per-hour", d.max_stall_restarts_per_hour as f64) as usize,
            })
        }
        Some("watchdog") => watchdog(
            &runtime,
            &flag(args, "--task-name").unwrap_or_else(|| "Runner V3 Service".into()),
            number(args, "--max-age-seconds", 45.0),
        ),
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(runtime: f64, heartbeat_age: Option<f64>, active_jobs: usize, transport_age: f64, restarts: usize) -> Observation {
        Observation { runtime, heartbeat_age, active_jobs, transport_age, stall_restarts_last_hour: restarts }
    }

    #[test]
    fn judge_follows_policy() {
        let s = Settings::default();
        assert_eq!(judge(&s, &obs(10.0, None, 0, 9999.0, 0)), Verdict::Healthy);
        assert_eq!(judge(&s, &obs(120.0, None, 0, 1.0, 0)), Verdict::Restart("runner_heartbeat_missing"));
        assert_eq!(judge(&s, &obs(120.0, Some(181.0), 0, 1.0, 0)), Verdict::Restart("runner_heartbeat_stale"));
        // A transport that keeps cycling, even through errors, is never restarted.
        assert_eq!(judge(&s, &obs(5000.0, Some(2.0), 0, 30.0, 0)), Verdict::Healthy);
        assert_eq!(judge(&s, &obs(5000.0, Some(2.0), 2, 700.0, 0)), Verdict::TransportStalled("waiting_for_active_jobs"));
        assert_eq!(judge(&s, &obs(5000.0, Some(2.0), 0, 700.0, 3)), Verdict::TransportStalled("fail_closed_restart_budget_exhausted"));
        assert_eq!(judge(&s, &obs(5000.0, Some(2.0), 0, 700.0, 1)), Verdict::TransportStalled("child_restart"));
    }

    #[test]
    fn quote_arg_matches_list2cmdline() {
        assert_eq!(quote_arg("plain"), "plain");
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(quote_arg("a b"), "\"a b\"");
        assert_eq!(quote_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_arg(r"C:\x y\"), r#""C:\x y\\""#);
    }

    #[test]
    fn supervisor_health_rules() {
        let now = now_epoch();
        let fresh = json!({"state": "running", "updated_at": now_iso()});
        assert!(supervisor_health(Some(&fresh), 45.0, now + 1.0).0);
        assert!(!supervisor_health(Some(&fresh), 45.0, now + 60.0).0);
        assert!(!supervisor_health(Some(&json!({"state": "backoff", "updated_at": now_iso()})), 45.0, now).0);
        assert!(!supervisor_health(None, 45.0, now).0);
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        paths: Paths,
        launch: Launch,
        log: Log,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        fs::create_dir_all(runtime.join("native-mcp")).unwrap();
        let exe = runtime.join("native-mcp").join("runner-mcp.exe");
        fs::write(&exe, b"old binary").unwrap();
        let config = runtime.join("native-mcp").join("config.production.json");
        fs::write(&config, b"{}").unwrap();
        fs::write(runtime.join(".runner_native_launch.json"), json!({"schema_version":1,
            "enabled":true,"executable":exe,"config":config}).to_string()).unwrap();
        fs::write(runtime.join("watched.py"), b"old source").unwrap();
        let log = Log { path: dir.path().join("log.jsonl"), max_bytes: 1 << 20 };
        Fixture { paths: Paths::new(&runtime), launch: Launch { exe, config }, log, _dir: dir }
    }

    fn hash(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn write_pending(f: &Fixture, binary_bytes: &[u8], declared: &str, source_path: &str) {
        let staging = f.paths.runtime.parent().unwrap().join("staging");
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("runner-mcp.exe"), binary_bytes).unwrap();
        fs::write(staging.join("watched.py"), b"new source").unwrap();
        let pending = json!({"binary": staging.join("runner-mcp.exe"), "sha256": declared,
            "sources": [{"path": source_path, "source": staging.join("watched.py"),
                "sha256": hash(b"new source"), "previous_sha256": hash(b"old source")}]});
        fs::write(&f.paths.pending, pending.to_string()).unwrap();
    }

    #[test]
    fn apply_pending_installs_and_rerun_is_noop() {
        let f = fixture();
        write_pending(&f, b"new binary", &hash(b"new binary"), "watched.py");
        assert!(matches!(qualified_handover::apply(&f.paths.runtime, &f.paths.pending, |_| {}).unwrap(),
            qualified_handover::Outcome::Applied(_)));
        assert_eq!(fs::read(&f.launch.exe).unwrap(), b"new binary");
        assert_eq!(fs::read(f.launch.exe.with_extension("previous-qualified.exe")).unwrap(), b"old binary");
        assert_eq!(fs::read(f.paths.runtime.join("watched.py")).unwrap(), b"new source");
        assert!(f.paths.pending.with_file_name("pending-qualified.applied.json").exists());
        assert!(matches!(qualified_handover::apply(&f.paths.runtime, &f.paths.pending, |_| {}).unwrap(),
            qualified_handover::Outcome::Unchanged));
        assert_eq!(fs::read(&f.launch.exe).unwrap(), b"new binary");
    }

    #[test]
    fn apply_pending_rejects_bad_hash_and_escaping_path() {
        for (declared, path) in [(hash(b"other"), "watched.py"), (hash(b"new binary"), "../outside.py")] {
            let f = fixture();
            write_pending(&f, b"new binary", &declared, path);
            assert!(matches!(qualified_handover::apply(&f.paths.runtime, &f.paths.pending, |_| {}).unwrap(),
                qualified_handover::Outcome::Rejected { .. }));
            assert_eq!(fs::read(&f.launch.exe).unwrap(), b"old binary");
            assert_eq!(fs::read(f.paths.runtime.join("watched.py")).unwrap(), b"old source");
            assert!(!f.paths.pending.exists());
            let rejected = fs::read_dir(f.paths.pending.parent().unwrap()).unwrap()
                .filter_map(|e| e.ok()).any(|e| e.file_name().to_string_lossy().starts_with("pending-qualified.rejected-"));
            assert!(rejected);
        }
    }

    #[test]
    fn legacy_stage_obstruction_cannot_publish_a_mixed_generation() {
        let f = fixture();
        write_pending(&f, b"new binary", &hash(b"new binary"), "watched.py");
        // A real filesystem error after the old implementation installed its
        // first source. No live process or synthetic success response is used.
        fs::create_dir(f.launch.exe.with_extension("qualified-new")).unwrap();
        // The new transaction uses its private, fully staged bundle. The old
        // staging obstruction is left intact and no longer splits publication.
        assert!(matches!(qualified_handover::apply(&f.paths.runtime, &f.paths.pending, |_| {}).unwrap(),
            qualified_handover::Outcome::Applied(_)));
        assert_eq!(fs::read(&f.launch.exe).unwrap(), b"new binary");
        assert_eq!(fs::read(f.paths.runtime.join("watched.py")).unwrap(), b"new source");
        assert!(f.launch.exe.with_extension("qualified-new").is_dir());
    }

    #[test]
    fn unresolved_journal_refuses_the_supervisor_spawn_path() {
        let f = fixture();
        let directory = f.paths.runtime.join("delivery/native-handover");
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("active.json"), b"{invalid journal").unwrap();
        let result = start_child(&f.paths, &f.log);
        assert!(matches!(result, Err(error) if error == "qualified_recovery_journal_invalid"));
        // The real spawn function creates this log before it starts a process.
        // Its absence proves the caller never reached that effect.
        assert!(!f.paths.runtime.join("logs/private/native-host.stderr.log").exists());
        assert_eq!(fs::read(&f.launch.exe).unwrap(), b"old binary");
    }
}

#[cfg(test)]
mod availability_regressions {
    use super::*;
    fn health(now:f64)->Value {json!({"schema_version":1,"snapshot_at":chrono::DateTime::from_timestamp(now as i64,0).unwrap().to_rfc3339(),
      "live":true,"ready":true,"runtime":{"instance_id":"fixture","started_at":chrono::DateTime::from_timestamp((now-300.0) as i64,0).unwrap().to_rfc3339()},
      "components":{"control-plane":{"details":{"last_success":chrono::DateTime::from_timestamp((now-5.0) as i64,0).unwrap().to_rfc3339(),"last_attempt":chrono::DateTime::from_timestamp((now-5.0) as i64,0).unwrap().to_rfc3339()}}}})}
    #[test]fn healthy_means_polling_not_just_a_pid(){let h=health(1000.0);assert_eq!(tunnel_health(&h,1000.0),TunnelHealth::Healthy);}
    #[test]fn alive_but_frozen_is_detected(){let mut h=health(1000.0);h["components"]["control-plane"]["details"]["last_success"]=json!("1970-01-01T00:00:01Z");h["components"]["control-plane"]["details"]["last_attempt"]=json!("1970-01-01T00:00:01Z");assert_eq!(tunnel_health(&h,1000.0),TunnelHealth::Stalled);}
    #[test]fn live_network_retries_are_not_a_restart_loop(){let mut h=health(1000.0);h["ready"]=json!(false);h["components"]["control-plane"]["details"]["last_success"]=json!(null);assert_eq!(tunnel_health(&h,1000.0),TunnelHealth::Retrying);}
    #[test]fn startup_gets_its_own_grace(){let mut h=health(1000.0);h["ready"]=json!(false);h["runtime"]["started_at"]=json!("1970-01-01T00:16:30Z");assert_eq!(tunnel_health(&h,1000.0),TunnelHealth::Starting);}
    #[test]fn stale_snapshot_is_not_accepted(){assert_eq!(tunnel_health(&health(1000.0),1100.0),TunnelHealth::Unknown);assert_eq!(tunnel_health(&json!({}),1000.0),TunnelHealth::Unknown);}
    #[test]fn refuses_external_urls_and_redirect_injection(){for u in ["https://127.0.0.1:1","http://evil.example:1","http://localhost:1","http://127.0.0.1:1/path","http://127.0.0.1:1\r\nX: 1","http://127.0.0.1:0","http://127.0.0.1:65536"]{assert!(loopback_address(u).is_err(),"{u}");}assert!(loopback_address("http://127.0.0.1:55472\n").is_ok());}
    #[test]fn accepts_bounded_plain_and_chunked_health(){assert_eq!(decode_health_response(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}").unwrap(),json!({"a":1}));assert_eq!(decode_health_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"a\":1}\r\n0\r\n\r\n").unwrap(),json!({"a":1}));}
    #[test]fn malformed_health_and_redirects_fail_without_credentials(){for b in [b"HTTP/1.1 302 Found\r\n\r\n{}".as_slice(),b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffff\r\nx",b"HTTP/1.1 200 OK\r\n\r\nnot-json"]{assert!(decode_health_response(b).is_err());}assert!(decode_health_response(&vec![0;TUNNEL_RESPONSE_LIMIT+1]).is_err());}
    #[test]fn local_health_uses_real_http_without_status_subprocess(){use std::net::TcpListener;let listener=TcpListener::bind("127.0.0.1:0").unwrap();let addr=listener.local_addr().unwrap();let task=std::thread::spawn(move||{let(mut s,_)=listener.accept().unwrap();let mut buf=[0;2048];let n=s.read(&mut buf).unwrap();assert!(std::str::from_utf8(&buf[..n]).unwrap().starts_with("GET /health?details=true "));s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"a\":1}").unwrap();});let temp=tempfile::tempdir().unwrap();let p=temp.path().join("url");fs::write(&p,format!("http://{addr}")).unwrap();assert_eq!(local_tunnel_health(&p).unwrap(),json!({"a":1}));task.join().unwrap();}
    #[test]fn frozen_status_fallback_checks_the_actual_native_process(){
        let d=tempfile::tempdir().unwrap();let f=d.path().join("processes.yaml");let exe=std::env::current_exe().unwrap();let p=Proc::open(std::process::id()).unwrap();
        let started=chrono::DateTime::from_timestamp_millis((p.created().unwrap()*1000.0)as i64).unwrap().to_rfc3339();
        let row=json!({"alias":"runner-direct-mcp","profile_name":"runner-direct-mcp","tunnel_id":"tunnel_fixture","mode":"process","pid":std::process::id(),"started_at":started});
        fs::write(&f,json!({"runner-direct-mcp":row}).to_string()).unwrap();
        assert_eq!(managed_tunnel_state(&f,"runner-direct-mcp","tunnel_fixture",&exe).unwrap()["process_running"],true);
        assert!(managed_tunnel_state(&f,"runner-direct-mcp","different_tunnel",&exe).is_none());
        assert!(managed_tunnel_state(&f,"runner-direct-mcp","tunnel_fixture",Path::new("C:/different.exe")).is_none());
    }
    #[test]fn reused_pid_or_malformed_registry_never_authorises_a_recovery(){
        let d=tempfile::tempdir().unwrap();let f=d.path().join("processes.yaml");let exe=std::env::current_exe().unwrap();
        let row=json!({"alias":"runner-direct-mcp","profile_name":"runner-direct-mcp","tunnel_id":"tunnel_fixture","mode":"process","pid":std::process::id(),"started_at":"2000-01-01T00:00:00Z"});
        fs::write(&f,json!({"runner-direct-mcp":row}).to_string()).unwrap();assert!(managed_tunnel_state(&f,"runner-direct-mcp","tunnel_fixture",&exe).is_none());
        fs::write(&f,"not-json").unwrap();assert!(managed_tunnel_state(&f,"runner-direct-mcp","tunnel_fixture",&exe).is_none());
    }

}
