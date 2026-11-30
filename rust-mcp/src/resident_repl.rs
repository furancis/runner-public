//! Resident JavaScript REPL: one engine inside the Runner process, shared by every client.
//!
//! Each task gets its own QuickJS runtime on its own thread, with bindings kept between cells.
//! No Node process is started per session. Cells reach the host only through `runner.call`, which
//! exposes read tools (including configured browser/desktop observations) and, on authenticated
//! Linux requests, bounded file writes and commands admitted by the existing resident scheduler.
//!
//! No memory or time limit is imposed here. A runaway cell blocks only its own task, and
//! `cancel` interrupts it.
//!
//! Owner-restart recovery: the production engine journals every committed cell (completed,
//! not cancelled or closed) per task. When a task's first cell arrives in a new owner generation
//! (service restart, crash), the journal is replayed into the fresh runtime before that cell, so
//! `let`/`const`/function bindings come back exactly. Replay is effect-free toward the host: the
//! replay bridge only reaches read-only tools, so replayed reads observe current state. A cell that was
//! running when the owner died is never replayed; the result reports it as `in_flight_at_owner_loss`.
//! `close` deletes the journal; owner shutdown keeps it.
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

/// Host bridge: (tool name, arguments) → tool result. Supplied by the server per evaluation.
pub type Bridge = Arc<dyn Fn(&str, Value) -> Result<Value, String> + Send + Sync>;
pub(crate) type EffectBridge = Arc<dyn Fn(&str, Value, &CellControl) -> Result<Value, String> + Send + Sync>;
pub(crate) type RequestCancelled = Arc<dyn Fn() -> bool + Send + Sync>;

pub(crate) struct CellControl {
    cancel: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    request_cancelled: Option<RequestCancelled>,
}
impl CellControl {
    pub(crate) fn interrupted(&self) -> bool {
        self.cancel.load(Ordering::SeqCst) || self.closed.load(Ordering::SeqCst)
            || self.request_cancelled.as_ref().is_some_and(|check| check())
    }
    pub(crate) fn stop(&self) { self.cancel.store(true, Ordering::SeqCst); }
}

type EffectSlot = (EffectBridge, Arc<CellControl>);

const PRELUDE: &str = r#"
(() => {
  const fmt = (v) => typeof v === 'string' ? v : (v === undefined ? 'undefined' : (() => { try { const s = JSON.stringify(v); return s === undefined ? String(v) : s; } catch (_) { return String(v); } })());
  const write = (...a) => __runner_write(a.map(fmt).join(' '));
  globalThis.console = { log: write, info: write, warn: write, error: write, debug: write };
  const call = (name, args) => {
    const r = JSON.parse(__runner_call(String(name), JSON.stringify(args === undefined ? {} : args)));
    if (r.error !== undefined) throw new Error(r.error);
    return r.result;
  };
  globalThis.runner = { call, tools: () => call('__tools', {}) };
  globalThis.browser = {
    tabs: (a) => call('browser_tabs', a), observe: (a) => call('browser_observe', a),
    screenshot: (a) => call('browser_screenshot', a),
  };
  globalThis.desktop = { windows: (a) => call('computer_windows', a), observe: (a) => call('computer_observe', a) };
})();
"#;

enum Cmd {
    Eval { code: String, bridge: Bridge, effects: Option<EffectBridge>,
        request_cancelled: Option<RequestCancelled>, reply: mpsc::Sender<Value> },
}

struct Session {
    tx: mpsc::Sender<Cmd>,
    cancel: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    created: Instant,
    cells: Arc<Mutex<u64>>,
}

#[derive(Default)]
struct EngineState {
    sessions: HashMap<String, Session>,
    workers: Vec<std::thread::JoinHandle<()>>,
    stopping: bool,
}

impl EngineState {
    fn reap_finished(&mut self) {
        let mut i = 0;
        while i < self.workers.len() {
            if self.workers[i].is_finished() {
                let _ = self.workers.swap_remove(i).join();
            } else {
                i += 1;
            }
        }
    }
}

#[derive(Default)]
pub struct Engine {
    state: Mutex<EngineState>,
    shutdown_join: Mutex<()>,
    journal_dir: Option<PathBuf>,
}

pub fn global() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let dir = std::env::var_os("RUNNER_RESIDENT_REPL_JOURNAL").map(PathBuf::from).or_else(||
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state/runner/resident-repl")));
        Engine::with_journal(dir)
    })
}

/// Per-task journal files: committed cells (JSON lines) and the cell in flight.
#[derive(Clone)]
struct Journal { cells: PathBuf, pending: PathBuf }

impl Journal {
    fn for_task(dir: &std::path::Path, task: &str) -> Journal {
        use sha2::Digest;
        let id = hex(&sha2::Sha256::digest(task.as_bytes()));
        Journal { cells: dir.join(format!("{id}.jsonl")), pending: dir.join(format!("{id}.pending")) }
    }
    fn committed(&self) -> Vec<String> {
        std::fs::read_to_string(&self.cells).unwrap_or_default().lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter_map(|v| v["code"].as_str().map(str::to_string)).collect()
    }
    fn begin(&self, code: &str) {
        use sha2::Digest;
        let _ = std::fs::write(&self.pending, json!({"code_sha256": hex(&sha2::Sha256::digest(code.as_bytes())),
            "owner_pid": std::process::id()}).to_string());
    }
    fn commit(&self, code: &str) {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&self.cells) {
            let _ = writeln!(f, "{}", json!({"code": code}));
            let _ = f.sync_data();
        }
        let _ = std::fs::remove_file(&self.pending);
    }
    fn settle(&self) { let _ = std::fs::remove_file(&self.pending); }
    fn delete(&self) { let _ = std::fs::remove_file(&self.cells); let _ = std::fs::remove_file(&self.pending); }
}

fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

impl Engine {
    /// An engine whose tasks survive owner restarts through a journal in `dir`.
    pub fn with_journal(dir: Option<PathBuf>) -> Engine {
        let journal_dir = dir.filter(|d| std::fs::create_dir_all(d).is_ok());
        Engine { journal_dir, ..Engine::default() }
    }

    fn journal(&self, task: &str) -> Option<Journal> {
        self.journal_dir.as_deref().map(|d| Journal::for_task(d, task))
    }

    /// Evaluates one cell in this owner generation, starting the task on first use.
    /// Blocks the calling thread until the cell finishes; call it off the async executor.
    pub fn eval(&self, task: &str, code: &str, bridge: Bridge) -> Result<Value, String> {
        self.eval_bridged(task, code, bridge, None, None)
    }

    pub(crate) fn eval_bridged(&self, task: &str, code: &str, bridge: Bridge,
        effects: Option<EffectBridge>, request_cancelled: Option<RequestCancelled>) -> Result<Value, String> {
        if task.is_empty() {
            return Err("resident_repl_task_required".into());
        }
        let (reply, rx) = mpsc::channel();
        let cmd = Cmd::Eval { code: code.to_string(), bridge, effects, request_cancelled, reply };
        let closed = {
            let mut state = self.state.lock().map_err(|_| "resident_repl_poisoned")?;
            if state.stopping {
                return Err("resident_repl_owner_stopped".into());
            }
            if !state.sessions.contains_key(task) {
                state.reap_finished();
                let (session, worker) = spawn(task, self.journal(task))?;
                state.workers.push(worker);
                state.sessions.insert(task.to_string(), session);
            }
            // Enqueue under the same lock as task close and owner shutdown.
            // Neither operation can admit a cell into a retired generation.
            let closed = state.sessions[task].closed.clone();
            if state.sessions[task].tx.send(cmd).is_err() {
                state.sessions.remove(task);
                return Err("resident_repl_session_unavailable;cell_not_replayed".into());
            }
            closed
        };
        match rx.recv() {
            Ok(value) => Ok(value),
            Err(_) => {
                let mut state = self.state.lock().map_err(|_| "resident_repl_poisoned")?;
                if state.sessions.get(task).is_some_and(|s| Arc::ptr_eq(&s.closed, &closed)) {
                    state.sessions.remove(task);
                }
                Err("resident_repl_session_ended;cell_not_replayed".into())
            }
        }
    }

    /// Interrupts the task's running cell, or the next one if none is running.
    pub fn cancel(&self, task: &str) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.sessions.get(task).map(|s| s.cancel.store(true, Ordering::SeqCst)).is_some()
    }

    /// Closes this session permanently and interrupts its running cell.
    /// Queued cells are rejected; later evaluations start with fresh bindings.
    pub fn close(&self, task: &str) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let live = match state.sessions.remove(task) {
            Some(s) => {
                s.closed.store(true, Ordering::SeqCst);
                s.cancel.store(true, Ordering::SeqCst);
                true
            }
            None => false,
        };
        // Explicit close invalidates restart recovery for this task.
        let journal = self.journal(task);
        let existed = journal.as_ref().is_some_and(|j| j.cells.exists() || j.pending.exists());
        if let Some(j) = journal { j.delete(); }
        live || existed
    }

    /// Permanently fences this owner's admission and interrupts every session.
    /// Call before queuing a blocking join: eval waiters can occupy that pool.
    pub fn begin_shutdown(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.stopping = true;
        for session in state.sessions.values() {
            session.closed.store(true, Ordering::SeqCst);
            session.cancel.store(true, Ordering::SeqCst);
        }
        state.sessions.clear();
    }

    /// Waits for all worker generations, including sessions closed earlier.
    /// Concurrent callers return only after the same workers have finished.
    pub fn shutdown(&self) {
        self.begin_shutdown();
        let _join = self.shutdown_join.lock().unwrap_or_else(|p| p.into_inner());
        let workers = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut state.workers)
        };
        for worker in workers {
            let _ = worker.join();
        }
    }

    pub fn list(&self) -> Value { self.list_for("") }

    pub(crate) fn list_for(&self, prefix: &str) -> Value {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let mut out: Vec<Value> = state.sessions.iter().filter_map(|(key, s)| {
            let task = key.strip_prefix(prefix)?;
            if task.contains('\0') { return None; }
            Some(json!({
            "task": task,
            "cells": *s.cells.lock().unwrap_or_else(|p| p.into_inner()),
            "age_seconds": s.created.elapsed().as_secs(),
            }))
        }).collect();
        out.sort_by(|a, b| a["task"].as_str().cmp(&b["task"].as_str()));
        json!({"engine": "quickjs", "process_id": std::process::id(), "sessions": out})
    }
}

fn spawn(task: &str, journal: Option<Journal>) -> Result<(Session, std::thread::JoinHandle<()>), String> {
    let (tx, rx) = mpsc::channel::<Cmd>();
    let cancel = Arc::new(AtomicBool::new(false));
    let closed = Arc::new(AtomicBool::new(false));
    let cells = Arc::new(Mutex::new(0u64));
    let (flag, closing, count) = (cancel.clone(), closed.clone(), cells.clone());
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    let worker = std::thread::Builder::new()
        .name(format!("resident-repl-{}", task.chars().take(24).collect::<String>()))
        .spawn(move || run(rx, flag, closing, count, ready_tx, journal))
        .map_err(|e| format!("resident_repl_thread_failed: {e}"))?;
    let started = ready_rx.recv().unwrap_or_else(|_| Err("resident_repl_start_failed".into()));
    if let Err(error) = started {
        let _ = worker.join();
        return Err(error);
    }
    Ok((Session { tx, cancel, closed, created: Instant::now(), cells }, worker))
}

type Shared<T> = std::rc::Rc<std::cell::RefCell<T>>;

fn closed_result() -> Value {
    json!({"ok":false,"closed":true,"error":{"message":"resident_repl_session_closed"}})
}

fn run(rx: mpsc::Receiver<Cmd>, cancel: Arc<AtomicBool>, closed: Arc<AtomicBool>,
    cells: Arc<Mutex<u64>>, ready: mpsc::Sender<Result<(), String>>, journal: Option<Journal>) {
    let control_slot: Shared<Option<Arc<CellControl>>> = Default::default();
    let effect_slot: Shared<Option<EffectSlot>> = Default::default();
    let setup = || -> Result<(rquickjs::Runtime, rquickjs::Context, Shared<Vec<String>>, Shared<Option<Bridge>>), String> {
        let rt = rquickjs::Runtime::new().map_err(|e| e.to_string())?;
        let control = control_slot.clone();
        rt.set_interrupt_handler(Some(Box::new(move ||
            control.borrow().as_ref().is_some_and(|c| c.interrupted()))));
        let ctx = rquickjs::Context::full(&rt).map_err(|e| e.to_string())?;
        let output: Shared<Vec<String>> = Default::default();
        let bridge: Shared<Option<Bridge>> = Default::default();
        let (out, br, control, effects) = (output.clone(), bridge.clone(), control_slot.clone(), effect_slot.clone());
        ctx.with(|ctx| -> rquickjs::Result<()> {
            let g = ctx.globals();
            g.set("__runner_write", rquickjs::Function::new(ctx.clone(), move |s: String| out.borrow_mut().push(s))?)?;
            g.set("__runner_call", rquickjs::Function::new(ctx.clone(), move |name: String, args: String| -> String {
                if control.borrow().as_ref().is_some_and(|c| c.interrupted()) {
                    return json!({"error":"resident_repl_cell_interrupted"}).to_string();
                }
                let Some(bridge) = br.borrow().clone() else { return json!({"error": "resident_repl_bridge_missing"}).to_string() };
                let args = match serde_json::from_str(&args) {
                    Ok(args) => args,
                    Err(_) => return json!({"error":"resident_repl_arguments_invalid"}).to_string(),
                };
                let result = match effects.borrow().as_ref() {
                    Some((effect, control)) => effect(&name, args, control),
                    None => bridge(&name, args),
                };
                match result {
                    Ok(result) => json!({"result": result}).to_string(),
                    Err(e) => json!({"error": e}).to_string(),
                }
            })?)?;
            ctx.eval::<(), _>(PRELUDE)
        }).map_err(|e| e.to_string())?;
        Ok((rt, ctx, output, bridge))
    };
    let (_rt, ctx, output, bridge_slot) = match setup() {
        Ok(v) => { let _ = ready.send(Ok(())); v }
        Err(e) => { let _ = ready.send(Err(e)); return; }
    };
    let mut restore = journal.clone();
    while let Ok(Cmd::Eval { code, bridge, effects, request_cancelled, reply }) = rx.recv() {
        if closed.load(Ordering::SeqCst) {
            let _ = reply.send(closed_result());
            continue;
        }
        let control = Arc::new(CellControl { cancel: cancel.clone(), closed: closed.clone(), request_cancelled });
        if control.request_cancelled.as_ref().is_some_and(|check| check()) {
            let _ = reply.send(json!({"ok":false,"cancelled":true,"error":{"message":"resident_repl_cell_interrupted"}}));
            continue;
        }
        *control_slot.borrow_mut() = Some(control.clone());
        *bridge_slot.borrow_mut() = Some(bridge);
        // First cell of this generation: rebuild the committed state before running it.
        let recovered = restore.take().and_then(|j| {
            let lost: Option<Value> = std::fs::read_to_string(&j.pending).ok().and_then(|s| serde_json::from_str(&s).ok());
            let committed = j.committed();
            if committed.is_empty() && lost.is_none() { return None; }
            let mut failed = Vec::new();
            for (i, cell) in committed.iter().enumerate() {
                let ok = ctx.with(|ctx| ctx.eval::<rquickjs::Value, _>(cell.as_bytes().to_vec()).map(|_| ()).map_err(|e| match e {
                    rquickjs::Error::Exception => exception(&ctx, ctx.catch()),
                    e => json!({"message": e.to_string()}),
                }));
                if let Err(error) = ok { failed.push(json!({"cell": i, "error": error})); }
                if cancel.load(Ordering::SeqCst) || closed.load(Ordering::SeqCst) { break; }
            }
            j.settle();
            *cells.lock().unwrap_or_else(|p| p.into_inner()) = committed.len() as u64;
            let mut r = json!({"replayed_cells": committed.len(), "failed_cells": failed,
                "note": "bindings rebuilt from this task's committed cells after an owner restart; replayed host reads observed current state"});
            if let Some(lost) = lost { r["in_flight_at_owner_loss"] = json!({"code_sha256": lost["code_sha256"], "replayed": false}); }
            Some(r)
        });
        // Install the live capability only after replay, never while rebuilding bindings.
        *effect_slot.borrow_mut() = effects.map(|effect| (effect, control.clone()));
        let started = Instant::now();
        output.borrow_mut().clear();
        if let Some(j) = &journal { j.begin(&code); }
        let (value, error) = ctx.with(|ctx| match ctx.eval::<rquickjs::Value, _>(code.as_bytes().to_vec()) {
            Ok(v) => (render(&ctx, v), Value::Null),
            Err(rquickjs::Error::Exception) => (Value::Null, exception(&ctx, ctx.catch())),
            Err(e) => (Value::Null, json!({"message": e.to_string()})),
        });
        *effect_slot.borrow_mut() = None;
        *bridge_slot.borrow_mut() = None;
        *control_slot.borrow_mut() = None;
        let interrupted = cancel.swap(false, Ordering::SeqCst)
            || control.request_cancelled.as_ref().is_some_and(|check| check());
        *cells.lock().unwrap_or_else(|p| p.into_inner()) += 1;
        let mut result = json!({
            "ok": error.is_null() && !interrupted,
            "output": output.borrow().clone(),
            "value": value,
            "elapsed_ms": started.elapsed().as_secs_f64() * 1000.0,
        });
        let committed = error.is_null() && !interrupted && !closed.load(Ordering::SeqCst);
        if let Some(j) = &journal { if committed { j.commit(&code) } else { j.settle() } }
        if let Some(r) = recovered { result["recovered"] = r; }
        if !error.is_null() { result["error"] = error; }
        if interrupted { result["cancelled"] = json!(true); }
        if closed.load(Ordering::SeqCst) {
            result["ok"] = json!(false);
            result["closed"] = json!(true);
            result["cancelled"] = json!(true);
            result["error"] = closed_result()["error"].clone();
        }
        let _ = reply.send(result);
    }
}

fn render<'js>(ctx: &rquickjs::Ctx<'js>, v: rquickjs::Value<'js>) -> Value {
    if v.is_undefined() { return Value::Null; }
    if let Some(s) = v.as_string() { return json!(s.to_string().unwrap_or_default()); }
    match ctx.json_stringify(v.clone()) {
        Ok(Some(s)) => s.to_string().ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null),
        _ => json!(format!("{v:?}")),
    }
}

fn exception<'js>(ctx: &rquickjs::Ctx<'js>, v: rquickjs::Value<'js>) -> Value {
    if let Some(e) = v.as_exception() {
        return json!({"message": e.message().unwrap_or_default(), "stack": e.stack().unwrap_or_default()});
    }
    json!({"message": render(ctx, v)})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none() -> Bridge { Arc::new(|_, _| Err("no_bridge_in_test".into())) }

    #[test]
    fn bindings_persist_and_tasks_are_isolated() {
        let e = Engine::default();
        assert_eq!(e.eval("a", "let x = 41; x + 1", none()).unwrap()["value"], 42);
        assert_eq!(e.eval("a", "x * 2", none()).unwrap()["value"], 82);
        let other = e.eval("b", "typeof x", none()).unwrap();
        assert_eq!(other["value"], "undefined", "task b must not see task a's bindings");
    }

    #[test]
    fn console_output_errors_and_objects() {
        let e = Engine::default();
        let r = e.eval("t", "console.log('hi', {a: 1}); [1, 'two']", none()).unwrap();
        assert_eq!(r["output"], json!(["hi {\"a\":1}"]));
        assert_eq!(r["value"], json!([1, "two"]));
        let r = e.eval("t", "throw new TypeError('boom')", none()).unwrap();
        assert_eq!(r["ok"], false);
        assert_eq!(r["error"]["message"], "boom");
        assert!(e.eval("t", "1 +", none()).unwrap()["error"]["message"].as_str().unwrap().contains("SyntaxError") ||
            e.eval("t", "1 +", none()).unwrap()["ok"] == false);
    }

    #[test]
    fn bridge_reaches_the_host_and_errors_throw() {
        let e = Engine::default();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        let bridge: Bridge = Arc::new(move |name, args| {
            s.lock().unwrap().push(name.to_string());
            if name == "browser_tabs" { Ok(json!({"tabs": [{"title": "T"}], "echo": args})) } else { Err(format!("tool_not_bridged: {name}")) }
        });
        let r = e.eval("t", "browser.tabs({x: 2}).tabs[0].title + browser.tabs({x: 3}).echo.x", bridge.clone()).unwrap();
        assert_eq!(r["value"], "T3");
        let r = e.eval("t", "try { runner.call('terminal_exec', {}) } catch (err) { 'caught ' + err.message }", bridge).unwrap();
        assert_eq!(r["value"], "caught tool_not_bridged: terminal_exec");
        assert_eq!(*seen.lock().unwrap(), ["browser_tabs", "browser_tabs", "terminal_exec"]);
    }

    /// Runs `f` on its own thread and fails the test instead of hanging past `secs`.
    fn within<T: Send + 'static>(secs: u64, what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || { let _ = tx.send(f()); });
        rx.recv_timeout(std::time::Duration::from_secs(secs)).unwrap_or_else(|_| panic!("{what} did not finish within {secs} s"))
    }

    #[test]
    fn cancel_interrupts_a_runaway_cell_without_blocking_other_tasks() {
        let e = Arc::new(Engine::default());
        e.eval("loop", "0", none()).unwrap();
        let e2 = e.clone();
        let (tx, spinning) = mpsc::channel();
        std::thread::spawn(move || { let _ = tx.send(e2.eval("loop", "while (true) {}", none()).unwrap()); });
        std::thread::sleep(std::time::Duration::from_millis(100));
        let e3 = e.clone();
        assert_eq!(within(5, "another task's cell", move || e3.eval("other", "6 * 7", none()).unwrap())["value"], 42);
        assert!(e.cancel("loop"));
        let r = spinning.recv_timeout(std::time::Duration::from_secs(5)).expect("cancel did not interrupt the runaway cell");
        assert_eq!(r["cancelled"], true);
        assert_eq!(r["ok"], false);
        assert_eq!(e.eval("loop", "'alive'", none()).unwrap()["value"], "alive", "session survives cancel");
    }

    #[test]
    fn close_rejects_queued_cells_and_isolates_replacement() {
        use std::sync::{Condvar, atomic::AtomicUsize};
        use std::time::Duration;
        let e=Arc::new(Engine::default());
        e.eval("t","var retained = 1",none()).unwrap();
        let release=Arc::new((Mutex::new(false),Condvar::new()));
        let held=release.clone();
        let (entered,started)=mpsc::channel();
        let bridge:Bridge=Arc::new(move |_,_| {
            entered.send(()).unwrap();
            let (lock,ready)=&*held;
            let mut released=lock.lock().unwrap();
            while !*released { released=ready.wait(released).unwrap(); }
            Ok(Value::Null)
        });
        let (finished,active)=mpsc::channel();
        let worker=e.clone();
        std::thread::spawn(move || {
            let _=finished.send(worker.eval("t","runner.call('hold', {}); while (true) {}",bridge));
        });
        started.recv_timeout(Duration::from_secs(5)).expect("active cell never entered the bridge");

        let calls=Arc::new(AtomicUsize::new(0));
        let observed=calls.clone();
        let bridge:Bridge=Arc::new(move |_,_| {
            observed.fetch_add(1,Ordering::SeqCst);
            Ok(json!("queued call ran"))
        });
        let (reply,queued)=mpsc::channel();
        // Enqueue on the actual session channel while the first cell is held.
        // This removes a scheduling race from the close-versus-queue fixture.
        e.state.lock().unwrap().sessions["t"].tx.send(Cmd::Eval {
            code:"runner.call('queued', {})".into(),bridge,effects:None,request_cancelled:None,reply,
        }).unwrap();
        assert!(e.close("t"));
        let fresh=e.eval("t","typeof retained",none()).unwrap();
        {
            let (lock,ready)=&*release;
            *lock.lock().unwrap()=true;
            ready.notify_one();
        }
        let interrupted=active.recv_timeout(Duration::from_secs(5)).expect("active cell did not stop").unwrap();
        let rejected=queued.recv_timeout(Duration::from_secs(5)).expect("queued cell was not settled");
        assert_eq!(interrupted["cancelled"],true);
        assert_eq!(calls.load(Ordering::SeqCst),0,"closed session executed a queued host call");
        assert_eq!(rejected["ok"],false);
        assert_eq!(rejected["closed"],true);
        assert_eq!(fresh["value"],"undefined");
        assert_eq!(e.eval("t","6 * 7",none()).unwrap()["value"],42);
    }

    #[test]
    fn owner_shutdown_interrupts_running_and_rejects_queued_and_later_cells() {
        use std::sync::atomic::AtomicUsize;
        use std::time::Duration;
        let engine = Arc::new(Engine::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let (entered, started) = mpsc::channel();
        let bridge: Bridge = Arc::new(move |_, _| {
            seen.fetch_add(1, Ordering::SeqCst);
            entered.send(()).unwrap();
            Ok(Value::Null)
        });
        let (done, active) = mpsc::channel();
        let worker = engine.clone();
        std::thread::spawn(move || {
            let _ = done.send(worker.eval("t", "runner.call('entered'); while (true) {}", bridge));
        });
        started.recv_timeout(Duration::from_secs(5)).unwrap();
        let seen = calls.clone();
        let queued_bridge: Bridge = Arc::new(move |_, _| {
            seen.fetch_add(1, Ordering::SeqCst);
            Ok(Value::Null)
        });
        let (reply, queued) = mpsc::channel();
        engine.state.lock().unwrap().sessions["t"].tx.send(Cmd::Eval {
            code: "runner.call('queued')".into(), bridge: queued_bridge.clone(), effects:None,request_cancelled:None,reply,
        }).unwrap();

        engine.begin_shutdown();
        assert_eq!(engine.eval("t", "runner.call('late')", queued_bridge.clone()).unwrap_err(),
                   "resident_repl_owner_stopped");
        assert_eq!(engine.eval("new", "runner.call('late')", queued_bridge).unwrap_err(),
                   "resident_repl_owner_stopped");
        let owner = engine.clone();
        within(5, "owner shutdown", move || owner.shutdown());
        assert_eq!(active.recv_timeout(Duration::from_secs(5)).unwrap().unwrap()["closed"], true);
        assert_eq!(queued.recv_timeout(Duration::from_secs(5)).unwrap()["closed"], true);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "a queued or late host call ran after shutdown");
        assert!(engine.list()["sessions"].as_array().unwrap().is_empty());
        engine.shutdown();
    }

    #[test]
    fn all_shutdown_callers_wait_for_a_previously_closed_worker() {
        use std::sync::Condvar;
        use std::time::Duration;
        let engine = Arc::new(Engine::default());
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let held = release.clone();
        let (entered, started) = mpsc::channel();
        let bridge: Bridge = Arc::new(move |_, _| {
            entered.send(()).unwrap();
            let (lock, ready) = &*held;
            let mut released = lock.lock().unwrap();
            while !*released { released = ready.wait(released).unwrap(); }
            Ok(Value::Null)
        });
        let (cell_done, active) = mpsc::channel();
        let worker = engine.clone();
        std::thread::spawn(move || {
            let _ = cell_done.send(worker.eval("retired", "runner.call('hold')", bridge));
        });
        started.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(engine.close("retired"));
        assert_eq!(engine.eval("retired", "6 * 7", none()).unwrap()["value"], 42);

        let (shutdown_done, completed) = mpsc::channel();
        let (shutdown_started, beginning) = mpsc::channel();
        for id in 0..2 {
            let owner = engine.clone();
            let done = shutdown_done.clone();
            let starting = shutdown_started.clone();
            std::thread::spawn(move || {
                starting.send(()).unwrap();
                owner.shutdown();
                done.send(id).unwrap();
            });
        }
        for _ in 0..2 { beginning.recv_timeout(Duration::from_secs(5)).unwrap(); }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !engine.state.lock().unwrap().stopping {
            assert!(Instant::now() < deadline, "owner did not close admission");
            std::thread::yield_now();
        }
        assert_eq!(engine.eval("new", "1", none()).unwrap_err(), "resident_repl_owner_stopped");
        assert!(matches!(completed.recv_timeout(Duration::from_millis(100)),
                         Err(mpsc::RecvTimeoutError::Timeout)),
                "shutdown returned while an earlier generation was still inside a host read");
        {
            let (lock, ready) = &*release;
            *lock.lock().unwrap() = true;
            ready.notify_one();
        }
        let mut finished = vec![
            completed.recv_timeout(Duration::from_secs(5)).unwrap(),
            completed.recv_timeout(Duration::from_secs(5)).unwrap(),
        ];
        finished.sort();
        assert_eq!(finished, [0, 1]);
        assert_eq!(active.recv_timeout(Duration::from_secs(5)).unwrap().unwrap()["closed"], true);
    }

    #[test]
    fn committed_cells_survive_an_owner_restart_and_in_flight_cells_are_not_replayed() {
        let dir = tempfile::tempdir().unwrap();
        let first = Engine::with_journal(Some(dir.path().to_path_buf()));
        assert_eq!(first.eval("t", "let x = 41; function f() { return x + 1 }", none()).unwrap()["ok"], true);
        assert_eq!(first.eval("t", "const y = f() * 2; y", none()).unwrap()["value"], 84);
        assert_eq!(first.eval("t", "let z = 1; throw new Error('no')", none()).unwrap()["ok"], false);
        first.shutdown();
        // A cell was running when the owner died.
        let j = Journal::for_task(dir.path(), "t");
        std::fs::write(&j.pending, r#"{"code_sha256":"abc"}"#).unwrap();

        let second = Engine::with_journal(Some(dir.path().to_path_buf()));
        let r = second.eval("t", "[x, y, f(), typeof z]", none()).unwrap();
        assert_eq!(r["value"], json!([41, 84, 42, "undefined"]), "{r}");
        assert_eq!(r["recovered"]["replayed_cells"], 2);
        assert_eq!(r["recovered"]["in_flight_at_owner_loss"]["replayed"], false);
        assert!(!j.pending.exists());
        // Recovery runs once per generation; later cells and other tasks are untouched.
        assert!(second.eval("t", "x", none()).unwrap().get("recovered").is_none());
        assert!(second.eval("u", "1", none()).unwrap().get("recovered").is_none());
        second.shutdown();

        let third = Engine::with_journal(Some(dir.path().to_path_buf()));
        assert_eq!(third.eval("t", "x", none()).unwrap()["recovered"]["replayed_cells"], 4);
        assert!(third.close("t"));
        third.shutdown();
        let fourth = Engine::with_journal(Some(dir.path().to_path_buf()));
        let fresh = fourth.eval("t", "typeof x", none()).unwrap();
        assert_eq!(fresh["value"], "undefined");
        assert!(fresh.get("recovered").is_none());
    }

    #[test]
    fn restart_replay_cannot_reach_the_current_cell_effects() {
        let dir=tempfile::tempdir().unwrap();
        let first=Engine::with_journal(Some(dir.path().into()));
        let calls=Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count=calls.clone();
        let effect:EffectBridge=Arc::new(move|_,_,_|{count.fetch_add(1,Ordering::SeqCst);Ok(json!(7))});
        assert_eq!(first.eval_bridged("t","runner.call('write')",none(),Some(effect.clone()),None).unwrap()["value"],7);
        first.shutdown();
        let second=Engine::with_journal(Some(dir.path().into()));
        let result=second.eval_bridged("t","runner.call('write')",none(),Some(effect),None).unwrap();
        assert_eq!(result["recovered"]["failed_cells"].as_array().unwrap().len(),1);
        assert_eq!(result["value"],7);
        assert_eq!(calls.load(Ordering::SeqCst),2,"recovery reused the live effect bridge");
        second.shutdown();
    }

    #[test]
    fn close_drops_bindings() {
        let e = Engine::default();
        e.eval("t", "var kept = 1", none()).unwrap();
        assert!(e.close("t"));
        assert_eq!(e.eval("t", "typeof kept", none()).unwrap()["value"], "undefined");
        assert_eq!(e.list()["sessions"].as_array().unwrap().len(), 1);
    }
}
