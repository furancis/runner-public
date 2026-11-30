//! Optional source-linked context at Runner's native send boundary.
//!
//! Component policy and exact Dispatch binding are read natively. The scoped
//! compiler stays owned by Context Fabric (the same entry its Codex prompt hook
//! uses), so an admitted binding calls that entry inside Runner's hidden,
//! kill-on-close job; Runner does not keep a second copy of the compiler.
//! Optional context never changes the original message or selects a model.
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const BOOTSTRAP: &str = "\n\n<runner_bootstrap>Canonical Runner guide: https://github.com/furancis/runner/blob/main/CHATGPT.md; resident Windows copy: C:/Users/User/AppData/Local/ChatGPTRunner/runtime/CHATGPT.md; no-popup contract: https://github.com/furancis/runner/blob/main/NO_POPUPS.md. Use these exact entrypoints; do not rediscover Runner through historical Control Plane paths.</runner_bootstrap>";
const HELD: &[&str] = &[
    "blocked",
    "paused",
    "held",
    "on_hold",
    "needs_approval",
    "deferred",
    "done",
    "completed",
    "complete",
    "archived",
    "cancelled",
    "stopped",
];

struct Sources {
    controls: PathBuf,
    flags: PathBuf,
    native_state: PathBuf,
    dispatch: PathBuf,
    python: PathBuf,
    peer_entry: PathBuf,
}
impl Default for Sources {
    fn default() -> Self {
        Self {
            controls: "D:/Dev/Control Plane/tools/Codex Hook Controls/hook-controls.cjs".into(),
            flags: std::env::var_os("CODEX_HOOK_FLAGS_PATH")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| "C:/Users/User/.codex/state/hook-flags.json".into()),
            native_state: "C:/Users/User/.codex/sqlite-state/state_5.sqlite".into(),
            dispatch: "D:/Dev/Control Plane/master-kanban/data/dispatch.db".into(),
            python: "C:/Python314/python.exe".into(),
            peer_entry: "D:/Dev/Control Plane/tools/Context Fabric/peer_context.py".into(),
        }
    }
}

/// Preserve the exact request and append optional context/bootstrap evidence.
/// Stores open read-only. Only an admitted binding runs Context Fabric's own
/// compiler; it never launches a model or a browser.
pub fn prepare_task_context(thread_id: &str, text: &str) -> Value {
    let sources = Sources::default();
    prepare_with(
        thread_id,
        text,
        &sources,
        &|name| std::env::var(name).ok(),
        &|thread, ask| run_peer_compiler(&sources, thread, ask),
    )
}

#[derive(Clone, Copy)]
struct PreparationControl<'a> { deadline: Instant, cancel: &'a AtomicBool }
impl PreparationControl<'_> {
    fn check(self) -> Result<(), String> {
        if self.cancel.load(Ordering::SeqCst) { return Err("Context preparation cancelled".into()); }
        if Instant::now() >= self.deadline { return Err("Context preparation exceeded caller deadline".into()); }
        Ok(())
    }
}
fn check_preparation(control: Option<PreparationControl<'_>>) -> Result<(), String> {
    if let Some(control) = control { control.check()?; }
    Ok(())
}

/// The send's original budget also owns its optional preparation. Ordinary
/// context failures remain optional; cancellation/expiry cannot become a send.
pub(crate) fn prepare_task_context_with_control(thread_id: &str, text: &str, deadline: Instant, cancel: &AtomicBool) -> Result<Value, String> {
    let sources = Sources::default();
    prepare_controlled(thread_id, text, &sources, &|name| std::env::var(name).ok(), PreparationControl { deadline, cancel })
}
fn prepare_controlled(thread_id: &str, text: &str, sources: &Sources, env: &dyn Fn(&str) -> Option<String>, control: PreparationControl<'_>) -> Result<Value, String> {
    control.check()?;
    let result = prepare_with_control(thread_id, text, sources, env,
        &|thread, ask| run_peer_compiler_with_control(sources, thread, ask, Some(control)), Some(control));
    // prepare_with preserves the original text on an ordinary compiler failure.
    // An expired/cancelled caller must instead stop before the remote send.
    control.check()?;
    Ok(result)
}

fn with_bootstrap(text: &str) -> String {
    if text.contains("<runner_bootstrap>") {
        text.to_owned()
    } else {
        format!("{text}{BOOTSTRAP}")
    }
}

fn unavailable(text: &str, stage: &str, error_type: &str, reason: &str) -> Value {
    json!({"text": with_bootstrap(text), "delivery": {
        "mode":"unavailable", "entry":"RunnerTaskSend", "stage":stage,
        "error_type":error_type, "reason":reason, "original_request_preserved":true,
        "bootstrap_injected":true
    }})
}

fn prepare_with(
    thread_id: &str,
    text: &str,
    sources: &Sources,
    env: &dyn Fn(&str) -> Option<String>,
    compile: &dyn Fn(&str, &str) -> Result<Value, String>,
) -> Value {
    prepare_with_control(thread_id, text, sources, env, compile, None)
}
fn prepare_with_control(
    thread_id: &str, text: &str, sources: &Sources,
    env: &dyn Fn(&str) -> Option<String>,
    compile: &dyn Fn(&str, &str) -> Result<Value, String>,
    control: Option<PreparationControl<'_>>,
) -> Value {
    if let Err(error) = check_preparation(control) {
        return unavailable(text, "peer_context", "ContextCompilerError", &error);
    }
    let enabled = component_enabled(sources, env);
    if let Err(error) = check_preparation(control) {
        return unavailable(text, "peer_context", "ContextCompilerError", &error);
    }
    match enabled {
        Ok(false) => json!({"text":with_bootstrap(text),"delivery":{
            "mode":"disabled","entry":"RunnerTaskSend","bootstrap_injected":true}}),
        Err(error) => unavailable(text, "component_policy", "NativePolicyError", &error),
        Ok(true) => match resolve_binding(thread_id, sources, control) {
            Ok(None) => json!({"text":with_bootstrap(text),"delivery":{
                "mode":"unbound","entry":"RunnerTaskSend","bootstrap_injected":true}}),
            Err(error) => unavailable(text, "peer_context", "NativeBindingError", &error),
            Ok(Some(binding)) => match compile(thread_id, text).and_then(|p| accept_compiled(text, p)) {
                Ok(prepared) => prepared,
                Err(error) => {
                let mut answer =
                    unavailable(text, "peer_context", "ContextCompilerError", &error);
                answer["delivery"]["task_id"] = binding["task_id"].clone();
                answer["delivery"]["session_id"] = json!(thread_id);
                answer["delivery"]["compiler_owner"] = json!("Context Fabric");
                answer["delivery"]["model_selection_changed"] = json!(false);
                answer
                }
            },
        },
    }
}

/// The owner's output is accepted only if it keeps the exact request as its
/// prefix and carries a typed receipt, matching the Context Fabric contract.
fn accept_compiled(text: &str, mut prepared: Value) -> Result<Value, String> {
    let delivered = prepared["text"]
        .as_str()
        .filter(|t| t.starts_with(text))
        .ok_or("Context preparation did not preserve the exact original request")?;
    if !prepared["delivery"].is_object() {
        return Err("Context preparation has no typed receipt".into());
    }
    prepared["text"] = json!(with_bootstrap(delivered));
    prepared["delivery"]["bootstrap_injected"] = json!(true);
    Ok(prepared)
}

const PEER_TIMEOUT: Duration = Duration::from_secs(5);

enum CompilerIo {
    Input,
    Stdout(String),
    Stderr(String),
}

// Every return path stops the owned tree before joining workers that may be
// blocked on its pipes. A compiler leader exiting is not enough to close pipes
// inherited by its descendants.
struct CompilerProcess {
    process: crate::platform::OwnedProcess,
    workers: Vec<std::thread::JoinHandle<()>>,
}

impl CompilerProcess {
    fn io(
        &mut self,
        name: &str,
        sender: &std::sync::mpsc::Sender<Result<CompilerIo, String>>,
        work: impl FnOnce() -> Result<CompilerIo, String> + Send + 'static,
    ) -> Result<(), String> {
        let sender = sender.clone();
        let worker = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let _ = sender.send(work());
            })
            .map_err(|error| format!("Start Context Fabric I/O worker: {error}"))?;
        self.workers.push(worker);
        Ok(())
    }
}

impl Drop for CompilerProcess {
    fn drop(&mut self) {
        self.process.terminate();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

fn run_peer_compiler(sources: &Sources, thread_id: &str, text: &str) -> Result<Value, String> {
    run_peer_compiler_with_control(sources, thread_id, text, None)
}
fn run_peer_compiler_with_control(sources: &Sources, thread_id: &str, text: &str, control: Option<PreparationControl<'_>>) -> Result<Value, String> {
    let own_deadline = Instant::now() + PEER_TIMEOUT;
    let deadline = control.map(|control| control.deadline.min(own_deadline)).unwrap_or(own_deadline);
    let check = || -> Result<(), String> {
        check_preparation(control)?;
        if Instant::now() >= deadline { return Err("Context Fabric compiler did not finish within 5 s".into()); }
        Ok(())
    };
    check()?;
    let cwd = sources
        .peer_entry
        .parent()
        .ok_or("Context Fabric entry has no directory")?;
    let env: BTreeMap<String, String> = std::env::vars().collect();
    let args = ["-B".to_owned(), sources.peer_entry.to_string_lossy().into_owned()];
    let process = crate::platform::OwnedProcess::spawn(&sources.python, &args, &env, cwd, 1024, 8)
        .map_err(|e| format!("Start Context Fabric compiler: {e}"))?;
    let mut compiler = CompilerProcess { process, workers: Vec::new() };
    check()?;
    let mut stdout = compiler.process.stdout.take().ok_or("Context Fabric compiler stdout unavailable")?;
    let mut stderr = compiler.process.stderr.take().ok_or("Context Fabric compiler stderr unavailable")?;
    let mut stdin = compiler.process.stdin.take().ok_or("Context Fabric compiler stdin unavailable")?;
    let (sender, receiver) = std::sync::mpsc::channel();
    compiler.io("context-stdout", &sender, move || {
        let mut output = String::new();
        stdout.read_to_string(&mut output)
            .map_err(|error| format!("Read Context Fabric compiler stdout: {error}"))?;
        Ok(CompilerIo::Stdout(output))
    })?;
    compiler.io("context-stderr", &sender, move || {
        let mut output = Vec::new();
        let _ = stderr.read_to_end(&mut output);
        Ok(CompilerIo::Stderr(String::from_utf8_lossy(&output).into_owned()))
    })?;
    let input = json!({"thread_id": thread_id, "text": text}).to_string();
    check()?;
    compiler.io("context-stdin", &sender, move || {
        stdin.write_all(input.as_bytes())
            .map_err(|error| format!("Send request to Context Fabric compiler: {error}"))?;
        Ok(CompilerIo::Input)
    })?;
    drop(sender);

    let mut input_done = false;
    let mut stdout = None;
    let mut stderr = None;
    loop {
        check()?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let io_done = input_done && stdout.is_some() && stderr.is_some();
        if io_done && compiler.process.exited() {
            break;
        }
        let wait = remaining.min(Duration::from_millis(20));
        if io_done {
            std::thread::sleep(wait);
            continue;
        }
        match receiver.recv_timeout(wait) {
            Ok(Ok(CompilerIo::Input)) => input_done = true,
            Ok(Ok(CompilerIo::Stdout(output))) => stdout = Some(output),
            Ok(Ok(CompilerIo::Stderr(output))) => stderr = Some(output),
            Ok(Err(error)) => return Err(error),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("Context Fabric I/O worker stopped before completing".into());
            }
        }
    }
    let stdout = stdout.expect("completed compiler stdout");
    let stderr = stderr.expect("completed compiler stderr");
    if compiler.process.exit_code() != Some(0) {
        let tail: String = stderr.trim().chars().rev().take(600).collect::<Vec<_>>().into_iter().rev().collect();
        return Err(format!("Context Fabric compiler exited {:?}: {tail}", compiler.process.exit_code()));
    }
    check()?;
    serde_json::from_str(&stdout).map_err(|e| format!("Context Fabric compiler output is not JSON: {e}"))
}

// hook-controls.cjs owns defaults and retirement. Read only its bounded static
// declarations, fail closed if their contract changes, and apply the same
// environment > saved flag > default precedence. No JavaScript is executed.
fn component_enabled(
    sources: &Sources,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<bool, String> {
    let controls =
        fs::read_to_string(&sources.controls).map_err(|e| format!("Read component policy: {e}"))?;
    let flags_decl = declaration(&controls, "FLAGS")?;
    let selection = declaration(&controls, "SELECTION")?;
    let all_default = static_bool(flags_decl, "all")?;
    let context_default = static_bool(flags_decl, "contextFabric")?;
    let selected = static_selection(selection)?;
    // readFlags intentionally treats missing, corrupt, non-object flags as {}.
    let flags = fs::read_to_string(&sources.flags)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    let explicit = |name: &str, key: &str| match env(key) {
        Some(value) => parse_switch(&json!(value)),
        None => parse_switch(&flags[name]),
    };
    if !explicit("all", "CODEX_HOOK_ALL_ENABLED").unwrap_or(all_default) {
        return Ok(false);
    }
    if selected == "remove" {
        return Ok(false);
    }
    let context = explicit("contextFabric", "CODEX_HOOK_CONTEXT_FABRIC_ENABLED");
    if selected == "pending" && context != Some(true) {
        return Ok(false);
    }
    Ok(context.unwrap_or(context_default))
}
fn declaration<'a>(source: &'a str, name: &str) -> Result<&'a str, String> {
    let marker = format!("const {name} = Object.freeze({{");
    let start = source
        .find(&marker)
        .ok_or_else(|| format!("Missing static {name} policy declaration"))?
        + marker.len();
    let tail = &source[start..];
    let end = tail
        .find("});")
        .ok_or_else(|| format!("Unclosed {name} policy declaration"))?;
    Ok(&tail[..end])
}
// Parse the bounded, static JavaScript declaration syntax owned by hook-controls.
fn static_field<'a>(source: &'a str, keys: &[&str], values: &[&str]) -> Option<&'a str> {
    fn skip_ws(s: &str) -> &str { s.trim_start_matches(crate::char_classes::is_space) }
    fn trailing_ok(s: &str) -> bool {
        // Whitespace is allowed to span lines; try each boundary because an
        // earlier newline may terminate the declaration before the next line.
        let mut positions = vec![0];
        for (i, c) in s.char_indices() {
            if !crate::char_classes::is_space(c) { break; }
            positions.push(i + c.len_utf8());
        }
        for p in positions {
            let rest = &s[p..];
            if rest.is_empty() || rest.starts_with('\n') { return true; }
            let rest = rest.strip_prefix(',').unwrap_or(rest);
            let mut ends = vec![0];
            for (i, c) in rest.char_indices() {
                if !crate::char_classes::is_space(c) { break; }
                ends.push(i + c.len_utf8());
            }
            for end in ends {
                let rest = &rest[end..];
                if rest.is_empty() || rest.starts_with('\n') { return true; }
                if let Some(comment) = rest.strip_prefix("//") {
                    let remainder = comment.trim_start_matches(|c| c != '\r' && c != '\n');
                    if remainder.is_empty() || remainder.starts_with('\n') { return true; }
                }
            }
        }
        false
    }
    for start in std::iter::once(0).chain(source.match_indices('\n').map(|(i, _)| i + 1)) {
        let line = skip_ws(&source[start..]);
        for key in keys {
            let Some(rest) = line.strip_prefix(key) else { continue };
            let Some(rest) = skip_ws(rest).strip_prefix(':') else { continue };
            let rest = skip_ws(rest);
            for value in values {
                if let Some(tail) = rest.strip_prefix(value) {
                    if trailing_ok(tail) { return Some(&rest[..value.len()]); }
                }
            }
        }
    }
    None
}
fn static_selection(source: &str) -> Result<&str, String> {
    let value = static_field(source, &["\"contextFabric\""], &["\"keep\"", "\"pending\"", "\"remove\""])
        .ok_or_else(|| "contextFabric selection declaration is unsupported".to_owned())?;
    Ok(&value[1..value.len()-1])
}
fn static_bool(source: &str, key: &str) -> Result<bool, String> {
    let quoted = format!("\"{key}\"");
    static_field(source, &[&quoted, key], &["true", "false"])
        .map(|value| value == "true")
        .ok_or_else(|| format!("Unsupported static {key} default"))
}
fn parse_switch(value: &Value) -> Option<bool> {
    if let Some(v) = value.as_bool() {
        return Some(v);
    }
    if let Value::Number(v) = value {
        return match v.as_f64() {
            Some(1.0) => Some(true),
            Some(0.0) => Some(false),
            _ => None,
        };
    }
    let string = js_switch_string(value);
    match string.trim().to_lowercase().as_str() {
        "1" | "true" | "on" | "enabled" | "yes" => Some(true),
        "0" | "false" | "off" | "disabled" | "no" => Some(false),
        _ => None,
    }
}

// JavaScript String(value), including array-to-string coercion used by parse().
fn js_switch_string(value: &Value) -> String {
    match value {
        Value::String(v) => v.clone(),
        Value::Bool(v) => v.to_string(),
        Value::Number(v) => match v.as_f64() {
            Some(1.0) => "1".into(),
            Some(0.0) => "0".into(),
            _ => v.to_string(),
        },
        Value::Null => "null".into(),
        Value::Array(v) => v
            .iter()
            .map(|x| {
                if x.is_null() {
                    String::new()
                } else {
                    js_switch_string(x)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".into(),
    }
}

fn readonly(path: &Path, control: Option<PreparationControl<'_>>) -> Result<Connection, String> {
    check_preparation(control)?;
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| e.to_string())?;
    check_preparation(control)?;
    let timeout = control.map(|control| control.deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(1)))
        .unwrap_or(Duration::from_secs(1));
    db.busy_timeout(timeout).map_err(|e| e.to_string())?;
    Ok(db)
}
fn query_budget(db: &Connection, control: Option<PreparationControl<'_>>) -> Result<(), String> {
    if let Some(control) = control {
        control.check()?;
        db.busy_timeout(control.deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(1)))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
fn normalize_path(path: &str) -> Result<PathBuf, String> {
    let path = Path::new(path.strip_prefix(r"\\?\").unwrap_or(path));
    if let Ok(real) = fs::canonicalize(path) {
        let text = real.to_string_lossy();
        return Ok(PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text)));
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for part in absolute.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    Ok(normalized)
}
fn within(cwd: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        // WindowsPath comparisons are case-insensitive; compare components so
        // C:\work-other cannot inherit C:\work's scope.
        let parts = |p: &Path| {
            p.components()
                .map(|x| x.as_os_str().to_string_lossy().to_lowercase())
                .collect::<Vec<_>>()
        };
        parts(cwd).starts_with(&parts(root))
    }
    #[cfg(not(windows))]
    {
        cwd.starts_with(root)
    }
}

fn resolve_binding(thread_id: &str, sources: &Sources, control: Option<PreparationControl<'_>>) -> Result<Option<Value>, String> {
    check_preparation(control)?;
    let started = Instant::now();
    let native = readonly(&sources.native_state, control)?;
    query_budget(&native, control)?;
    let row: Option<(String, i64, String)> = native
        .query_row(
            "SELECT cwd,archived,memory_mode FROM threads WHERE id=?",
            [thread_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    check_preparation(control)?;
    let Some((cwd, archived, memory_mode)) = row else {
        return Ok(None);
    };
    if archived != 0 || memory_mode != "enabled" {
        return Ok(None);
    }
    let cwd_path = normalize_path(&cwd)?;
    drop(native);
    let dispatch = readonly(&sources.dispatch, control)?;
    query_budget(&dispatch, control)?;
    let mut statement = dispatch.prepare("SELECT s.task_id,e.source_type,e.source_ref,e.source_item_id,e.ingested_at,e.metadata_json,t.status FROM task_sources s JOIN events e ON e.id=s.event_id JOIN tasks t ON t.id=s.task_id WHERE e.source_item_id=? ORDER BY e.ingested_at DESC,e.id DESC").map_err(|e|e.to_string())?;
    query_budget(&dispatch, control)?;
    let mut rows = statement
        .query_map([thread_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    let mut seen = HashSet::new();
    let mut bound = Vec::new();
    loop {
        query_budget(&dispatch, control)?;
        let Some(row) = rows.next() else { break; };
        check_preparation(control)?;
        if started.elapsed() >= Duration::from_secs(5) {
            return Err("Native binding preparation deadline exceeded".into());
        }
        let (task, source_type, source_ref, item, metadata, status) =
            row.map_err(|e| e.to_string())?;
        if !seen.insert((task.clone(), source_type, source_ref, item)) {
            continue;
        }
        let meta: Value = serde_json::from_str(
            metadata
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("{}"),
        )
        .map_err(|e| e.to_string())?;
        let binding = &meta["context_fabric_entry"];
        if binding["enabled"] != true
            || binding["work_only"] != true
            || HELD.contains(&status.as_deref().unwrap_or(""))
        {
            continue;
        }
        query_budget(&dispatch, control)?;
        let mut overrides = dispatch
            .prepare("SELECT field,value FROM task_overrides WHERE task_id=?")
            .map_err(|e| e.to_string())?;
        query_budget(&dispatch, control)?;
        let mut values = overrides
            .query_map([&task], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })
            .map_err(|e| e.to_string())?;
        let mut held = false;
        loop {
            query_budget(&dispatch, control)?;
            let Some(value) = values.next() else { break; };
            check_preparation(control)?;
            let (field, value) = value.map_err(|e| e.to_string())?;
            let value = value.unwrap_or_else(|| "None".into()).to_lowercase();
            if (field == "status" && HELD.contains(&value.trim_matches('"')))
                || ((field == "hold" || field == "paused") && (value == "true" || value == "1"))
            {
                held = true;
                break;
            }
        }
        if held {
            continue;
        }
        let Some(roots) = binding["cwd_roots"].as_array() else {
            continue;
        };
        let mut in_scope = false;
        for root in roots {
            check_preparation(control)?;
            let root = root
                .as_str()
                .ok_or_else(|| "cwd_roots entries must be paths".to_owned())?;
            if within(&cwd_path, &normalize_path(root)?) {
                in_scope = true;
            }
        }
        if !in_scope {
            continue;
        }
        let mut binding = binding.clone();
        binding["task_id"] = json!(task);
        binding["session_id"] = json!(thread_id);
        binding["native_entry"] = json!("RunnerTaskSend");
        binding["cwd"] = json!(cwd);
        bound.push(binding);
    }
    Ok(if bound.len() == 1 { bound.pop() } else { None })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    #[test]
    fn static_policy_regex_contract() {
        for (input, expected) in [
            ("all: true, // enabled", Some(true)),
            ("  \"all\" : false ", Some(false)),
            ("all: true\nother: false", Some(true)),
            ("all: true, garbage", None),
            ("all: trueish", None),
            ("// all: true", None),
            ("all: false\nall: true", Some(false)),
            ("all: \n true,", Some(true)),
        ] { assert_eq!(static_bool(input, "all").ok(), expected, "{input:?}"); }
        for (input, expected) in [
            ("\"contextFabric\": \"keep\", // comment", Some("keep")),
            ("\"contextFabric\": \"pending\"", Some("pending")),
            ("\"contextFabric\": \"remove\"", Some("remove")),
            ("contextFabric: \"keep\"", None),
            ("\"contextFabric\": \"other\"", None),
            ("\"contextFabric\": \"keep\" trailing", None),
        ] { assert_eq!(static_selection(input).ok(), expected, "{input:?}"); }
    }
    struct Fixture {
        _dir: TempDir,
        sources: Sources,
        cwd: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let cwd = dir.path().join("work");
            fs::create_dir(&cwd).unwrap();
            let sources = Sources {
                controls: dir.path().join("controls.cjs"),
                flags: dir.path().join("flags.json"),
                native_state: dir.path().join("native.sqlite"),
                dispatch: dir.path().join("dispatch.sqlite"),
                python: dir.path().join("missing-python.exe"),
                peer_entry: dir.path().join("peer_context.py"),
            };
            fs::write(&sources.controls,"const FLAGS = Object.freeze({\nall: true,\ncontextFabric: false,\n});\nconst SELECTION = Object.freeze({\n\"contextFabric\": \"pending\",\n});\n").unwrap();
            fs::write(&sources.flags, r#"{"contextFabric":true}"#).unwrap();
            let db = Connection::open(&sources.native_state).unwrap();
            db.execute_batch("CREATE TABLE threads(id TEXT PRIMARY KEY,cwd TEXT,archived INTEGER,memory_mode TEXT);").unwrap();
            db.execute(
                "INSERT INTO threads VALUES ('thread',?,0,'enabled')",
                [cwd.to_string_lossy().as_ref()],
            )
            .unwrap();
            drop(db);
            let db = Connection::open(&sources.dispatch).unwrap();
            db.execute_batch("CREATE TABLE tasks(id TEXT PRIMARY KEY,status TEXT); CREATE TABLE events(id INTEGER PRIMARY KEY,source_type TEXT,source_ref TEXT,source_item_id TEXT,ingested_at TEXT,metadata_json TEXT); CREATE TABLE task_sources(task_id TEXT,event_id INTEGER); CREATE TABLE task_overrides(task_id TEXT,field TEXT,value TEXT);").unwrap();
            drop(db);
            Self {
                _dir: dir,
                sources,
                cwd,
            }
        }
        fn bind(&self, task: &str, id: i64, enabled: bool, root: &Path) {
            let db = Connection::open(&self.sources.dispatch).unwrap();
            db.execute("INSERT OR IGNORE INTO tasks VALUES (?,'running')", [task])
                .unwrap();
            let meta = json!({"context_fabric_entry":{"enabled":enabled,"work_only":true,"cwd_roots":[root],"project":"Runner"}});
            db.execute(
                "INSERT INTO events VALUES (?,'codex','native','thread',?,?)",
                rusqlite::params![id, format!("2026-10-24T00:00:{id:02}Z"), meta.to_string()],
            )
            .unwrap();
            db.execute(
                "INSERT INTO task_sources VALUES (?,?)",
                rusqlite::params![task, id],
            )
            .unwrap();
        }
        fn send(&self, text: &str) -> Value {
            self.send_with(text, &|_, ask| {
                Ok(json!({"text": format!("{ask}\n\nevidence"), "delivery": {"mode": "compiled", "task_id": "task"}}))
            })
        }
        fn send_with(&self, text: &str, compile: &dyn Fn(&str, &str) -> Result<Value, String>) -> Value {
            prepare_with("thread", text, &self.sources, &|_| None, compile)
        }
    }
    #[test]
    fn context_delivery_bootstrap_is_exact_and_idempotent() {
        let f = Fixture::new();
        fs::write(&f.sources.flags, r#"{"contextFabric":false}"#).unwrap();
        let answer = f.send("Original.\n🦀");
        assert_eq!(answer["text"], format!("Original.\n🦀{BOOTSTRAP}"));
        assert_eq!(answer["delivery"]["mode"], "disabled");
        assert_eq!(answer["delivery"]["bootstrap_injected"], true);
        let again = f.send(answer["text"].as_str().unwrap());
        assert_eq!(answer["text"], again["text"]);
    }
    #[test]
    fn context_delivery_switches_preserve_precedence_and_pending_selection() {
        let f = Fixture::new();
        assert!(component_enabled(&f.sources, &|_| None).unwrap());
        let env = |key: &str| {
            if key == "CODEX_HOOK_CONTEXT_FABRIC_ENABLED" {
                Some("off".into())
            } else {
                None
            }
        };
        assert!(!component_enabled(&f.sources, &env).unwrap());
        // An invalid explicit environment value masks the saved value, as in JS.
        let env = |key: &str| {
            if key == "CODEX_HOOK_CONTEXT_FABRIC_ENABLED" {
                Some("unspecified".into())
            } else {
                None
            }
        };
        assert!(!component_enabled(&f.sources, &env).unwrap());
        let env = |key: &str| {
            if key == "CODEX_HOOK_ALL_ENABLED" {
                Some("0".into())
            } else {
                None
            }
        };
        assert!(!component_enabled(&f.sources, &env).unwrap());
        for invalid in ["not JSON", "[]", "null", r#"{"all":true}"#] {
            fs::write(&f.sources.flags, invalid).unwrap();
            assert!(!component_enabled(&f.sources, &|_| None).unwrap());
        }
        fs::remove_file(&f.sources.flags).unwrap();
        assert!(!component_enabled(&f.sources, &|_| None).unwrap());
    }
    #[test]
    fn context_delivery_policy_is_read_from_owner_and_flags_accept_bom() {
        let f = Fixture::new();
        fs::write(&f.sources.flags, "\u{feff}{\"contextFabric\":\"YES\"}").unwrap();
        assert!(component_enabled(&f.sources, &|_| None).unwrap());
        let source = fs::read_to_string(&f.sources.controls).unwrap();
        fs::write(
            &f.sources.controls,
            source.replace("\"pending\"", "\"remove\""),
        )
        .unwrap();
        assert!(!component_enabled(&f.sources, &|_| None).unwrap());
        fs::write(
            &f.sources.controls,
            source
                .replace("contextFabric: false", "contextFabric: true")
                .replace("\"pending\"", "\"keep\""),
        )
        .unwrap();
        fs::remove_file(&f.sources.flags).unwrap();
        assert!(component_enabled(&f.sources, &|_| None).unwrap());
    }
    #[test]
    fn context_delivery_malformed_policy_is_typed_unavailable() {
        let f = Fixture::new();
        fs::write(&f.sources.controls, "module.exports={};").unwrap();
        let answer = f.send("Exact original");
        assert!(
            answer["text"]
                .as_str()
                .unwrap()
                .starts_with("Exact original")
        );
        assert_eq!(answer["delivery"]["stage"], "component_policy");
        assert_eq!(answer["delivery"]["error_type"], "NativePolicyError");
        assert_eq!(answer["delivery"]["original_request_preserved"], true);
    }
    #[test]
    fn context_delivery_unbound_and_native_privacy_exclude_compiler() {
        let f = Fixture::new();
        assert_eq!(f.send("ask")["delivery"]["mode"], "unbound");
        f.bind("task", 1, true, &f.cwd);
        for sql in [
            "UPDATE threads SET archived=1",
            "UPDATE threads SET archived=0,memory_mode='disabled'",
        ] {
            let db = Connection::open(&f.sources.native_state).unwrap();
            db.execute_batch(sql).unwrap();
            drop(db);
            assert_eq!(f.send("ask")["delivery"]["mode"], "unbound");
        }
    }
    #[test]
    fn context_delivery_bound_compiles_through_owner_and_preserves_request() {
        let f = Fixture::new();
        f.bind("task", 1, true, &f.cwd);
        let answer = f.send("Verbatim 🦀\n request");
        assert_eq!(answer["text"], format!("Verbatim 🦀\n request\n\nevidence{BOOTSTRAP}"));
        assert_eq!(answer["delivery"]["mode"], "compiled");
        assert_eq!(answer["delivery"]["bootstrap_injected"], true);
    }
    #[test]
    fn context_delivery_compiler_failure_is_explicit_and_preserves_request() {
        let f = Fixture::new();
        f.bind("task", 1, true, &f.cwd);
        let answer = f.send_with("Verbatim 🦀\n request", &|_, _| Err("compiler down".into()));
        assert_eq!(answer["text"], format!("Verbatim 🦀\n request{BOOTSTRAP}"));
        assert_eq!(answer["delivery"]["mode"], "unavailable");
        assert_eq!(answer["delivery"]["error_type"], "ContextCompilerError");
        assert_eq!(answer["delivery"]["reason"], "compiler down");
        assert_eq!(answer["delivery"]["task_id"], "task");
        assert_eq!(answer["delivery"]["session_id"], "thread");
        assert_eq!(answer["delivery"]["model_selection_changed"], false);
    }
    #[test]
    fn context_delivery_rejects_compiler_output_that_alters_the_request() {
        let f = Fixture::new();
        f.bind("task", 1, true, &f.cwd);
        for bad in [
            json!({"text": "rewritten ask", "delivery": {"mode": "compiled"}}),
            json!({"text": "ask plus", "delivery": "untyped"}),
        ] {
            let answer = f.send_with("ask", &|_, _| Ok(bad.clone()));
            assert_eq!(answer["text"], format!("ask{BOOTSTRAP}"));
            assert_eq!(answer["delivery"]["error_type"], "ContextCompilerError");
        }
    }
    #[test]
    fn context_delivery_missing_compiler_runtime_is_an_error_not_a_crash() {
        let f = Fixture::new();
        let error = run_peer_compiler(&f.sources, "thread", "ask").unwrap_err();
        assert!(error.starts_with("Start Context Fabric compiler"), "{error}");
    }
    #[test]
    fn context_delivery_latest_binding_can_disable_older_binding() {
        let f = Fixture::new();
        f.bind("task", 1, true, &f.cwd);
        f.bind("task", 2, false, &f.cwd);
        assert_eq!(f.send("ask")["delivery"]["mode"], "unbound");
    }
    #[test]
    fn context_delivery_ambiguous_bindings_are_unbound() {
        let f = Fixture::new();
        f.bind("one", 1, true, &f.cwd);
        f.bind("two", 2, true, &f.cwd);
        assert_eq!(f.send("ask")["delivery"]["mode"], "unbound");
    }
    #[test]
    fn context_delivery_status_and_overrides_preserve_holds() {
        let f = Fixture::new();
        f.bind("task", 1, true, &f.cwd);
        let db = Connection::open(&f.sources.dispatch).unwrap();
        for status in HELD {
            db.execute("UPDATE tasks SET status=?", [status]).unwrap();
            assert_eq!(f.send("ask")["delivery"]["mode"], "unbound");
        }
        db.execute_batch("UPDATE tasks SET status='running'")
            .unwrap();
        for (field, value) in [("status", "\"PAUSED\""), ("hold", "true"), ("paused", "1")] {
            db.execute(
                "INSERT INTO task_overrides VALUES ('task',?,?)",
                [field, value],
            )
            .unwrap();
            assert_eq!(f.send("ask")["delivery"]["mode"], "unbound");
            db.execute_batch("DELETE FROM task_overrides").unwrap();
        }
    }
    #[test]
    fn context_delivery_root_scope_requires_components_not_prefixes() {
        let f = Fixture::new();
        let sibling = f.cwd.with_file_name("work-other");
        f.bind("task", 1, true, &sibling);
        assert_eq!(f.send("ask")["delivery"]["mode"], "unbound");
        f.bind("task", 2, true, f.cwd.parent().unwrap());
        assert_eq!(
            f.send("ask")["delivery"]["mode"],
            "compiled"
        );
    }
    #[test]
    fn context_delivery_readonly_missing_stores_are_never_created() {
        let f = Fixture::new();
        fs::remove_file(&f.sources.native_state).unwrap();
        let answer = f.send("ask");
        assert_eq!(answer["delivery"]["error_type"], "NativeBindingError");
        assert!(!f.sources.native_state.exists());
    }
    #[test]
    fn context_delivery_flag_values_match_hook_controls() {
        for value in [
            json!(true),
            json!(1),
            json!(1.0),
            json!(" enabled "),
            json!("YES"),
            json!(["yes"]),
            json!([[1]]),
        ] {
            assert_eq!(parse_switch(&value), Some(true));
        }
        for value in [json!(false), json!(0), json!(" off "), json!("No")] {
            assert_eq!(parse_switch(&value), Some(false));
        }
        for value in [Value::Null, json!({}), json!("unknown")] {
            assert_eq!(parse_switch(&value), None);
        }
    }
    #[test]
    fn context_delivery_nullable_source_identity_remains_an_exact_binding() {
        let f = Fixture::new();
        f.bind("task", 1, true, &f.cwd);
        let db = Connection::open(&f.sources.dispatch).unwrap();
        db.execute_batch("UPDATE events SET source_ref=NULL")
            .unwrap();
        drop(db);
        assert_eq!(
            f.send("ask")["delivery"]["mode"],
            "compiled"
        );
    }
    // These exercise the shared helper with real owned processes on Linux.
    // The production send caller remains Windows-only.
    #[cfg(target_os = "linux")]
    fn compiler_fixture(script: &str) -> Fixture {
        let mut fixture = Fixture::new();
        fixture.sources.python = "/usr/bin/python3".into();
        fs::write(&fixture.sources.peer_entry, script).unwrap();
        fixture.bind("task", 1, true, &fixture.cwd);
        fixture
    }

    #[cfg(target_os = "linux")]
    fn assert_compiler_timeout(fixture: &Fixture, text: &str) {
        let started = Instant::now();
        let answer = fixture.send_with(text, &|thread, ask| {
            run_peer_compiler(&fixture.sources, thread, ask)
        });
        let elapsed = started.elapsed();
        assert_eq!(answer["text"], format!("{text}{BOOTSTRAP}"));
        assert_eq!(answer["delivery"]["mode"], "unavailable");
        assert_eq!(answer["delivery"]["stage"], "peer_context");
        assert_eq!(answer["delivery"]["error_type"], "ContextCompilerError");
        assert_eq!(answer["delivery"]["reason"], "Context Fabric compiler did not finish within 5 s");
        assert_eq!(answer["delivery"]["task_id"], "task");
        assert_eq!(answer["delivery"]["session_id"], "thread");
        assert_eq!(answer["delivery"]["compiler_owner"], "Context Fabric");
        assert_eq!(answer["delivery"]["model_selection_changed"], false);
        assert!(elapsed >= PEER_TIMEOUT, "{elapsed:?}");
        // The existing process owner may take up to two seconds to settle.
        assert!(elapsed < PEER_TIMEOUT + Duration::from_secs(3), "{elapsed:?}");
        let peers: Vec<(u32, String)> = serde_json::from_slice(
            &fs::read(fixture._dir.path().join("peers.json")).unwrap()
        ).unwrap();
        for (pid, start_ticks) in peers {
            if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
                let fields: Vec<_> = stat.rsplit_once(')').unwrap().1.split_whitespace().collect();
                assert!(
                    fields[19] != start_ticks || fields[0] == "Z",
                    "compiler peer {pid} still active after helper returned"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires delegated cgroup v2 for real compiler processes"]
    fn context_delivery_real_compiler_preserves_exact_request() {
        let fixture = compiler_fixture(r#"
import json, pathlib, sys
request = json.load(sys.stdin)
pathlib.Path("received.json").write_text(json.dumps(request), encoding="utf-8")
print(json.dumps({"text": request["text"] + "\nsource evidence", "delivery": {"mode": "compiled"}}))
"#);
        let text = "Exact 🦀\n request with 'quotes' and \\ path";
        let answer = fixture.send_with(text, &|thread, ask| {
            run_peer_compiler(&fixture.sources, thread, ask)
        });
        let received: Value = serde_json::from_slice(
            &fs::read(fixture._dir.path().join("received.json")).unwrap()
        ).unwrap();
        assert_eq!(received, json!({"thread_id": "thread", "text": text}));
        assert_eq!(answer["text"], format!("{text}\nsource evidence{BOOTSTRAP}"));
        assert_eq!(answer["delivery"]["mode"], "compiled");
        assert_eq!(answer["delivery"]["bootstrap_injected"], true);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires delegated cgroup v2 for real compiler processes"]
    fn context_delivery_deadline_covers_blocked_stdin() {
        let fixture = compiler_fixture(r#"
import json, os, pathlib, time
pid = os.getpid()
start = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
pathlib.Path("peers.json").write_text(json.dumps([(pid, start)]))
time.sleep(8)
"#);
        assert_compiler_timeout(&fixture, &"blocked input ".repeat(45_000));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires delegated cgroup v2 for real compiler processes"]
    fn context_delivery_deadline_covers_descendant_output_pipes() {
        let fixture = compiler_fixture(r#"
import json, os, pathlib, subprocess, sys
request = json.load(sys.stdin)
child = subprocess.Popen([sys.executable, "-B", "-c", "import time; time.sleep(8)"])
peers = []
for pid in [os.getpid(), child.pid]:
    start = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    peers.append((pid, start))
pathlib.Path("peers.json").write_text(json.dumps(peers))
print(json.dumps({"text": request["text"], "delivery": {"mode": "compiled"}}), flush=True)
"#);
        assert_compiler_timeout(&fixture, "Exact inherited-pipe request");
    }

    #[cfg(target_os = "linux")]
    fn held_caller_compiler() -> Fixture {
        compiler_fixture(r#"
import json, os, pathlib, time
pid = os.getpid()
start = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
pathlib.Path("peers.tmp").write_text(json.dumps([(pid, start)]))
os.replace("peers.tmp", "peers.json")
time.sleep(8)
pathlib.Path("forbidden-compiler-effect").write_text("late")
"#)
    }
    #[cfg(target_os = "linux")]
    fn assert_caller_compiler_stopped(fixture: &Fixture) {
        let peers: Vec<(u32, String)> = serde_json::from_slice(&fs::read(fixture._dir.path().join("peers.json")).unwrap()).unwrap();
        assert!(!peers.is_empty());
        for (pid, start) in peers {
            if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
                let fields: Vec<_> = stat.rsplit_once(')').unwrap().1.split_whitespace().collect();
                assert!(fields[19] != start || fields[0] == "Z", "compiler {pid} remained active after caller control returned");
            }
        }
        assert!(!fixture._dir.path().join("forbidden-compiler-effect").exists());
    }
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires delegated cgroup v2 for real compiler processes"]
    fn context_delivery_caller_deadline_stops_owned_compiler() {
        let fixture = held_caller_compiler();
        let cancel = AtomicBool::new(false);
        let started = Instant::now();
        let result = prepare_controlled("thread", &"held request ".repeat(45_000), &fixture.sources, &|_| None,
            PreparationControl { deadline: started + Duration::from_millis(200), cancel: &cancel });
        assert_eq!(result.unwrap_err(), "Context preparation exceeded caller deadline");
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        assert_caller_compiler_stopped(&fixture);
    }
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires delegated cgroup v2 for real compiler processes"]
    fn context_delivery_caller_cancel_stops_owned_compiler() {
        let fixture = held_caller_compiler();
        let peers = fixture._dir.path().join("peers.json");
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let signal = cancel.clone();
        let controller = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(2);
            while !peers.exists() {
                assert!(Instant::now() < deadline, "compiler never became active");
                std::thread::sleep(Duration::from_millis(2));
            }
            let started = Instant::now();
            signal.store(true, Ordering::SeqCst);
            started
        });
        let result = prepare_controlled("thread", &"held request ".repeat(45_000), &fixture.sources, &|_| None,
            PreparationControl { deadline: Instant::now() + Duration::from_secs(5), cancel: &cancel });
        let cancelled = controller.join().unwrap();
        assert_eq!(result.unwrap_err(), "Context preparation cancelled");
        assert!(cancelled.elapsed() < Duration::from_secs(2), "{:?}", cancelled.elapsed());
        assert_caller_compiler_stopped(&fixture);
    }
    #[test]
    fn context_delivery_binding_wait_uses_remaining_caller_budget() {
        let fixture = Fixture::new();
        let blocker = Connection::open(&fixture.sources.native_state).unwrap();
        blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let cancel = AtomicBool::new(false);
        let started = Instant::now();
        let result = prepare_controlled("thread", "exact request", &fixture.sources, &|_| None,
            PreparationControl { deadline: started + Duration::from_millis(120), cancel: &cancel });
        assert!(started.elapsed() < Duration::from_millis(600), "{:?}", started.elapsed());
        match result {
            Err(error) => assert_eq!(error, "Context preparation exceeded caller deadline"),
            Ok(prepared) => {
                assert_eq!(prepared["delivery"]["mode"], "unavailable");
                assert_eq!(prepared["delivery"]["error_type"], "NativeBindingError");
                let error = prepared["delivery"]["reason"].as_str().unwrap();
                assert!(error.contains("locked") || error.contains("busy"), "{error}");
            }
        }
        blocker.execute_batch("ROLLBACK").unwrap();
        assert_eq!(fixture.send("exact request")["delivery"]["mode"], "unbound");
    }

}
