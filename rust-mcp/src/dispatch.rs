//! Read-only view of the canonical Dispatch task authority.
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    time::Duration,
};

pub const DISPATCH_ADAPTER_VERSION: &str = "1.0.0";
const TABLES: [&str; 6] = [
    "events",
    "launches",
    "source_inventory",
    "task_overrides",
    "task_sources",
    "tasks",
];

fn candidate_path(name: &str, default: &str) -> PathBuf {
    let value = std::env::var(name).unwrap_or_default();
    let value = value.trim();
    if value.is_empty() {
        return PathBuf::from(default);
    }
    if value == "~" || value.starts_with("~/") || value.starts_with("~\\") {
        if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
            let mut path = PathBuf::from(home);
            if value.len() > 2 {
                path.push(&value[2..]);
            }
            return path;
        }
    }
    PathBuf::from(value)
}
/// Shared database identity for awareness and target-side mutation fencing.
pub(crate) fn database_path() -> PathBuf {
    candidate_path("RUNNER_DISPATCH_DB", r"D:\Dev\Control Plane\master-kanban\data\dispatch.db")
}
static SNAPSHOT_DATABASE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
/// Pins the installed database for read-only snapshots only; mutation fencing keeps `database_path`.
/// Repeating the same path is idempotent; a different one is refused.
pub(crate) fn bind_snapshot_database(path: PathBuf) -> crate::Result<()> {
    if SNAPSHOT_DATABASE.get_or_init(|| path.clone()) == &path {
        Ok(())
    } else {
        Err("dispatch_snapshot_database_mismatch".into())
    }
}
/// Precedence: explicit argument, `RUNNER_DISPATCH_DB`, pinned installed database, legacy default.
fn snapshot_path(explicit: Option<&Path>, bound: Option<&PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if std::env::var("RUNNER_DISPATCH_DB").is_ok_and(|v| !v.trim().is_empty()) {
        return database_path();
    }
    bound.cloned().unwrap_or_else(database_path)
}
fn modified(path: &Path) -> Option<String> {
    let time: DateTime<Utc> = path.metadata().ok()?.modified().ok()?.into();
    // datetime.isoformat uses six fractional digits when the fraction is nonzero.
    let timestamp =
        time.timestamp() as f64 + time.timestamp_subsec_nanos() as f64 / 1_000_000_000.0;
    let python_micros = timestamp.floor() as i64 * 1_000_000
        + ((timestamp - timestamp.floor()) * 1_000_000.0).round_ties_even() as i64;
    let time = DateTime::<Utc>::from_timestamp_micros(python_micros).unwrap_or(time);
    let micros = time.timestamp_subsec_micros();
    Some(if micros == 0 {
        time.to_rfc3339_opts(SecondsFormat::Secs, false)
    } else {
        time.to_rfc3339_opts(SecondsFormat::Micros, false)
    })
}
fn count_files(path: &Path, cap: usize) -> (usize, bool) {
    let Ok(entries) = std::fs::read_dir(path) else {
        return (0, false);
    };
    let mut count = 0;
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .to_lowercase()
            .ends_with(".json")
        {
            count += 1;
            if count >= cap {
                return (count, true);
            }
        }
    }
    (count, false)
}
fn split_csv(value: &Value) -> Vec<String> {
    let mut values: Vec<String> = value
        .as_str()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect();
    values.sort();
    values.dedup();
    values
}
fn task_state(status: &str) -> (String, String) {
    let token = status.trim().to_lowercase();
    let (state, phase) = match token.as_str() {
        "in_progress" => ("in_progress", "active"),
        "inbox" | "ready" => ("queued", "queued"),
        "needs_review" | "verify" => ("waiting", "waiting_verification"),
        "needs_approval" | "blocked" | "deferred" => ("blocked", token.as_str()),
        "done" | "archived" | "completed" => ("completed", "terminal"),
        "failed" => ("failed", "failed"),
        "cancelled" | "canceled" => ("cancelled", "cancelled"),
        _ => ("unknown", if token.is_empty() { "unknown" } else { &token }),
    };
    (state.into(), phase.into())
}
fn launch_state(
    status: &str,
    pid: Option<i64>,
    live: &HashSet<u32>,
) -> (String, String, Option<&'static str>) {
    let token = status.trim().to_lowercase();
    let (state, phase, discrepancy) = match token.as_str() {
        "running" => match pid {
            None => (
                "unknown",
                "running_unbound",
                Some("dispatch launch says running but has no PID"),
            ),
            Some(pid) if u32::try_from(pid).ok().is_some_and(|p| live.contains(&p)) => {
                ("running", "active", None)
            }
            _ => (
                "unknown",
                "stale",
                Some("tracked running PID is absent from the live process snapshot"),
            ),
        },
        "requested" | "queued" | "pending" => ("queued", "requested", None),
        "completed" | "done" | "success" | "succeeded" => ("completed", "terminal", None),
        "failed" | "error" | "errored" => ("failed", "failed", None),
        "cancelled" | "canceled" | "interrupted" | "aborted" => ("cancelled", "interrupted", None),
        "stale" => (
            "unknown",
            "stale",
            Some("Dispatch previously reconciled this launch as stale"),
        ),
        _ => (
            "unknown",
            if token.is_empty() { "unknown" } else { &token },
            None,
        ),
    };
    (state.into(), phase.into(), discrepancy)
}
fn py_string(value: &Value) -> String {
    match value {
        Value::Null => "None".into(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "True" } else { "False" }.into(),
        Value::Array(items) => format!(
            "[{}]",
            items
                .iter()
                .map(|item| if let Some(s) = item.as_str() {
                    // Python repr prefers single quotes unless the string contains single quotes only.
                    let quote = if s.contains('\'') && !s.contains('"') {
                        '"'
                    } else {
                        '\''
                    };
                    format!(
                        "{quote}{}{quote}",
                        s.replace('\\', "\\\\")
                            .replace(quote, &format!("\\{quote}"))
                            .replace('\n', "\\n")
                            .replace('\r', "\\r")
                            .replace('\t', "\\t")
                    )
                } else {
                    py_string(item)
                })
                .collect::<Vec<_>>()
                .join(", ")
        ),
        _ => value.to_string(),
    }
}
fn query_score(query: &str, values: &[Value]) -> i64 {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return 0;
    }
    let haystack = values
        .iter()
        .map(|v| {
            if v.is_null() || v == false || v == 0 || v == "" || v == &json!([]) {
                String::new()
            } else {
                py_string(v)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let replaced = query.replace(['.', '-'], " ");
    let tokens: Vec<_> = replaced.split_whitespace().collect();
    (if haystack.contains(&query) { 200 } else { 0 })
        + 25 * tokens.iter().filter(|t| haystack.contains(**t)).count() as i64
        + if !tokens.is_empty() && tokens.iter().all(|t| haystack.contains(*t)) {
            100
        } else {
            0
        }
}
fn rows(conn: &Connection, sql: &str) -> rusqlite::Result<Vec<Value>> {
    let mut stmt = conn.prepare(sql)?;
    let names: Vec<String> = stmt.column_names().map(str::to_owned).collect();
    let mut cursor = stmt.query([])?;
    let mut values = Vec::new();
    while let Some(row) = cursor.next()? {
        let mut object = serde_json::Map::new();
        for (i, name) in names.iter().enumerate() {
            let value = match row.get_ref(i)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => json!(n),
                ValueRef::Real(n) => json!(n),
                ValueRef::Text(s) => json!(std::str::from_utf8(s).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        i,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?),
                ValueRef::Blob(_) => {
                    return Err(rusqlite::Error::InvalidColumnType(
                        i,
                        name.clone(),
                        rusqlite::types::Type::Blob,
                    ));
                }
            };
            object.insert(name.clone(), value);
        }
        values.push(Value::Object(object));
    }
    Ok(values)
}
fn grouped(conn: &Connection, sql: &str) -> rusqlite::Result<Value> {
    let mut stmt = conn.prepare(sql)?;
    let mapped = stmt.query_map([], |r| {
        let key = match r.get_ref(0)? {
            ValueRef::Null => "None".to_string(),
            ValueRef::Text(s) => String::from_utf8_lossy(s).into_owned(),
            ValueRef::Integer(n) => n.to_string(),
            _ => r.get::<_, String>(0)?,
        };
        Ok((key, r.get::<_, i64>(1)?))
    })?;
    let mut object = serde_json::Map::new();
    for pair in mapped {
        let (k, v) = pair?;
        object.insert(k, json!(v));
    }
    Ok(Value::Object(object))
}
fn terminal(state: &str) -> bool {
    matches!(state, "completed" | "failed" | "cancelled")
}
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(v) => *v,
        Value::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}
fn text(value: &Value) -> String {
    if !truthy(value) {
        String::new()
    } else {
        py_string(value)
    }
}
fn number(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str()?.trim().parse().ok())
        .or_else(|| value.as_f64().map(|n| n as i64))
}
fn read_database(
    conn: &Connection,
    result: &mut Value,
    live: &HashSet<u32>,
    query: &str,
    max_tasks: usize,
    recent_terminal: usize,
) -> rusqlite::Result<()> {
    let tables: HashSet<String> = rows(conn, "SELECT name FROM sqlite_master WHERE type='table'")?
        .iter()
        .map(|v| text(&v["name"]))
        .collect();
    let missing: Vec<_> = TABLES.iter().filter(|v| !tables.contains(**v)).collect();
    if !missing.is_empty() {
        result["gaps"]
            .as_array_mut()
            .unwrap()
            .push(json!({"source":"dispatch.db","error":"missing_tables","tables":missing}));
        return Ok(());
    }
    result["available"] = json!(true);
    result["sqlite_user_version"] =
        json!(conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?);
    for table in TABLES {
        result["counts"][table] = json!(conn.query_row(
            &format!("SELECT COUNT(*) FROM {table}"),
            [],
            |r| r.get::<_, i64>(0)
        )?);
    }
    result["by_status"] = grouped(
        conn,
        "SELECT status,COUNT(*) FROM tasks GROUP BY status ORDER BY status",
    )?;
    result["by_runtime"] = grouped(
        conn,
        "SELECT runtime,COUNT(*) FROM events GROUP BY runtime ORDER BY runtime",
    )?;
    result["by_source"] = grouped(
        conn,
        "SELECT source_type,COUNT(*) FROM events GROUP BY source_type ORDER BY source_type",
    )?;
    result["source_inventory"] = json!(rows(conn, "SELECT source_type,path,exists_flag,event_count,status,checked_at FROM source_inventory ORDER BY source_type,path LIMIT 250")?.into_iter().map(|r| { let count = number(&r["event_count"]).ok_or_else(||rusqlite::Error::InvalidParameterName("invalid source event count".into()))?; Ok(json!({
        "source_type":py_string(&r["source_type"]),"path":py_string(&r["path"]),"exists":truthy(&r["exists_flag"]),"event_count":count,"status":py_string(&r["status"]),"checked_at":py_string(&r["checked_at"])
    })) }).collect::<rusqlite::Result<Vec<_>>>()?);
    let mut overrides: HashMap<String, serde_json::Map<String, Value>> = HashMap::new();
    for row in rows(conn, "SELECT task_id,field,value FROM task_overrides")? {
        overrides
            .entry(py_string(&row["task_id"]))
            .or_default()
            .insert(py_string(&row["field"]), json!(py_string(&row["value"])));
    }
    let mut active = Vec::new();
    let mut completed = Vec::new();
    for r in rows(
        conn,
        "SELECT t.id,t.title,t.body,t.status,t.priority,t.created_at,t.updated_at,GROUP_CONCAT(DISTINCT e.runtime) AS runtimes,GROUP_CONCAT(DISTINCT e.source_type) AS source_types,MAX(COALESCE(e.occurred_at,e.ingested_at)) AS last_source_at FROM tasks t LEFT JOIN task_sources ts ON ts.task_id=t.id LEFT JOIN events e ON e.id=ts.event_id GROUP BY t.id ORDER BY t.updated_at DESC LIMIT 5000",
    )? {
        let id = py_string(&r["id"]);
        let task_overrides = overrides.get(&id).cloned().unwrap_or_default();
        let status = task_overrides
            .get("status")
            .map(py_string)
            .unwrap_or_else(|| py_string(&r["status"]));
        let priority = task_overrides
            .get("priority")
            .and_then(number)
            .or_else(|| number(&r["priority"]))
            .ok_or_else(|| rusqlite::Error::InvalidParameterName("invalid task priority".into()))?;
        let (state, phase) = task_state(&status);
        let runtimes = json!(split_csv(&r["runtimes"]));
        let sources = json!(split_csv(&r["source_types"]));
        let normalized = json!({"id":id,"title":text(&r["title"]),"body":text(&r["body"]),"state":state,"lifecycle_phase":phase,"dispatch_status":text(&r["status"]),"effective_status":status,"priority":priority,"created_at":r["created_at"],"updated_at":r["updated_at"],"last_source_at":r["last_source_at"],"runtimes":runtimes,"source_types":sources,"overrides":task_overrides,"query_score":query_score(query,&[json!(id),r["title"].clone(),r["body"].clone(),runtimes,sources])});
        if terminal(&state) {
            completed.push(normalized);
        } else {
            active.push(normalized);
        }
    }
    active.sort_by_cached_key(|r| {
        std::cmp::Reverse((
            r["query_score"].as_i64().unwrap_or(0),
            r["priority"].as_i64().unwrap_or(0),
            text(&r["updated_at"]),
        ))
    });
    completed.sort_by_cached_key(|r| {
        std::cmp::Reverse((
            r["query_score"].as_i64().unwrap_or(0),
            text(&r["updated_at"]),
        ))
    });
    result["tasks_truncated"] =
        json!(active.len() > max_tasks || completed.len() > recent_terminal);
    result["tasks"] = json!(
        active
            .into_iter()
            .take(max_tasks)
            .chain(completed.into_iter().take(recent_terminal))
            .collect::<Vec<_>>()
    );
    let mut launches = Vec::new();
    let mut terminal_launches = 0;
    for r in rows(
        conn,
        "SELECT id,identity_label,runtime,backend,status,requested_at,ended_at,exit_code,pid,receipt_path FROM launches ORDER BY requested_at DESC LIMIT 300",
    )? {
        let pid = if r["pid"].is_null() {
            None
        } else {
            Some(number(&r["pid"]).ok_or_else(|| {
                rusqlite::Error::InvalidParameterName("invalid launch pid".into())
            })?)
        };
        let (state, phase, discrepancy) = launch_state(&text(&r["status"]), pid, live);
        if terminal(&state) {
            terminal_launches += 1;
            if terminal_launches > recent_terminal {
                continue;
            }
        }
        launches.push(json!({"id":py_string(&r["id"]),"identity_label":text(&r["identity_label"]),"runtime":text(&r["runtime"]),"backend":text(&r["backend"]),"state":state,"lifecycle_phase":phase,"dispatch_status":text(&r["status"]),"requested_at":r["requested_at"],"ended_at":r["ended_at"],"exit_code":r["exit_code"],"pid":pid,"pid_live":pid.map(|pid|u32::try_from(pid).ok().is_some_and(|p|live.contains(&p))),"receipt_path":r["receipt_path"],"discrepancy":discrepancy,"query_score":query_score(query,&[r["id"].clone(),r["identity_label"].clone(),r["runtime"].clone()])}));
    }
    launches.sort_by_cached_key(|r| {
        std::cmp::Reverse((
            r["state"] == "running",
            r["query_score"].as_i64().unwrap_or(0),
            text(&r["requested_at"]),
        ))
    });
    result["launches"] = json!(launches);
    result["live_pid_reconciliation"] =
        json!({"process_snapshot_size":live.len(),"performed":true,"mutation_performed":false});
    Ok(())
}
/// Observe Dispatch through a read-only SQLite connection. Connections and cursors
/// are dropped before returning, including all error and missing-schema paths.
pub fn collect_dispatch_snapshot(
    live_pids: &HashSet<u32>,
    query: &str,
    max_tasks: usize,
    recent_terminal: usize,
    db_path: Option<&Path>,
) -> Value {
    let max_tasks = max_tasks.clamp(25, 1000);
    let recent_terminal = recent_terminal.min(100);
    let path = snapshot_path(db_path, SNAPSHOT_DATABASE.get());
    let helm = candidate_path("RUNNER_HELM_ROOT", r"D:\Dev\Control Plane\helm");
    let bus = candidate_path(
        "RUNNER_CONTROL_BUS_INBOX",
        r"D:\Dev\Control Plane\bus\inbox",
    );
    let ask = candidate_path(
        "RUNNER_ASK_LEDGER",
        r"D:\Dev\context-layer\ask-ledger-snapshot.json",
    );
    let (helm_count, helm_capped) = count_files(&helm.join("inbox"), 10_000);
    let (bus_count, bus_capped) = count_files(&bus, 10_000);
    let port_open = std::net::TcpStream::connect_timeout(
        &"127.0.0.1:7177".parse().unwrap(),
        Duration::from_millis(350),
    )
    .is_ok();
    let mut result = json!({"adapter_version":DISPATCH_ADAPTER_VERSION,"authority":"dispatch.db","available":false,"db":path,"db_modified_at":modified(&path),"counts":{},"by_status":{},"by_runtime":{},"by_source":{},"source_inventory":[],"tasks":[],"launches":[],"surfaces":{
        "helm":{"root":helm,"exists":helm.is_dir(),"port_7177_open":port_open,"unabsorbed_inbox_json":helm_count,"count_capped":helm_capped,"cards_jsonl":helm.join("data").join("cards.jsonl"),"decisions_jsonl":helm.join("decisions").join("decisions.jsonl")},
        "control_bus":{"path":bus,"exists":bus.is_dir(),"pending_json":bus_count,"count_capped":bus_capped},
        "ask_ledger":{"path":ask,"exists":ask.is_file(),"modified_at":modified(&ask),"relationship":"Dispatch source adapter; not a second task authority"}},"gaps":[]});
    if !path.is_file() {
        result["gaps"].as_array_mut().unwrap().push(json!({"source":"dispatch.db","error":"not_found","semantics":"Cross-runtime canonical task awareness is unavailable; process/session observations remain noncanonical."}));
        return result;
    }
    let read = || -> rusqlite::Result<Connection> {
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_millis(1500))?;
        conn.execute_batch(
            "PRAGMA query_only=ON; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=1500;",
        )?;
        Ok(conn)
    };
    let read_result = read().and_then(|conn| {
        read_database(
            &conn,
            &mut result,
            live_pids,
            query,
            max_tasks,
            recent_terminal,
        )
    });
    if let Err(error) = read_result {
        result["available"] = json!(false);
        let kind = match &error {
            rusqlite::Error::SqliteFailure(e, _)
                if e.code == rusqlite::ErrorCode::DatabaseCorrupt
                    || e.code == rusqlite::ErrorCode::NotADatabase =>
            {
                "DatabaseError"
            }
            _ => "OperationalError",
        };
        result["gaps"]
            .as_array_mut()
            .unwrap()
            .push(json!({"source":"dispatch.db","error":format!("{kind}: {error}")}));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(path: &Path) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch("CREATE TABLE tasks(id TEXT,title TEXT,body TEXT,status TEXT,priority INTEGER,created_at TEXT,updated_at TEXT); CREATE TABLE events(id TEXT,runtime TEXT,source_type TEXT,occurred_at TEXT,ingested_at TEXT); CREATE TABLE task_sources(task_id TEXT,event_id TEXT); CREATE TABLE source_inventory(source_type TEXT,path TEXT,exists_flag INTEGER,event_count INTEGER,status TEXT,checked_at TEXT); CREATE TABLE task_overrides(task_id TEXT,field TEXT,value TEXT); CREATE TABLE launches(id TEXT,identity_label TEXT,runtime TEXT,backend TEXT,status TEXT,requested_at TEXT,ended_at TEXT,exit_code INTEGER,pid INTEGER,receipt_path TEXT); PRAGMA user_version=3;").unwrap();
        conn
    }
    #[test]
    fn snapshot_resolver_uses_pinned_installed_database_but_not_over_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("installed.db");
        drop(fixture(&path));
        let bound = path.clone();
        let resolved = snapshot_path(None, Some(&bound));
        assert_eq!(resolved, path);
        assert_ne!(resolved, database_path(), "unbound resolution would read the Windows default");
        let live = collect_dispatch_snapshot(&HashSet::new(), "", 300, 20, Some(&resolved));
        assert_eq!(live["available"], true);
        let other = dir.path().join("explicit.db");
        assert_eq!(snapshot_path(Some(&other), Some(&bound)), other);
        assert!(bind_snapshot_database(path.clone()).is_ok());
        assert!(bind_snapshot_database(path.clone()).is_ok());
        assert_eq!(bind_snapshot_database(other).unwrap_err().to_string(), "dispatch_snapshot_database_mismatch");
    }
    #[test]
    fn dispatch_missing_and_incomplete_database_are_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.db");
        let result = collect_dispatch_snapshot(&HashSet::new(), "", 300, 20, Some(&path));
        assert_eq!(result["gaps"][0]["error"], "not_found");
        assert!(!path.exists());
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE tasks(id TEXT);").unwrap();
        drop(conn);
        let before = std::fs::read(&path).unwrap();
        let result = collect_dispatch_snapshot(&HashSet::new(), "", 300, 20, Some(&path));
        assert_eq!(result["available"], false);
        assert_eq!(result["gaps"][0]["error"], "missing_tables");
        assert_eq!(
            result["gaps"][0]["tables"],
            json!([
                "events",
                "launches",
                "source_inventory",
                "task_overrides",
                "task_sources"
            ])
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        std::fs::rename(&path, dir.path().join("renamed.db")).unwrap();
    }
    #[test]
    fn dispatch_overrides_sources_search_and_pid_reconciliation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dispatch.db");
        let conn = fixture(&path);
        conn.execute_batch("INSERT INTO tasks VALUES('task1','Rust collector','details','done',1,'a','z'),('task2','Completed task','','done',10,'a','y'),('task3','Stale task','','stale',2,'a','x'); INSERT INTO task_overrides VALUES('task1','status','in_progress'),('task1','priority','9'); INSERT INTO events VALUES('e1','codex','chat','2026-01-01','2026-01-02'); INSERT INTO task_sources VALUES('task1','e1'); INSERT INTO source_inventory VALUES('chat','source',1,1,'ok','today'); INSERT INTO launches VALUES('live','Rust collector','codex','native','running','z',NULL,NULL,42,NULL),('gone','Missing process','codex','native','running','y',NULL,NULL,43,NULL),('unbound','No PID','codex','native','running','x',NULL,NULL,NULL,NULL),('done','Finished','codex','native','done','w','w',0,44,NULL);").unwrap();
        drop(conn);
        let before = std::fs::read(&path).unwrap();
        let result =
            collect_dispatch_snapshot(&HashSet::from([42]), "rust collector", 300, 20, Some(&path));
        assert_eq!(result["available"], true);
        assert_eq!(result["sqlite_user_version"], 3);
        assert_eq!(result["tasks"][0]["id"], "task1");
        assert_eq!(result["tasks"][0]["priority"], 9);
        assert_eq!(result["tasks"][0]["dispatch_status"], "done");
        assert_eq!(result["tasks"][0]["state"], "in_progress");
        assert_eq!(result["tasks"][0]["runtimes"], json!(["codex"]));
        assert_eq!(result["tasks"][0]["query_score"], 350);
        assert_eq!(result["tasks"][1]["id"], "task3");
        assert_eq!(result["tasks"][2]["id"], "task2");
        assert_eq!(result["launches"][0]["id"], "live");
        assert_eq!(result["launches"][0]["pid_live"], true);
        assert_eq!(result["launches"][1]["lifecycle_phase"], "stale");
        assert_eq!(result["launches"][2]["pid_live"], Value::Null);
        assert_eq!(result["source_inventory"][0]["exists"], true);
        assert_eq!(result["by_runtime"]["codex"], 1);
        assert_eq!(
            result["live_pid_reconciliation"]["mutation_performed"],
            false
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        std::fs::rename(&path, dir.path().join("closed.db")).unwrap();
    }
    #[test]
    fn dispatch_bounds_and_terminal_limits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dispatch.db");
        let conn = fixture(&path);
        for i in 0..1050 {
            conn.execute(
                "INSERT INTO tasks VALUES(?1,'Title','','ready',1,'a','z')",
                [format!("active-{i}")],
            )
            .unwrap();
        }
        for i in 0..105 {
            conn.execute(
                "INSERT INTO tasks VALUES(?1,'Title','','done',1,'a','z')",
                [format!("done-{i}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO launches VALUES(?1,'','','','done','z',NULL,NULL,NULL,NULL)",
                [format!("done-{i}")],
            )
            .unwrap();
        }
        drop(conn);
        let low = collect_dispatch_snapshot(&HashSet::new(), "", 0, 0, Some(&path));
        assert_eq!(low["tasks"].as_array().unwrap().len(), 25);
        assert_eq!(low["tasks_truncated"], true);
        assert_eq!(low["launches"], json!([]));
        let high =
            collect_dispatch_snapshot(&HashSet::new(), "", usize::MAX, usize::MAX, Some(&path));
        assert_eq!(high["tasks"].as_array().unwrap().len(), 1100);
        assert_eq!(high["launches"].as_array().unwrap().len(), 100);
    }
    #[test]
    fn dispatch_states_csv_scoring_and_surface_cap() {
        for (status, state, phase) in [
            (" READY ", "queued", "queued"),
            ("verify", "waiting", "waiting_verification"),
            ("deferred", "blocked", "deferred"),
            ("canceled", "cancelled", "cancelled"),
            ("stale", "unknown", "stale"),
            ("", "unknown", "unknown"),
        ] {
            assert_eq!(task_state(status), (state.into(), phase.into()));
        }
        assert_eq!(
            split_csv(&json!(" codex,claude,codex, ,")),
            vec!["claude", "codex"]
        );
        assert_eq!(query_score("runner.rs", &[json!("runner rs")]), 150);
        assert_eq!(query_score("codex", &[json!(["codex"])]), 325);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("one.json"), "").unwrap();
        std::fs::create_dir(dir.path().join("two.json")).unwrap();
        std::fs::write(dir.path().join("other.txt"), "").unwrap();
        assert_eq!(count_files(dir.path(), 2), (2, true));
        assert_eq!(count_files(dir.path(), 3), (2, false));
    }
    #[test]
    fn dispatch_corrupt_database_reports_gap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("corrupt.db");
        std::fs::write(&path, "not sqlite").unwrap();
        let result = collect_dispatch_snapshot(&HashSet::new(), "", 300, 20, Some(&path));
        assert_eq!(result["available"], false);
        assert!(
            result["gaps"][0]["error"]
                .as_str()
                .unwrap()
                .starts_with("DatabaseError:")
        );
        std::fs::remove_file(path).unwrap();
    }
}
