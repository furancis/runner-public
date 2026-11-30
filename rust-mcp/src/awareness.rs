//! Read-only canonical Dispatch and bounded live activity census.
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
type Stamp = DateTime<Utc>;
fn arr(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}
fn s(v: &Value) -> String {
    v.as_str().map(str::to_owned).unwrap_or_else(|| {
        if v.is_null() {
            String::new()
        } else {
            v.to_string()
        }
    })
}
fn first(v: &Value, keys: &[&str]) -> Value {
    keys.iter()
        .map(|k| &v[*k])
        .find(|v| !v.is_null() && **v != "" && **v != json!([]))
        .cloned()
        .unwrap_or(Value::Null)
}
fn time(v: &Value) -> Option<Stamp> {
    if let Some(mut n) = v.as_f64() {
        if n > 10_000_000_000.0 {
            n /= 1000.0
        }
        return DateTime::from_timestamp((n.floor()) as i64, (n.rem_euclid(1.0) * 1e9) as u32);
    }
    let t = v.as_str()?.trim();
    DateTime::parse_from_rfc3339(t)
        .map(|d| d.with_timezone(&Utc))
        .ok()
        .or_else(|| {
            chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S%.f")
                .ok()
                .map(|d| d.and_utc())
        })
}
fn iso(t: Option<Stamp>) -> Value {
    t.map(|t| {
        json!(t.to_rfc3339_opts(
            if t.timestamp_subsec_micros() == 0 {
                chrono::SecondsFormat::Secs
            } else {
                chrono::SecondsFormat::Micros
            },
            false
        ))
    })
    .unwrap_or(Value::Null)
}
fn mtime(p: &Path) -> Option<Stamp> {
    std::fs::metadata(p).ok()?.modified().ok().map(Into::into)
}
fn updated(v: &Value) -> Option<Stamp> {
    time(&first(
        v,
        &[
            "updatedAt",
            "updated_at",
            "lastActivityAt",
            "last_activity_at",
            "lastMessageAt",
            "last_message_at",
            "modifiedAt",
            "modified_at",
            "createdAt",
            "created_at",
            "timestamp",
            "time",
        ],
    ))
}
fn text(v: &Value, d: usize) -> String {
    if d > 7 {
        return String::new();
    }
    match v {
        Value::String(s) => s.clone(),
        Value::Object(_) => [
            "text", "prompt", "content", "message", "summary", "input", "query",
        ]
        .iter()
        .map(|k| text(&v[*k], d + 1))
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join("\n"),
        Value::Array(a) => a
            .iter()
            .map(|x| text(x, d + 1))
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}
use crate::char_classes::{ascii_case_eq, is_decimal, is_space, is_word};

fn chars_with_end(s: &str) -> (Vec<char>, Vec<usize>) {
    let mut offsets: Vec<usize> = s.char_indices().map(|(i, _)| i).collect();
    offsets.push(s.len());
    (s.chars().collect(), offsets)
}
fn starts_ci(chars: &[char], start: usize, prefix: &str) -> Option<usize> {
    let mut i = start;
    for c in prefix.bytes() {
        if !chars.get(i).is_some_and(|&v| ascii_case_eq(v, c)) { return None; }
        i += 1;
    }
    Some(i)
}
fn advance(chars: &[char], mut i: usize, f: impl Fn(char) -> bool) -> usize {
    while i < chars.len() && f(chars[i]) { i += 1; }
    i
}
fn ascii_class(c: char, punctuation: &str) -> bool {
    c.is_ascii_alphanumeric() || punctuation.contains(c) || c == 'ſ' || c == 'K'
}
fn redaction_end(chars: &[char], start: usize, kind: usize) -> Option<usize> {
    match kind {
        0 => {
            let i = starts_ci(chars, start, "gh")?;
            if !chars.get(i).is_some_and(|&c| b"pousr".iter().any(|&v| ascii_case_eq(c, v))) || chars.get(i+1) != Some(&'_') { return None; }
            let end = advance(chars, i+2, |c| ascii_class(c, "_"));
            (end >= i+2+16).then_some(end)
        }
        1 => {
            let i = starts_ci(chars, start, "bearer")?;
            let ws = advance(chars, i, is_space);
            if ws == i { return None; }
            let end = advance(chars, ws, |c| ascii_class(c, "_- .") && c != ' ');
            (end >= ws+16).then_some(end)
        }
        2 => {
            for (prefix, suffix) in [("api", "key"), ("access", "token"), ("client", "secret")] {
                if let Some(mut i) = starts_ci(chars, start, prefix) {
                    if matches!(chars.get(i), Some('_' | '-')) { i += 1; }
                    if let Some(j) = starts_ci(chars, i, suffix) {
                        let j = advance(chars, j, is_space);
                        if !matches!(chars.get(j), Some(':' | '=')) { continue; }
                        let j = advance(chars, j+1, is_space);
                        let end = advance(chars, j, |c| !is_space(c) && c != ',' && c != ';');
                        if end > j { return Some(end); }
                    }
                }
            }
            None
        }
        _ => {
            let i = starts_ci(chars, start, "sk-")?;
            let end = advance(chars, i, |c| ascii_class(c, "_-"));
            (end >= i+20).then_some(end)
        }
    }
}
fn redact(v: &str) -> String {
    let mut v = v.to_owned();
    for kind in 0..4 {
        let (chars, offsets) = chars_with_end(&v);
        let mut out = String::new();
        let (mut i, mut last) = (0, 0);
        while i < chars.len() {
            if let Some(end) = redaction_end(&chars, i, kind) {
                if kind != 3 || i == 0 || !(chars[i-1].is_ascii_alphanumeric() || chars[i-1] == '_') {
                    out.push_str(&v[offsets[last]..offsets[i]]);
                    out.push_str("[REDACTED_SECRET]");
                    last = end;
                }
                // find_iter advances past even a skipped match.
                i = end;
            } else { i += 1; }
        }
        out.push_str(&v[offsets[last]..]);
        v = out;
    }
    v
}
fn boundary(chars: &[char], i: usize) -> bool {
    let left = i > 0 && is_word(chars[i-1]);
    let right = i < chars.len() && is_word(chars[i]);
    left != right
}
fn model_end(chars: &[char], i: usize) -> Option<usize> {
    if !boundary(chars, i) { return None; }
    for prefix in ["claude-", "gpt-", "gemini-", "fable", "flash", "deepseek-", "minimax-"] {
        let Some(start) = starts_ci(chars, i, prefix) else { continue };
        let mut ends = Vec::new();
        if prefix == "fable" {
            let j = if matches!(chars.get(start), Some('-' | ' ' | '.')) { start+1 } else { start };
            let end = advance(chars, j, |c| ascii_class(c, "_.-"));
            if end > j { ends.extend((j+1..=end).rev()); }
            // The optional separator can itself be part of the model suffix.
            if j != start {
                let end = advance(chars, start, |c| ascii_class(c, "_.-"));
                if end > start { ends.extend((start+1..=end).rev()); }
            }
            ends.push(start);
        } else if prefix == "flash" {
            let mut j = if matches!(chars.get(start), Some('-' | ' ' | '.')) { start+1 } else { start };
            if chars.get(j).is_some_and(|&c| ascii_case_eq(c, b'v')) { j += 1; }
            let digits = advance(chars, j, is_decimal);
            if digits > j {
                if chars.get(digits) == Some(&'.') {
                    let after = advance(chars, digits+1, is_decimal);
                    if after > digits+1 { ends.extend((digits+2..=after).rev()); }
                }
                ends.extend((j+1..=digits).rev());
            }
            ends.push(start);
        } else {
            let end = advance(chars, start, |c| ascii_class(c, "_.-"));
            if end > start { ends.extend((start+1..=end).rev()); }
        }
        if let Some(end) = ends.into_iter().find(|&end| boundary(chars, end)) { return Some(end); }
    }
    None
}
fn uuid_end(chars: &[char], i: usize) -> Option<usize> {
    if !boundary(chars, i) { return None; }
    let mut j = i;
    for (group, count) in [8, 4, 4, 4, 12].into_iter().enumerate() {
        if group > 0 {
            if chars.get(j) != Some(&'-') { return None; }
            j += 1;
        }
        for _ in 0..count {
            if !chars.get(j).is_some_and(|c| c.is_ascii_hexdigit()) { return None; }
            j += 1;
        }
    }
    boundary(chars, j).then_some(j)
}
fn matches_of(s: &str, parse: fn(&[char], usize) -> Option<usize>) -> Vec<&str> {
    let (chars, offsets) = chars_with_end(s);
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if let Some(end) = parse(&chars, i) {
            out.push(&s[offsets[i]..offsets[end]]);
            i = end;
        } else { i += 1; }
    }
    out
}
fn preview(v: &Value, n: usize) -> Value {
    let t = redact(&text(v, 0).split_whitespace().collect::<Vec<_>>().join(" "));
    if t.is_empty() {
        Value::Null
    } else if t.chars().count() > n.max(32) {
        json!(format!(
            "{}…",
            t.chars().take(n.max(32)).collect::<String>().trim_end()
        ))
    } else {
        json!(t)
    }
}
fn hash(v: &str) -> Value {
    if v.is_empty() {
        Value::Null
    } else {
        json!(hex::encode(Sha256::digest(v.as_bytes())))
    }
}
fn models(v: &Value) -> Vec<Value> {
    fn walk(v: &Value, d: usize, out: &mut Vec<Value>) {
        if d > 8 {
            return;
        }
        if let Some(m) = v.as_object() {
            for (k, x) in m {
                if k.to_lowercase().contains("model") && x.is_string() {
                    let clean = preview(x, 160);
                    if !clean.is_null()
                        && !out.iter().any(|q| s(q).eq_ignore_ascii_case(&s(&clean)))
                    {
                        out.push(clean)
                    }
                }
            }
            for x in m.values() {
                walk(x, d + 1, out)
            }
        } else if let Some(a) = v.as_array() {
            for x in a {
                walk(x, d + 1, out)
            }
        }
    }
    let mut out = vec![];
    walk(v, 0, &mut out);
    if out.is_empty() {
        for m in matches_of(&text(v, 0), model_end) {
            if !out.iter().any(|q| s(q).eq_ignore_ascii_case(m)) {
                out.push(json!(m))
            }
        }
    }
    out.truncate(8);
    out
}
fn terminal(t: &str) -> bool {
    matches!(
        t,
        "completed" | "failed" | "cancelled" | "aborted" | "rejected"
    )
}
fn active(t: &str) -> bool {
    matches!(
        t,
        "active"
            | "claimed"
            | "running"
            | "working"
            | "in_progress"
            | "processing"
            | "waiting"
            | "blocked"
            | "queued"
            | "recent_activity"
    )
}
fn state(v: &Value, running: &Value) -> String {
    if let Some(b) = v.as_bool() {
        return if b { "running" } else { "unknown" }.into();
    }
    let t = s(v).trim().to_lowercase().replace(['-', ' '], "_");
    let t = match t.as_str() {
        "pending" | "created" | "enqueued" => "queued",
        "started" | "busy" | "executing" | "streaming" | "thinking" | "tool" => "running",
        "awaiting_input" | "needs_input" => "waiting",
        "paused" => "blocked",
        "done" | "success" | "succeeded" | "complete" => "completed",
        "error" | "errored" => "failed",
        "canceled" | "stopped" => "cancelled",
        _ => &t,
    };
    if active(t) || terminal(t) || t == "process_present" {
        t.into()
    } else if running == true {
        "running".into()
    } else {
        "unknown".into()
    }
}
fn record(
    system: &str,
    id: &str,
    kind: &str,
    st: &str,
    now: Stamp,
    stale: i64,
    source: &str,
    at: Option<Stamp>,
    extra: Value,
) -> Value {
    let age = at.map(|t| (now - t).num_milliseconds() as f64 / 1000.0);
    let mut r = json!({"system":system,"task_id":id,"parent_id":null,"kind":kind,"state":st,"title":null,"lane":null,"model":null,"model_identity_evidence":[],"ask_preview":null,"ask_sha256":null,"started_at":null,"updated_at":iso(at),"age_seconds":age,"stale":age.is_some_and(|a|a>stale as f64)&&!terminal(st),"blocked_reason":null,"destination_acknowledged":null,"terminal_receipt":false,"confidence":"medium","source":{"kind":source,"path":null},"evidence":[],"metadata":{}});
    if let Some(m) = extra.as_object() {
        for (k, v) in m {
            r[k] = v.clone()
        }
    }
    r
}
fn read_result(p: &Path) -> Result<Value, String> {
    let b = std::fs::read(p).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "not_found".into()
        } else {
            format!("OSError: {e}")
        }
    })?;
    serde_json::from_slice(&b).map_err(|e| format!("JSONDecodeError: {e}"))
}
fn read(p: &Path) -> Value {
    read_result(p).unwrap_or(Value::Null)
}
fn paths(p: &Path) -> Vec<PathBuf> {
    let mut a = std::fs::read_dir(p)
        .into_iter()
        .flatten()
        .flatten()
        .map(|x| x.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect::<Vec<_>>();
    a.sort_by_key(|p| std::cmp::Reverse(mtime(p)));
    a
}
fn rows(v: &Value) -> Vec<Value> {
    if v.is_array() {
        return arr(v).into_iter().filter(Value::is_object).collect();
    }
    for k in [
        "sessions", "items", "results", "rows", "messages", "events", "history", "turns",
    ] {
        if v[k].is_array() {
            return arr(&v[k]).into_iter().filter(Value::is_object).collect();
        }
    }
    if v.get("value").is_some() {
        return rows(&v["value"]);
    }
    vec![]
}
fn sid(v: &Value) -> String {
    s(&first(
        v,
        &[
            "sessionId",
            "session_id",
            "threadId",
            "thread_id",
            "taskId",
            "task_id",
            "id",
            "name",
        ],
    ))
}
fn role(v: &Value) -> String {
    let t = format!(
        "{} {}",
        s(&first(v, &["role", "author", "speaker", "source"])),
        s(&first(v, &["type", "event", "kind"]))
    )
    .to_lowercase();
    for (role, words) in [
        (
            "user",
            vec!["user", "human", "operator", "prompt", "request"],
        ),
        ("assistant", vec!["assistant", "agent", "model"]),
        ("tool", vec!["tool"]),
        ("system", vec!["system"]),
    ] {
        if words.iter().any(|w| t.contains(w)) {
            return role.into();
        }
    }
    if t.trim().is_empty() {
        "unknown".into()
    } else {
        t.trim().into()
    }
}
fn history(v: &Value) -> Value {
    let mut ask = Value::Null;
    let mut events = vec![];
    for r in rows(v) {
        let t = text(&r, 0);
        let role = role(&r);
        if role == "user" && !t.trim().is_empty() {
            ask = json!(t)
        }
        events.push(json!({"role":role,"type":preview(&first(&r,&["type","event","kind"]),120),"seq":first(&r,&["seq","sequence","index"]),"timestamp":iso(updated(&r)),"text_preview":preview(&json!(t),260),"text_sha256":hash(&t)}))
    }
    let count = events.len();
    if count > 12 {
        events.drain(..count - 12);
    }
    json!({"current_ask":ask,"events":events,"message_count":count,"models":models(v)})
}
fn history_state(v: &Value) -> String {
    let rows = rows(v);
    let Some(r) = rows.last() else {
        return "unknown".into();
    };
    let t = format!(
        "{} {}",
        s(&first(r, &["type", "event", "kind"])),
        s(&first(r, &["status", "state", "phase"]))
    )
    .to_lowercase();
    for (st, words) in [
        (
            "completed",
            vec![
                "completed",
                "task_completed",
                "turn.completed",
                "response.completed",
            ],
        ),
        ("cancelled", vec!["cancelled", "canceled"]),
        ("failed", vec!["failed", "fatal", "error"]),
        (
            "running",
            vec![
                "started",
                "running",
                "tool_call",
                "in_progress",
                "stream",
                "thinking",
            ],
        ),
    ] {
        if words.iter().any(|w| t.contains(w)) {
            return st.into();
        }
    }
    "unknown".into()
}
fn tokens(t: &str) -> Vec<String> {
    t.to_lowercase().split(|c| !is_word(c))
        .filter(|s| !s.is_empty()).map(str::to_owned).collect()
}
fn focus(records: &[Value], query: &str) -> Value {
    if query.trim().is_empty() {
        return json!({"query":query,"best_match":null,"alternatives":[],"exact_model_verified":false});
    }
    let ts = tokens(query);
    let mut scored = vec![];
    for r in records {
        let fields = [
            ("task_id", s(&r["task_id"]), 20),
            ("title", s(&r["title"]), 18),
            ("model", s(&r["model"]), 35),
            ("ask", s(&r["ask_preview"]), 15),
            (
                "evidence",
                arr(&r["model_identity_evidence"])
                    .iter()
                    .map(s)
                    .collect::<Vec<_>>()
                    .join(" "),
                25,
            ),
        ];
        let hay = fields
            .iter()
            .map(|(_, v, _)| v.to_lowercase())
            .collect::<Vec<_>>()
            .join(" ");
        let mut score = if hay.contains(&query.to_lowercase()) {
            200
        } else {
            0
        };
        let mut basis = vec![];
        if score > 0 {
            basis.push("exact_phrase".to_owned())
        }
        for (k, v, w) in fields {
            let hits = ts
                .iter()
                .filter(|t| v.to_lowercase().contains(t.as_str()))
                .count();
            if hits > 0 {
                score += hits * w;
                basis.push(format!("{k}:{hits}"))
            }
        }
        if !ts.is_empty() && ts.iter().all(|t| hay.contains(t)) {
            score += 100;
            basis.push("all_tokens".into())
        }
        if score > 0 && r["system"] == "dsh" {
            score += 5
        }
        if score > 0 {
            scored.push((score, updated(r), basis.join(","), r.clone()))
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    let Some((score, _, basis, r)) = scored.first() else {
        return json!({"query":query,"best_match":null,"alternatives":[],"exact_model_verified":false,"reason":"no evidence-bearing record matched"});
    };
    let mut best = r.clone();
    best["query_score"] = json!(score);
    best["match_basis"] = json!(basis);
    let mt = tokens(&format!(
        "{} {}",
        s(&r["model"]),
        arr(&r["model_identity_evidence"])
            .iter()
            .map(s)
            .collect::<Vec<_>>()
            .join(" ")
    ));
    let exact = !ts.is_empty() && ts.iter().all(|t| mt.contains(t));
    let alternatives=scored.iter().skip(1).take(4).map(|(score,_,basis,r)|json!({"system":r["system"],"task_id":r["task_id"],"state":r["state"],"model":r["model"],"updated_at":r["updated_at"],"query_score":score,"match_basis":basis})).collect::<Vec<_>>();
    json!({"query":query,"best_match":best,"alternatives":alternatives,"exact_model_verified":exact,"verification_note":if exact{"All query tokens appeared in explicit model identity evidence."}else{"Matched activity, but exact model identity was not proven."}})
}
fn summary(r: &[Value]) -> Value {
    let mut systems = BTreeMap::<String, usize>::new();
    let mut states = BTreeMap::<String, usize>::new();
    let mut flight = 0;
    for v in r {
        *systems.entry(s(&v["system"])).or_default() += 1;
        *states.entry(s(&v["state"])).or_default() += 1;
        if active(&s(&v["state"])) || v["state"] == "process_present" {
            flight += 1
        }
    }
    json!({"total_records":r.len(),"in_flight_or_process_evidence":flight,"by_system":systems,"by_state":states})
}

fn ack(v: &Value) -> Value {
    fn walk(v: &Value, d: usize) -> Option<bool> {
        if d > 8 {
            return None;
        }
        if let Some(m) = v.as_object() {
            for k in [
                "delivered",
                "accepted",
                "acknowledged",
                "destination_acknowledged",
            ] {
                if let Some(b) = v[k].as_bool() {
                    return Some(b);
                }
            }
            for v in m.values() {
                if let Some(b) = walk(v, d + 1) {
                    return Some(b);
                }
            }
        } else if let Some(a) = v.as_array() {
            for v in a {
                if let Some(b) = walk(v, d + 1) {
                    return Some(b);
                }
            }
        }
        None
    }
    walk(v, 0).map(|b| json!(b)).unwrap_or(Value::Null)
}
fn runner_source(
    root: &Path,
    now: Stamp,
    stale: i64,
    recent: usize,
    max: usize,
) -> (Vec<Value>, Value, Vec<Value>) {
    let mut source_gaps = vec![];
    let presence = read(&root.join("control/presence.json"));
    let live = std::env::var_os("RUNNER_RUNTIME_ROOT")
        .map(PathBuf::from)
        .or_else(|| {
            presence["local_heartbeat"]
                .as_str()
                .map(PathBuf::from)
                .filter(|p| {
                    p.is_absolute() && p.file_name().is_some_and(|n| n == ".runner_heartbeat.json")
                })
                .and_then(|p| p.parent().map(Path::to_path_buf))
        })
        .unwrap_or_else(|| root.to_owned());
    let runner_state = read(&live.join(".runner_state.json"));
    let control = read(&live.join(".runner_control_state.json"));
    let claimed = arr(&runner_state["claimed_job_ids"])
        .iter()
        .map(s)
        .collect::<HashSet<_>>();
    let completed = arr(&runner_state["completed_job_ids"])
        .iter()
        .map(s)
        .collect::<HashSet<_>>();
    let mut paused = arr(&control["paused_lanes"]);
    paused.sort_by_key(s);
    let draining = control["dispatch_draining"] == true;
    let inbox = paths(&root.join("inbox"));
    let outpaths = paths(&root.join("outbox"));
    let jobs = inbox
        .iter()
        .take(max)
        .map(|p| (p.clone(), read(p)))
        .collect::<Vec<_>>();
    let mut required = HashSet::new();
    for (p, j) in &jobs {
        let id = s(&j["id"]);
        required.insert(if id.is_empty() {
            p.file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        } else {
            id
        });
        required.extend(arr(&j["depends_on"]).iter().map(s))
    }
    let mut remaining = recent;
    let mut budget = recent * 4;
    let mut receipts = 0;
    let mut out = BTreeMap::new();
    for p in &outpaths {
        let req = required.contains(
            &p.file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
        );
        if !req {
            if remaining == 0 || budget == 0 {
                continue;
            }
            budget -= 1
        }
        let v = read(p);
        receipts += 1;
        if v.is_object() {
            let id = s(&first(&v, &["id"]));
            out.insert(
                if id.is_empty() {
                    p.file_stem()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                } else {
                    id
                },
                (p.clone(), v),
            );
            if !req {
                remaining -= 1
            }
        }
    }
    let mut records = vec![];
    for (p, j) in jobs {
        let stem = p
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if !j.is_object() {
            records.push(record("runner",&stem,"job","blocked",now,stale,"runner_inbox",mtime(&p),json!({"blocked_reason":"invalid_job_json","source":{"kind":"runner_inbox","path":p.to_string_lossy()},"evidence":[read_result(&p).err().unwrap_or_else(||"job is not an object".into())],"confidence":"high"})));
            continue;
        }
        let id = if s(&j["id"]).is_empty() {
            stem
        } else {
            s(&j["id"])
        };
        let lane = first(&j, &["lane", "session"]);
        let deps = arr(&j["depends_on"]);
        let missing = deps
            .iter()
            .map(s)
            .filter(|d| !completed.contains(d) && !out.contains_key(d))
            .collect::<Vec<_>>();
        let result = out.get(&id);
        let mut blocked = Value::Null;
        let st = if let Some((_, r)) = result {
            state(&r["status"], &Value::Null)
        } else if claimed.contains(&id) {
            "claimed".into()
        } else if paused.contains(&lane) && j["control"] != true {
            blocked = json!("lane_paused");
            "blocked".into()
        } else if draining && j["control"] != true {
            blocked = json!("runner_draining");
            "blocked".into()
        } else if !missing.is_empty() {
            blocked = json!(format!("dependencies:{}", missing.join(",")));
            "blocked".into()
        } else {
            "queued".into()
        };
        let ops = arr(&j["operations"]);
        let methods = ops
            .iter()
            .filter(|o| o["type"] == "rpc")
            .map(|o| s(&o["method"]))
            .collect::<Vec<_>>();
        let types = ops.iter().map(|o| s(&o["type"])).collect::<Vec<_>>();
        let mut asks = vec![];
        for o in &ops {
            let v = first(&o["params"], &["text", "prompt", "message", "query"]);
            let v = if v.is_null() {
                first(o, &["text", "prompt", "message", "content"])
            } else {
                v
            };
            if let Some(t) = v.as_str() {
                if !t.trim().is_empty() {
                    asks.push(t.to_owned())
                }
            } else if o["type"] == "exec" && o["argv"].is_array() {
                asks.push(arr(&o["argv"]).iter().map(s).collect::<Vec<_>>().join(" "))
            }
        }
        let ask = asks.join("\n");
        let mut evidence = vec![json!("source present in local inbox")];
        if claimed.contains(&id) {
            evidence.push(json!("job id present in local claimed state"))
        }
        if result.is_some() {
            evidence.push(json!("terminal outbox receipt exists"))
        }
        let title = if j["control_action"].is_null() {
            if methods.is_empty() {
                types.join(",")
            } else {
                methods.join(",")
            }
        } else {
            s(&j["control_action"])
        };
        records.push(record("runner",&id,if j["control_action"].is_null(){"job"}else{"control"},&st,now,stale,"runner_inbox",mtime(&p),json!({"title":preview(&json!(title),220),"lane":lane,"ask_preview":preview(&json!(ask),320),"ask_sha256":hash(&ask),"source":{"kind":"runner_inbox","path":p.to_string_lossy()},"evidence":evidence,"destination_acknowledged":result.map(|(_,r)|ack(r)).unwrap_or(Value::Null),"terminal_receipt":result.is_some()&&terminal(&st),"blocked_reason":blocked,"confidence":"high","metadata":{"priority":j.get("priority").unwrap_or(&json!(0)),"control":j["control"]==true,"depends_on":deps,"resources":arr(&j["resources"]),"rpc_methods":methods,"operation_types":types}})))
    }
    let mut outs = out.into_iter().collect::<Vec<_>>();
    outs.sort_by_key(|(_, (p, _))| std::cmp::Reverse(mtime(p)));
    let mut added = 0;
    for (id, (p, r)) in outs {
        if added >= recent || records.iter().any(|r| r["task_id"] == id) {
            continue;
        }
        let st = state(&r["status"], &Value::Null);
        records.push(record("runner",&id,"job_result",&st,now,stale,"runner_outbox",time(&r["finished_at"]).or_else(||mtime(&p)),json!({"started_at":iso(time(&r["started_at"])),"lane":r["lane"],"source":{"kind":"runner_outbox","path":p.to_string_lossy()},"evidence":["terminal result present in local outbox"],"destination_acknowledged":ack(&r),"terminal_receipt":terminal(&st),"confidence":"high","metadata":{"error":preview(&r["error"],280)}})));
        added += 1
    }
    for (source, path) in [
        ("runner_state", live.join(".runner_state.json")),
        (
            "runner_control_state",
            live.join(".runner_control_state.json"),
        ),
        ("runner", live.join(".runner_heartbeat.json")),
        ("supervisor", live.join(".runner_supervisor_heartbeat.json")),
        ("tracked_presence", root.join("control/presence.json")),
    ] {
        if let Err(error) = read_result(&path) {
            if error != "not_found" {
                source_gaps.push(json!({"source":source,"error":error}))
            }
        }
    }
    let hb = read(&live.join(".runner_heartbeat.json"));
    let age = time(&hb["updated_at"]).map(|t| (now - t).num_milliseconds() as f64 / 1000.0);
    let status = json!({"runtime_root":live.to_string_lossy(),"local_heartbeat":hb,"local_heartbeat_age_seconds":age,"supervisor_heartbeat":read(&live.join(".runner_supervisor_heartbeat.json")),"tracked_presence":presence,"tracked_presence_authoritative":false,"claimed_count":claimed.len(),"completed_count":completed.len(),"paused_lanes":paused,"dispatch_draining":draining,"inbox_count":inbox.len(),"outbox_count":outpaths.len(),"outbox_count_semantics":"receipt files; contents validated only for selected records","outbox_receipts_read":receipts,"recent_receipt_scan_limited":remaining>0&&budget==0});
    (records, status, source_gaps)
}
async fn dsh_source(
    now: Stamp,
    stale: i64,
    query: &str,
    include: bool,
    hlimit: usize,
    messages: usize,
) -> (Vec<Value>, Value, Vec<Value>) {
    let mut gaps = vec![];
    let listing = match crate::dsh::call("dsh.session.list", &json!({"limit":200}))
        .await
        .unwrap()
    {
        Ok(v) => v,
        Err(e) => {
            gaps.push(json!({"source":"dsh.session.list","error":e}));
            Value::Null
        }
    };
    let source = listing["source"].as_str().unwrap_or(if listing.is_null() {
        "unavailable"
    } else {
        "unknown"
    });
    let live = source == "dsh-web-api";
    let sessions = rows(&listing);
    let ts = tokens(query);
    let mut staged = vec![];
    for (index, row) in sessions.iter().enumerate() {
        let id = sid(row);
        if id.is_empty() {
            continue;
        }
        let title = first(row, &["title", "label", "name", "cwd", "workspace"]);
        let models = models(row);
        let hay = format!("{} {} {} {}", id, s(&title), json!(models), text(row, 0)).to_lowercase();
        let mut score = if !query.is_empty() && hay.contains(&query.to_lowercase()) {
            120
        } else {
            0
        };
        score += ts.iter().filter(|t| hay.contains(t.as_str())).count() * 12;
        if !ts.is_empty() && ts.iter().all(|t| hay.contains(t)) {
            score += 80
        }
        if query.to_lowercase().contains("fable") && hay.contains("fable") {
            score += 15
        }
        score += 20usize.saturating_sub(index);
        let raw = first(row, &["status", "state", "runState", "phase"]);
        let st = if live {
            state(&raw, &first(row, &["isRunning", "running", "active"]))
        } else {
            "unknown".into()
        };
        let r = record(
            "dsh",
            &id,
            "session",
            &st,
            now,
            stale,
            source,
            updated(row),
            json!({"title":preview(&title,220),"model":models.first(),"model_identity_evidence":models,"source":{"kind":source,"path":row["path"]},"evidence":[if live{"session returned by live DSH Web API"}else{"session found by filesystem fallback"}],"confidence":if live{"high"}else{"low"},"metadata":{"ordinal":index,"query_score":score,"raw_state":raw}}),
        );
        staged.push((score, r))
    }
    let mut ranked = staged.clone();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(updated(&b.1).cmp(&updated(&a.1))));
    let inspect = ranked
        .iter()
        .take(hlimit)
        .map(|(_, r)| s(&r["task_id"]))
        .collect::<HashSet<_>>();
    let mut records = vec![];
    for (_, mut r) in staged {
        let id = s(&r["task_id"]);
        if include && live && inspect.contains(&id) {
            match crate::dsh::call(
                "dsh.session.history",
                &json!({"session_id":id,"max_messages":messages}),
            )
            .await
            .unwrap()
            {
                Ok(h) => {
                    let summary = history(&h);
                    if !summary["current_ask"].is_null() {
                        r["ask_preview"] = preview(&summary["current_ask"], 320);
                        r["ask_sha256"] = hash(&s(&summary["current_ask"]))
                    }
                    let mut merged = arr(&r["model_identity_evidence"]);
                    for m in arr(&summary["models"]) {
                        if !merged.iter().any(|v| s(v).eq_ignore_ascii_case(&s(&m))) {
                            merged.push(m)
                        }
                    }
                    merged.truncate(8);
                    if r["model"].is_null() {
                        r["model"] = merged.first().cloned().unwrap_or(Value::Null)
                    }
                    r["model_identity_evidence"] = json!(merged);
                    if r["state"] == "unknown" {
                        r["state"] = json!(history_state(&h))
                    }
                    r["metadata"]["history"] = json!({"message_count":summary["message_count"],"events":summary["events"]});
                    r["evidence"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!("bounded DSH session.history inspected"));
                }
                Err(e) => gaps.push(json!({"source":"dsh.session.history","task_id":id,"error":e})),
            }
            match crate::dsh::call("dsh.subagent.list", &json!({"parent_session_id":id}))
                .await
                .unwrap()
            {
                Ok(v) => {
                    let children = rows(&v);
                    r["metadata"]["subagent_count"] = json!(children.len());
                    for c in children {
                        let cid = sid(&c);
                        let cid = if cid.is_empty() {
                            format!("{id}:child:{}", records.len())
                        } else {
                            cid
                        };
                        let ms = models(&c);
                        let ask = text(&c, 0);
                        records.push(record("dsh",&cid,"subagent",&state(&first(&c,&["status","state","runState","phase"]),&first(&c,&["isRunning","running","active"])),now,stale,"dsh-web-api:subagent.list",updated(&c),json!({"parent_id":id,"title":preview(&first(&c,&["title","label","name"]),220),"model":ms.first(),"model_identity_evidence":ms,"ask_preview":preview(&json!(ask),320),"ask_sha256":hash(&ask),"evidence":["direct child returned by DSH subagent.list"],"confidence":"high"})))
                    }
                }
                Err(e) => gaps.push(json!({"source":"dsh.subagent.list","task_id":id,"error":e})),
            }
        }
        records.push(r)
    }
    if !listing["api_unavailable"].is_null() {
        gaps.push(json!({"source":"dsh-web-api","error":listing["api_unavailable"],"semantics":"filesystem fallback does not prove sessions inactive"}))
    }
    let mut inspected = if include && live {
        inspect.into_iter().collect::<Vec<_>>()
    } else {
        vec![]
    };
    inspected.sort();
    (
        records,
        json!({"source":source,"live_api":live,"port":listing["port"],"host_version":listing["host_version"],"session_count":sessions.len(),"history_inspected_session_ids":inspected}),
        gaps,
    )
}
fn codex_source(now: Stamp, stale: i64) -> (Vec<Value>, Value, Vec<Value>) {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_default();
    let mut roots = vec![home.join(".codex/sessions"), home.join(".codex/tasks")];
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let p = PathBuf::from(local).join("OpenAI/Codex");
        roots.extend([p.join("sessions"), p.join("tasks")])
    }
    let mut found = vec![];
    let mut files = vec![];
    let mut visited = 0;
    let mut capped = false;
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        found.push(root.to_string_lossy().into_owned());
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let p = e.path();
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    if ![
                        "node_modules",
                        "runtimes",
                        "cache",
                        "cacheddata",
                        "gpucache",
                        "code cache",
                        "logs",
                        "crashpad",
                    ]
                    .contains(&e.file_name().to_string_lossy().to_lowercase().as_str())
                    {
                        stack.push(p)
                    }
                    continue;
                }
                visited += 1;
                if visited > 5000 {
                    capped = true;
                    break;
                }
                if !p.extension().is_some_and(|e| {
                    ["json", "jsonl", "ndjson"]
                        .contains(&e.to_string_lossy().to_lowercase().as_str())
                }) {
                    continue;
                }
                if let Some(t) = mtime(&p) {
                    if (now - t).num_seconds() <= 14 * 86400 {
                        files.push((t, p))
                    }
                }
            }
            if capped {
                break;
            }
        }
        if capped {
            break;
        }
    }
    files.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
    files.truncate(120);
    let inspected = files.len();
    let mut records = vec![];
    let mut gaps = vec![];
    for (at, p) in files {
        let result = (|| -> std::io::Result<String> {
            let mut f = std::fs::File::open(&p)?;
            let size = f.metadata()?.len();
            f.seek(SeekFrom::Start(size.saturating_sub(131072)))?;
            let mut b = vec![];
            f.take(131072).read_to_end(&mut b)?;
            Ok(String::from_utf8_lossy(&b).into_owned())
        })();
        let t = match result {
            Ok(t) => t,
            Err(e) => {
                gaps.push(json!({"source":"codex_transcript","path":p.to_string_lossy(),"error":e.to_string()}));
                continue;
            }
        };
        let mut rs = t.lines().rev().take(300).collect::<Vec<_>>();
        rs.reverse();
        let mut rs = rs
            .into_iter()
            .filter(|l| l.trim_start().starts_with('{'))
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(Value::is_object)
            .collect::<Vec<_>>();
        if rs.is_empty() {
            if let Ok(v) = serde_json::from_str::<Value>(&t) {
                rs = rows(&v);
                if rs.is_empty() && v.is_object() {
                    rs.push(v)
                }
            }
        }
        if rs.is_empty() {
            continue;
        }
        let mut ids = vec![];
        for r in &rs {
            for k in [
                "thread_id",
                "threadId",
                "task_id",
                "taskId",
                "session_id",
                "sessionId",
                "conversation_id",
                "conversationId",
            ] {
                let id = s(&r[k]);
                if !id.is_empty() && !ids.contains(&id) {
                    ids.push(id)
                }
            }
            for m in matches_of(&r.to_string(), uuid_end) {
                let id = m.to_owned();
                if !ids.contains(&id) {
                    ids.push(id)
                }
            }
            if ids.len() >= 8 {
                break;
            }
        }
        ids.truncate(8);
        let title = p
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let id = ids.first().cloned().unwrap_or_else(|| title.clone());
        let v = json!(rs);
        let summary = history(&v);
        let ms = models(&v);
        let mut st = history_state(&v);
        if st == "unknown" && (now - at).num_seconds() <= 600 {
            st = "recent_activity".into()
        }
        records.push(record("codex",&id,"transcript",&st,now,stale,"codex_transcript_tail",Some(at),json!({"title":preview(&json!(title),220),"model":ms.first(),"model_identity_evidence":ms,"ask_preview":preview(&summary["current_ask"],320),"ask_sha256":hash(&s(&summary["current_ask"])),"source":{"kind":"codex_transcript_tail","path":p.to_string_lossy()},"evidence":["bounded tail of local Codex transcript inspected"],"terminal_receipt":terminal(&st),"confidence":if st=="unknown"{"low"}else{"medium"},"metadata":{"related_ids":ids,"message_count_in_tail":summary["message_count"],"events":summary["events"],"proof_scope":"transcript tail; not destination acknowledgement"}})))
    }
    if capped {
        gaps.push(json!({"source":"codex_transcripts","error":"scan capped at 5000 files"}))
    }
    (
        records,
        json!({"transcript_roots":found,"transcript_files_inspected":inspected,"scan_capped":capped}),
        gaps,
    )
}
fn process_source(now: Stamp, stale: i64) -> (Vec<Value>, Value, Vec<Value>, HashSet<u32>) {
    let v = match crate::process::observe(&json!({"include_command_line":true,"limit":1000})) {
        Ok(v) => v,
        Err(e) => {
            return (
                vec![],
                json!({"processes_inspected":0}),
                vec![json!({"source":"machine.process.list","error":e})],
                HashSet::new(),
            );
        }
    };
    let rs = arr(&v["processes"]);
    let pids = rs
        .iter()
        .filter_map(|r| r["pid"].as_u64().map(|n| n as u32))
        .collect();
    let patterns: [(&str, &[&str]); 12] = [
        (
            "runner",
            &["runner_v3.py", "runner_supervisor.py", "chatgptrunner"],
        ),
        (
            "dsh",
            &[
                "@deepseek-ai/dsh",
                "deepseek-harness",
                "dsh web",
                "dsh.cmd web",
            ],
        ),
        (
            "codex",
            &[
                "openai.codex",
                "codex app-server",
                "codex.exe",
                "codex-browser-use",
            ],
        ),
        (
            "flash-agent",
            &[" -m flash", "--model flash", "flash v2", "flash-v2"],
        ),
        ("dirac", &["dirac-cli", "dirac.exe", "dirac.cmd"]),
        ("claude", &["claude code", "claude.exe", "claude.cmd"]),
        ("antigravity", &["antigravity"]),
        ("opencode", &["opencode"]),
        ("hermes", &["hermes"]),
        ("pi", &["pi-agent", r"\.pi\", "/.pi/"]),
        ("cursor", &["cursor", "prime-agent"]),
        ("rootr", &["rootr", "omniroute"]),
    ];
    let mut matched = 0;
    let mut records = vec![];
    for r in &rs {
        let command = s(&r["command_line"]);
        let hay = format!("{} {}", s(&r["name"]), command).to_lowercase();
        let sy = patterns
            .iter()
            .filter(|(_, p)| p.iter().any(|p| hay.contains(p)))
            .map(|(s, _)| *s)
            .collect::<Vec<_>>();
        if sy.is_empty() {
            continue;
        }
        matched += 1;
        let ms = matches_of(&command, model_end)
            .into_iter()
            .take(8)
            .map(|m| json!(m))
            .collect::<Vec<_>>();
        let ids = matches_of(&command, uuid_end)
            .into_iter()
            .take(8)
            .map(|m| json!(m))
            .collect::<Vec<_>>();
        for system in sy {
            records.push(record(system,&format!("process:{}",s(&r["pid"])),"process","process_present",now,stale,"machine.process.list",None,json!({"title":preview(&r["name"],220),"model":ms.first(),"model_identity_evidence":ms,"evidence":[format!("{system}-classified process exists; this does not prove exact task activity")],"confidence":"low","metadata":{"pid":r["pid"],"parent_pid":r["parent_pid"],"executable":r["executable"],"related_ids":ids,"command_sha256":hash(&command),"proof_scope":"process existence only"}})))
        }
    }
    (
        records,
        json!({"processes_inspected":rs.len(),"agent_processes_matched":matched}),
        vec![],
        pids,
    )
}

fn dispatch_records(d: &Value, now: Stamp, stale: i64) -> Vec<Value> {
    let mut out = vec![];
    for t in arr(&d["tasks"]) {
        let st = t["state"].as_str().unwrap_or("unknown");
        let mut meta = json!({"authority_class":"canonical_task"});
        for k in [
            "dispatch_status",
            "effective_status",
            "lifecycle_phase",
            "priority",
            "runtimes",
            "source_types",
            "overrides",
            "query_score",
        ] {
            meta[k] = t[k].clone()
        }
        out.push(record("dispatch",&s(&t["id"]),"job",st,now,stale,"dispatch.db:task",time(&first(&t,&["updated_at","last_source_at"])),json!({"started_at":iso(time(&t["created_at"])),"title":preview(&t["title"],220),"lane":arr(&t["runtimes"]).first(),"ask_preview":preview(&t["body"],320),"ask_sha256":hash(&s(&t["body"])),"source":{"kind":"dispatch.db:task","path":d["db"]},"evidence":["canonical Dispatch task projection","task state is authoritative for task lifecycle, not proof that a runtime process is currently executing it"],"blocked_reason":if st=="blocked"{t["lifecycle_phase"].clone()}else{Value::Null},"confidence":"high","metadata":meta})))
    }
    for l in arr(&d["launches"]) {
        let st = l["state"].as_str().unwrap_or("unknown");
        let mut meta = json!({"authority_class":"canonical_launch"});
        for k in [
            "runtime",
            "backend",
            "dispatch_status",
            "lifecycle_phase",
            "pid",
            "pid_live",
            "exit_code",
            "receipt_path",
            "query_score",
        ] {
            meta[k] = l[k].clone()
        }
        let mut ev = vec![json!("Dispatch launch row")];
        if l["pid_live"] == true {
            ev.push(json!(
                "tracked PID exists in the current OS process snapshot"
            ))
        }
        out.push(record("dispatch-launch",&s(&l["id"]),"process",st,now,stale,"dispatch.db:launch",time(&first(&l,&["ended_at","requested_at"])),json!({"started_at":iso(time(&l["requested_at"])),"title":preview(&l["identity_label"],220),"lane":l["runtime"],"source":{"kind":"dispatch.db:launch","path":d["db"]},"evidence":ev,"terminal_receipt":!s(&l["receipt_path"]).is_empty()&&matches!(st,"completed"|"failed"|"cancelled"),"blocked_reason":l["discrepancy"],"confidence":if st=="running"&&l["pid_live"]==true{"high"}else{"medium"},"metadata":meta})))
    }
    out
}
fn runtime_key(v: &Value) -> String {
    let mut raw = String::new();
    for c in s(v).trim().to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() { raw.push(c); }
        else if !raw.is_empty() && !raw.ends_with('-') { raw.push('-'); }
    }
    if raw.ends_with('-') { raw.pop(); }
    match raw.as_str() {
        "" => "unknown",
        "deepseek-harness" | "deepseek-harness-dsh" => "dsh",
        "openai-codex" => "codex",
        "claude-code" | "anthropic-claude" => "claude",
        "open-code" => "opencode",
        "chatgpt" => "chatgpt-pro",
        "omni-route" => "omniroute",
        _ => &raw,
    }
    .to_owned()
}
fn cross(records: &[Value], runtime: &[Value], systems: &Value, d: &Value) -> Value {
    let mut counts = BTreeMap::<String, [usize; 7]>::new();
    if let Some(m) = d["by_runtime"].as_object() {
        for (k, v) in m {
            counts.entry(runtime_key(&json!(k))).or_default()[0] += v.as_u64().unwrap_or(0) as usize
        }
    }
    for t in arr(&d["tasks"]) {
        for rt in arr(&t["runtimes"]) {
            let c = counts.entry(runtime_key(&rt)).or_default();
            if active(&s(&t["state"])) {
                c[1] += 1
            }
        }
    }
    for l in arr(&d["launches"]) {
        let c = counts.entry(runtime_key(&l["runtime"])).or_default();
        c[5] += 1;
        if l["state"] == "running" && l["pid_live"] == true {
            c[6] += 1
        }
    }
    for r in records {
        if r["system"] == "dispatch" || r["system"] == "dispatch-launch" {
            continue;
        }
        let c = counts.entry(runtime_key(&r["system"])).or_default();
        if r["kind"] == "process" {
            c[2] += 1
        } else if ["session", "subagent", "transcript", "job"].contains(&s(&r["kind"]).as_str()) {
            c[3] += 1;
            if s(&r["source"]["kind"]).starts_with("dsh-web-api") {
                c[4] += 1
            }
        }
    }
    let matrix=counts.iter().map(|(key,c)|{let cov=if c[4]>0&&c[0]>0{"canonical_plus_live_native"}else if c[6]>0{"canonical_launch_plus_live_pid"}else if c[4]>0{"live_native_only"}else if c[0]>0&&c[3]>0{"canonical_plus_observed_store"}else if c[0]>0&&c[2]>0{"canonical_plus_process_only"}else if c[0]>0{"canonical_only"}else if c[3]>0{"observed_store_only"}else if c[2]>0{"process_only"}else{"unobserved"};json!({"runtime":key,"coverage":cov,"canonical_event_count":c[0],"active_canonical_task_count":c[1],"process_only_count":c[2],"observed_session_or_transcript_count":c[3],"native_live_session_count":c[4],"tracked_launch_count":c[5],"live_tracked_launch_count":c[6]})}).collect::<Vec<_>>();
    let mut hay = vec![];
    for t in arr(&d["tasks"]) {
        hay.push(
            ["id", "title", "body", "runtimes", "source_types"]
                .iter()
                .map(|k| s(&t[*k]))
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase(),
        )
    }
    for l in arr(&d["launches"]) {
        hay.push(
            ["id", "identity_label", "runtime", "pid"]
                .iter()
                .map(|k| s(&l[*k]))
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase(),
        )
    }
    let mut unreconciled = vec![];
    for r in runtime {
        if !active(&s(&r["state"])) && r["state"] != "process_present" {
            continue;
        }
        let mut ts = vec![s(&r["task_id"]), s(&r["parent_id"])];
        ts.extend(arr(&r["metadata"]["related_ids"]).iter().map(s));
        if !r["metadata"]["pid"].is_null() {
            ts.push(s(&r["metadata"]["pid"]))
        }
        let ts = ts
            .into_iter()
            .map(|t| t.trim().to_lowercase())
            .filter(|t| t.len() >= 4)
            .collect::<Vec<_>>();
        if !ts.is_empty() && hay.iter().any(|h| ts.iter().any(|t| h.contains(t))) {
            continue;
        }
        let mut v = json!({"reason":"No exact stable ID or PID correlation was found in the returned Dispatch task/launch window."});
        for k in [
            "system",
            "task_id",
            "parent_id",
            "kind",
            "state",
            "model",
            "updated_at",
            "confidence",
        ] {
            v[k] = r[k].clone()
        }
        unreconciled.push(v);
        if unreconciled.len() >= 100 {
            break;
        }
    }
    let available = d["available"] == true;
    let live = systems["dsh"]["live_api"] == true;
    let store = systems["codex"]["transcript_files_inspected"]
        .as_u64()
        .unwrap_or(0)
        > 0;
    let adapters = !matrix.is_empty()
        && matrix.iter().all(|v| {
            !["process_only", "canonical_only", "unobserved"].contains(&s(&v["coverage"]).as_str())
        });
    let requirements = json!({"canonical_dispatch_read":available,"dsh_live_session_api":live,"codex_live_task_api":false,"codex_bounded_transcript_observation":store,"all_evidence_named_runtimes_have_live_adapters":adapters,"all_live_observations_correlated_to_dispatch":unreconciled.is_empty()});
    let mut gaps = vec![];
    if !available {
        gaps.push("canonical Dispatch database was unavailable")
    }
    if !live {
        gaps.push("DSH live Web API was unavailable")
    }
    gaps.push("Codex provides bounded transcript/process evidence here, not a live task-list API");
    if !adapters {
        gaps.push("one or more evidence-named runtimes lack a native live task/session adapter")
    }
    if !unreconciled.is_empty() {
        gaps.push(
            "one or more live observations were not correlated to a canonical Dispatch record",
        )
    }
    json!({"contract_version":"1.1.0","canonical_task_authority":"Dispatch / dispatch.db","runtime_catalog_policy":"evidence-derived; no seeded or synthesized product names","runner_role":"read-only live observer and capability-scoped executor; never a second task authority","parity":if !available&&!live&&!store{"unavailable"}else{"degraded"},"parity_requirements":requirements,"parity_gaps":gaps,"runtime_matrix":matrix,"unreconciled_live_observations":unreconciled,"semantics":{"canonical_only":"Dispatch knows the work, but no native live runtime observation was available.","process_only":"A matching process exists; exact task activity is unproven.","observed_store_only":"A session/transcript store was observed; current execution may still be unknown.","canonical_plus_live_native":"Canonical task evidence and native live session evidence both exist; exact task correlation still requires stable IDs."}})
}
fn dedupe(records: Vec<Value>) -> Vec<Value> {
    fn priority(v: &Value) -> usize {
        match v["confidence"].as_str() {
            Some("high") => 3,
            Some("medium") => 2,
            Some("low") => 1,
            _ => 0,
        }
    }
    let mut out: Vec<Value> = vec![];
    for r in records {
        if let Some(i) = out.iter().position(|v| {
            v["system"] == r["system"] && v["task_id"] == r["task_id"] && v["kind"] == r["kind"]
        }) {
            if priority(&r) > priority(&out[i]) {
                out[i] = r
            }
        } else {
            out.push(r)
        }
    }
    out
}
fn priority(r: &Value, cross: bool) -> i32 {
    match s(&r["state"]).as_str() {
        "running" => {
            if cross {
                12
            } else {
                10
            }
        }
        "claimed" | "working" | "in_progress" | "processing" => {
            if cross {
                11
            } else {
                9
            }
        }
        "waiting" => {
            if cross {
                10
            } else {
                8
            }
        }
        "blocked" => {
            if cross {
                9
            } else {
                8
            }
        }
        "queued" => {
            if cross {
                8
            } else {
                7
            }
        }
        "recent_activity" => {
            if cross {
                7
            } else {
                6
            }
        }
        "process_present" => {
            if cross {
                6
            } else {
                5
            }
        }
        "unknown" => {
            if cross {
                4
            } else {
                3
            }
        }
        "failed" => {
            if cross {
                3
            } else {
                2
            }
        }
        "cancelled" => {
            if cross {
                2
            } else {
                1
            }
        }
        "completed" => {
            if cross {
                1
            } else {
                0
            }
        }
        _ => 0,
    }
}
fn bound(p: &Value, k: &str, d: i64, min: i64, max: i64) -> i64 {
    p[k].as_i64()
        .or_else(|| p[k].as_bool().map(i64::from))
        .or_else(|| {
            p[k].as_f64()
                .filter(|n| n.is_finite())
                .map(|n| n.trunc() as i64)
        })
        .or_else(|| p[k].as_str().and_then(|s| s.trim().parse().ok()))
        .unwrap_or(d)
        .clamp(min, max)
}
pub async fn activity_snapshot(runtime_root: &Path, args: &Value) -> Result<Value, String> {
    for key in [
        "max_records",
        "stale_seconds",
        "recent_terminal",
        "history_session_limit",
        "history_messages",
    ] {
        if let Some(v) = args.get(key) {
            let valid = v.is_i64()
                || v.is_boolean()
                || v.as_f64().is_some_and(|n| n.is_finite())
                || v.as_str().is_some_and(|s| s.trim().parse::<i64>().is_ok());
            if !valid {
                return Err(format!("{key} must be an integer"));
            }
        }
    }
    let now = Utc::now();
    let max = bound(args, "max_records", 250, 25, 1000) as usize;
    let stale = bound(args, "stale_seconds", 180, 15, 86400);
    let recent = bound(args, "recent_terminal", 12, 0, 100) as usize;
    let query = args["query"].as_str().unwrap_or("");
    let (rr, rs, mut gaps) = runner_source(runtime_root, now, stale, recent, max);
    let (dr, ds, dg) = dsh_source(
        now,
        stale,
        query,
        args["include_history"].as_bool().unwrap_or(true),
        bound(args, "history_session_limit", 8, 0, 12) as usize,
        bound(args, "history_messages", 60, 1, 200) as usize,
    )
    .await;
    let (cr, cs, cg) = codex_source(now, stale);
    let (pr, ps, pg, pids) = process_source(now, stale);
    gaps.extend(dg);
    gaps.extend(cg);
    gaps.extend(pg);
    let mut records = dedupe([rr, dr, cr, pr].concat());
    if let Some(since) = time(&args["since"]) {
        records.retain(|r| {
            time(&r["updated_at"]).is_some_and(|t| t >= since)
                || active(&s(&r["state"]))
                || r["state"] == "process_present"
        })
    }
    records.sort_by(|a, b| {
        priority(b, false)
            .cmp(&priority(a, false))
            .then(updated(b).cmp(&updated(a)))
    });
    let mut truncated = records.len() > max;
    records.truncate(max);
    let runtime = records.clone();
    let base_focus = focus(&records, query);
    let d = crate::dispatch::collect_dispatch_snapshot(&pids, query, max, recent, None);
    records.extend(dispatch_records(&d, now, stale));
    records = dedupe(records);
    records.sort_by(|a, b| {
        priority(b, true)
            .cmp(&priority(a, true))
            .then(updated(b).cmp(&updated(a)))
    });
    truncated |= records.len() > max + recent;
    records.truncate(max + recent);
    let mut systems = json!({"runner":rs,"dsh":ds,"codex":cs,"agent_process_census":ps});
    let mut status = json!({});
    for k in [
        "adapter_version",
        "authority",
        "available",
        "db",
        "db_modified_at",
        "counts",
        "by_status",
        "by_runtime",
        "by_source",
        "source_inventory",
        "surfaces",
        "live_pid_reconciliation",
        "gaps",
    ] {
        status[k] = d[k].clone()
    }
    status["tasks_returned"] = json!(arr(&d["tasks"]).len());
    status["launches_returned"] = json!(arr(&d["launches"]).len());
    systems["dispatch"] = status;
    gaps.extend(arr(&d["gaps"]));
    let mut f = focus(&records, query);
    if base_focus["exact_model_verified"] == true && base_focus["best_match"]["system"] == "dsh" {
        f = base_focus;
        f["selection_reason"] = json!(
            "Exact Fable model evidence from the live DSH view outranked canonical task-title matches."
        )
    }
    let cross = cross(&records, &runtime, &systems, &d);
    let mut result = json!({"contract_version":"2.1.0","generated_at":iso(Some(now)),"read_only":true,"mutation_attempted":false,"semantics":{"process_present":"The process exists; an exact task may be idle, orphaned, or completed.","recent_activity":"A transcript changed recently; no terminal event was observed in its bounded tail.","unknown":"Available evidence is insufficient; never reinterpret this as inactive.","tracked_presence":"GitHub presence is event-driven and never substitutes for local evidence.","destination_success":"Only a destination acknowledgement or terminal receipt proves delivery/completion."},"query":query,"focus":f,"summary":summary(&records),"systems":systems,"records":records,"records_truncated":truncated,"gaps":gaps,"cross_awareness":cross});
    result["snapshot_id"] = hash(&result.to_string());
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn awareness_parser_contract() {
        assert_eq!(redact("ghp_1234567890123456 BEARER 1234567890123456 api-key = a,b sk-12345678901234567890"), "[REDACTED_SECRET] [REDACTED_SECRET] [REDACTED_SECRET],b [REDACTED_SECRET]");
        assert_eq!(redact("ghp_123456789012345 éſk-12345678901234567890 ask-12345678901234567890"), "ghp_123456789012345 é[REDACTED_SECRET] ask-12345678901234567890");
        assert_eq!(tokens("Éclair e\u{301} a‿b!٣"), ["éclair", "e\u{301}", "a‿b", "٣"]);
        assert_eq!(runtime_key(&json!("  Open_Code / test  ")), "open-code-test");
        let text = "gpt-6.1-sol, flash v٣.٢; FABLE-X and _claude-3_ and éclaude-3";
        assert_eq!(matches_of(text, model_end), ["gpt-6.1-sol", "flash v٣.٢", "FABLE-X"]);
        let ids = "x 12345678-1234-abcd-ABCD-1234567890ab, _12345678-1234-abcd-ABCD-1234567890ab";
        assert_eq!(matches_of(ids, uuid_end).len(), 1);
    }
    #[test]
    fn awareness_redaction_and_bounds() {
        assert_eq!(preview(&json!("  hi  there  "), 320), "hi there");
        assert_eq!(
            preview(&json!("api_key=verysecret"), 320),
            "[REDACTED_SECRET]"
        );
        assert_eq!(
            bound(&json!({"max_records":1}), "max_records", 250, 25, 1000),
            25
        );
        assert_eq!(state(&json!("paused"), &Value::Null), "blocked");
        assert_eq!(state(&json!(false), &Value::Null), "unknown");
        assert_eq!(redact("ésk-12345678901234567890"), "é[REDACTED_SECRET]");
        assert_eq!(
            redact("ask-12345678901234567890"),
            "ask-12345678901234567890"
        );
        assert_eq!(time(&json!(-1.25)).unwrap().timestamp_millis(), -1250);
    }
    #[test]
    fn awareness_no_false_model_proof() {
        let now = Utc::now();
        let r = record(
            "codex",
            "id",
            "transcript",
            "unknown",
            now,
            180,
            "tail",
            None,
            json!({"title":"Fable work","model":"gpt-x","model_identity_evidence":["gpt-x"]}),
        );
        assert_eq!(focus(&[r], "Fable")["exact_model_verified"], false);
        assert_eq!(runtime_key(&json!("Prime Cursor")), "prime-cursor");
    }
    #[test]
    fn awareness_history_and_cross() {
        let h = history(&json!([{"role":"user","text":"do thing"},{"type":"turn.completed"}]));
        assert_eq!(h["current_ask"], "do thing");
        assert_eq!(
            history_state(&json!([{"type":"turn.completed"}])),
            "completed"
        );
        let c = cross(&[], &[], &json!({}), &json!({"available":false}));
        assert_eq!(c["parity"], "unavailable");
        assert_eq!(c["parity_requirements"]["codex_live_task_api"], false);
    }
    #[test]
    fn awareness_runner_dependencies_receipts_and_ack() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("inbox")).unwrap();
        std::fs::create_dir(temp.path().join("outbox")).unwrap();
        std::fs::write(temp.path().join("inbox/a.json"),r#"{"id":"a","depends_on":["missing"],"operations":[{"type":"exec","argv":["echo","hello"]}]}"#).unwrap();
        let (r, _, _) = runner_source(temp.path(), Utc::now(), 180, 12, 25);
        assert_eq!(r[0]["state"], "blocked");
        assert_eq!(r[0]["blocked_reason"], "dependencies:missing");
        assert_eq!(r[0]["ask_preview"], "echo hello");
        std::fs::write(
            temp.path().join("outbox/a.json"),
            r#"{"id":"a","status":"completed","accepted":false}"#,
        )
        .unwrap();
        let (r, _, _) = runner_source(temp.path(), Utc::now(), 180, 12, 25);
        assert_eq!(r[0]["state"], "completed");
        assert_eq!(r[0]["terminal_receipt"], true);
        assert_eq!(r[0]["destination_acknowledged"], false);
    }
}
