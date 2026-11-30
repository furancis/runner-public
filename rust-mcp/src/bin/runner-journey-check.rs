//! Read-only acceptance verifier for the journey
//! ordinary ChatGPT -> authenticated Runner -> correct Omarchy machine -> execution -> observable
//! result -> the SAME ChatGPT conversation.
//!
//! Provenance is part of every verdict:
//! * `proved`     - read at run time from the INSTALLED host's own journal/outbox/archive. Only the
//!                  host-side legs can ever reach this, and never author, call, return or machine
//!                  identity.
//! * `structural` - an arbitrary file or a present-day state matches in shape. A plaintext
//!                  conversation export, an archived origin JSON, a caller-pointed runtime and a
//!                  file's current bytes are NOT authenticated provider/host responses.
//! * `unproved`   - evidence absent, or no adapter exists to authenticate it.
//! * `failed`     - evidence contradicts the journey.
//! * `not_tested` - not evaluated because an upstream leg already failed.
//! There is no `--verified` input; "verified"-style booleans inside records are counted and ignored.
//! Reports carry statuses, fixed reason codes and hashes only: no message text, no paths or values
//! taken from user-set records, no credentials. Exit: 0 all proved (unreachable while the author
//! leg has no adapter), 1 any failed, 2 otherwise.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Runner's existing job-ID grammar (`scheduler::checked_id`): 1..=120 chars, first alphanumeric,
/// then alphanumeric or `.`, `_`, `-`. No separator can appear, so an ID cannot leave a directory.
fn valid_job_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 120 && id.as_bytes()[0].is_ascii_alphanumeric()
        && id.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

type Res<T> = Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum St { Proved, Structural, Unproved, Failed, NotTested }
impl St {
    fn s(self) -> &'static str {
        match self { St::Proved => "proved", St::Structural => "structural", St::Unproved => "unproved", St::Failed => "failed", St::NotTested => "not_tested" }
    }
}

#[derive(Debug)]
struct Leg { name: &'static str, st: St, why: String }
fn leg(name: &'static str, st: St, why: impl Into<String>) -> Leg { Leg { name, st, why: why.into() } }

/// Where the host-side records came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Prov { InstalledHost, Supplied }

fn sha(b: &[u8]) -> String { hex::encode(Sha256::digest(b)) }
fn short(h: &str) -> &str { h.get(..16).unwrap_or(h) }

/// Python `json.dumps(sort_keys=True, ensure_ascii=False, separators=(',',':'))`, the scheduler's
/// digest input. Floats are refused (the scheduler has a float path this verifier does not copy).
fn canonical(v: &Value) -> Res<String> {
    Ok(match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => { let r = n.to_string(); if r.contains(['.', 'e', 'E']) { return Err("float_unsupported".into()); } r }
        Value::String(s) => serde_json::to_string(s).map_err(|e| e.to_string())?,
        Value::Array(a) => format!("[{}]", a.iter().map(canonical).collect::<Res<Vec<_>>>()?.join(",")),
        Value::Object(o) => {
            let mut k: Vec<_> = o.keys().collect(); k.sort();
            let mut f = Vec::new();
            for key in k { f.push(format!("{}:{}", serde_json::to_string(key).map_err(|e| e.to_string())?, canonical(&o[key])?)); }
            format!("{{{}}}", f.join(","))
        }
    })
}

// ---------------------------------------------------------------- host side

struct HostRow { envelope: Value, input_hash: String, state: String, receipt: Value }

enum Lookup { Row(Box<HostRow>), Absent { jobs_total: i64 }, Unreadable }

fn host_row(runtime: &Path, job: &str) -> Lookup {
    let db = runtime.join("native-runtime.sqlite");
    // never hand sqlite a symlink, FIFO or device
    if open_regular(&db, None).is_none() { return Lookup::Unreadable; }
    let Ok(c) = rusqlite::Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX) else { return Lookup::Unreadable };
    let Ok(mut q) = c.prepare("select envelope,input_hash,state,receipt from jobs where id=?1") else { return Lookup::Unreadable };
    let Ok(mut rows) = q.query([job]) else { return Lookup::Unreadable };
    match rows.next() {
        Err(_) => Lookup::Unreadable,
        Ok(None) => Lookup::Absent { jobs_total: c.query_row("select count(*) from jobs", [], |r| r.get(0)).unwrap_or(-1) },
        Ok(Some(r)) => {
            let (Ok(env), Ok(ih), Ok(state), Ok(rec)) = (r.get::<_, String>(0), r.get::<_, String>(1), r.get::<_, String>(2), r.get::<_, Option<String>>(3)) else { return Lookup::Unreadable };
            let (Ok(envelope), Ok(receipt)) = (serde_json::from_str(&env), rec.map(|s| serde_json::from_str(&s)).transpose()) else { return Lookup::Unreadable };
            Lookup::Row(Box::new(HostRow { envelope, input_hash: ih, state, receipt: receipt.unwrap_or(Value::Null) }))
        }
    }
}

/// Only operation payloads the host actually executed count, not task prose.
fn contains_nonce(v: &Value, nonce: &str) -> bool {
    !nonce.is_empty() && v["operations"].as_array().is_some_and(|ops| ops.iter().any(|o| {
        o["content"].as_str().is_some_and(|s| s.contains(nonce))
            || o["argv"].as_array().is_some_and(|a| a.iter().any(|x| x.as_str().is_some_and(|s| s.contains(nonce))))
            || o["path"].as_str().is_some_and(|s| s.contains(nonce))
    }))
}

fn machine_id_sha() -> Option<String> {
    #[cfg(target_os = "linux")]
    { std::fs::read("/etc/machine-id").ok().map(|b| sha(b.trim_ascii())) }
    #[cfg(not(target_os = "linux"))]
    { None }
}

#[cfg(unix)]
fn owned_by(f: &std::fs::File, uid: u32) -> bool { use std::os::unix::fs::MetadataExt; f.metadata().is_ok_and(|m| m.uid() == uid) }
#[cfg(not(unix))]
fn owned_by(_: &std::fs::File, _: u32) -> bool { false }

struct Inputs<'a> { runtime: &'a Path, job: &'a str, nonce: Option<&'a str>, machine_hint: Option<&'a str> }

// ---- trusted-host determination and safe reads (Linux; elsewhere nothing is installed)

#[cfg(target_os = "linux")]
fn euid() -> u32 { unsafe { libc::geteuid() } }
#[cfg(not(target_os = "linux"))]
fn euid() -> u32 { u32::MAX }

/// Home of `uid` from passwd text. `HOME` and every other environment variable are ignored.
fn home_from_passwd(passwd: &str, uid: u32) -> Option<PathBuf> {
    passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 6 && f[2].parse::<u32>().ok() == Some(uid) && f[5].starts_with('/')).then(|| PathBuf::from(f[5]))
    })
}
fn trusted_home() -> Option<PathBuf> { home_from_passwd(&std::fs::read_to_string("/etc/passwd").ok()?, euid()) }

/// Open a regular file without following a final symlink and without blocking on a FIFO or device;
/// the type, and optionally the owner/private mode, are checked on the OPEN descriptor.
#[cfg(unix)]
fn open_regular(path: &Path, owner: Option<u32>) -> Option<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc_flags()).open(path).ok()?;
    let m = f.metadata().ok()?;
    (m.is_file() && owner.is_none_or(|u| m.uid() == u && m.mode() & 0o077 == 0)).then_some(f)
}
#[cfg(all(unix, target_os = "linux"))]
fn libc_flags() -> i32 { libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC }
#[cfg(all(unix, not(target_os = "linux")))]
fn libc_flags() -> i32 { 0 }
#[cfg(not(unix))]
fn open_regular(_: &Path, _: Option<u32>) -> Option<std::fs::File> { None }

fn read_regular(path: &Path, owner: Option<u32>) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut b = Vec::new();
    open_regular(path, owner)?.read_to_end(&mut b).ok()?;
    Some(b)
}
fn hash_open(mut f: std::fs::File) -> Option<String> {
    use std::io::Read;
    let (mut h, mut buf) = (Sha256::new(), [0u8; 65536]);
    loop { match f.read(&mut buf).ok()? { 0 => break, n => h.update(&buf[..n]) } }
    Some(hex::encode(h.finalize()))
}

/// No symlink in any component and the lexical path is already canonical.
fn alias_free(p: &Path) -> bool { p.is_absolute() && std::fs::canonicalize(p).is_ok_and(|c| c == p) }

#[cfg(unix)]
fn private_owned_dir(p: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink() && m.uid() == uid && m.mode() & 0o077 == 0)
}
#[cfg(not(unix))]
fn private_owned_dir(_: &Path, _: u32) -> bool { false }

/// "Installed" only if the account's own private state proves it: the installation record is a
/// private regular file of this user with the user-installation schema, the config it pins by
/// SHA-256 is the config at the expected place, and THAT config's runtime_root is exactly the
/// runtime being read (alias-free, private, owned, with a regular journal). Anything else is a
/// supplied copy.
fn provenance(runtime: &Path, home: &Path, uid: u32) -> Prov {
    let state = home.join(".local/state/runner");
    let ok = (|| {
        if !(alias_free(&state) && private_owned_dir(&state, uid) && alias_free(runtime) && private_owned_dir(runtime, uid)) { return None; }
        let inst: Value = serde_json::from_slice(&read_regular(&state.join("installation.json"), Some(uid))?).ok()?;
        if inst["schema"] != "runner.user-installation/v1" || Path::new(inst["config"].as_str()?) != state.join("config.json") { return None; }
        let cfg_bytes = read_regular(&state.join("config.json"), Some(uid))?;
        if inst["config_sha256"].as_str()? != sha(&cfg_bytes) { return None; }
        let cfg: Value = serde_json::from_slice(&cfg_bytes).ok()?;
        if Path::new(cfg["runtime_root"].as_str()?) != runtime { return None; }
        open_regular(&runtime.join("native-runtime.sqlite"), Some(uid)).map(|_| ())
    })();
    if ok.is_some() { Prov::InstalledHost } else { Prov::Supplied }
}

const DOWNSTREAM: [&str; 3] = ["nonce_binding", "os_side_effect", "host_identity"];

/// Returns the legs and, when the host journal holds a coherent row, its full committed receipt.
fn host_legs(i: &Inputs, prov: Prov) -> (Vec<Leg>, Option<Value>) {
    let mut out = Vec::new();
    if !valid_job_id(i.job) {
        out.push(leg("host_job", St::Unproved, "job_id_outside_runner_id_grammar: nothing was read"));
        out.extend(DOWNSTREAM.iter().map(|n| leg(n, St::NotTested, "not evaluated: invalid job id")));
        return (out, None);
    }
    let grade = |ok: St| if ok == St::Proved && prov == Prov::Supplied { St::Structural } else { ok };
    let src = if prov == Prov::InstalledHost { "installed host record" } else { "caller-supplied runtime (not the installed host)" };
    let row = match host_row(i.runtime, i.job) {
        Lookup::Unreadable => { out.push(leg("host_job", St::Unproved, "host_journal_unreadable")); return (out, None); }
        Lookup::Absent { jobs_total } => {
            let any = ["inbox", "outbox", "archive"].iter().filter(|d| std::fs::symlink_metadata(i.runtime.join(d).join(format!("{}.json", i.job))).is_ok()).count();
            out.push(if any == 0 {
                leg("host_job", St::Unproved, format!("no retained row/receipt: no journal row and no inbox/outbox/archive file for this ID ({jobs_total} other jobs retained); absence does not establish whether it was ever admitted; {src}"))
            } else {
                leg("host_job", St::Failed, format!("journal_row_missing_but_{any}_delivery_file(s)_present: host state is inconsistent; {src}"))
            });
            out.extend(DOWNSTREAM.iter().map(|n| leg(n, St::NotTested, "not evaluated: host job absent")));
            return (out, None);
        }
        Lookup::Row(r) => *r,
    };
    let mut problems = Vec::new();
    match canonical(&row.envelope).map(|c| sha(c.as_bytes())) {
        Ok(h) if h == row.input_hash => {}
        Ok(_) => problems.push("envelope_digest_mismatch"),
        Err(_) => problems.push("envelope_not_canonicalizable"),
    }
    if row.envelope["id"].as_str() != Some(i.job) { problems.push("envelope_id_mismatch"); }
    if row.state != "completed" { problems.push("journal_state_not_completed"); }
    if row.receipt["id"].as_str() != Some(i.job) { problems.push("receipt_id_mismatch"); }
    if row.receipt["job_sha256"].as_str() != Some(row.input_hash.as_str()) { problems.push("receipt_request_hash_mismatch"); }
    if row.receipt["status"].as_str() != Some("completed") { problems.push("receipt_status_not_completed"); }
    let read = |d: &str| read_regular(&i.runtime.join(d).join(format!("{}.json", i.job)), None).and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    // outbox = the COMPLETE committed receipt (not just id + request hash); archive = original envelope.
    match read("outbox") { Some(v) if v == row.receipt => {}, Some(_) => problems.push("outbox_body_differs_from_journal_receipt"), None => problems.push("outbox_missing_or_invalid") }
    match read("archive") { Some(v) if v == row.envelope => {}, Some(_) => problems.push("archive_differs_from_journal_envelope"), None => problems.push("archive_missing_or_invalid") }
    out.push(if problems.is_empty() {
        leg("host_job", grade(St::Proved), format!("journal row, full outbox receipt and archived envelope agree; job_sha256 {} is the REQUEST digest, not a result hash; {src}", short(&row.input_hash)))
    } else { leg("host_job", St::Failed, problems.join(",")) });

    out.push(match i.nonce {
        None => leg("nonce_binding", St::Unproved, "no nonce supplied (none is invented)"),
        Some(n) if contains_nonce(&row.envelope, n) => leg("nonce_binding", grade(St::Proved), format!("nonce in executed operation payload; {src}")),
        Some(_) => leg("nonce_binding", St::Failed, "nonce absent from executed operations"),
    });

    // Poststate only: with no pre-state this cannot show the job caused the bytes. Effect paths come
    // from the record, so they are opened only for the installed host with an intact journal.
    let ops = row.envelope["operations"].as_array().cloned().unwrap_or_default();
    let may_read = prov == Prov::InstalledHost && problems.is_empty();
    let writes: Vec<(usize, &Value)> = ops.iter().enumerate().filter(|(_, o)| o["type"] == "write_file").collect();
    if !may_read {
        out.push(if writes.is_empty() { leg("os_side_effect", St::Unproved, "no write_file operation; exec/terminal effects are not independently re-read") }
            else { leg("os_side_effect", St::Unproved, "effect paths not opened: supplied runtime or journal integrity failed") });
    } else {
        let (mut checked, mut bad) = (0, Vec::new());
        for (n, op) in writes {
            let (Some(path), Some(content)) = (op["path"].as_str().map(Path::new), op["content"].as_str()) else { bad.push(format!("op{n}_malformed")); continue };
            if !alias_free(path) { bad.push(format!("op{n}_path_alias_or_relative_refused")); continue; }
            // one descriptor: type, owner and the streamed hash all come from the same open file
            match open_regular(path, None).filter(|f| owned_by(f, euid())).and_then(hash_open) {
                Some(h) if h == sha(content.as_bytes()) => checked += 1,
                Some(_) => bad.push(format!("op{n}_current_bytes_differ_from_request")),
                None => bad.push(format!("op{n}_not_a_readable_regular_file_owned_by_this_user")),
            }
        }
        out.push(if !bad.is_empty() { leg("os_side_effect", St::Failed, bad.join(",")) }
            else if checked == 0 { leg("os_side_effect", St::Unproved, "no write_file operation; exec/terminal effects are not independently re-read") }
            else { leg("os_side_effect", St::Structural, format!("{checked} file(s) currently equal the requested bytes (poststate only; no pre-state, so not evidence the job caused them)")) });
    }

    out.push(match (i.machine_hint, machine_id_sha()) {
        (None, _) | (_, None) => leg("host_identity", St::Unproved, "no authenticated binding between the executing host and this machine"),
        (Some(h), Some(live)) if h.eq_ignore_ascii_case(&live) => leg("host_identity", St::Structural, "supplied hint equals the verifier's own machine id; it does not bind the executing host"),
        (Some(_), Some(_)) => leg("host_identity", St::Failed, "supplied machine hint differs from this machine"),
    });
    (out, Some(row.receipt))
}

// ---------------------------------------------------------- ChatGPT side

/// Count caller-asserted positives. Never read as evidence; names are not echoed.
fn asserted_positives(v: &Value) -> usize {
    match v {
        Value::Object(o) => o.iter().map(|(k, x)| {
            let kl = k.to_ascii_lowercase();
            usize::from(x == &Value::Bool(true) && ["verified", "authentic", "human", "attest", "proved", "proven"].iter().any(|w| kl.contains(w))) + asserted_positives(x)
        }).sum(),
        Value::Array(a) => a.iter().map(asserted_positives).sum(),
        _ => 0,
    }
}

fn branch(conv: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    let mut cur = conv["current_node"].as_str().map(str::to_owned);
    while let Some(c) = cur {
        if ids.contains(&c) { break; }
        cur = conv["mapping"][&c]["parent"].as_str().map(str::to_owned);
        ids.push(c);
    }
    ids
}

fn message_json(m: &Value) -> Option<Value> {
    let c = &m["content"];
    let text = c["text"].as_str().map(str::to_owned).or_else(|| c["parts"].as_array().map(|p| p.iter().filter_map(Value::as_str).collect::<String>()))?;
    serde_json::from_str(&text).ok().filter(Value::is_object)
}

const TOOLS: [&str; 2] = ["terminal_exec", "runner_job_submit"];
fn tool_of(recipient: &str) -> Option<&str> { recipient.rsplit(['.', '/']).next().filter(|t| TOOLS.contains(t)) }

fn origin_legs(record: Option<&Value>, conv: Option<&Value>, expect_chat: Option<&str>, i: &Inputs, host_receipt: Option<&Value>) -> Vec<Leg> {
    let mut out = Vec::new();
    let ignored = record.map_or(0, asserted_positives) + conv.map_or(0, asserted_positives);
    let note = if ignored > 0 { format!("; {ignored} caller-asserted positive field(s) ignored") } else { String::new() };
    out.push(leg("human_origin", St::Unproved, format!("no adapter authenticates an ordinary ChatGPT user message author; a conversation role is not authentication{note}")));

    // An archived origin JSON for another job is simply not about this job.
    let claimed = record.and_then(|r| r["host_reconciliation"]["terminal_exec"]["job_id"].as_str());
    let foreign = claimed.is_some_and(|c| c != i.job);
    let Some(conv) = conv else {
        out.push(leg("call_job_binding", St::Unproved, if foreign { "supplied origin record names a different job; it is not evidence for this one" } else { "no conversation export supplied; the call was not read" }));
        out.push(leg("return_to_same_chat", St::Unproved, "no conversation export supplied; archived hashes cannot show result bytes"));
        return out;
    };
    let cid = conv["conversation_id"].as_str().or(conv["id"].as_str());
    let want = expect_chat.or_else(|| record.and_then(|r| r["conversation_id"].as_str()));
    match (want, cid) {
        (None, _) => { for n in ["call_job_binding", "return_to_same_chat"] { out.push(leg(n, St::Unproved, "no originating chat id supplied to bind the export to")); } return out; }
        (Some(w), Some(c)) if w == c => {}
        _ => { for n in ["call_job_binding", "return_to_same_chat"] { out.push(leg(n, St::Failed, "export is not the originating chat")); } return out; }
    }
    let on_branch = branch(conv);
    let node = |id: &str| &conv["mapping"][id]["message"];
    let mut format_gap = false;
    let mut found: Option<(&String, String)> = None;
    for id in &on_branch {
        let m = node(id);
        if m["author"]["role"] != "assistant" { continue; }
        let Some(args) = message_json(m) else { continue };
        let args = args.get("arguments").filter(|a| a.is_object()).cloned().unwrap_or(args);
        if args["job_id"].as_str() != Some(i.job) && args["id"].as_str() != Some(i.job) { continue; }
        let Some(rcpt) = m["recipient"].as_str() else { format_gap = true; continue };
        let Some(tool) = tool_of(rcpt) else { continue };
        if i.nonce.is_some_and(|n| !contains_nonce(&args, n)) { continue; }
        found = Some((id, tool.to_owned()));
        break;
    }
    let Some((call, tool)) = found else {
        out.push(leg("call_job_binding", if format_gap { St::Unproved } else { St::Failed },
            if format_gap { "saved call carries no recipient field; the format cannot show it was a Runner tool call" } else { "no structured Runner call with this exact job id (and nonce) on the active branch" }));
        out.push(leg("return_to_same_chat", St::NotTested, "not evaluated: no call"));
        return out;
    };
    out.push(leg("call_job_binding", St::Structural, "structured call (recipient, exact job id/nonce, active branch) in an unauthenticated export; no provider call id exists in the saved format"));
    let Some(rec) = host_receipt else {
        out.push(leg("return_to_same_chat", St::Unproved, "no host receipt to compare return bytes with"));
        return out;
    };
    let rets: Vec<&String> = on_branch.iter().filter(|id| conv["mapping"][id.as_str()]["parent"] == call.as_str() && node(id)["author"]["role"] == "tool").collect();
    let status = match rets.first() {
        None => (St::Failed, "no tool return directly under the call on the active branch"),
        Some(r) => {
            let m = node(r);
            if m["author"]["name"].as_str().and_then(tool_of).is_none_or(|t| t != tool) { (St::Failed, "return author is not the called tool") }
            else {
                match message_json(m) {
                    None => (St::Unproved, "stored return carries no readable result bytes (the known saved format stores none)"),
                    Some(b) if &b == rec || b.get("receipt") == Some(rec) || b.get("result") == Some(rec) => (St::Structural, "return bytes equal the full committed host receipt; export is unauthenticated and carries no linked call id"),
                    Some(_) => (St::Failed, "return bytes differ from the committed host receipt"),
                }
            }
        }
    };
    out.push(leg("return_to_same_chat", status.0, status.1));
    out
}

// ------------------------------------------------------------------- main

fn report(legs: &[Leg], reported: &[String], prov: Prov) -> (Value, i32) {
    let failed = legs.iter().any(|l| l.st == St::Failed);
    let all = legs.iter().all(|l| l.st == St::Proved);
    let verdict = if failed { "failed" } else if all { "proved" } else { "unproved" };
    (json!({"schema": "runner.journey-check/v2", "verdict": verdict,
        "host_record_provenance": if prov == Prov::InstalledHost { "installed_host" } else { "supplied_copy" },
        "operator_negative_observations": reported.iter().map(|r| format!("{r} (operator-provided negative observation; not native proof)")).collect::<Vec<_>>(),
        "legs": legs.iter().map(|l| json!({"leg": l.name, "status": l.st.s(), "detail": l.why})).collect::<Vec<_>>()}),
     if failed { 1 } else if all { 0 } else { 2 })
}

fn read_json(p: &Path) -> Res<Value> {
    serde_json::from_slice(&std::fs::read(p).map_err(|_| "input_file_unreadable".to_string())?).map_err(|_| "input_file_not_json".to_string())
}

/// Closed vocabulary: an operator may label a NEGATIVE observation, never assert a positive.
const NEGATIVE_LABELS: [&str; 3] = ["human_source_required_denial", "plugin_lookup_not_found", "independent_journal_count_zero"];

fn run(args: &[String]) -> Res<(Value, i32)> {
    let (mut job, mut nonce, mut chat, mut conv, mut machine, mut origin) = (None, None, None, None, None, None);
    let mut reported = Vec::new();
    // The account home comes from the passwd entry of the effective uid; HOME is never consulted.
    let home = trusted_home().ok_or("account home unavailable")?;
    let mut runtime = home.join(".local/state/runner/runtime");
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut v = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--job-id" => job = Some(v()?), "--nonce" => nonce = Some(v()?), "--expect-chat" => chat = Some(v()?),
            "--conversation" => conv = Some(PathBuf::from(v()?)), "--machine-hint-sha256" => machine = Some(v()?),
            "--runtime" => runtime = PathBuf::from(v()?), "--origin-record" => origin = Some(PathBuf::from(v()?)),
            "--operator-negative" => {
                let l = v()?;
                if !NEGATIVE_LABELS.contains(&l.as_str()) { return Err("operator-negative label not recognised".into()); }
                reported.push(l);
            }
            _ => return Err("unknown argument".into()),
        }
    }
    let job = job.ok_or("--job-id required")?;
    if !valid_job_id(&job) { return Err("--job-id outside Runner's job-id grammar".into()); }
    let prov = provenance(&runtime, &home, euid());
    let inputs = Inputs { runtime: &runtime, job: &job, nonce: nonce.as_deref(), machine_hint: machine.as_deref() };
    let (mut legs, receipt) = host_legs(&inputs, prov);
    let record = origin.map(|p| read_json(&p)).transpose()?;
    let conv = conv.map(|p| read_json(&p)).transpose()?;
    legs.extend(origin_legs(record.as_ref(), conv.as_ref(), chat.as_deref(), &inputs, receipt.as_ref()));
    Ok(report(&legs, &reported, prov))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok((v, code)) => { println!("{}", serde_json::to_string_pretty(&v).unwrap()); std::process::exit(code) }
        Err(e) => { eprintln!("runner-journey-check: {e}"); std::process::exit(64) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const NONCE: &str = "n-1";
    struct Fx { dir: TempDir, file: PathBuf }

    /// A faithful host: real SQLite journal, real outbox/archive, a real written file.
    fn fixture(job: &str, content: &str) -> Fx {
        let dir = TempDir::new().unwrap();
        let rt = dir.path().join("runtime");
        for d in ["outbox", "archive", "inbox"] { std::fs::create_dir_all(rt.join(d)).unwrap(); }
        let file = dir.path().join("artifact.txt");
        std::fs::write(&file, content).unwrap();
        let env = json!({"id": job, "version": 3, "operations": [{"type": "write_file", "path": file, "content": content}], "read_only": false});
        let h = sha(canonical(&env).unwrap().as_bytes());
        let rec = json!({"id": job, "job_sha256": h, "status": "completed", "exit": 0, "operations": [{"type": "write_file", "content_sha256": sha(content.as_bytes())}]});
        let c = rusqlite::Connection::open(rt.join("native-runtime.sqlite")).unwrap();
        c.execute_batch("create table jobs(id TEXT PRIMARY KEY,input_hash TEXT,envelope TEXT,state TEXT,owner TEXT,created INTEGER,receipt TEXT)").unwrap();
        c.execute("insert into jobs values(?1,?2,?3,'completed','o',1,?4)", (job, &h, env.to_string(), rec.to_string())).unwrap();
        std::fs::write(rt.join("outbox").join(format!("{job}.json")), rec.to_string()).unwrap();
        std::fs::write(rt.join("archive").join(format!("{job}.json")), env.to_string()).unwrap();
        Fx { dir, file }
    }
    fn rt(f: &Fx) -> PathBuf { f.dir.path().join("runtime") }
    fn st(legs: &[Leg], n: &str) -> St { legs.iter().find(|l| l.name == n).unwrap().st }
    fn why<'a>(legs: &'a [Leg], n: &str) -> &'a str { &legs.iter().find(|l| l.name == n).unwrap().why }
    fn inp<'a>(rt: &'a Path, job: &'a str, nonce: Option<&'a str>) -> Inputs<'a> { Inputs { runtime: rt, job, nonce, machine_hint: None } }
    fn content() -> String { format!("proof {NONCE}\n") }
    fn host(f: &Fx, job: &str, nonce: Option<&str>) -> (Vec<Leg>, Option<Value>) { host_legs(&inp(&rt(f), job, nonce), Prov::InstalledHost) }

    /// A structurally complete export. The tool return carries the full host receipt.
    fn conv(job: &str, rec: &Value, chat: &str) -> Value {
        json!({"conversation_id": chat, "current_node": "r", "mapping": {
            "u": {"parent": null, "message": {"author": {"role": "user"}, "content": {"parts": ["run it"]}}},
            "c": {"parent": "u", "message": {"author": {"role": "assistant"}, "recipient": "Runner.terminal_exec",
                  "content": {"parts": [json!({"job_id": job, "operations": [{"type": "write_file", "content": format!("proof {NONCE}\n")}]}).to_string()]}}},
            "r": {"parent": "c", "message": {"author": {"role": "tool", "name": "Runner.terminal_exec"}, "content": {"parts": [rec.to_string()]}}}}})
    }
    fn origin(job: &str, f: &Fx, c: &Value, chat: Option<&str>) -> Vec<Leg> {
        let r = rt(f);
        let i = inp(&r, job, Some(NONCE));
        let rec = host_legs(&i, Prov::InstalledHost).1;
        origin_legs(None, Some(c), chat, &i, rec.as_ref())
    }

    #[cfg(unix)]
    #[test]
    fn faithful_installed_host_proves_host_job_only() {
        let f = fixture("job-a", &content());
        let (l, r) = host(&f, "job-a", Some(NONCE));
        assert_eq!(st(&l, "host_job"), St::Proved);
        assert_eq!(st(&l, "nonce_binding"), St::Proved);
        // present-day file match is never causal proof; machine identity never proved
        assert_eq!(st(&l, "os_side_effect"), St::Structural);
        assert_ne!(st(&l, "host_identity"), St::Proved);
        assert!(r.is_some());
    }
    #[test]
    fn substituted_runtime_is_never_proved() {
        let f = fixture("job-a", &content());
        let (l, _) = host_legs(&inp(&rt(&f), "job-a", Some(NONCE)), Prov::Supplied);
        assert_eq!(st(&l, "host_job"), St::Structural);
        assert_eq!(st(&l, "nonce_binding"), St::Structural);
        // a tempdir is not the installed host
        assert_eq!(provenance(&rt(&f), f.dir.path(), euid()), Prov::Supplied);
    }
    #[test]
    fn mutated_outbox_body_with_same_request_hash_fails() {
        let f = fixture("job-a", &content());
        let p = rt(&f).join("outbox/job-a.json");
        let mut v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        v["exit"] = json!(7); // id and job_sha256 untouched
        std::fs::write(&p, v.to_string()).unwrap();
        let (l, _) = host(&f, "job-a", Some(NONCE));
        assert_eq!(st(&l, "host_job"), St::Failed);
        assert!(why(&l, "host_job").contains("outbox_body_differs"));
    }
    #[test]
    fn archive_substitution_and_tampered_journal_fail() {
        let f = fixture("job-a", &content());
        std::fs::write(rt(&f).join("archive/job-a.json"), r#"{"id":"job-a","operations":[]}"#).unwrap();
        assert_eq!(st(&host(&f, "job-a", None).0, "host_job"), St::Failed);
        let g = fixture("job-a", &content());
        rusqlite::Connection::open(rt(&g).join("native-runtime.sqlite")).unwrap().execute("update jobs set envelope=replace(envelope,'proof','PROOF')", []).unwrap();
        assert_eq!(st(&host(&g, "job-a", None).0, "host_job"), St::Failed);
    }
    #[test]
    fn substituted_artifact_and_missing_outbox_fail() {
        let f = fixture("job-a", &content());
        std::fs::write(&f.file, "other").unwrap();
        assert_eq!(st(&host(&f, "job-a", None).0, "os_side_effect"), St::Failed);
        let g = fixture("job-a", &content());
        std::fs::remove_file(rt(&g).join("outbox/job-a.json")).unwrap();
        assert_eq!(st(&host(&g, "job-a", None).0, "host_job"), St::Failed);
    }
    #[test]
    fn absent_job_is_never_admitted_and_downstream_is_not_tested() {
        let f = fixture("job-a", &content());
        let (l, r) = host(&f, "ordinary-chatgpt-runner-e2e-20261107-1859-a1", None);
        assert!(r.is_none());
        assert_eq!(st(&l, "host_job"), St::Unproved);
        assert!(why(&l, "host_job").starts_with("no retained row/receipt"));
        assert!(why(&l, "host_job").contains("1 other jobs"));
        assert!(!why(&l, "host_job").contains("never_admitted"));
        for n in DOWNSTREAM { assert_eq!(st(&l, n), St::NotTested, "{n}"); }
        assert_eq!(l.len(), 1 + DOWNSTREAM.len());
    }
    #[test]
    fn missing_row_with_leftover_files_is_distinguished_from_never_admitted() {
        let f = fixture("job-a", &content());
        rusqlite::Connection::open(rt(&f).join("native-runtime.sqlite")).unwrap().execute("delete from jobs", []).unwrap();
        let (l, _) = host(&f, "job-a", None);
        assert!(why(&l, "host_job").starts_with("journal_row_missing_but_"));
    }
    #[test]
    fn nonce_is_exact_and_has_no_length_cap() {
        let f = fixture("job-a", &content());
        assert_eq!(st(&host(&f, "job-a", Some("zz-nope")).0, "nonce_binding"), St::Failed);
        assert_eq!(st(&host(&f, "job-a", Some(NONCE)).0, "nonce_binding"), St::Proved); // 3 chars accepted
        assert_eq!(st(&host(&f, "job-a", None).0, "nonce_binding"), St::Unproved);
        assert_eq!(st(&host(&f, "job-a", Some("")).0, "nonce_binding"), St::Failed);
    }
    #[test]
    fn complete_structured_export_is_structural_never_proved() {
        let f = fixture("job-a", &content());
        let rec = host(&f, "job-a", None).1.unwrap();
        let l = origin("job-a", &f, &conv("job-a", &rec, "chat-1"), Some("chat-1"));
        assert_eq!(st(&l, "call_job_binding"), St::Structural);
        assert_eq!(st(&l, "return_to_same_chat"), St::Structural);
        assert_eq!(st(&l, "human_origin"), St::Unproved);
        assert!(l.iter().all(|x| x.st != St::Proved));
    }
    #[test]
    fn plausible_fake_prose_is_not_a_call_or_return() {
        let f = fixture("job-a", &content());
        let rec = host(&f, "job-a", None).1.unwrap();
        // prose naming the job, nonce and host hash, from an assistant, with no structured recipient
        let prose = format!("I ran terminal_exec for job-a with {NONCE}; job_sha256 {}", rec["job_sha256"].as_str().unwrap());
        let c = json!({"conversation_id": "chat-1", "current_node": "r", "mapping": {
            "u": {"parent": null, "message": {"author": {"role": "user"}, "content": {"parts": ["hi"]}}},
            "c": {"parent": "u", "message": {"author": {"role": "assistant"}, "content": {"parts": [prose.clone()]}}},
            "r": {"parent": "c", "message": {"author": {"role": "tool"}, "content": {"parts": [prose]}}}}});
        let l = origin("job-a", &f, &c, Some("chat-1"));
        assert_ne!(st(&l, "call_job_binding"), St::Structural);
        assert_ne!(st(&l, "return_to_same_chat"), St::Structural);
        // structured JSON call but no recipient: the format cannot show a Runner call
        let mut c2 = conv("job-a", &rec, "chat-1");
        c2["mapping"]["c"]["message"].as_object_mut().unwrap().remove("recipient");
        let l2 = origin("job-a", &f, &c2, Some("chat-1"));
        assert_eq!(st(&l2, "call_job_binding"), St::Unproved);
        // wrong recipient/tool
        let mut c3 = conv("job-a", &rec, "chat-1");
        c3["mapping"]["c"]["message"]["recipient"] = json!("browser.search");
        assert_eq!(st(&origin("job-a", &f, &c3, Some("chat-1")), "call_job_binding"), St::Failed);
    }
    #[test]
    fn request_digest_is_not_a_result() {
        let f = fixture("job-a", &content());
        let rec = host(&f, "job-a", None).1.unwrap();
        let mut c = conv("job-a", &rec, "chat-1");
        let only_hash = json!({"id": "job-a", "job_sha256": rec["job_sha256"]});
        c["mapping"]["r"]["message"]["content"]["parts"] = json!([only_hash.to_string()]);
        assert_eq!(st(&origin("job-a", &f, &c, Some("chat-1")), "return_to_same_chat"), St::Failed);
    }
    #[test]
    fn mutated_return_empty_return_and_wrong_parent() {
        let f = fixture("job-a", &content());
        let rec = host(&f, "job-a", None).1.unwrap();
        let mut mutated = rec.clone();
        mutated["exit"] = json!(9);
        assert_eq!(st(&origin("job-a", &f, &conv("job-a", &mutated, "chat-1"), Some("chat-1")), "return_to_same_chat"), St::Failed);
        let mut empty = conv("job-a", &rec, "chat-1");
        empty["mapping"]["r"]["message"]["content"]["parts"] = json!([""]);
        assert_eq!(st(&origin("job-a", &f, &empty, Some("chat-1")), "return_to_same_chat"), St::Unproved);
        let mut orphan = conv("job-a", &rec, "chat-1");
        orphan["mapping"]["r"]["parent"] = json!("u"); // active branch now skips the call
        let l = origin("job-a", &f, &orphan, Some("chat-1"));
        assert_eq!(st(&l, "call_job_binding"), St::Failed);
        assert_eq!(st(&l, "return_to_same_chat"), St::NotTested);
        let mut other = conv("job-a", &rec, "chat-1");
        other["mapping"]["r"]["message"]["author"]["name"] = json!("Runner.runner_job_submit");
        assert_eq!(st(&origin("job-a", &f, &other, Some("chat-1")), "return_to_same_chat"), St::Failed);
    }
    #[test]
    fn mismatched_or_unbound_chat() {
        let f = fixture("job-a", &content());
        let rec = host(&f, "job-a", None).1.unwrap();
        let c = conv("job-a", &rec, "chat-OTHER");
        assert_eq!(st(&origin("job-a", &f, &c, Some("chat-1")), "return_to_same_chat"), St::Failed);
        assert_eq!(st(&origin("job-a", &f, &c, None), "return_to_same_chat"), St::Unproved);
    }
    #[test]
    fn substituted_job_in_export_fails() {
        let f = fixture("job-a", &content());
        let rec = host(&f, "job-a", None).1.unwrap();
        let c = conv("job-OTHER", &rec, "chat-1");
        assert_eq!(st(&origin("job-a", &f, &c, Some("chat-1")), "call_job_binding"), St::Failed);
    }
    #[test]
    fn foreign_origin_record_is_unproved_not_a_failure_and_booleans_not_echoed() {
        let f = fixture("job-a", &content());
        let r = rt(&f);
        let rec = json!({"conversation_id": "chat-1", "human_verified": true, "host_reconciliation": {"terminal_exec": {"job_id": "job-z"}}});
        let l = origin_legs(Some(&rec), None, None, &inp(&r, "job-a", None), None);
        assert_eq!(st(&l, "call_job_binding"), St::Unproved);
        assert_eq!(st(&l, "human_origin"), St::Unproved);
        assert!(why(&l, "human_origin").contains("1 caller-asserted"));
        assert!(!why(&l, "human_origin").contains("human_verified"));
        assert!(l.iter().all(|x| x.st != St::Proved));
    }
    #[test]
    fn machine_hint_is_never_proof() {
        let f = fixture("job-a", &content());
        let live = machine_id_sha();
        let r = rt(&f);
        let mut i = inp(&r, "job-a", None);
        let (l, _) = host_legs(&i, Prov::InstalledHost);
        assert_ne!(st(&l, "host_identity"), St::Proved);
        let h = live.clone().unwrap_or_default();
        i.machine_hint = Some(&h);
        if live.is_some() { assert_eq!(st(&host_legs(&i, Prov::InstalledHost).0, "host_identity"), St::Structural); }
        i.machine_hint = Some("00");
        if live.is_some() { assert_eq!(st(&host_legs(&i, Prov::InstalledHost).0, "host_identity"), St::Failed); }
    }
    #[test]
    fn native_negative_receipt_shape_for_unadmitted_job() {
        let f = fixture("job-a", &content());
        let id = "ordinary-chatgpt-runner-e2e-20261107-1859-a1";
        let (mut legs, rec) = host(&f, id, None);
        legs.extend(origin_legs(None, None, None, &inp(&rt(&f), id, None), rec.as_ref()));
        let (v, code) = report(&legs, &["human_source_required_denial".into()], Prov::Supplied);
        assert_eq!(code, 2);
        assert_eq!(v["verdict"], "unproved");
        assert_eq!(v["host_record_provenance"], "supplied_copy");
        let got: Vec<(String, String)> = v["legs"].as_array().unwrap().iter().map(|l| (l["leg"].as_str().unwrap().into(), l["status"].as_str().unwrap().into())).collect();
        let want = [("host_job", "unproved"), ("nonce_binding", "not_tested"), ("os_side_effect", "not_tested"), ("host_identity", "not_tested"),
            ("human_origin", "unproved"), ("call_job_binding", "unproved"), ("return_to_same_chat", "unproved")];
        assert_eq!(got, want.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>());
        assert!(v["operator_negative_observations"][0].as_str().unwrap().contains("not native proof"));
    }
    /// An account tree the verifier would accept as installed, built by this user in a tempdir.
#[cfg(unix)]
    fn tree(home: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let state = home.join(".local/state/runner");
        let rt = state.join("runtime");
        std::fs::create_dir_all(&rt).unwrap();
        for d in [&state, &rt] { std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap(); }
        std::fs::write(rt.join("native-runtime.sqlite"), b"").unwrap();
        std::fs::set_permissions(rt.join("native-runtime.sqlite"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let cfg = json!({"runtime_root": rt}).to_string();
        let inst = json!({"schema": "runner.user-installation/v1", "config": state.join("config.json"), "config_sha256": sha(cfg.as_bytes())});
        for (n, b) in [("config.json", cfg), ("installation.json", inst.to_string())] {
            std::fs::write(state.join(n), b).unwrap();
            std::fs::set_permissions(state.join(n), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        rt
    }
#[cfg(unix)]
    fn canon_home() -> (TempDir, PathBuf) { let d = TempDir::new().unwrap(); let h = std::fs::canonicalize(d.path()).unwrap(); (d, h) }

    #[cfg(unix)]
    #[test]
    fn installed_requires_every_pinned_fact() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, h) = canon_home();
        let rt = tree(&h);
        assert_eq!(provenance(&rt, &h, euid()), Prov::InstalledHost);
        assert_eq!(provenance(&rt, &h, euid().wrapping_add(1)), Prov::Supplied, "owner differs");
        let state = h.join(".local/state/runner");
        // arbitrary installation.json with the right file name but a wrong pin / schema / config
        let good = std::fs::read_to_string(state.join("installation.json")).unwrap();
        let put = |s: &str| std::fs::write(state.join("installation.json"), s).unwrap();
        put(&good.replace("runner.user-installation/v1", "other/v1"));
        assert_eq!(provenance(&rt, &h, euid()), Prov::Supplied, "schema");
        put(&good.replace(&sha(std::fs::read(state.join("config.json")).unwrap().as_slice()), &"0".repeat(64)));
        assert_eq!(provenance(&rt, &h, euid()), Prov::Supplied, "pinned config sha");
        put(&good);
        assert_eq!(provenance(&rt, &h, euid()), Prov::InstalledHost);
        // config names some OTHER runtime_root
        let other = json!({"runtime_root": h.join("elsewhere")}).to_string();
        std::fs::write(state.join("config.json"), &other).unwrap();
        put(&good.replace(&sha(json!({"runtime_root": rt}).to_string().as_bytes()), &sha(other.as_bytes())));
        assert_eq!(provenance(&rt, &h, euid()), Prov::Supplied, "runtime_root mismatch");
        // group-readable installation record
        let (_d2, h2) = canon_home();
        let rt2 = tree(&h2);
        std::fs::set_permissions(h2.join(".local/state/runner/installation.json"), std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(provenance(&rt2, &h2, euid()), Prov::Supplied, "not private");
        // symlinked runtime alias
        let (_d3, h3) = canon_home();
        let rt3 = tree(&h3);
        let alias = h3.join("alias");
        std::os::unix::fs::symlink(&rt3, &alias).unwrap();
        assert_eq!(provenance(&alias, &h3, euid()), Prov::Supplied, "symlink alias");
    }
    #[test]
    fn false_home_tree_cannot_become_the_account_home() {
        // HOME is not an input: the home comes from the passwd entry for the uid.
        let passwd = "root:x:0:0::/root:/bin/sh\nme:x:1000:1000:Me:/home/me:/bin/bash\n";
        assert_eq!(home_from_passwd(passwd, 1000), Some(PathBuf::from("/home/me")));
        assert_eq!(home_from_passwd(passwd, 4242), None);
        assert_eq!(home_from_passwd("me:x:1000:1000::relative:/bin/sh", 1000), None);
        // a fabricated tree is Installed only relative to the home passed in, and the caller only ever
        // passes the passwd home; a tree under any other home is judged on its own facts (above).
        let src = include_str!("runner-journey-check.rs");
        let run_body = &src[src.find("fn run(args").unwrap()..src.find("fn main()").unwrap()];
        assert!(!run_body.contains("\"HOME\""));
    }
    #[cfg(unix)]
    #[test]
    fn effect_paths_are_not_opened_for_supplied_or_failed_integrity() {
        let f = fixture("job-a", &content());
        std::fs::write(&f.file, "bytes that would FAIL if read").unwrap();
        // supplied: the differing file is never opened, so no failure is reported
        let (l, _) = host_legs(&inp(&rt(&f), "job-a", None), Prov::Supplied);
        assert_eq!(st(&l, "os_side_effect"), St::Unproved);
        assert!(why(&l, "os_side_effect").contains("not opened"));
        // installed but journal integrity broken: still not opened
        let g = fixture("job-a", &content());
        std::fs::write(&g.file, "bytes that would FAIL if read").unwrap();
        std::fs::remove_file(rt(&g).join("outbox/job-a.json")).unwrap();
        let (l, _) = host_legs(&inp(&rt(&g), "job-a", None), Prov::InstalledHost);
        assert_eq!(st(&l, "host_job"), St::Failed);
        assert_eq!(st(&l, "os_side_effect"), St::Unproved);
        // installed and intact: now it is read, and reported as poststate only
        let h = fixture("job-a", &content());
        let (l, _) = host_legs(&inp(&rt(&h), "job-a", None), Prov::InstalledHost);
        assert_eq!(st(&l, "os_side_effect"), St::Structural);
        assert!(why(&l, "os_side_effect").contains("poststate only"));
    }
    #[cfg(unix)]
    #[test]
    fn symlink_and_directory_are_not_regular_files() {
        let f = fixture("job-a", &content());
        let link = f.dir.path().join("link");
        std::os::unix::fs::symlink(&f.file, &link).unwrap();
        assert!(open_regular(&f.file, None).is_some());
        assert!(open_regular(&link, None).is_none());
        assert!(open_regular(f.dir.path(), None).is_none());
        // a symlinked write_file target is refused as an alias before any open
        assert!(!alias_free(&link));
    }
    #[test]
    fn operator_labels_are_a_closed_negative_set() {
        assert!(run(&["--job-id".into(), "x".into(), "--operator-negative".into(), "everything_verified".into()]).is_err());
    }

    #[test]
    fn job_id_must_match_runner_grammar_before_any_path_is_built() {
        for bad in ["", "../x", "a/b", "a\\b", ".hidden", "-x", "a b", "a\0b", &"a".repeat(121)] { assert!(!valid_job_id(bad), "{bad:?}"); }
        for good in ["ordinary-chatgpt-runner-e2e-20261107-1859-a1", "a.b_c-d", &"a".repeat(120)] { assert!(valid_job_id(good)); }
        let f = fixture("job-a", &content());
        let (l, r) = host_legs(&inp(&rt(&f), "../job-a", None), Prov::InstalledHost);
        assert!(r.is_none() && st(&l, "host_job") == St::Unproved && why(&l, "host_job").contains("nothing was read"));
        assert!(run(&["--job-id".into(), "../x".into()]).is_err());
    }
    #[test]
    fn canonical_matches_scheduler_shape() {
        assert_eq!(canonical(&json!({"b": [1, "é"], "a": null})).unwrap(), r#"{"a":null,"b":[1,"é"]}"#);
        assert!(canonical(&json!({"x": 1.5})).is_err());
        assert_eq!(short("abc"), "abc"); // short hashes no longer panic
    }
}
