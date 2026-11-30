//! Relay note for Claude Code and Codex: an append-only session record (Issa's words
//! verbatim, then each turn's recap) kept beside the native transcript and injected
//! after a compaction or a clear, so the summary no longer has to carry them.
//!
//! Byte stability: entries are only ever appended and earlier bytes are never
//! rewritten, so every note starts with the bytes of the previous one. Nothing is
//! trimmed: only the injected pointer is bounded (`POINTER_TAIL_BYTES`); the whole
//! record stays on disk.
//!
//! Transcript formats: Claude Code session JSONL and Codex rollout JSONL are read by
//! shape. Codex hook payloads match Claude's (session_id, transcript_path, cwd,
//! hook_event_name, source); a Codex SessionEnd always says reason "other", so a clear
//! adopts the note of the last session that completed a turn in the same folder.
use crate::{remote, session_key};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::collections::BTreeMap;

pub const HEADER: &str = "## Relay note: this session's record (append-only; Issa's words verbatim, then each turn's recap)\n";
/// Recaps (the agent's own words) longer than this are shortened; Issa's words never are.
pub const MAX_RECAP_CHARS: usize = 6000;
pub const POINTER_TAIL_BYTES: usize = 4096;
/// Plain PreCompact stdout is appended to the native summarizer's instructions.
pub const SUMMARY_INSTRUCTIONS: &str = "The continuity relay keeps every message from Issa verbatim, with each turn's recap, in a note on disk, and re-injects its path and latest entries right after this summary. Do not restate his messages or the recaps. Spend the summary only on in-flight technical state: files and paths, commands, identifiers, errors and fixes, decisions with their supersessions, running work, and the exact next action.";

pub struct Store { pub dir: PathBuf, keys: session_key::SessionKeys }

/// Prepared while the session lock is held. A retry can finish the note, cursor and
/// clear-marker and remote-receipt settlement without appending the same interval twice.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PendingAppend {
    version: u8,
    before_bytes: usize,
    suffix: String,
    next_cursor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clear_marker: Option<PendingClear>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote_receipt: Option<remote::Receipt>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PendingClear {
    cwd: String,
    session: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RemoteReceipts {
    version: u8,
    senders: BTreeMap<String, RemoteExchangeState>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RemoteExchangeState {
    receipt: remote::Receipt,
    completed: bool,
    stdout: Option<String>,
}

impl Store {
    pub fn new(state_dir: &Path) -> std::io::Result<Self> {
        let dir = state_dir.join("notes");
        let keys = session_key::SessionKeys::open(&dir)?;
        Ok(Store { dir, keys })
    }
    pub fn note_path(&self, session: &str) -> PathBuf { self.keys.file(session, "md") }
    fn cursor_path(&self, session: &str) -> PathBuf { self.keys.file(session, "cursor") }
    /// Retained old artifacts have no exact binding to this identity. Their bytes
    /// are never injected or used as this session's extraction/recovery state.
    pub fn unattributed_legacy_paths(&self, session: &str) -> io::Result<Vec<PathBuf>> {
        let mut paths = Vec::new();
        for extension in ["md", "cursor", "pending", "lock", "remote"] {
            paths.extend(self.keys.unattributed_legacy_files(session, extension)?);
        }
        paths.sort();
        Ok(paths)
    }
    fn clear_path(&self, cwd: &str) -> PathBuf { self.dir.join(format!("pending-clear-{:016x}", fnv(cwd))) }
    fn last_path(&self, cwd: &str) -> PathBuf { self.dir.join(format!("last-session-{:016x}", fnv(cwd))) }
    pub fn note(&self, session: &str) -> String { fs::read_to_string(self.note_path(session)).unwrap_or_default() }
    /// What goes into context after a compaction or a clear: the note's path and its
    /// latest whole entries, at most `POINTER_TAIL_BYTES`. The full record stays on disk.
    pub fn pointer(&self, session: &str) -> String {
        let text = self.note(session);
        if text.is_empty() { return text; }
        let body = text.strip_prefix(HEADER).unwrap_or(&text);
        let mut starts: Vec<usize> = body.match_indices("\n- ").map(|(i, _)| i + 1).collect();
        if body.starts_with("- ") { starts.insert(0, 0); }
        let cut = starts.iter().copied().find(|s| body.len() - s <= POINTER_TAIL_BYTES)
            .unwrap_or_else(|| body.len().saturating_sub(POINTER_TAIL_BYTES));
        let mut cut = cut;
        while !body.is_char_boundary(cut) { cut += 1; }
        let path = self.note_path(session);
        format!("## Relay note\nEvery message from Issa this session, verbatim, with each turn's recap, is in {} (append-only). Read that file when you need an earlier ask or correction. His latest entries:\n{}", path.display(), &body[cut..])
    }

    fn pending_path(&self, session: &str) -> PathBuf { self.keys.file(session, "pending") }
    fn remote_path(&self, session: &str) -> PathBuf { self.keys.file(session, "remote") }

    fn remote_receipts(&self, session: &str) -> io::Result<RemoteReceipts> {
        let state: RemoteReceipts = match fs::read(self.remote_path(session)) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound =>
                RemoteReceipts { version: 1, senders: BTreeMap::new() },
            Err(error) => return Err(error),
        };
        if state.version != 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "remote_receipt_version_unknown"));
        }
        for (sender, exchange) in &state.senders {
            exchange.receipt.validate()?;
            if sender != &exchange.receipt.sender || (!exchange.completed && exchange.stdout.is_some()) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "remote_receipt_sender_mismatch"));
            }
        }
        Ok(state)
    }

    /// Called with the session lock held, including interrupted journal recovery.
    fn finish_remote_receipt(&self, session: &str, receipt: &remote::Receipt) -> io::Result<()> {
        let mut state = self.remote_receipts(session)?;
        if receipt.follows(state.senders.get(&receipt.sender).map(|s| &s.receipt))? {
            state.senders.insert(receipt.sender.clone(), RemoteExchangeState {
                receipt: receipt.clone(), completed: false, stdout: None,
            });
            #[cfg(test)]
            remote_transaction_tests::before_receipt_publication();
            write_private_atomic(&self.remote_path(session), &serde_json::to_vec(&state)?)?;
        }
        Ok(())
    }

    fn complete_remote_exchange(&self, session: &str, receipt: &remote::Receipt, stdout: &Option<String>) -> io::Result<()> {
        let mut state = self.remote_receipts(session)?;
        let current = state.senders.get_mut(&receipt.sender)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "remote_append_receipt_missing"))?;
        if current.receipt != *receipt {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "remote_append_receipt_mismatch"));
        }
        current.completed = true;
        current.stdout = stdout.clone();
        write_private_atomic(&self.remote_path(session), &serde_json::to_vec(&state)?)
    }

    fn lock_session(&self, session: &str) -> io::Result<File> {
        let path = self.keys.file(session, "lock");
        self.keys.prepare_parent(&path)?;
        let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(path)?;
        FileExt::lock_exclusive(&lock)?;
        self.recover_append(session)?;
        Ok(lock) // closing this handle releases the OS lock, including on process death
    }

    fn lock_clear(&self, cwd: &str) -> io::Result<File> {
        let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(self.dir.join(format!(".clear-{:016x}.lock", fnv(cwd))))?;
        FileExt::lock_exclusive(&lock)?;
        Ok(lock)
    }

    fn recover_append(&self, session: &str) -> io::Result<()> {
        let pending = self.pending_path(session);
        let bytes = match fs::read(&pending) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let transaction: PendingAppend = serde_json::from_slice(&bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if transaction.version != 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unknown relay note transaction"));
        }
        let _clear_lock = transaction.clear_marker.as_ref()
            .map(|clear| self.lock_clear(&clear.cwd)).transpose()?;
        self.finish_append(session, &transaction)
    }

    /// Caller holds the session lock and, when present, the transaction's clear lock.
    fn finish_append(&self, session: &str, transaction: &PendingAppend) -> io::Result<()> {
        let path = self.note_path(session);
        let mut note = read_or_empty(&path)?;
        let suffix = transaction.suffix.as_bytes();
        let after_bytes = transaction.before_bytes.checked_add(suffix.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid relay note length"))?;
        if note.len() == transaction.before_bytes {
            if !suffix.is_empty() {
                note.extend_from_slice(suffix);
                write_atomic(&path, &note)?;
            }
        } else if note.len() != after_bytes || note.get(transaction.before_bytes..) != Some(suffix) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "relay note transaction conflicts with current note"));
        }
        if let Some(offset) = transaction.next_cursor {
            write_atomic(&self.cursor_path(session), offset.to_string().as_bytes())?;
        }
        if let Some(receipt) = &transaction.remote_receipt {
            self.finish_remote_receipt(session, receipt)?;
        }
        if let Some(clear) = &transaction.clear_marker {
            let marker = self.clear_path(&clear.cwd);
            match fs::read_to_string(&marker) {
                Ok(source) if source == clear.session => {
                    fs::remove_file(marker)?;
                    sync_directory(&self.dir)?;
                }
                Ok(_) => {} // a later clear belongs to its own adoption
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        fs::remove_file(self.pending_path(session))?;
        sync_directory(path.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "note parent required"))?)
    }

    /// Caller holds the session lock. Keep the Markdown and decimal cursor formats;
    /// the small suffix journal makes their two replacements recoverable together.
    fn commit_entries(&self, session: &str, entries: &[String], next_cursor: Option<u64>,
                      remote_receipt: Option<remote::Receipt>) -> io::Result<()> {
        if entries.is_empty() && remote_receipt.is_none() {
            if let Some(offset) = next_cursor {
                write_atomic(&self.cursor_path(session), offset.to_string().as_bytes())?;
            }
            return Ok(());
        }
        let before = read_or_empty(&self.note_path(session))?;
        let mut suffix = if before.is_empty() && !entries.is_empty() { HEADER.to_string() } else { String::new() };
        for entry in entries { suffix.push_str(entry); }
        let transaction = PendingAppend { version: 1, before_bytes: before.len(), suffix, next_cursor,
            clear_marker: None, remote_receipt };
        write_atomic(&self.pending_path(session), &serde_json::to_vec(&transaction)?)?;
        self.finish_append(session, &transaction)
    }

    /// Reads only complete transcript lines. The same cross-process lock protects
    /// the cursor read, note update and cursor commit from overlapping hook calls.
    pub fn extract(&self, session: &str, transcript: &Path) -> io::Result<usize> {
        let _lock = self.lock_session(session)?;
        let cursor_file = self.cursor_path(session);
        let mut offset: u64 = fs::read_to_string(&cursor_file).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        let mut f = File::open(transcript)?;
        let len = f.metadata()?.len();
        if offset > len { offset = 0; } // transcript replaced
        f.seek(SeekFrom::Start(offset))?;
        let mut buf = Vec::new();
        f.take(len - offset).read_to_end(&mut buf)?;
        let Some(end) = buf.iter().rposition(|&b| b == b'\n') else { return Ok(0) };
        let entries = transcript_entries(session, &buf[..=end]);
        self.commit_entries(session, &entries, Some(offset + end as u64 + 1), None)?;
        Ok(entries.len())
    }

    /// Appends complete JSONL lines supplied by a remote caller. Every acknowledged
    /// append survives concurrent writers; the caller still owns its source cursor.
    pub fn append_lines(&self, session: &str, lines: &[u8]) -> io::Result<usize> {
        let _lock = self.lock_session(session)?;
        let entries = transcript_entries(session, lines);
        self.commit_entries(session, &entries, None, None)?;
        Ok(entries.len())
    }

    /// SessionEnd with reason "clear": remember which note the next session in this folder adopts.
    pub fn mark_clear(&self, session: &str, cwd: &str) -> std::io::Result<()> {
        let _lock = self.lock_clear(cwd)?;
        write_atomic(&self.clear_path(cwd), session.as_bytes())
    }
    /// Stop: this session is the last one in `cwd` to complete a turn. Codex says
    /// nothing about a clear when its session ends, so its clear adopts this one.
    pub fn mark_last(&self, session: &str, cwd: &str) -> std::io::Result<()> {
        let p = self.last_path(cwd);
        if fs::read_to_string(&p).ok().as_deref() == Some(session) { return Ok(()); }
        write_atomic(&p, session.as_bytes())
    }
    /// SessionStart with source "clear": an empty new session takes the old note byte for byte.
    /// Existing destination bytes win on a repeated event. The clear marker is consumed
    /// only after publication; the pending transaction can finish that step on retry.
    pub fn adopt_clear(&self, session: &str, cwd: &str) -> std::io::Result<Option<String>> {
        let _lock = self.lock_session(session)?;
        self.adopt_clear_locked(session, cwd)
    }

    fn adopt_clear_locked(&self, session: &str, cwd: &str) -> std::io::Result<Option<String>> {
        let existing = read_text_or_empty(&self.note_path(session))?;
        if !existing.is_empty() { return Ok(Some(existing)); }
        let _clear_lock = self.lock_clear(cwd)?;
        let (old, clear_marker) = match fs::read_to_string(self.clear_path(cwd)) {
            Ok(old) => {
                let clear = PendingClear { cwd: cwd.to_string(), session: old.clone() };
                (old, Some(clear))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match fs::read_to_string(self.last_path(cwd)) {
                    Ok(old) => (old, None),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        };
        if old == session { return Ok(Some(existing)); }
        let text = read_text_or_empty(&self.note_path(&old))?;
        if text.is_empty() { return Ok(None); }
        let transaction = PendingAppend {
            version: 1, before_bytes: 0, suffix: text.clone(), next_cursor: None, clear_marker,
            remote_receipt: None,
        };
        write_atomic(&self.pending_path(session), &serde_json::to_vec(&transaction)?)?;
        self.finish_append(session, &transaction)?;
        Ok(Some(text))
    }
}

/// Where a hook's new transcript lines come from.
pub enum Transcript<'a> {
    /// The local transcript file, read from the stored cursor.
    File(&'a Path),
    /// Complete lines the caller sends (a remote agent keeps its own cursor).
    Lines(&'a [u8]),
    /// Nothing to read this time.
    None,
}

/// One Claude Code hook event, the single copy of the relay logic used by the local
/// `relay-note hook` and by Runner's `runner_continuation` hook operation. Returns what
/// the hook prints on stdout, if anything.
pub fn hook(store: &Store, p: &Value, transcript: Transcript) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let session = p["session_id"].as_str().ok_or("no session_id")?;
    let cwd = p["cwd"].as_str().unwrap_or("");
    // A Codex sub-agent reports its parent's session_id with its own rollout; only the
    // session's own rollout (named after it) feeds the note.
    let transcript = match transcript {
        Transcript::File(t) if is_foreign_rollout(t, session) => Transcript::None,
        other => other,
    };
    let extract = || -> std::io::Result<()> {
        match transcript {
            Transcript::File(t) if t.exists() => { store.extract(session, t)?; }
            Transcript::Lines(l) => { store.append_lines(session, l)?; }
            _ => {}
        }
        Ok(())
    };
    hook_selected(store, p, extract, || store.adopt_clear(session, cwd))
}

pub(crate) fn consumes_transcript(p: &Value) -> bool {
    matches!(p["hook_event_name"].as_str(), Some("Stop" | "PreCompact" | "SessionEnd"))
        || (p["hook_event_name"] == "SessionStart" && p["source"] == "compact")
}

fn hook_selected(store: &Store, p: &Value, extract: impl FnOnce() -> io::Result<()>,
                 adopt: impl FnOnce() -> io::Result<Option<String>>)
    -> Result<Option<String>, Box<dyn std::error::Error>> {
    let session = p["session_id"].as_str().ok_or("no session_id")?;
    let cwd = p["cwd"].as_str().unwrap_or("");
    if consumes_transcript(p) { extract()?; }
    Ok(match p["hook_event_name"].as_str().unwrap_or("") {
        "Stop" => { if !cwd.is_empty() { store.mark_last(session, cwd)?; } None }
        "PreCompact" => Some(SUMMARY_INSTRUCTIONS.to_string()),
        "SessionEnd" => {
            if p["reason"] == "clear" { store.mark_clear(session, cwd)?; }
            None
        }
        "SessionStart" => {
            let note = match p["source"].as_str() {
                Some("compact") => Some(store.pointer(session)),
                Some("clear") => adopt()?.map(|_| store.pointer(session)),
                _ => None,
            };
            note.filter(|n| !n.is_empty()).map(|n| {
                serde_json::json!({"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":n}}).to_string()
            })
        }
        _ => None,
    })
}

/// The typed remote interval is committed by this same writer and journal.
/// An unfinished exchange still finishes the original hook's marker/context work.
/// A completed replay returns its durable original output without repeating hooks.
pub fn hook_exchange(store: &Store, exchange: &remote::Exchange) -> Result<remote::Acknowledgement, remote::Error> {
    exchange.validate()?;
    let session = exchange.session()?;
    let p = &exchange.payload;
    let cwd = p["cwd"].as_str().unwrap_or("");
    let _lock = store.lock_session(session)?;
    let receipt = exchange.receipt()?;
    let state = store.remote_receipts(session)?;
    let previous = state.senders.get(&receipt.sender);
    let new = receipt.follows(previous.map(|s| &s.receipt))?;
    if new && previous.is_some_and(|s| !s.completed) {
        return Err("remote_previous_exchange_unfinished".into());
    }
    if let Some(previous) = previous.filter(|s| s.completed) {
        if !new {
            return Ok(remote::Acknowledgement { stdout: previous.stdout.clone(), exchange: receipt });
        }
    }
    let out = hook_selected(store, p, || {
        if new {
            let entries = exchange.interval.as_ref()
                .map(|i| transcript_entries(session, i.lines.as_bytes())).unwrap_or_default();
            store.commit_entries(session, &entries, None, Some(receipt.clone()))?;
        }
        Ok(())
    }, || store.adopt_clear_locked(session, cwd))?;
    if new && !consumes_transcript(p) {
        // Clear/start and unrelated events settle their exchange, but leave the
        // source cursor unchanged so a later Stop can consume these same lines.
        store.commit_entries(session, &[], None, Some(receipt.clone()))?;
    }
    store.complete_remote_exchange(session, &receipt, &out)?;
    Ok(remote::Acknowledgement { stdout: out, exchange: receipt })
}

fn fnv(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() { h = (h ^ b as u64).wrapping_mul(0x100000001b3); }
    h
}

fn is_foreign_rollout(t: &Path, session: &str) -> bool {
    let name = t.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name.starts_with("rollout-") && !name.contains(session)
}

fn transcript_entries(session: &str, lines: &[u8]) -> Vec<String> {
    let mut entries = Vec::new();
    for line in lines.split(|&b| b == b'\n').filter(|line| !line.is_empty()) {
        if let Ok(v) = serde_json::from_slice::<Value>(line) {
            if v["payload"]["thread_id"].as_str().is_some_and(|t| t != session) { continue; }
            entries.extend(entries_of(&v));
        }
    }
    entries
}

fn read_or_empty(path: &Path) -> io::Result<Vec<u8>> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn read_text_or_empty(path: &Path) -> io::Result<String> {
    String::from_utf8(read_or_empty(path)?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_mode(path, bytes, false)
}

pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_mode(path, bytes, true)
}

fn write_atomic_mode(path: &Path, bytes: &[u8], private: bool) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "file name required"))?;
    let (tmp, mut file) = loop {
        let tmp = path.with_file_name(format!(".{}.tmp{}-{}", name.to_string_lossy(),
            std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        match options.open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        sync_directory(path.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "parent required"))?)
    })();
    if result.is_err() { let _ = fs::remove_file(&tmp); }
    result
}

fn hhmm(v: &Value) -> String {
    let t = v["timestamp"].as_str().unwrap_or("");
    if t.len() >= 16 { format!("{}Z", &t[11..16]) } else { "--:--".into() }
}

fn clip(s: &str) -> String {
    let n = s.chars().count();
    if n <= MAX_RECAP_CHARS { return s.trim().to_string(); }
    let head: String = s.chars().take(MAX_RECAP_CHARS).collect();
    format!("{} […{} more characters]", head.trim_end(), n - MAX_RECAP_CHARS)
}

fn indent(s: &str) -> String { s.replace('\n', "\n  ") }

fn human_text(v: &Value) -> Option<String> {
    let c = &v["message"]["content"];
    let t = match c {
        Value::String(s) => s.clone(),
        Value::Array(a) => {
            if a.iter().any(|b| b["type"] == "tool_result") { return None; }
            a.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect::<Vec<_>>().join("\n")
        }
        _ => return None,
    };
    let t = t.trim();
    if t.starts_with('<') { return wrapped_human(t); }
    if t.is_empty() { return None; }
    Some(t.to_string())
}

/// A cloud project agent (Claude or Codex) receives Issa's words inside its harness
/// envelope: `<message from="human" trust="principal" ...>` in a wake, or
/// `<cited author="user" ...>` in a relay from another agent. Only those bodies are
/// his words; everything else in the envelope is harness text and stays out.
fn wrapped_human(t: &str) -> Option<String> {
    let mut out: Vec<String> = Vec::new();
    for (open, close) in [("<message ", "</message>"), ("<cited ", "</cited>")] {
        let mut rest = t;
        while let Some(i) = rest.find(open) {
            let after = &rest[i..];
            let Some(gt) = after.find('>') else { break };
            let tag = &after[..gt];
            let Some(end) = after[gt + 1..].find(close) else { break };
            let body = after[gt + 1..gt + 1 + end].trim();
            let human = if open == "<message " {
                tag.contains("from=\"human\"") && tag.contains("trust=\"principal\"")
            } else {
                tag.contains("author=\"user\"")
            };
            let body = unescape(body);
            if human && !body.is_empty() && !out.contains(&body) { out.push(body); }
            rest = &after[gt + 1 + end + close.len()..];
        }
    }
    if out.is_empty() { None } else { Some(out.join("\n")) }
}

fn unescape(s: &str) -> String {
    s.replace("&#39;", "'").replace("&#34;", "\"").replace("&quot;", "\"")
        .replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

/// The record lines one transcript entry contributes.
pub fn entries_of(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    match v["type"].as_str() {
        Some("user") => {
            // A typed prompt is marked human (desktop) or sdk (headless); notices carry another kind.
            let kind_ok = v["origin"]["kind"].as_str().map_or(true, |k| k == "human");
            let turn_ok = v["turnOrigin"].as_str().map_or(true, |t| t == "human" || t == "sdk");
            let human = kind_ok && turn_ok;
            if human && v["isMeta"] != true && v["isCompactSummary"] != true && v["isSidechain"] != true {
                if let Some(t) = human_text(v) { out.push(format!("- {} Issa: {}\n", hhmm(v), indent(t.trim()))); }
            }
        }
        Some("queue-operation") if v["operation"] == "remove" && v["reason"] == "absorbed_mid_turn" => {
            if let Some(t) = v["content"].as_str().map(str::trim).filter(|t| !t.is_empty() && !t.starts_with('<')) {
                out.push(format!("- {} Issa (mid-turn): {}\n", hhmm(v), indent(t)));
            }
        }
        Some("assistant") if v["isSidechain"] != true => {
            for b in v["message"]["content"].as_array().into_iter().flatten() {
                if b["type"] == "tool_use" && b["name"] == "mcp__ccd_turn__wrap_up" {
                    if let Some(r) = b["input"]["recap"].as_str() {
                        let mut line = format!("  → {} recap: {}", hhmm(v), indent(&clip(r)));
                        if let Some(a) = b["input"]["ask"].as_str() { line.push_str(&format!(" Asked: {}", indent(a))); }
                        out.push(line + "\n");
                    }
                }
            }
        }
        // Codex rollout: a composed or steered user message, and each turn's final reply.
        Some("event_msg") => {
            let p = &v["payload"];
            match p["type"].as_str() {
                Some("item_completed") if p["item"]["type"] == "UserMessage" => {
                    let t = p["item"]["content"].as_array().into_iter().flatten()
                        .filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str())
                        .collect::<Vec<_>>().join("\n");
                    let t = t.trim();
                    if !t.is_empty() && !t.starts_with('<') { out.push(format!("- {} Issa: {}\n", hhmm(v), indent(t))); }
                }
                Some("task_complete") => {
                    if let Some(r) = p["last_agent_message"].as_str().map(str::trim).filter(|r| !r.is_empty()) {
                        out.push(format!("  → {} recap: {}\n", hhmm(v), indent(&clip(r))));
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
    out
}


#[cfg(test)]
mod key_policy_tests {
    use super::*;

    #[test]
    fn unqualified_storage_never_attributes_old_uppercase_state_to_lowercase_session() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("notes");
        let store = Store { keys: session_key::SessionKeys::unqualified(&dir).unwrap(), dir };
        let nonce = d.path().file_name().unwrap().to_string_lossy();
        let foreign = format!("foreign-{nonce}");
        let own = format!("own-{nonce}");
        let source = d.path().join("own.jsonl");
        let input = serde_json::json!({"type":"event_msg","timestamp":"2026-11-08T03:00:00Z",
            "payload":{"thread_id":"a","type":"item_completed","item":{"type":"UserMessage",
            "content":[{"type":"text","text":own}]}}}).to_string() + "\n";
        fs::write(&source, &input).unwrap();
        let prior = [
            ("md", format!("{HEADER}- 03:00Z Issa: {foreign}\n")),
            ("cursor", input.len().to_string()),
            ("pending", serde_json::json!({"version":1,"before_bytes":0,
                "suffix":format!("{HEADER}- 03:00Z Issa: {foreign}\n"),
                "next_cursor":input.len()}).to_string()),
            ("lock", String::new()),
        ];
        let mut old_paths = Vec::new();
        for (extension, bytes) in &prior {
            let path = store.dir.join(format!("A.{extension}"));
            fs::write(&path, bytes).unwrap();
            old_paths.push(path);
        }
        old_paths.sort();
        for session in ["a", "A"] {
            assert!(store.note(session).is_empty());
            assert!(store.pointer(session).is_empty());
            assert_eq!(store.unattributed_legacy_paths(session).unwrap(), old_paths);
        }
        store.mark_clear("A", "/private-unqualified-clear").unwrap();
        assert_eq!(store.adopt_clear("new", "/private-unqualified-clear").unwrap(), None);
        assert_eq!(store.extract("a", &source).unwrap(), 1);
        let bytes = fs::read_to_string(store.note_path("a")).unwrap();
        assert!(bytes.contains(&own) && !bytes.contains(&foreign));
        assert_eq!(store.extract("a", &source).unwrap(), 0);
        assert!(store.note("A").is_empty());
        assert_ne!(store.note_path("a"), store.note_path("A"));
        for (extension, expected) in prior {
            assert_eq!(fs::read_to_string(store.dir.join(format!("A.{extension}"))).unwrap(), expected);
        }
    }
}

#[cfg(test)]
mod remote_transaction_tests {
    use super::*;
    use std::cell::RefCell;
    use std::sync::mpsc::{self, Receiver, SyncSender};
    use std::time::Duration;

    // A thread-local, one-shot timing barrier. It cannot substitute an I/O result
    // and does not exist in a non-test build. Dropping either test side releases
    // the wait; a scoped worker is always joined, including if an assertion fails.
    thread_local! {
        static PUBLICATION: RefCell<Option<(SyncSender<()>, Receiver<()>)>> = const { RefCell::new(None) };
    }
    struct PublicationGuard;
    impl PublicationGuard {
        fn install(entered: SyncSender<()>, resume: Receiver<()>) -> Self {
            PUBLICATION.with(|slot| assert!(slot.borrow_mut().replace((entered, resume)).is_none()));
            Self
        }
    }
    impl Drop for PublicationGuard {
        fn drop(&mut self) { PUBLICATION.with(|slot| { slot.borrow_mut().take(); }); }
    }
    pub(super) fn before_receipt_publication() {
        if let Some((entered, resume)) = PUBLICATION.with(|slot| slot.borrow_mut().take()) {
            entered.send(()).expect("publication controller left");
            resume.recv_timeout(Duration::from_secs(10)).expect("publication controller did not resume");
        }
    }

    #[test]
    fn interrupted_remote_receipt_recovers_once_and_requires_prior_hook_settlement() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("receiver");
        let store = Store::new(&state).unwrap();
        let session = "interrupted.remote";
        let marker = format!("keep-exactly-once-{}", temp.path().display());
        let line = serde_json::json!({"type":"user","timestamp":"2026-11-08T12:00:00Z",
            "origin":{"kind":"human"},"message":{"content":marker}}).to_string() + "\n";
        let exchange = remote::Exchange { version: 1, sender: "a".repeat(64), sequence: 1,
            payload: serde_json::json!({"session_id":session,"hook_event_name":"Stop"}),
            interval: Some(remote::Interval { from: 0, through: line.len() as u64, lines: line }) };
        let remote_path = store.remote_path(session);
        let pending_path = store.pending_path(session);
        let note_path = store.note_path(session);
        std::thread::scope(|scope| {
            let (entered_tx, entered_rx) = mpsc::sync_channel(1);
            let (resume_tx, resume_rx) = mpsc::sync_channel(1);
            let exchange = exchange.clone();
            let worker_state = state.clone();
            let worker = scope.spawn(move || {
                let _barrier = PublicationGuard::install(entered_tx, resume_rx);
                hook_exchange(&Store::new(&worker_state).unwrap(), &exchange).map_err(|e| e.to_string())
            });
            entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            // Observe the real publication before causing the ordinary rename to
            // fail. This is interrupted I/O settlement, not a power-loss claim.
            let note = fs::read_to_string(&note_path).unwrap();
            assert_eq!(note.matches(&marker).count(), 1);
            let pending: Value = serde_json::from_slice(&fs::read(&pending_path).unwrap()).unwrap();
            assert!(pending["suffix"].as_str().unwrap().contains(&marker));
            assert_eq!(pending["remote_receipt"]["sequence"], 1);
            assert!(!remote_path.exists());
            fs::create_dir(&remote_path).unwrap();
            resume_tx.send(()).unwrap();
            assert!(worker.join().unwrap().is_err());
        });
        let note = fs::read(&note_path).unwrap();
        assert!(pending_path.is_file());
        assert!(remote_path.is_dir());
        fs::remove_dir(&remote_path).unwrap();
        // Recover the exact pending append through an ordinary public Store call.
        assert_eq!(store.append_lines(session, b"").unwrap(), 0);
        assert!(!pending_path.exists());
        assert_eq!(fs::read(&note_path).unwrap(), note);
        let recovered = fs::read(&remote_path).unwrap();
        let receipt: Value = serde_json::from_slice(&recovered).unwrap();
        assert_eq!(receipt["senders"][&exchange.sender]["completed"], false);
        let mut successor = exchange.clone();
        successor.sequence = 2;
        assert!(hook_exchange(&store, &successor).unwrap_err().to_string()
            .contains("remote_previous_exchange_unfinished"));
        assert_eq!(fs::read(&note_path).unwrap(), note);
        assert_eq!(fs::read(&remote_path).unwrap(), recovered);
        let ack = hook_exchange(&store, &exchange).unwrap();
        assert_eq!(ack.exchange.sequence, 1);
        assert_eq!(hook_exchange(&store, &exchange).unwrap().exchange, ack.exchange);
        let settled: Value = serde_json::from_slice(&fs::read(&remote_path).unwrap()).unwrap();
        assert_eq!(settled["senders"][&exchange.sender]["completed"], true);
        assert_eq!(fs::read(&note_path).unwrap(), note);
        assert_eq!(String::from_utf8(note).unwrap().matches(&marker).count(), 1);
    }
}
