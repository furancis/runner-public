//! The continuation protocol as Runner operations (design item 6 in
//! node-repl-rust/reports/resident-repl-design.md). The logic lives in the separable
//! `relay-continuation` crate, shared with the relay-note hook and the relay daemon,
//! so every agent that reaches Runner gets the same note, timing and compaction plan.
//!
//!   guide       what the protocol is, and the exact hook shims for Claude Code and Codex
//!   optimum     when to relay: the cache-warm fork's integer EOQ point from usage rows
//!   note        a session's append-only record (Issa's words verbatim, each turn's recap)
//!   record      append a session's new entries from its transcript (what the Stop hook does)
//!   hook        run one Claude Code hook event here and return what the hook prints, for
//!               agents whose transcript is elsewhere (they send their new lines)
//!   hook_exchange settle one durable remote interval and replay its acknowledgement
//!   compaction  the in-place compaction plan: fallback window and summary instructions
use relay_continuation::{
    fork_relay,
    note::{self, SUMMARY_INSTRUCTIONS, Store},
    remote,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Native compaction stays only as the uncapped fallback at this window (Issa: "compaction
/// is the worst-case scenario at 270k, of course, uncapped").
pub const FALLBACK_WINDOW_TOKENS: u64 = 270_000;

pub fn state_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("RUNNER_CONTINUATION_STATE").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
        .join(".local/state/continuity-relay")
}

fn bin(name: &str) -> String {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
        .join(".local/bin")
        .join(name)
        .display()
        .to_string()
}

fn forbidden(p: &Path) -> bool {
    p.starts_with("/mnt/windows") || p.components().any(|c| c.as_os_str() == "..")
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn hooks(state: &Path) -> Value {
    hooks_with_binaries(state, &bin("relay-note"), &bin("continuity-relay"))
}

fn hooks_with_binaries(state: &Path, note_program: &str, relay_program: &str) -> Value {
    let s = shell_quote(&state.display().to_string());
    let note = format!(
        "nice -n 10 {} hook --state-dir {s}",
        shell_quote(note_program)
    );
    let claude: serde_json::Map<String, Value> =
        ["Stop", "PreCompact", "SessionEnd", "SessionStart"]
            .iter()
            .map(|e| {
                (
                    e.to_string(),
                    json!([{"hooks":[{"type":"command","command":note,"timeout":10}]}]),
                )
            })
            .collect();
    let relay = shell_quote(relay_program);
    let codex: serde_json::Map<String, Value> = ["SessionStart", "UserPromptSubmit", "PreModelRequest", "PostModelRequest", "PreCompact", "PostCompact", "Stop", "Interrupt", "SessionEnd"].iter()
        .map(|e| (e.to_string(), json!([{"hooks":[{"type":"command","command":format!("{relay} hook --runtime codex --event {e} --state-dir {s}")}]}]))).collect();
    json!({
        "claude_code": {"file": "~/.claude/settings.json", "merge_into": "hooks", "hooks": claude,
            "mod": "fable5-restore-watch/claude-mods/continuity-relay (cache-warm fork relay at the optimum)"},
        "codex": {"file": "~/.codex/hooks.json", "merge_into": "hooks", "hooks": codex,
            "trust": "Codex asks to trust each new hook once; its hash lands in config.toml [hooks.state]"},
        "network": {"what": "For a Claude Code agent on another machine or in the cloud: the same four hooks, each running the runner-continuation-hook binary. Its durable hook_exchange owns one pending source interval through acknowledgement and cursor publication, serialises this session's callers, and prints the current event's stdout. A lost reply retries the exact exchange without appending its lines twice. Upgrade the receiver before the helper; an old receiver rejects the new operation before effects.",
            "command": "runner-continuation-hook", "events": ["Stop", "PreCompact", "SessionEnd", "SessionStart"],
            "env": {"RUNNER_MCP_URL": "this Runner's MCP address, ending /mcp", "RUNNER_MCP_TOKEN": "a bearer token issued by this Runner; never printed"},
            "local": "on this machine use --stdio with the local-proxy command instead of a token"},
        "elsewhere": "A runtime with neither calls this tool directly: hook with each event's payload and new transcript lines, optimum with its usage rows, note at session start."
    })
}

pub fn guide(state: &Path) -> Value {
    json!({
        "protocol": "Context continues in place, mechanically; agents never manage it. A byte-stable standing prefix comes first. After it, an append-only note holds Issa's words verbatim and each turn's recap; an entry is rewritten only when superseded. The relay fires at the optimum from the session's own measured costs: one cache-warm fork over the transcript writes a short carry note, and the conversation continues as that note plus recent human turns kept whole. Native compaction remains only as the uncapped fallback.",
        "operations": {
            "optimum": "arguments.observations = {model, requests:[{input,read,write,output}], kept_tokens, emergency_tokens, ttl_ms?, restoration_usd? | restoration:[rows]} -> {relay_at_tokens, due, n, basis, reason}",
            "note": "session -> {path, note, pointer, unattributed_legacy_paths}; pointer is what SessionStart injects after compact or clear",
            "record": "session, transcript_path (a Claude Code JSONL transcript) -> {appended}",
            "hook": "payload (the Claude Code hook JSON on stdin), transcript_lines? (complete JSONL lines new since the caller's cursor) -> {stdout}; print stdout when it is not null",
            "hook_exchange": "exchange (the typed durable exchange emitted by runner-continuation-hook) -> {stdout, exchange: receipt}; only that exact acknowledgement can settle the sender's pending interval. Legacy hook remains available without remote replay recognition.",
            "compaction": "-> {fallback_window_tokens, summary_instructions}"
        },
        "session_identity": "Session IDs are exact opaque strings. Legacy alphanumeric/hyphen paths, including deployed Linux UUIDs, remain only on verified case-sensitive storage. Unqualified storage uses exact keys for every ID. Old ambiguous files are retained without injection or cursor reuse; note reports their unattributed paths. A new exact record is rebuilt from its own transcript when supplied.",
        "state_dir": state.display().to_string(),
        "hooks": hooks(state),
    })
}

pub fn call(args: &Value) -> Result<Value, String> {
    call_at(args, &state_dir())
}

fn call_at(args: &Value, state: &Path) -> Result<Value, String> {
    let session = || {
        args["session"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("continuation_session_required".to_string())
    };
    match args["operation"].as_str().unwrap_or("guide") {
        "guide" => Ok(guide(state)),
        "optimum" => {
            let input: fork_relay::ForkInput = serde_json::from_value(args["observations"].clone())
                .map_err(|e| format!("continuation_observations_invalid: {e}"))?;
            Ok(json!(fork_relay::plan(&input)))
        }
        "note" => {
            let s = session()?;
            let store = Store::new(state).map_err(|e| e.to_string())?;
            Ok(
                json!({"session": s, "path": store.note_path(s).display().to_string(), "note": store.note(s), "pointer": store.pointer(s), "unattributed_legacy_paths": store.unattributed_legacy_paths(s).map_err(|e| e.to_string())?}),
            )
        }
        "record" => {
            let s = session()?;
            let t = PathBuf::from(
                args["transcript_path"]
                    .as_str()
                    .ok_or("continuation_transcript_path_required")?,
            );
            if forbidden(&t) || !t.is_absolute() {
                return Err("continuation_transcript_path_refused".into());
            }
            let store = Store::new(state).map_err(|e| e.to_string())?;
            let n = store
                .extract(s, &t)
                .map_err(|e| format!("continuation_record_failed: {e}"))?;
            Ok(
                json!({"session": s, "appended": n, "path": store.note_path(s).display().to_string()}),
            )
        }
        "hook" => {
            let payload = &args["payload"];
            if !payload.is_object() {
                return Err("continuation_payload_required".into());
            }
            let lines = args["transcript_lines"].as_str().map(str::as_bytes);
            let store = Store::new(state).map_err(|e| e.to_string())?;
            let src = lines.map_or(note::Transcript::None, note::Transcript::Lines);
            let out = note::hook(&store, payload, src)
                .map_err(|e| format!("continuation_hook_failed: {e}"))?;
            Ok(json!({"stdout": out}))
        }
        "hook_exchange" => {
            let exchange: remote::Exchange = serde_json::from_value(args["exchange"].clone())
                .map_err(|e| format!("continuation_exchange_invalid: {e}"))?;
            let store = Store::new(state).map_err(|e| e.to_string())?;
            let acknowledgement = note::hook_exchange(&store, &exchange)
                .map_err(|e| format!("continuation_exchange_failed: {e}"))?;
            Ok(json!(acknowledgement))
        }
        "compaction" => Ok(
            json!({"fallback_window_tokens": FALLBACK_WINDOW_TOKENS, "summary_instructions": SUMMARY_INSTRUCTIONS}),
        ),
        _ => Err("continuation_operation_invalid".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_exchange_replay_is_bound_to_the_persisted_interval() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("receiver");
        let marker = format!("retain this remote correction {}", uuid::Uuid::new_v4());
        let lines = json!({"type":"user","timestamp":"2026-11-08T12:34:00Z",
            "origin":{"kind":"human"},"message":{"content":marker}}).to_string() + "\n";
        let mut request = json!({"operation":"hook_exchange","exchange":{
            "version":1,"sender":"ab".repeat(32),"sequence":1,
            "payload":{"session_id":"remote.exchange","hook_event_name":"Stop"},
            "interval":{"from":0,"through":lines.len(),"lines":lines}
        }});
        let first = call_at(&request, &state).unwrap();
        assert_eq!(first["exchange"]["consumed_through"], lines.len());
        assert_eq!(call_at(&request, &state).unwrap(), first);
        let note = call_at(&json!({"operation":"note","session":"remote.exchange"}), &state).unwrap();
        let path = Path::new(note["path"].as_str().unwrap());
        let persisted = std::fs::read_to_string(path).unwrap();
        assert_eq!(persisted.matches(&marker).count(), 1);
        let receipt: Value = serde_json::from_slice(&std::fs::read(path.with_extension("remote")).unwrap()).unwrap();
        assert_eq!(receipt["senders"]["ab".repeat(32)]["completed"], true);
        request["exchange"]["interval"]["lines"] = json!("different input\n");
        assert!(call_at(&request, &state).unwrap_err().contains("changed_input"));
        assert_eq!(std::fs::read_to_string(path).unwrap(), persisted);
        assert!(!path.with_extension("pending").exists());
    }

    #[test]
    fn measured_usage_selects_integer_relay_point() {
        let rows: Vec<Value> = (0..20u64)
            .map(|k| {
                let c = 40_000 + 2_000 * k;
                json!({"input":100,"read":c-600,"write":500,"output":300})
            })
            .collect();
        let out = call_at(
            &json!({"operation":"optimum","observations":{
                "model":"claude-opus-5-5","requests":rows,"kept_tokens":20_000,
                "emergency_tokens":257_000,"ttl_ms":300_000
            }}),
            Path::new("/unused"),
        )
        .unwrap();
        assert_eq!(out["n"], 25);
        assert_eq!(out["relay_at_tokens"], 70_000);
        assert_eq!(out["due"], true);
    }

    #[test]
    fn generated_hook_commands_preserve_quoted_paths() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let tools = temp.path().join("hook scripts' folder");
        std::fs::create_dir(&tools).unwrap();
        let program = tools.join("record args' shim");
        std::fs::write(
            &program,
            b"#!/bin/sh\nprintf '%s\\0' \"$@\" > \"$RUNNER_TEST_ARGV\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = temp.path().join("state with spaces, 'quotes' and $HOME");
        let hooks =
            hooks_with_binaries(&state, program.to_str().unwrap(), program.to_str().unwrap());
        assert_eq!(hooks["claude_code"]["hooks"].as_object().unwrap().len(), 4);
        assert_eq!(hooks["codex"]["hooks"].as_object().unwrap().len(), 9);
        for (runtime, expected) in [
            (
                "claude_code",
                vec!["hook", "--state-dir", state.to_str().unwrap()],
            ),
            (
                "codex",
                vec![
                    "hook",
                    "--runtime",
                    "codex",
                    "--event",
                    "SessionStart",
                    "--state-dir",
                    state.to_str().unwrap(),
                ],
            ),
        ] {
            let capture = temp.path().join(format!("{runtime}.argv"));
            let command = hooks[runtime]["hooks"]["SessionStart"][0]["hooks"][0]["command"]
                .as_str()
                .unwrap();
            let result = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(command)
                .env("RUNNER_TEST_ARGV", &capture)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{runtime}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            let expected: Vec<u8> = expected
                .into_iter()
                .flat_map(|arg| arg.as_bytes().iter().copied().chain(std::iter::once(0)))
                .collect();
            assert_eq!(std::fs::read(&capture).unwrap(), expected, "{runtime}");
        }
    }

    #[test]
    fn record_and_remote_hook_persist_words_and_restore_context() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("relay-state");
        let transcript = temp.path().join("transcript.jsonl");
        let local_marker = format!("Keep this local correction {}", uuid::Uuid::new_v4());
        let remote_marker = format!("Keep this remote correction {}", uuid::Uuid::new_v4());
        let line = |text: &str| {
            json!({
                "type":"user", "timestamp":"2026-11-08T12:34:00Z",
                "origin":{"kind":"human"}, "turnOrigin":"human",
                "message":{"content":text}
            })
            .to_string()
                + "\n"
        };
        std::fs::write(&transcript, line(&local_marker)).unwrap();
        let record = json!({"operation":"record","session":"roundtrip",
            "transcript_path":transcript});
        let recorded = call_at(&record, &state).unwrap();
        assert_eq!(recorded["appended"], 1);
        let path = Path::new(recorded["path"].as_str().unwrap());
        let first = std::fs::read_to_string(path).unwrap();
        assert!(first.contains(&local_marker), "{first}");
        assert_eq!(first.matches(&local_marker).count(), 1);
        assert_eq!(call_at(&record, &state).unwrap()["appended"], 0);
        assert_eq!(std::fs::read_to_string(path).unwrap(), first);

        let event = |name: &str| {
            json!({"session_id":"roundtrip","cwd":temp.path(),
            "hook_event_name":name,"source":"compact"})
        };
        assert_eq!(
            call_at(
                &json!({"operation":"hook","payload":event("Stop"),
            "transcript_lines":line(&remote_marker)}),
                &state
            )
            .unwrap()["stdout"],
            Value::Null
        );
        let persisted = std::fs::read_to_string(path).unwrap();
        assert_eq!(persisted.matches(&local_marker).count(), 1);
        assert_eq!(persisted.matches(&remote_marker).count(), 1);
        let note = call_at(&json!({"operation":"note","session":"roundtrip"}), &state).unwrap();
        assert_eq!(note["note"].as_str(), Some(persisted.as_str()));
        assert_eq!(note["path"], recorded["path"]);
        let start = call_at(
            &json!({"operation":"hook","payload":event("SessionStart")}),
            &state,
        )
        .unwrap();
        let injected: Value = serde_json::from_str(start["stdout"].as_str().unwrap()).unwrap();
        let context = injected["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap();
        assert!(context.contains(path.to_str().unwrap()), "{context}");
        assert!(
            context.contains(&local_marker) && context.contains(&remote_marker),
            "{context}"
        );
        assert_eq!(
            call_at(
                &json!({"operation":"hook","payload":event("PreCompact")}),
                &state
            )
            .unwrap()["stdout"],
            SUMMARY_INSTRUCTIONS
        );
        let compaction = call_at(&json!({"operation":"compaction"}), &state).unwrap();
        assert_eq!(compaction["fallback_window_tokens"], 270_000);
        assert_eq!(compaction["summary_instructions"], SUMMARY_INSTRUCTIONS);
    }

    #[test]
    fn invalid_operations_and_transcript_paths_do_not_create_state() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("must-not-exist");
        for path in [
            "/mnt/windows/x.jsonl",
            "relative.jsonl",
            "/tmp/../etc/passwd",
        ] {
            assert_eq!(
                call_at(
                    &json!({"operation":"record","session":"s",
                "transcript_path":path}),
                    &state
                )
                .unwrap_err(),
                "continuation_transcript_path_refused"
            );
        }
        assert_eq!(
            call_at(&json!({"operation":"hook"}), &state).unwrap_err(),
            "continuation_payload_required"
        );
        assert_eq!(
            call_at(&json!({"operation":"note"}), &state).unwrap_err(),
            "continuation_session_required"
        );
        assert_eq!(
            call_at(&json!({"operation":"bogus"}), &state).unwrap_err(),
            "continuation_operation_invalid"
        );
        assert!(!state.exists());
    }


    #[test]
    fn opaque_session_records_are_isolated_and_legacy_bytes_are_identified() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("relay-state");
        std::fs::create_dir_all(state.join("notes")).unwrap();
        let foreign = format!("legacy-{}", uuid::Uuid::new_v4());
        let legacy = state.join("notes/opaque_a.md");
        std::fs::write(&legacy, &foreign).unwrap();
        let markers = [uuid::Uuid::new_v4().to_string(), uuid::Uuid::new_v4().to_string()];
        for (index, session) in ["opaque.a", "opaque_a"].into_iter().enumerate() {
            let lines = json!({"type":"event_msg","timestamp":"2026-11-08T03:00:00Z",
                "payload":{"thread_id":session,"type":"item_completed","item":{"type":"UserMessage",
                "content":[{"type":"text","text":markers[index]}]}}}).to_string() + "\n";
            let result = call_at(&json!({"operation":"hook","payload":{"session_id":session,
                "hook_event_name":"Stop"},"transcript_lines":lines}), &state).unwrap();
            assert!(result["stdout"].is_null());
        }
        let mut paths = Vec::new();
        for (index, session) in ["opaque.a", "opaque_a"].into_iter().enumerate() {
            let result = call_at(&json!({"operation":"note","session":session}), &state).unwrap();
            let path = PathBuf::from(result["path"].as_str().unwrap());
            let bytes = std::fs::read_to_string(&path).unwrap();
            assert!(bytes.contains(&markers[index]));
            assert!(!bytes.contains(&markers[1 - index]) && !bytes.contains(&foreign));
            assert_eq!(result["note"], bytes);
            assert_eq!(result["unattributed_legacy_paths"], json!([legacy]));
            paths.push(path);
        }
        assert_ne!(paths[0], paths[1]);
        assert_eq!(std::fs::read_to_string(legacy).unwrap(), foreign);
    }
}
