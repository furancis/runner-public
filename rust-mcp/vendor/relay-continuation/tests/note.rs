use relay_continuation::note::{Store, HEADER};
use std::io::Write;

fn line(v: serde_json::Value) -> String { format!("{v}\n") }
fn human(ts: &str, t: &str) -> String {
    line(serde_json::json!({"type":"user","timestamp":ts,"origin":{"kind":"human"},"turnOrigin":"human","message":{"role":"user","content":t}}))
}

fn noise() -> String {
    [
        // skill body injected as a meta user message (the old hook's junk)
        line(serde_json::json!({"type":"user","isMeta":true,"timestamp":"2026-11-07T12:00:01Z","message":{"content":[{"type":"text","text":"Base directory for this skill: /tmp/x"}]}})),
        line(serde_json::json!({"type":"user","timestamp":"2026-11-07T12:00:02Z","origin":{"kind":"task-notification"},"turnOrigin":"task_notification","message":{"content":"<task-notification>x</task-notification>"}})),
        line(serde_json::json!({"type":"user","isCompactSummary":true,"turnOrigin":"human","timestamp":"2026-11-07T12:00:03Z","message":{"content":"This session is being continued"}})),
        line(serde_json::json!({"type":"user","timestamp":"2026-11-07T12:00:04Z","message":{"content":[{"type":"tool_result","content":"ok"}]}})),
        line(serde_json::json!({"type":"queue-operation","operation":"enqueue","timestamp":"2026-11-07T12:00:05Z"})),
    ].concat()
}

fn transcript(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
    let p = dir.join("t.jsonl");
    std::fs::write(&p, body).unwrap();
    p
}

#[test]
fn keeps_his_words_and_recaps_and_nothing_else() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::new(d.path()).unwrap();
    let body = [
        human("2026-11-07T12:00:00Z", "It's a thousand nits."),
        noise(),
        // headless (claude -p) prompts: no origin, turnOrigin "sdk"
        line(serde_json::json!({"type":"user","timestamp":"2026-11-07T12:00:30Z","turnOrigin":"sdk","message":{"content":"Use Haiku."}})),
        line(serde_json::json!({"type":"queue-operation","operation":"remove","reason":"absorbed_mid_turn","timestamp":"2026-11-07T12:01:00Z","content":"Make it a Haiku session."})),
        line(serde_json::json!({"type":"assistant","timestamp":"2026-11-07T12:02:00Z","message":{"content":[{"type":"tool_use","name":"mcp__ccd_turn__wrap_up","input":{"recap":"Set 1000 nits."}}]}})),
    ].concat();
    let t = transcript(d.path(), &body);
    assert_eq!(s.extract("s1", &t).unwrap(), 4);
    let n = s.note("s1");
    assert_eq!(n, format!("{HEADER}- 12:00Z Issa: It's a thousand nits.\n- 12:00Z Issa: Use Haiku.\n- 12:01Z Issa (mid-turn): Make it a Haiku session.\n  → 12:02Z recap: Set 1000 nits.\n"));
    for junk in ["skill", "task-notification", "continued", "ok"] { assert!(!n.contains(junk), "{junk} leaked"); }
}

#[test]
fn append_only_cursor_and_partial_lines() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::new(d.path()).unwrap();
    let t = transcript(d.path(), &human("2026-11-07T12:00:00Z", "first"));
    s.extract("s1", &t).unwrap();
    let v1 = s.note("s1");
    assert_eq!(s.extract("s1", &t).unwrap(), 0, "no duplicate on re-read");
    // a half-written line is not consumed until it is complete
    let full = human("2026-11-07T12:05:00Z", "second\nline two");
    let mut f = std::fs::OpenOptions::new().append(true).open(&t).unwrap();
    f.write_all(full[..20].as_bytes()).unwrap();
    assert_eq!(s.extract("s1", &t).unwrap(), 0);
    f.write_all(full[20..].as_bytes()).unwrap();
    assert_eq!(s.extract("s1", &t).unwrap(), 1);
    let v2 = s.note("s1");
    assert!(v2.starts_with(&v1), "earlier note bytes must stay byte-identical");
    assert!(v2.ends_with("- 12:05Z Issa: second\n  line two\n"));
}

#[test]
fn clear_adopts_the_note_byte_for_byte() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::new(d.path()).unwrap();
    let t = transcript(d.path(), &human("2026-11-07T12:00:00Z", "keep this"));
    s.extract("old", &t).unwrap();
    s.mark_clear("old", "/home/x").unwrap();
    assert_eq!(s.adopt_clear("new", "/elsewhere").unwrap(), None, "another folder does not adopt it");
    let got = s.adopt_clear("new", "/home/x").unwrap().unwrap();
    assert_eq!(got, s.note("old"));
    assert_eq!(s.note("new"), s.note("old"));
    assert_eq!(s.adopt_clear("newer", "/home/x").unwrap(), None, "the marker is consumed once");
}

#[test]
fn never_trims_or_clips_his_words() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::new(d.path()).unwrap();
    let first: String = (0..6).map(|i| human(&format!("2026-11-07T12:{i:02}:00Z"), &format!("{i} {}", "x".repeat(7000)))).collect();
    let t = transcript(d.path(), &first);
    s.extract("s1", &t).unwrap();
    let v1 = s.note("s1");
    let mut f = std::fs::OpenOptions::new().append(true).open(&t).unwrap();
    let more: String = (6..12).map(|i| human(&format!("2026-11-07T12:{i:02}:00Z"), &format!("{i} {}", "x".repeat(7000)))).collect();
    f.write_all(more.as_bytes()).unwrap();
    s.extract("s1", &t).unwrap();
    let n = s.note("s1");
    assert!(n.len() > 80_000, "the whole record stays on disk ({} bytes)", n.len());
    assert!(n.starts_with(&v1), "earlier bytes are never rewritten");
    assert!(n.contains(&format!("Issa: 0 {}\n", "x".repeat(7000))), "a long message stays whole");
    assert!(!n.contains("trimmed") && !n.contains("more characters"));
}

#[test]
fn fallback_summary_is_uncapped() {
    let i = relay_continuation::note::SUMMARY_INSTRUCTIONS;
    assert!(!i.contains("At most") && !i.contains("words."), "{i}");
}

fn codex(ts: &str, thread: &str, payload: serde_json::Value) -> String {
    let mut p = payload;
    p["thread_id"] = serde_json::json!(thread);
    line(serde_json::json!({"timestamp":ts,"type":"event_msg","payload":p}))
}
fn codex_user(ts: &str, thread: &str, t: &str) -> String {
    codex(ts, thread, serde_json::json!({"type":"item_completed","item":{"type":"UserMessage","content":[{"type":"text","text":t}]}}))
}

#[test]
fn codex_rollout_gives_his_words_and_final_replies_only() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::new(d.path()).unwrap();
    let th = "01a1b5fd-9e54-7d82-9b64-96754dc333c1";
    let body = [
        line(serde_json::json!({"timestamp":"2026-11-07T12:30:59Z","type":"session_meta","payload":{"id":th,"session_id":th}})),
        // injected AGENTS.md and developer text arrive as response items, never as his words
        line(serde_json::json!({"timestamp":"2026-11-07T12:31:01Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"# AGENTS.md instructions"}]}})),
        line(serde_json::json!({"timestamp":"2026-11-07T12:31:01Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"On it."}]}})),
        codex_user("2026-11-07T12:31:01Z", th, "Fix it.\n"),
        codex("2026-11-07T12:31:05Z", th, serde_json::json!({"type":"item_completed","item":{"type":"AgentMessage","content":[{"type":"text","text":"working"}]}})),
        codex("2026-11-07T12:31:06Z", th, serde_json::json!({"type":"token_count","info":{}})),
        codex_user("2026-11-07T12:31:20Z", th, "<environment_context>x</environment_context>"),
        codex_user("2026-11-07T12:31:21Z", "01a1b5bb-other-thread", "a brief to a sub-agent"),
        line(serde_json::json!({"timestamp":"2026-11-07T12:31:42Z","type":"event_msg","payload":{"type":"task_complete","last_agent_message":"Fixed the Runner plugin."}})),
    ].concat();
    let t = d.path().join(format!("rollout-2026-11-07T16-30-59-{th}.jsonl"));
    std::fs::write(&t, &body).unwrap();
    assert_eq!(s.extract(th, &t).unwrap(), 2);
    assert_eq!(s.note(th), format!("{HEADER}- 12:31Z Issa: Fix it.\n  → 12:31Z recap: Fixed the Runner plugin.\n"));
}

#[test]
fn codex_hooks_reinject_after_compact_and_clear_and_skip_subagent_rollouts() {
    use relay_continuation::note::{hook, Transcript};
    let d = tempfile::tempdir().unwrap();
    let s = Store::new(d.path()).unwrap();
    let th = "01a1b4dc-7ea2-77c0-803f-9530dbc5eeb7";
    let own = d.path().join(format!("rollout-2026-11-07T11-15-11-{th}.jsonl"));
    std::fs::write(&own, codex_user("2026-11-07T11:15:12Z", th, "Port exitlag to rust.")).unwrap();
    // a sub-agent's rollout: Codex sends the parent's session_id with the child's own file
    let child = d.path().join("rollout-2026-11-07T15-18-33-01a1b5bb-4d62-7a12-834e-ebda06a16bc7.jsonl");
    // (its final reply carries no thread id, so only the file name tells it apart)
    std::fs::write(&child, [
        line(serde_json::json!({"timestamp":"2026-11-07T15:18:33Z","type":"session_meta","payload":{"session_id":th,"thread_source":"subagent","base_instructions":"b".repeat(600)}})),
        line(serde_json::json!({"timestamp":"2026-11-07T15:20:00Z","type":"event_msg","payload":{"type":"task_complete","last_agent_message":"ICMP audit done."}})),
        codex_user("2026-11-07T15:18:34Z", "01a1b5bb-4d62-7a12-834e-ebda06a16bc7", "audit wine icmp"),
        line(serde_json::json!({"timestamp":"2026-11-07T15:20:00Z","type":"event_msg","payload":{"type":"task_complete","last_agent_message":"ICMP audit done."}})),
    ].concat()).unwrap();
    let ev = |e: &str, extra: serde_json::Value| {
        let mut v = serde_json::json!({"session_id":th,"turn_id":"t1","cwd":"/w","hook_event_name":e,"model":"gpt-6.1-sol","permission_mode":"bypassPermissions"});
        for (k, x) in extra.as_object().unwrap() { v[k] = x.clone(); }
        v
    };
    assert_eq!(hook(&s, &ev("Stop", serde_json::json!({})), Transcript::File(&own)).unwrap(), None);
    hook(&s, &ev("PreCompact", serde_json::json!({"trigger":"auto"})), Transcript::File(&child)).unwrap();
    assert!(!s.note(th).contains("audit wine icmp") && !s.note(th).contains("ICMP audit done"), "a sub-agent's rollout never feeds the parent's note");
    let out = hook(&s, &ev("SessionStart", serde_json::json!({"source":"compact"})), Transcript::File(&own)).unwrap().unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["hookSpecificOutput"]["hookEventName"], "SessionStart");
    assert!(v["hookSpecificOutput"]["additionalContext"].as_str().unwrap().contains("Port exitlag to rust."));
    // Codex SessionEnd says "other"; the clear still adopts the last session in the folder
    hook(&s, &ev("SessionEnd", serde_json::json!({"reason":"other"})), Transcript::File(&own)).unwrap();
    let new = "01a1b700-0000-7000-8000-000000000000";
    let out = hook(&s, &serde_json::json!({"session_id":new,"cwd":"/w","hook_event_name":"SessionStart","source":"clear"}), Transcript::None).unwrap().unwrap();
    assert!(out.contains("Port exitlag to rust."));
    assert_eq!(s.note(new), s.note(th));
    assert_eq!(hook(&s, &serde_json::json!({"session_id":"x","cwd":"/other","hook_event_name":"SessionStart","source":"clear"}), Transcript::None).unwrap(), None);
    assert_eq!(hook(&s, &serde_json::json!({"session_id":"y","cwd":"/w","hook_event_name":"SessionStart","source":"startup"}), Transcript::None).unwrap(), None, "a fresh start injects nothing");
}

#[test]
fn pointer_carries_the_path_and_only_the_latest_whole_entries() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::new(d.path()).unwrap();
    let big: String = (0..12).map(|i| human(&format!("2026-11-07T12:{i:02}:00Z"), &format!("ask {i} {}", "y".repeat(1500)))).collect();
    let t = transcript(d.path(), &big);
    s.extract("s1", &t).unwrap();
    let p = s.pointer("s1");
    assert!(p.contains(&s.note_path("s1").display().to_string()), "the full record is named by path");
    assert!(p.len() <= relay_continuation::note::POINTER_TAIL_BYTES + 400, "{} bytes", p.len());
    assert!(p.contains("Issa: ask 11 ") && !p.contains("Issa: ask 0 "), "newest kept, oldest left on disk");
    let tail = p.split("His latest entries:\n").nth(1).unwrap();
    assert!(tail.starts_with("- 12:"), "starts on a whole entry");
    assert_eq!(s.pointer("nobody"), "", "no note, nothing injected");
}

#[test]
fn hook_with_sent_lines_matches_hook_with_the_file() {
    use relay_continuation::note::{hook, Transcript, SUMMARY_INSTRUCTIONS};
    let body = [human("2026-11-07T12:00:00Z", "Yes, wire it"), noise()].concat();
    let local = tempfile::tempdir().unwrap();
    let remote = tempfile::tempdir().unwrap();
    let (ls, rs) = (Store::new(local.path()).unwrap(), Store::new(remote.path()).unwrap());
    let t = transcript(local.path(), &body);
    let ev = |e: &str| serde_json::json!({"session_id":"s1","cwd":"/w","hook_event_name":e,"source":"compact"});
    assert_eq!(hook(&ls, &ev("Stop"), Transcript::File(&t)).unwrap(), None);
    assert_eq!(hook(&rs, &ev("Stop"), Transcript::Lines(body.as_bytes())).unwrap(), None);
    assert_eq!(ls.note("s1"), rs.note("s1"));
    assert!(rs.note("s1").contains("Issa: Yes, wire it"));
    assert_eq!(hook(&rs, &ev("PreCompact"), Transcript::None).unwrap().as_deref(), Some(SUMMARY_INSTRUCTIONS));
    let out = hook(&rs, &ev("SessionStart"), Transcript::None).unwrap().unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["hookSpecificOutput"]["hookEventName"], "SessionStart");
    assert!(v["hookSpecificOutput"]["additionalContext"].as_str().unwrap().contains("Yes, wire it"));
    // clear: SessionEnd marks, the next session in the same folder adopts the record
    hook(&rs, &serde_json::json!({"session_id":"s1","cwd":"/w","hook_event_name":"SessionEnd","reason":"clear"}), Transcript::None).unwrap();
    let out = hook(&rs, &serde_json::json!({"session_id":"s2","cwd":"/w","hook_event_name":"SessionStart","source":"clear"}), Transcript::None).unwrap().unwrap();
    assert!(out.contains("Yes, wire it"));
    assert_eq!(rs.note("s2"), rs.note("s1"));
    assert!(hook(&rs, &serde_json::json!({"cwd":"/w","hook_event_name":"Stop"}), Transcript::None).is_err());
}

#[test]
fn cloud_envelopes_keep_only_his_words() {
    let dir = tempfile_dir("cloud-envelope");
    let store = relay_continuation::note::Store::new(&dir).unwrap();
    let wake = r#"<wake reason="mention"><thread><message trigger="true" from="human" trust="principal" author="Issa" id="m1">Context relay, sort. I&#39;m not playing.</message></thread><system-note>harness</system-note></wake>"#;
    let relay = r#"<coordinator-relay><cited id="m2" author="user" name="Issa">Also for Codex cloud agents.</cited><note>coordinator words</note></coordinator-relay>"#;
    let lines = format!("{}{}",
        line(serde_json::json!({"type":"user","timestamp":"2026-11-08T00:00:21Z","message":{"role":"user","content":wake}})),
        line(serde_json::json!({"type":"user","timestamp":"2026-11-08T00:01:54Z","message":{"role":"user","content":relay}})));
    assert_eq!(store.append_lines("s", lines.as_bytes()).unwrap(), 2);
    let note = store.note("s");
    assert!(note.contains("Issa: Context relay, sort. I'm not playing."), "{note}");
    assert!(note.contains("Issa: Also for Codex cloud agents."), "{note}");
    assert!(!note.contains("harness") && !note.contains("coordinator words"), "{note}");
}

fn tempfile_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("relay-note-test-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}


/// A real second process, called only by the concurrency tests below.
#[test]
#[ignore = "child process entry for the note transaction tests"]
fn note_transaction_child() {
    let state = std::path::PathBuf::from(std::env::var_os("RELAY_NOTE_TEST_STATE").unwrap());
    let marker = std::env::var("RELAY_NOTE_TEST_MARKER").unwrap();
    let mode = std::env::var("RELAY_NOTE_TEST_MODE").unwrap();
    let session = std::env::var("RELAY_NOTE_TEST_SESSION").unwrap_or_else(|_| "shared".into());
    let store = Store::new(&state).unwrap();
    std::fs::write(state.join(format!("ready-{marker}")), b"ready").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !state.join("go").exists() {
        assert!(std::time::Instant::now() < deadline, "parent did not release worker");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let appended = if mode == "extract" {
        store.extract(&session, &state.join("input.jsonl")).unwrap()
    } else {
        store.append_lines(&session, human("2026-11-08T03:00:00Z", &marker).as_bytes()).unwrap()
    };
    std::fs::write(state.join(format!("result-{marker}")), appended.to_string()).unwrap();
}

fn concurrent_note_writers(state: &std::path::Path, mode: &str) -> Vec<(String, usize)> {
    concurrent_note_writers_for(state, mode, "shared")
}

fn concurrent_note_writers_for(state: &std::path::Path, mode: &str, session: &str) -> Vec<(String, usize)> {
    let nonce = state.file_name().unwrap().to_string_lossy();
    let mut children = Vec::new();
    for i in 0..8 {
        let marker = format!("marker-{nonce}-{i}");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "note_transaction_child", "--ignored", "--nocapture"])
            .env("RELAY_NOTE_TEST_STATE", state).env("RELAY_NOTE_TEST_MARKER", &marker)
            .env("RELAY_NOTE_TEST_MODE", mode).env("RELAY_NOTE_TEST_SESSION", session)
            .stdout(std::process::Stdio::null()).spawn().unwrap();
        children.push((marker, child));
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while children.iter().any(|(marker, _)| !state.join(format!("ready-{marker}")).exists()) {
        assert!(std::time::Instant::now() < deadline, "workers did not reach the barrier");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    std::fs::write(state.join("go"), b"go").unwrap();
    children.into_iter().map(|(marker, mut child)| {
        assert!(child.wait().unwrap().success(), "worker {marker} failed");
        let appended = std::fs::read_to_string(state.join(format!("result-{marker}"))).unwrap().parse().unwrap();
        (marker, appended)
    }).collect()
}

#[test]
fn separate_process_appends_preserve_every_acknowledged_entry() {
    let d = tempfile::tempdir().unwrap();
    let store = Store::new(d.path()).unwrap();
    store.append_lines("shared", human("2026-11-08T02:00:00Z", &"seed".repeat(65536)).as_bytes()).unwrap();
    let before = std::fs::read(store.note_path("shared")).unwrap();
    let results = concurrent_note_writers(d.path(), "append");
    let after = std::fs::read_to_string(store.note_path("shared")).unwrap();
    assert!(after.as_bytes().starts_with(&before), "earlier bytes changed");
    for (marker, appended) in results {
        assert_eq!(appended, 1);
        assert_eq!(after.matches(&marker).count(), 1, "acknowledged entry {marker} lost or duplicated");
    }
}

#[test]
fn overlapping_extracts_advance_the_shared_cursor_once() {
    let d = tempfile::tempdir().unwrap();
    let store = Store::new(d.path()).unwrap();
    store.append_lines("shared", human("2026-11-08T02:00:00Z", &"seed".repeat(65536)).as_bytes()).unwrap();
    let marker = format!("transcript-{}", d.path().file_name().unwrap().to_string_lossy());
    let input = human("2026-11-08T03:00:00Z", &marker);
    std::fs::write(d.path().join("input.jsonl"), &input).unwrap();
    let results = concurrent_note_writers(d.path(), "extract");
    assert_eq!(results.iter().map(|(_, n)| n).sum::<usize>(), 1, "same transcript interval was acknowledged twice");
    let note = std::fs::read_to_string(store.note_path("shared")).unwrap();
    assert_eq!(note.matches(&marker).count(), 1);
    assert_eq!(std::fs::read_to_string(store.note_path("shared").with_extension("cursor")).unwrap(), input.len().to_string());
}

#[test]
fn failed_cursor_commit_recovers_without_reappending_the_note() {
    let d = tempfile::tempdir().unwrap();
    let store = Store::new(d.path()).unwrap();
    let marker = format!("cursor-recovery-{}", d.path().file_name().unwrap().to_string_lossy());
    let input = human("2026-11-08T03:00:00Z", &marker);
    let path = transcript(d.path(), &input);
    // Actual filesystem failure after the note replacement, before cursor replacement.
    let cursor = store.note_path("shared").with_extension("cursor");
    std::fs::create_dir_all(cursor.parent().unwrap()).unwrap();
    std::fs::create_dir(&cursor).unwrap();
    assert!(store.extract("shared", &path).is_err());
    assert_eq!(std::fs::read_to_string(store.note_path("shared")).unwrap().matches(&marker).count(), 1);
    std::fs::remove_dir(&cursor).unwrap();
    let resumed = Store::new(d.path()).unwrap();
    assert_eq!(resumed.extract("shared", &path).unwrap(), 0, "prepared interval was not recovered");
    assert_eq!(std::fs::read_to_string(resumed.note_path("shared")).unwrap().matches(&marker).count(), 1);
    assert_eq!(std::fs::read_to_string(cursor).unwrap(), input.len().to_string());
}

#[test]
fn repeated_clear_adoption_keeps_acknowledged_destination_entries() {
    let d = tempfile::tempdir().unwrap();
    let store = Store::new(d.path()).unwrap();
    store.append_lines("old", human("2026-11-08T03:00:00Z", "source entry").as_bytes()).unwrap();
    store.mark_last("old", "/clear-repeat").unwrap();
    store.mark_clear("old", "/clear-repeat").unwrap();
    let inherited = store.adopt_clear("new", "/clear-repeat").unwrap().unwrap();
    assert_eq!(inherited, store.note("old"));
    assert_eq!(store.append_lines("new", human("2026-11-08T03:01:00Z", "acknowledged after clear").as_bytes()).unwrap(), 1);
    let before = std::fs::read(store.note_path("new")).unwrap();
    let repeated = Store::new(d.path()).unwrap().adopt_clear("new", "/clear-repeat").unwrap().unwrap();
    assert_eq!(repeated.as_bytes(), before);
    assert_eq!(std::fs::read(store.note_path("new")).unwrap(), before);
}

#[test]
fn failed_clear_adoption_preserves_the_marker_for_a_fresh_retry() {
    let d = tempfile::tempdir().unwrap();
    let store = Store::new(d.path()).unwrap();
    store.append_lines("old", human("2026-11-08T03:00:00Z", "keep this through a failed clear").as_bytes()).unwrap();
    store.mark_clear("old", "/clear-failure").unwrap();
    let destination = store.note_path("new");
    std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
    std::fs::create_dir(&destination).unwrap();
    assert!(store.adopt_clear("new", "/clear-failure").is_err());
    std::fs::remove_dir(&destination).unwrap();
    let resumed = Store::new(d.path()).unwrap();
    let adopted = resumed.adopt_clear("new", "/clear-failure").unwrap().unwrap();
    assert_eq!(adopted, store.note("old"));
    assert_eq!(std::fs::read(destination).unwrap(), adopted.as_bytes());
    assert_eq!(resumed.adopt_clear("next", "/clear-failure").unwrap(), None, "successful publication consumes the marker");
}

#[test]
fn adoption_recovery_preserves_a_later_clear_marker() {
    let d = tempfile::tempdir().unwrap();
    let store = Store::new(d.path()).unwrap();
    store.append_lines("old", human("2026-11-08T03:00:00Z", "earlier clear source").as_bytes()).unwrap();
    store.mark_clear("old", "/clear-recovery").unwrap();
    let inherited = store.adopt_clear("new", "/clear-recovery").unwrap().unwrap();
    store.append_lines("later", human("2026-11-08T03:01:00Z", "later clear source").as_bytes()).unwrap();
    store.mark_clear("later", "/clear-recovery").unwrap();
    // Retained transaction image at the boundary after note publication and before
    // journal cleanup. This checks recovery; it does not simulate a power loss.
    let prepared = serde_json::json!({
        "version": 1, "before_bytes": 0, "suffix": inherited, "next_cursor": null,
        "clear_marker": {"cwd": "/clear-recovery", "session": "old"}
    });
    let pending = store.note_path("new").with_extension("pending");
    std::fs::write(&pending, prepared.to_string()).unwrap();
    let resumed = Store::new(d.path()).unwrap();
    assert_eq!(resumed.adopt_clear("new", "/clear-recovery").unwrap().unwrap(), store.note("old"));
    assert!(!pending.exists());
    assert_eq!(resumed.adopt_clear("next", "/clear-recovery").unwrap().unwrap(), store.note("later"));
}


#[test]
fn opaque_sessions_keep_separate_records_and_source_cursors() {
    for (left, right) in [("lane.a", "lane_a"), ("A", "a"), ("é", "_"), ("con", "CON")] {
        let d = tempfile::tempdir().unwrap();
        let store = Store::new(d.path()).unwrap();
        let nonce = d.path().file_name().unwrap().to_string_lossy();
        let markers = [format!("own-left-{nonce}"), format!("own-right-{nonce}")];
        let mut inputs = Vec::new();
        for (index, session) in [left, right].into_iter().enumerate() {
            let path = d.path().join(format!("source-{index}.jsonl"));
            std::fs::write(&path, codex_user("2026-11-08T03:00:00Z", session, &markers[index])).unwrap();
            inputs.push(path);
        }
        assert_eq!(store.extract(left, &inputs[0]).unwrap(), 1);
        assert!(store.note(right).is_empty(), "a new identity read another session's record");
        assert_eq!(store.extract(right, &inputs[1]).unwrap(), 1);
        assert_ne!(store.note_path(left), store.note_path(right));
        for (index, session) in [left, right].into_iter().enumerate() {
            let path = store.note_path(session);
            let bytes = std::fs::read_to_string(&path).unwrap();
            assert_eq!(bytes.matches(&markers[index]).count(), 1);
            assert!(!bytes.contains(&markers[1 - index]));
            assert_eq!(std::fs::read_to_string(path.with_extension("cursor")).unwrap(),
                       std::fs::metadata(&inputs[index]).unwrap().len().to_string());
            assert_eq!(store.extract(session, &inputs[index]).unwrap(), 0);
            assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
        }
    }
}

#[test]
fn ambiguous_legacy_state_is_retained_without_injection_or_recovery() {
    let d = tempfile::tempdir().unwrap();
    let store = Store::new(d.path()).unwrap();
    let marker = format!("foreign-{}", d.path().file_name().unwrap().to_string_lossy());
    let own = format!("own-{}", d.path().file_name().unwrap().to_string_lossy());
    let source = transcript(d.path(), &codex_user("2026-11-08T03:00:00Z", "lane.a", &own));
    let legacy = [
        ("md", format!("{HEADER}- 03:00Z Issa: {marker}\n")),
        ("cursor", std::fs::metadata(&source).unwrap().len().to_string()),
        ("pending", serde_json::json!({"version":1,"before_bytes":0,
            "suffix":format!("{HEADER}- 03:00Z Issa: {marker}\n"),"next_cursor":999}).to_string()),
        ("lock", String::new()),
    ];
    for (extension, bytes) in &legacy {
        std::fs::write(d.path().join(format!("notes/lane_a.{extension}")), bytes).unwrap();
    }
    assert!(store.note("lane.a").is_empty() && store.note("lane_a").is_empty());
    assert!(store.pointer("lane.a").is_empty());
    assert_eq!(store.unattributed_legacy_paths("lane.a").unwrap().len(), 4);
    store.mark_clear("lane.a", "/legacy-clear").unwrap();
    assert_eq!(store.adopt_clear("new.a", "/legacy-clear").unwrap(), None);
    assert_eq!(store.extract("lane.a", &source).unwrap(), 1, "old shared cursor skipped the exact source");
    let retained = std::fs::read_to_string(store.note_path("lane.a")).unwrap();
    assert!(retained.contains(&own) && !retained.contains(&marker));
    for (extension, bytes) in legacy {
        assert_eq!(std::fs::read_to_string(d.path().join(format!("notes/lane_a.{extension}"))).unwrap(), bytes);
    }
}

#[test]
fn native_uuid_history_follows_the_observed_filesystem_policy() {
    let d = tempfile::tempdir().unwrap();
    let lower = d.path().join("case-witness-a");
    let upper = d.path().join("case-witness-A");
    std::fs::write(&lower, b"lower witness").unwrap();
    let distinct = match std::fs::OpenOptions::new().write(true).create_new(true).open(&upper) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(error) => panic!("independent filesystem witness failed: {error}"),
    };
    let retains_legacy = cfg!(unix) && distinct;
    let store = Store::new(d.path()).unwrap();
    let session = "01a1b5fd-9e54-7d82-9b64-96754dc333c1";
    let first = human("2026-11-08T03:00:00Z", "retained before the key change");
    let second = human("2026-11-08T03:01:00Z", "new source interval");
    let source = transcript(d.path(), &(first.clone() + &second));
    let path = d.path().join(format!("notes/{session}.md"));
    let before = format!("{HEADER}- 03:00Z Issa: retained before the key change\n");
    std::fs::write(&path, &before).unwrap();
    std::fs::write(path.with_extension("cursor"), first.len().to_string()).unwrap();
    assert_eq!(store.note_path(session) == path, retains_legacy);
    assert_eq!(store.extract(session, &source).unwrap(), if retains_legacy { 1 } else { 2 });
    let after = std::fs::read_to_string(store.note_path(session)).unwrap();
    assert!(after.starts_with(&before));
    assert_eq!(after.matches("retained before the key change").count(), 1);
    assert_eq!(after.matches("new source interval").count(), 1);
    let retained = store.unattributed_legacy_paths(session).unwrap();
    if retains_legacy {
        assert!(retained.is_empty());
    } else {
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        assert_eq!(std::fs::read_to_string(path.with_extension("cursor")).unwrap(), first.len().to_string());
        let mut expected = vec![path.clone(), path.with_extension("cursor")];
        expected.sort();
        assert_eq!(retained, expected);
    }
}

#[test]
fn expanded_unicode_key_uses_real_bounded_components() {
    let d = tempfile::tempdir().unwrap();
    let store = Store::new(d.path()).unwrap();
    // This identity had 181 filename characters before encoding; UTF-8 hex is
    // substantially longer than one filesystem component.
    let session = format!("{}.", "🦀".repeat(180));
    let marker = format!("long-key-{}", d.path().file_name().unwrap().to_string_lossy());
    assert_eq!(store.append_lines(&session, human("2026-11-08T03:00:00Z", &marker).as_bytes()).unwrap(), 1);
    let path = store.note_path(&session);
    assert!(std::fs::read_to_string(&path).unwrap().contains(&marker));
    for component in path.strip_prefix(&store.dir).unwrap().components() {
        assert!(component.as_os_str().to_string_lossy().len() <= 128);
    }
    let prefix = "🦀".repeat(16);
    store.append_lines(&prefix, human("2026-11-08T03:00:00Z", "shorter exact identity").as_bytes()).unwrap();
    assert!(!store.note(&prefix).contains(&marker));
}

#[test]
fn exact_key_recovers_a_failed_cursor_and_adopts_a_clear() {
    let d = tempfile::tempdir().unwrap();
    let store = Store::new(d.path()).unwrap();
    let session = "source.a";
    let marker = format!("exact-recovery-{}", d.path().file_name().unwrap().to_string_lossy());
    let source = transcript(d.path(), &human("2026-11-08T03:00:00Z", &marker));
    let path = store.note_path(session);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let cursor = path.with_extension("cursor");
    std::fs::create_dir(&cursor).unwrap();
    assert!(store.extract(session, &source).is_err());
    let published = std::fs::read(&path).unwrap();
    std::fs::remove_dir(&cursor).unwrap();
    let resumed = Store::new(d.path()).unwrap();
    assert_eq!(resumed.extract(session, &source).unwrap(), 0);
    assert_eq!(std::fs::read(&path).unwrap(), published);
    assert_eq!(std::fs::read_to_string(cursor).unwrap(), std::fs::metadata(&source).unwrap().len().to_string());
    resumed.mark_clear(session, "/exact-clear").unwrap();
    let adopted = resumed.adopt_clear("destination.a", "/exact-clear").unwrap().unwrap();
    assert_eq!(adopted.as_bytes(), published);
    assert_eq!(resumed.adopt_clear("next.a", "/exact-clear").unwrap(), None);
}

#[test]
fn encoded_identity_keeps_the_cross_process_append_lock() {
    let d = tempfile::tempdir().unwrap();
    let store = Store::new(d.path()).unwrap();
    let session = "shared.a";
    store.append_lines(session, human("2026-11-08T02:00:00Z", &"seed".repeat(65536)).as_bytes()).unwrap();
    let before = std::fs::read(store.note_path(session)).unwrap();
    let results = concurrent_note_writers_for(d.path(), "append", session);
    let after = std::fs::read_to_string(store.note_path(session)).unwrap();
    assert!(after.as_bytes().starts_with(&before));
    for (marker, appended) in results {
        assert_eq!(appended, 1);
        assert_eq!(after.matches(&marker).count(), 1, "acknowledged entry lost or duplicated");
    }
}
