use relay_continuation::{note::{self, Store}, remote, session_key::SessionKeys};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

fn line(text: &str) -> String {
    json!({"type":"user","timestamp":"2026-11-08T12:00:00Z",
        "origin":{"kind":"human"},"message":{"content":text}}).to_string() + "\n"
}

fn event(session: &str, source: &Path, name: &str) -> Value {
    json!({"session_id":session,"transcript_path":source,"hook_event_name":name})
}

fn state_file(state: &Path, session: &str, extension: &str) -> std::path::PathBuf {
    SessionKeys::open(state).unwrap().file(session, extension)
}

#[test]
fn lost_reply_replays_one_interval_but_identical_text_in_the_next_interval_is_retained() {
    let temp = tempfile::tempdir().unwrap();
    let local = temp.path().join("sender");
    let source = temp.path().join("transcript.jsonl");
    let store = Store::new(&temp.path().join("receiver")).unwrap();
    let session = "lost.reply";
    let marker = format!("repeat these exact words {}", temp.path().display());
    let bytes = line(&marker);
    fs::write(&source, &bytes).unwrap();
    let payload = event(session, &source, "Stop");
    let mut first = None;
    assert!(remote::run(&local, &payload, |exchange| {
        first = Some(exchange.clone());
        note::hook_exchange(&store, exchange)?;
        Err("lost reply after actual receiver commit".into())
    }).is_err());
    let first = first.unwrap();
    assert_eq!(fs::read_to_string(store.note_path(session)).unwrap().matches(&marker).count(), 1);
    assert!(!state_file(&local, session, "cursor").exists());
    let pending: Value = serde_json::from_slice(&fs::read(state_file(&local, session, "exchange")).unwrap()).unwrap();
    assert_eq!(pending["pending"], serde_json::to_value(&first).unwrap());
    let mut retries = 0;
    remote::run(&local, &payload, |exchange| {
        retries += 1;
        assert_eq!(exchange, &first);
        note::hook_exchange(&store, exchange)
    }).unwrap();
    assert_eq!(retries, 1);
    assert_eq!(fs::read_to_string(state_file(&local, session, "cursor")).unwrap(), bytes.len().to_string());
    let note = fs::read(store.note_path(session)).unwrap();
    let mut altered = first.clone();
    altered.interval.as_mut().unwrap().lines = line("different input under the old identity");
    assert!(note::hook_exchange(&store, &altered).unwrap_err().to_string().contains("changed_input"));
    assert_eq!(fs::read(store.note_path(session)).unwrap(), note);
    fs::write(&source, bytes.repeat(2)).unwrap();
    remote::run(&local, &payload, |exchange| {
        assert_eq!(exchange.sender, first.sender);
        assert_eq!(exchange.sequence, 2);
        assert_eq!(exchange.interval.as_ref().unwrap().from, bytes.len() as u64);
        assert_eq!(exchange.interval.as_ref().unwrap().lines, bytes);
        note::hook_exchange(&store, exchange)
    }).unwrap();
    assert_eq!(fs::read_to_string(store.note_path(session)).unwrap().matches(&marker).count(), 2);
    assert_eq!(fs::read_to_string(state_file(&local, session, "cursor")).unwrap(), (bytes.len() * 2).to_string());
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        for path in [state_file(&local, session, "exchange"), store.note_path(session).with_extension("remote")] {
            assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
}

#[test]
fn failed_cursor_publication_preserves_pending_identity_until_exact_retry() {
    let temp = tempfile::tempdir().unwrap();
    let local = temp.path().join("sender");
    let source = temp.path().join("transcript.jsonl");
    let store = Store::new(&temp.path().join("receiver")).unwrap();
    let session = "cursor.publication";
    let marker = format!("cursor-failure-{}", temp.path().display());
    let bytes = line(&marker);
    fs::write(&source, &bytes).unwrap();
    let payload = event(session, &source, "Stop");
    let cursor = state_file(&local, session, "cursor");
    let mut accepted = None;
    assert!(remote::run(&local, &payload, |exchange| {
        accepted = Some(exchange.clone());
        let ack = note::hook_exchange(&store, exchange)?;
        assert_eq!(fs::read_to_string(store.note_path(session))?.matches(&marker).count(), 1);
        fs::create_dir(&cursor)?; // ordinary cursor rename now fails after actual acceptance
        Ok(ack)
    }).is_err());
    assert!(cursor.is_dir());
    let before: Value = serde_json::from_slice(&fs::read(state_file(&local, session, "exchange")).unwrap()).unwrap();
    assert_eq!(before["pending"], serde_json::to_value(accepted.as_ref().unwrap()).unwrap());
    fs::remove_dir(&cursor).unwrap();
    remote::run(&local, &payload, |exchange| {
        assert_eq!(Some(exchange), accepted.as_ref());
        note::hook_exchange(&store, exchange)
    }).unwrap();
    assert_eq!(fs::read_to_string(&cursor).unwrap(), bytes.len().to_string());
    assert_eq!(fs::read_to_string(store.note_path(session)).unwrap().matches(&marker).count(), 1);
    let after: Value = serde_json::from_slice(&fs::read(state_file(&local, session, "exchange")).unwrap()).unwrap();
    assert_eq!(after["pending"], Value::Null);
    assert_eq!(after["next_sequence"], 2);
}

#[test]
fn wrong_acknowledgement_cannot_advance_cursor_or_discard_pending_exchange() {
    let temp = tempfile::tempdir().unwrap();
    let local = temp.path().join("sender");
    let source = temp.path().join("transcript.jsonl");
    let store = Store::new(&temp.path().join("receiver")).unwrap();
    let bytes = line(&format!("ack-{}", temp.path().display()));
    fs::write(&source, &bytes).unwrap();
    let payload = event("ack", &source, "Stop");
    let mut accepted = None;
    let error = remote::run(&local, &payload, |exchange| {
        accepted = Some(exchange.clone());
        let mut ack = note::hook_exchange(&store, exchange)?;
        ack.exchange.consumed_through = Some(bytes.len() as u64 + 1);
        Ok(ack)
    }).unwrap_err();
    assert!(error.to_string().contains("acknowledgement_mismatch"));
    assert!(!state_file(&local, "ack", "cursor").exists());
    remote::run(&local, &payload, |exchange| {
        assert_eq!(Some(exchange), accepted.as_ref());
        note::hook_exchange(&store, exchange)
    }).unwrap();
    assert_eq!(fs::read_to_string(state_file(&local, "ack", "cursor")).unwrap(), bytes.len().to_string());
}

#[test]
fn non_consuming_events_settle_without_skipping_lines_or_returning_an_old_events_stdout() {
    let temp = tempfile::tempdir().unwrap();
    let local = temp.path().join("sender");
    let source = temp.path().join("transcript.jsonl");
    let store = Store::new(&temp.path().join("receiver")).unwrap();
    let old = format!("inherited-{}", temp.path().display());
    let fresh = format!("fresh-{}", temp.path().display());
    let later = format!("later-{}", temp.path().display());
    store.append_lines("old", line(&old).as_bytes()).unwrap();
    store.mark_clear("old", "/private-clear").unwrap();
    let bytes = line(&fresh);
    fs::write(&source, &bytes).unwrap();
    let mut clear = event("new", &source, "SessionStart");
    clear["source"] = json!("clear");
    clear["cwd"] = json!("/private-clear");
    let mut old_stdout = None;
    assert!(remote::run(&local, &clear, |exchange| {
        let ack = note::hook_exchange(&store, exchange)?;
        assert_eq!(ack.exchange.consumed_through, None);
        old_stdout = ack.stdout.clone();
        Err("lost clear reply".into())
    }).is_err());
    assert!(old_stdout.unwrap().contains(&old));
    assert!(!state_file(&local, "new", "cursor").exists());
    assert!(!store.note("new").contains(&fresh));
    let mut events = Vec::new();
    let stop = event("new", &source, "Stop");
    assert_eq!(remote::run(&local, &stop, |exchange| {
        events.push(exchange.payload["hook_event_name"].as_str().unwrap().to_string());
        note::hook_exchange(&store, exchange)
    }).unwrap(), None);
    assert_eq!(events, ["SessionStart", "Stop"]);
    let current = fs::read_to_string(state_file(&local, "new", "cursor")).unwrap();
    assert_eq!(current, bytes.len().to_string());
    assert_eq!(store.note("new").matches(&old).count(), 1);
    assert_eq!(store.note("new").matches(&fresh).count(), 1);
    let expanded = bytes + &line(&later);
    fs::write(&source, &expanded).unwrap();
    remote::run(&local, &event("new", &source, "UnrelatedEvent"), |exchange| note::hook_exchange(&store, exchange)).unwrap();
    assert_eq!(fs::read_to_string(state_file(&local, "new", "cursor")).unwrap(), current);
    let settled: Value = serde_json::from_slice(&fs::read(state_file(&local, "new", "exchange")).unwrap()).unwrap();
    assert_eq!(settled["pending"], Value::Null);
    assert!(!store.note("new").contains(&later));
    remote::run(&local, &stop, |exchange| note::hook_exchange(&store, exchange)).unwrap();
    assert_eq!(store.note("new").matches(&later).count(), 1);
    assert_eq!(fs::read_to_string(state_file(&local, "new", "cursor")).unwrap(), expanded.len().to_string());
}

#[test]
fn completed_replay_returns_original_context_without_rewriting_later_markers() {
    let temp = tempfile::tempdir().unwrap();
    let local = temp.path().join("sender");
    let source = temp.path().join("transcript.jsonl");
    let store = Store::new(&temp.path().join("receiver")).unwrap();
    fs::write(&source, line("first session words")).unwrap();
    let mut stop = event("first", &source, "Stop");
    stop["cwd"] = json!("/shared-folder");
    let mut recorded = None;
    remote::run(&local, &stop, |exchange| {
        recorded = Some(exchange.clone());
        note::hook_exchange(&store, exchange)
    }).unwrap();
    store.append_lines("second", line("second session words").as_bytes()).unwrap();
    store.mark_last("second", "/shared-folder").unwrap();
    note::hook_exchange(&store, &recorded.unwrap()).unwrap();
    let adopted = store.adopt_clear("third", "/shared-folder").unwrap().unwrap();
    assert!(adopted.contains("second session words") && !adopted.contains("first session words"));
    let mut compact = event("first", &source, "SessionStart");
    compact["source"] = json!("compact");
    let mut exchange = None;
    let output = remote::run(&local, &compact, |request| {
        exchange = Some(request.clone());
        note::hook_exchange(&store, request)
    }).unwrap().unwrap();
    store.append_lines("first", line("later unrelated append").as_bytes()).unwrap();
    let replay = note::hook_exchange(&store, &exchange.unwrap()).unwrap();
    assert_eq!(replay.stdout.as_deref(), Some(output.as_str()));
    assert!(!output.contains("later unrelated append"));
}

#[test]
#[ignore = "child process entry for the remote sender exclusion test"]
fn remote_sender_child() {
    let root = std::path::PathBuf::from(std::env::var_os("RELAY_REMOTE_TEST_ROOT").unwrap());
    let id = std::env::var("RELAY_REMOTE_TEST_CHILD").unwrap();
    fs::write(root.join(format!("ready-{id}")), b"ready").unwrap();
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !root.join("go").exists() {
        assert!(std::time::Instant::now() < limit, "controller did not release child");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let store = Store::new(&root.join("receiver")).unwrap();
    let mut sent = Vec::new();
    remote::run(&root.join("sender"), &event("shared.remote", &root.join("source.jsonl"), "Stop"), |exchange| {
        let ack = note::hook_exchange(&store, exchange)?;
        sent.push(serde_json::to_value(exchange)?);
        Ok(ack)
    }).unwrap();
    fs::write(root.join(format!("result-{id}.json")), serde_json::to_vec(&sent).unwrap()).unwrap();
}

#[test]
fn separate_process_senders_do_not_overlap_the_same_source_interval() {
    struct Children(Vec<std::process::Child>);
    impl Drop for Children {
        fn drop(&mut self) {
            for child in &mut self.0 { let _ = child.kill(); let _ = child.wait(); }
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let marker = format!("shared-{}", temp.path().display());
    let input = line(&marker);
    fs::write(temp.path().join("source.jsonl"), &input).unwrap();
    let mut children = Children(Vec::new());
    for id in 0..4 {
        children.0.push(std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "remote_sender_child", "--ignored", "--nocapture"])
            .env("RELAY_REMOTE_TEST_ROOT", temp.path()).env("RELAY_REMOTE_TEST_CHILD", id.to_string())
            .stdout(std::process::Stdio::null()).spawn().unwrap());
    }
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while (0..4).any(|id| !temp.path().join(format!("ready-{id}")).exists()) {
        assert!(std::time::Instant::now() < limit, "children did not start");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    fs::write(temp.path().join("go"), b"go").unwrap();
    for child in &mut children.0 {
        loop {
            if let Some(status) = child.try_wait().unwrap() { assert!(status.success()); break; }
            assert!(std::time::Instant::now() < limit, "child did not settle");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    let mut requests: Vec<remote::Exchange> = (0..4).flat_map(|id| {
        serde_json::from_slice::<Vec<remote::Exchange>>(&fs::read(temp.path().join(format!("result-{id}.json"))).unwrap()).unwrap()
    }).collect();
    requests.sort_by_key(|request| request.sequence);
    assert_eq!(requests.len(), 4);
    for (index, request) in requests.iter().enumerate() {
        assert_eq!(request.sequence, index as u64 + 1);
        assert_eq!(request.sender, requests[0].sender);
        let interval = request.interval.as_ref().unwrap();
        assert_eq!(interval.through, input.len() as u64);
        if index == 0 { assert_eq!(interval.from, 0); assert_eq!(interval.lines, input); }
        else { assert_eq!(interval.from, input.len() as u64); assert!(interval.lines.is_empty()); }
    }
    let store = Store::new(&temp.path().join("receiver")).unwrap();
    assert_eq!(fs::read_to_string(store.note_path("shared.remote")).unwrap().matches(&marker).count(), 1);
    assert_eq!(fs::read_to_string(state_file(&temp.path().join("sender"), "shared.remote", "cursor")).unwrap(), input.len().to_string());
}
