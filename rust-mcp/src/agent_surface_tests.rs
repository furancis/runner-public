//! Protocol-to-real-process qualification. Fixtures are explicitly synthetic.
use super::*;
use std::{fs, path::Path, process::Command};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub(crate) fn fixture(root: &Path) -> PathBuf {
    let source = root.join("cli.rs");
    fs::write(
        &source,
        include_str!("../tests/fixtures/agent_surface_cli.rs"),
    )
    .unwrap();
    let executable = root.join("cli");
    let status = Command::new(std::env::var_os("RUSTC").unwrap_or("rustc".into()))
        .arg("--edition=2024")
        .arg(&source)
        .arg("-o")
        .arg(&executable)
        .status()
        .unwrap();
    assert!(status.success());
    executable
}
pub(crate) fn configuration(root: &Path, executable: &Path) -> Config {
    for name in ["inbox", "outbox", "archive", "state"] {
        fs::create_dir(root.join(name)).unwrap();
    }
    let hash = files::hash_bytes(&fs::read(executable).unwrap());
    let receipt = root.join("focus-receipt.json");
    fs::write(&receipt,json!({"schema":"runner.agent-browser-no-focus/v1","qualified":true,"executable_sha256":hash,
        "session":"browser-runner","port":9222,"target_id":"aaaa","evidence":"SYNTHETIC CLI; no live no-focus qualification claimed"}).to_string()).unwrap();
    let receipt_hash = files::hash_bytes(&fs::read(&receipt).unwrap());
    let browser_config = root.join("browser-config.json");
    fs::write(&browser_config, b"{}").unwrap();
    let browser_config_hash = files::hash_bytes(b"{}");
    fs::write(root.join("state/agent-surfaces.json"),json!({"schema":"runner.agent-surfaces/v1",
        "browser":{"executable":{"path":executable,"sha256":hash},"configuration":browser_config,"configuration_sha256":browser_config_hash,"session":"browser-runner","port":9222,"target_id":"aaaa","no_focus_receipt":receipt,"no_focus_receipt_sha256":receipt_hash},
        "desktop":{"executable":{"path":executable,"sha256":hash},"session":"desktop-runner"}}).to_string()).unwrap();
    serde_json::from_value(json!({
        "execution_mode":"native_qualification","schema_version":1,"runtime_root":root,
        "codex_config":root.join("codex.toml"),"alias_identity":root.join("alias.json"),
        "state_dir":root.join("state"),"default_cwd":root,"max_kernels":0,"idle_seconds":0,
        "kernel_memory_mib":256,"kernel_process_limit":8,
        "decision":{"base_url":"http://127.0.0.1:1","token_file":root.join("unused-token"),
            "expected_implementation":"native-rust","timeout_ms":1000}
    }))
    .unwrap()
}

/// Explicit one-shot qualification only; never part of normal tests or a watcher.
#[tokio::test]
#[ignore = "requires an already qualified, explicitly provided live read-only binding"]
async fn agent_surface_live_read_only_qualification() {
    let path = std::env::var_os("RUNNER_LIVE_SURFACE_PROBE").expect("live probe file required");
    let probe: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let config = Config::load(Path::new(probe["app_config"].as_str().unwrap())).unwrap();
    let app = App::new(config, PathBuf::from(probe["app_config"].as_str().unwrap())).unwrap();
    let (client, server) = tokio::io::duplex(1024 * 1024);
    let server_task =
        tokio::spawn(async move { Handler { app }.serve(server).await.unwrap().waiting().await });
    let (read, mut write) = tokio::io::split(client);
    let mut read = BufReader::new(read);
    let initialized=request(&mut write,&mut read,json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"explicit-live-read-only-qualification","version":"1"}}})).await;
    assert!(
        initialized.get("result").is_some(),
        "live MCP initialization failed"
    );
    write
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    let mut evidence = vec![];
    for (index, case) in probe["reads"].as_array().unwrap().iter().enumerate() {
        let tool = case["tool"].as_str().unwrap();
        assert!(
            matches!(
                tool,
                "browser_tabs" | "browser_observe" | "computer_windows" | "computer_observe"
            ),
            "only explicit read-only qualification tools allowed"
        );
        let reply = call(
            &mut write,
            &mut read,
            index as u32 + 2,
            tool,
            case["arguments"].clone(),
        )
        .await;
        assert_eq!(
            reply["result"]["isError"], false,
            "live read failed; private snapshot withheld"
        );
        let value = &reply["result"]["structuredContent"];
        let marker = case["expected_marker"].as_str().unwrap();
        assert!(
            !marker.is_empty() && value["observation"].to_string().contains(marker),
            "live expected marker absent; private snapshot withheld"
        );
        assert_eq!(
            value["surface_contract"]["actionable_receipt_issued"],
            false
        );
        evidence.push(json!({"tool":tool,"adapter":value["adapter"],"protocol":value["protocol"],
            "expected_marker":marker,"marker_observed":true,"actionable_receipt_issued":false,"sources":value["sources"]}));
    }
    let output = Path::new(probe["evidence_path"].as_str().unwrap());
    fs::write(
        output,
        serde_json::to_vec_pretty(&json!({"schema":"runner.agent-surfaces-live-read-proof/v1",
        "entrypoint":"actual MCP Handler -> App -> pinned native CLI","reads":evidence,
        "raw_snapshot_recorded":false,"live_runner_origin_activated":false}))
        .unwrap(),
    )
    .unwrap();
    println!(
        "PROVEN one-shot live read-only MCP qualification; sanitized evidence {}",
        output.display()
    );
    drop(write);
    drop(read);
    server_task.await.unwrap().unwrap();
}
async fn request<W: tokio::io::AsyncWrite + Unpin, R: tokio::io::AsyncBufRead + Unpin>(
    write: &mut W,
    read: &mut R,
    value: Value,
) -> Value {
    write
        .write_all(format!("{value}\n").as_bytes())
        .await
        .unwrap();
    write.flush().await.unwrap();
    loop {
        let mut line = String::new();
        assert_ne!(
            read.read_line(&mut line).await.unwrap(),
            0,
            "MCP server closed"
        );
        let reply: Value = serde_json::from_str(&line).unwrap();
        if reply["id"] == value["id"] {
            return reply;
        }
    }
}
async fn call<W: tokio::io::AsyncWrite + Unpin, R: tokio::io::AsyncBufRead + Unpin>(
    write: &mut W,
    read: &mut R,
    id: u32,
    name: &str,
    args: Value,
) -> Value {
    request(write,read,json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}})).await
}

#[tokio::test]
async fn agent_surface_mcp_dispatch_runs_native_cli_without_mutation_authority() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let executable = fixture(root);
    let config = configuration(root, &executable);
    let app = App::new(config, root.join("config.json")).unwrap();
    let (client, server) = tokio::io::duplex(128 * 1024);
    let server_task =
        tokio::spawn(async move { Handler { app }.serve(server).await.unwrap().waiting().await });
    let (read, mut write) = tokio::io::split(client);
    let mut read = BufReader::new(read);
    let initialized=request(&mut write,&mut read,json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"synthetic-surface-test","version":"1"}}})).await;
    assert!(initialized.get("result").is_some(), "{initialized}");
    write
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    let listed = request(
        &mut write,
        &mut read,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await;
    let tool = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "computer_observe")
        .unwrap();
    assert_eq!(tool["inputSchema"]["required"], json!(["window_id"]));
    assert!(
        !listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["name"] == "computer_input")
    );
    let windows = call(&mut write, &mut read, 3, "computer_windows", json!({})).await;
    assert_eq!(windows["result"]["isError"], false, "{windows}");
    assert_eq!(
        windows["result"]["structuredContent"]["observation"]["data"][0]["id"],
        "w-native-7"
    );
    let observed = call(
        &mut write,
        &mut read,
        4,
        "computer_observe",
        json!({"window_id":"w-native-7","max_depth":4}),
    )
    .await;
    let value = &observed["result"]["structuredContent"];
    assert_eq!(observed["result"]["isError"], false, "{observed}");
    assert_eq!(
        value["observation"]["data"]["tree"]["name"],
        "Fixture tree marker 8192"
    );
    assert_eq!(
        value["surface_contract"]["actionable_receipt_issued"],
        false
    );
    assert!(value.get("_runner_surface").is_none());
    let browser = call(
        &mut write,
        &mut read,
        5,
        "browser_observe",
        json!({"port":9222,"target_id":"aaaa"}),
    )
    .await;
    assert_eq!(browser["result"]["isError"], false, "{browser}");
    assert!(
        browser["result"]["structuredContent"]["observation"]["data"]["snapshot"]
            .as_str()
            .unwrap()
            .contains("Synthetic signed-in fixture")
    );
    let before = fs::read_to_string(root.join("calls.txt")).unwrap();
    assert_eq!(
        before
            .lines()
            .filter(|s| s.contains("\tsnapshot\t-i"))
            .count(),
        1
    );
    assert_eq!(
        before
            .lines()
            .filter(|s| s.ends_with("\ttab\tlist"))
            .count(),
        2
    );
    fs::write(root.join("wrong-target"), b"fixture").unwrap();
    let mismatch = call(
        &mut write,
        &mut read,
        6,
        "browser_observe",
        json!({"port":9222,"target_id":"aaaa"}),
    )
    .await;
    assert_eq!(mismatch["result"]["isError"], true, "{mismatch}");
    let after = fs::read_to_string(root.join("calls.txt")).unwrap();
    assert_eq!(
        after
            .lines()
            .filter(|s| s.contains("\tsnapshot\t-i"))
            .count(),
        1,
        "wrong target must not execute snapshot"
    );
    let hwnd = call(
        &mut write,
        &mut read,
        7,
        "computer_observe",
        json!({"hwnd":777}),
    )
    .await;
    assert_eq!(hwnd["result"]["isError"], true, "{hwnd}");
    assert_eq!(
        fs::read_to_string(root.join("calls.txt")).unwrap(),
        after,
        "HWND must not start CLI"
    );
    let action = call(
        &mut write,
        &mut read,
        8,
        "computer_action",
        json!({"action":"invoke","expected":value}),
    )
    .await;
    assert_eq!(action["result"]["isError"], true, "{action}");
    assert_eq!(
        fs::read_to_string(root.join("calls.txt")).unwrap(),
        after,
        "observation must not grant mutations"
    );
    let mut bytes = fs::read(&executable).unwrap();
    bytes.push(0);
    fs::write(&executable, bytes).unwrap();
    let changed = call(&mut write, &mut read, 9, "computer_windows", json!({})).await;
    assert_eq!(changed["result"]["isError"], true, "{changed}");
    assert_eq!(
        fs::read_to_string(root.join("calls.txt")).unwrap(),
        after,
        "changed executable must not run"
    );
    assert!(!root.join("unexpected-command").exists());
    println!(
        "PROVEN synthetic MCP Handler -> App -> pinned Rust CLI: native AT-SPI window marker, browser snapshot marker, 2 target checks, wrong target blocked before snapshot, HWND blocked before spawn, no action receipt/mutation, changed binary blocked before spawn"
    );
    drop(write);
    drop(read);
    server_task.await.unwrap().unwrap();
}
