//! Production policy, real HTTP/OAuth, compiled Python owner and frozen response.
//! All owners, credentials, jobs and evidence below are isolated test fixtures.
//! This proves this transport journey; it is not a provider consumption claim.
use super::{installed_context, Installation};
use crate::{agent_context::PROTOCOL, linux_oauth_grants::LinuxOAuthGrantOwner,
    scheduler::Scheduler, server::App, LinuxExecutionAuthority, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, os::unix::fs::PermissionsExt, path::{Path, PathBuf},
    sync::{Arc, atomic::{AtomicUsize, Ordering}}, time::{Duration, Instant}};

const SETUP: &str = r#"
import json,sys
from pathlib import Path
root,db=Path(sys.argv[1]),Path(sys.argv[2])
sys.path.insert(0,str(root/'master-kanban'))
sys.path.insert(0,str(root/'tools'/'Context Fabric'))
from dispatch.store import DispatchStore
from dispatch.execution import ExecutionEpochs
from context_fabric_core.adapters.dispatch import read_execution_snapshot
store=DispatchStore(db);store.initialize()
task=store.ingest({'source_type':'direct_intake','source_ref':'fixture://runner-context-http',
'source_item_id':'pending-request','runtime':'fixture','kind':'task','title':'One pending request',
'body':'Keep the existing job running while its caller receives a note','status':'in_progress','priority':1,'metadata':{}}).task_id
owner=ExecutionEpochs(store,lambda conn,task:read_execution_snapshot(conn,task,'Harbour'));owner.initialize()
with store.connection() as conn:
    conn.execute('BEGIN');read=read_execution_snapshot(conn,task,'Harbour')
snapshot={'taskId':task,'revision':read['revision'],'status':read['status'],'input':{}}
epoch={'epoch':1,'conversationId':'runner-context-http-fixture'}
permit=owner.transfer({'taskId':task,'expectedRevision':snapshot['revision'],
'operationId':'fixture-transfer','from':None,'to':epoch})
print(json.dumps({'snapshot':snapshot,'epoch':epoch,'permit':permit}))
"#;

fn require(condition: bool, message: &str) -> Result<()> {
    if condition { Ok(()) } else { Err(message.into()) }
}

async fn rpc(client: &reqwest::Client, url: &str, token: &str, id: &str,
    method: &str, params: Value) -> Result<Value> {
    let request = client.post(url)
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .json(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}));
    let request = if token.is_empty() { request } else { request.bearer_auth(token) };
    let response = request.send().await.map_err(|error| error.to_string())?;
    let status = response.status();
    let body: Value = response.json().await.map_err(|error| error.to_string())?;
    require(status == reqwest::StatusCode::OK, &format!("HTTP request {id} failed: {status}: {body}"))?;
    require(body["id"] == id, "HTTP reply did not retain the exact request ID")?;
    Ok(body)
}

async fn tool(client: &reqwest::Client, url: &str, token: &str, id: &str,
    name: &str, arguments: Value) -> Result<Value> {
    rpc(client, url, token, id, "tools/call", json!({"name":name,"arguments":arguments})).await
}

fn structured(body: &Value) -> Result<Value> {
    require(body.get("error").is_none() && body["result"]["isError"] != true,
        &format!("Tool failed: {body}"))?;
    if body["result"]["structuredContent"].is_object() {
        return Ok(body["result"]["structuredContent"].clone());
    }
    serde_json::from_str(body["result"]["content"][0]["text"].as_str().ok_or("tool_result_missing")?)
        .map_err(|error| error.to_string())
}

async fn wait_for_file(path: &Path) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !path.is_file() {
        require(Instant::now() < deadline, "Existing native job did not reach its independent start marker")?;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Ok(())
}

fn source_count(database: &Path) -> Result<i64> {
    let db = rusqlite::Connection::open_with_flags(database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| error.to_string())?;
    db.query_row("SELECT count(*) FROM mcp_event_source", [], |row| row.get(0)).map_err(|error| error.to_string())
}

fn frozen_response_difference(saved: &Value, received: &Value) -> Value {
    fn visit(path: String, saved: Option<&Value>, received: Option<&Value>, differences: &mut Vec<Value>) {
        if saved == received || differences.len() >= 16 { return; }
        match (saved, received) {
            (Some(Value::Object(left)), Some(Value::Object(right))) => {
                let keys: std::collections::BTreeSet<_> = left.keys().chain(right.keys()).collect();
                for key in keys { visit(format!("{path}/{key}"), left.get(key), right.get(key), differences); }
            },
            (Some(Value::Array(left)), Some(Value::Array(right))) => {
                for index in 0..left.len().max(right.len()) {
                    visit(format!("{path}/{index}"), left.get(index), right.get(index), differences);
                }
            },
            _ => differences.push(json!({"path":path,
                "saved_present":saved.is_some(),"received_present":received.is_some(),
                "saved":saved.map(|v|v.to_string().chars().take(512).collect::<String>()),
                "received":received.map(|v|v.to_string().chars().take(512).collect::<String>())})),
        }
    }
    let mut differences = Vec::new();
    visit(String::new(), Some(saved), Some(received), &mut differences);
    let saved = saved.to_string(); let received = received.to_string();
    json!({"differences":differences,"maximum_reported_differences":16,"maximum_value_characters":512,
        "saved_bytes":saved.len(),"received_bytes":received.len(),
        "saved_sha256":hex::encode(Sha256::digest(saved.as_bytes())),
        "received_sha256":hex::encode(Sha256::digest(received.as_bytes()))})
}

struct PendingHttp(tokio::task::JoinHandle<Result<Value>>);
impl Drop for PendingHttp {
    fn drop(&mut self) { self.0.abort(); }
}

struct InstalledTunnelFixture {
    binary: PathBuf,
    driver: PathBuf,
    driver_sha256: String,
}
impl InstalledTunnelFixture {
    fn required() -> Result<Self> {
        let path = |name: &str| -> Result<PathBuf> {
            let path = PathBuf::from(std::env::var_os(name).ok_or_else(|| format!("{name} is required"))?);
            require(path.is_absolute() && path.is_file(), &format!("{name} must name an absolute fixture file"))?;
            fs::canonicalize(path).map_err(|error| error.to_string())
        };
        let driver_sha256 = std::env::var("RUNNER_CONTEXT_TEST_TUNNEL_FIXTURE_SHA256")
            .map_err(|_| "RUNNER_CONTEXT_TEST_TUNNEL_FIXTURE_SHA256 is required")?;
        require(driver_sha256.len() == 64 && driver_sha256.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "Installed tunnel fixture needs its exact source hash")?;
        Ok(Self { binary: path("RUNNER_CONTEXT_TEST_TUNNEL_BINARY")?,
            driver: path("RUNNER_CONTEXT_TEST_TUNNEL_FIXTURE")?, driver_sha256 })
    }
}

fn current_process_start_ticks(pid: &str) -> Result<Option<u64>> {
    let pid: u32 = pid.parse().map_err(|_| "Fixture process ID is invalid")?;
    require(pid > 0, "Fixture process ID must be positive")?;
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    stat.rsplit_once(')').and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .ok_or_else(|| "Fixture process start identity is missing".to_owned())?
        .parse().map(Some).map_err(|_| "Fixture process start identity is invalid".to_owned())
}
fn process_start_ticks(pid: &str) -> Result<u64> {
    current_process_start_ticks(pid)?.ok_or_else(|| "Fixture process has exited".to_owned())
}

// This direct child owns only the disposable control plane and pinned tunnel.
// Keep its process group tied to the unreaped child so cancellation cannot leave
// a tunnel behind or signal a later process that reused its numeric PID.
struct TunnelDriver {
    child: std::process::Child,
    group: i32,
    reaped: bool,
}
impl Drop for TunnelDriver {
    fn drop(&mut self) {
        if !self.reaped {
            unsafe { libc::kill(-self.group, libc::SIGKILL); }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

async fn installed_tunnel_roundtrip(fixture: &InstalledTunnelFixture, python: &Path,
    root: &Path, private_socket: &Path, job_id: &str, scheduler: &Scheduler,
    original_pid: &str) -> Result<Value> {
    use std::{os::unix::{fs::OpenOptionsExt, process::CommandExt}, process::Stdio};
    const TUNNEL_SHA256: &str = "447e237f2030a0f0dab908b0a2f61fafce878d7da341f741e79245051319a09e";
    let hash = |path: &Path| -> Result<String> { Ok(crate::files::hash_bytes(&fs::read(path).map_err(|error| error.to_string())?)) };
    require(hash(&fixture.binary)? == TUNNEL_SHA256 && hash(&fixture.driver)? == fixture.driver_sha256,
        "Installed tunnel or diagnostic driver differs from its recorded source")?;
    let start_ticks = process_start_ticks(original_pid)?;
    let source_before = source_count(&root.join("state/events/events.sqlite"))?;
    require(scheduler.result(job_id, None)?["status"] == "running", "Existing job is not running before tunnel probe")?;
    let evidence = root.join("installed-tunnel-evidence");
    // A separate short, owned directory is only for the tunnel's health socket.
    // The real Gateway socket and local-client path remain owned by this fixture.
    let sockets = tempfile::Builder::new().prefix("rctx-tunnel-").tempdir_in("/tmp")
        .map_err(|error| error.to_string())?;
    let stdout = root.join("tunnel-driver.stdout");
    let stderr = root.join("tunnel-driver.stderr");
    let output_file = |path: &Path| fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
        .open(path).map_err(|error| error.to_string());
    let mut command = std::process::Command::new(python);
    command.args(["-I", "-B"]).arg(&fixture.driver).arg("--binary").arg(&fixture.binary)
        .arg("--root").arg(&evidence).arg("--socket-root").arg(sockets.path().join("sockets"))
        .arg("--mcp-socket").arg(private_socket).arg("--job-id").arg(job_id)
        .arg("--expected-mcp-pid").arg(std::process::id().to_string()).args(["--case-seconds", "25"])
        .env_clear().stdin(Stdio::null()).stdout(Stdio::from(output_file(&stdout)?))
        .stderr(Stdio::from(output_file(&stderr)?));
    for name in ["HOME", "PATH", "LANG", "LC_ALL", "TZ"] {
        if let Some(value) = std::env::var_os(name) { command.env(name, value); }
    }
    command.process_group(0);
    let child = command.spawn().map_err(|error| error.to_string())?;
    let group = child.id() as i32;
    let mut driver = TunnelDriver { child, group, reaped: false };
    let deadline = Instant::now() + Duration::from_secs(35);
    let status = loop {
        if let Some(status) = driver.child.try_wait().map_err(|error| error.to_string())? {
            driver.reaped = true;
            break status;
        }
        // Poll without blocking the real Gateway's async workers. On timeout or
        // cancellation, Drop kills only this unreaped group and reaps the child.
        require(Instant::now() < deadline, "Installed tunnel diagnostic exceeded its own bounded lifetime")?;
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let diagnostic = fs::read_to_string(&stderr).unwrap_or_default();
    let summary_path = evidence.join("summary.json");
    let summary: Value = serde_json::from_slice(&fs::read(&summary_path)
        .map_err(|error| format!("Installed tunnel driver omitted its receipt: {error}; {diagnostic}"))?)
        .map_err(|error| error.to_string())?;
    require(status.success() && summary["passed"] == true,
        &format!("Installed tunnel diagnostic failed: {summary}; {diagnostic}"))?;
    require(summary["binary_sha256"] == TUNNEL_SHA256
        && summary["process"]["mapped_image_sha256"] == TUNNEL_SHA256
        && summary["gateway_peer"]["pid"] == std::process::id()
        && summary["gateway_peer"] == summary["gateway_peer_after"],
        "Installed consumer did not use the unchanged real fixture Gateway")?;
    require(summary["job_id"] == job_id && summary["binding_observed_before_result"] == true
        && summary["observed_binding"]["recipient"]["execution_id"] == job_id
        && summary["observed_binding"]["target"]["fence_kind"] == "runner_request"
        && summary["observed_binding"]["target"]["expected_request_id"].as_str().is_some_and(|id| !id.is_empty()),
        "Installed consumer did not discover the exact existing job while its result was pending")?;
    let result = &summary["ordinary_job_result"];
    require(result["terminal"] == false && result["status"] == "running"
        && result.get("runner_context_updates").is_none(), "Installed consumer changed the ordinary result")?;
    let tunnel_pid = summary["process"]["pid"].as_u64().ok_or("Tunnel child PID missing")?.to_string();
    let tunnel_start = summary["process"]["start_ticks"].as_u64().ok_or("Tunnel child start identity missing")?;
    require(summary["child_exit_code"].as_i64().is_some() && summary["socket_root_removed"] == true
        && current_process_start_ticks(&tunnel_pid)? != Some(tunnel_start),
        "Installed tunnel child or its socket remained after the diagnostic")?;
    require(hash(&fixture.binary)? == TUNNEL_SHA256 && hash(&fixture.driver)? == fixture.driver_sha256,
        "Installed consumer source changed during the diagnostic")?;
    require(process_start_ticks(original_pid)? == start_ticks
        && fs::read_to_string(root.join("started-pid")).map_err(|error| error.to_string())? == original_pid
        && scheduler.result(job_id, None)?["terminal"] == false
        && !root.join("completed-by-original-job").exists()
        && source_count(&root.join("state/events/events.sqlite"))? == source_before,
        "Installed consumer diagnostic changed the original execution or admitted a message")?;
    Ok(summary)
}

async fn private_proxy_roundtrip(client: &reqwest::Client, root: &Path, job_id: &str,
    scheduler: &Scheduler, original_pid: &str) -> Result<()> {
    let url = "http://localhost/mcp";
    let protocol = json!({"protocol":PROTOCOL});
    // This frontend has exactly the existing local credential. Callers do not
    // supply bearer headers or a second principal to reach the protected owner.
    rpc(client, url, "", "private-init", "initialize", json!({"protocolVersion":"2025-11-25",
        "capabilities":{},"clientInfo":{"name":"private-context-fixture","version":"1"}})).await?;
    let mut waiting = PendingHttp(tokio::spawn({
        let client = client.clone(); let job_id = job_id.to_owned();
        async move { tool(&client, "http://localhost/mcp", "", "private-original-call", "runner_context_receive",
            json!({"protocol":PROTOCOL,"job_id":job_id,"wait_seconds":60})).await }
    }));
    let deadline = Instant::now() + Duration::from_secs(20);
    let binding = loop {
        let targets = structured(&tool(client, url, "", "private-find", "runner_context_targets", protocol.clone()).await?)?;
        if let Some(binding) = targets["targets"].as_array().and_then(|items| items.first()) { break binding.clone(); }
        require(!waiting.0.is_finished() && Instant::now() < deadline, "Private HTTP receive and targets did not overlap")?;
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    require(!waiting.0.is_finished() && binding["recipient"]["execution_id"] == job_id,
        "Private discovery did not complete during the original existing-job receive")?;
    let message_id = format!("private-http-note-{}", uuid::Uuid::new_v4());
    let note = format!("Private Unix HTTP late note {} λ", uuid::Uuid::new_v4());
    let request = json!({"protocol":PROTOCOL,"message_id":message_id,"target":binding["target"],
        "content":{"kind":"agent_information","text":note,"references":[]},
        "origin":{"commission_ref":format!("runner:job:{job_id}")},
        "delivery":{"requirement":"same_active_turn","mechanism":"next_runner_result","on_target_end":"fail"}});
    let admitted = structured(&tool(client, url, "", "private-notify", "runner_context_notify", request).await?)?;
    require(admitted["admitted"] == true, "Private Unix HTTP note was not durably admitted")?;
    let received = tokio::time::timeout(Duration::from_secs(20), &mut waiting.0).await
        .map_err(|_| "Private original response did not settle")?.map_err(|error| error.to_string())??;
    let response = structured(&received)?;
    require(received["id"] == "private-original-call" && response["target"] == binding["target"]
        && response["context_updates"][0]["content"]["text"] == note,
        "Private route changed the request fence or note bytes")?;
    let status = structured(&tool(client, url, "", "private-status", "runner_context_status",
        json!({"protocol":PROTOCOL,"message_id":message_id})).await?)?;
    require(status["state"] == "response_committed" && status.get("attachment_evidence").is_none(),
        "Private response was not recorded at its actual boundary")?;
    let mut frozen = None;
    for entry in fs::read_dir(root.join("state/events/responses")).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let record: Value = serde_json::from_slice(&fs::read(entry.path()).map_err(|error| error.to_string())?)
            .map_err(|error| error.to_string())?;
        if record["binding"]["target"] == binding["target"] { frozen = Some(record); }
    }
    let frozen = frozen.ok_or("Private response has no independent receiver record")?;
    require(frozen["note_included"] == true && frozen["response"] == received["result"],
        "Private frontend did not preserve the frozen wire result")?;
    require(scheduler.result(job_id, None)?["terminal"] == false
        && !root.join("completed-by-original-job").exists()
        && fs::read_to_string(root.join("started-pid")).map_err(|error| error.to_string())? == original_pid,
        "Private HTTP notification changed the ongoing native job")?;

    let cancelled = PendingHttp(tokio::spawn({
        let client = client.clone(); let job_id = job_id.to_owned();
        async move { tool(&client, "http://localhost/mcp", "", "private-cancelled-call", "runner_context_receive",
            json!({"protocol":PROTOCOL,"job_id":job_id,"wait_seconds":60})).await }
    }));
    let deadline = Instant::now() + Duration::from_secs(20);
    let closed_target = loop {
        let targets = structured(&tool(client, url, "", "private-find-cancel", "runner_context_targets", protocol.clone()).await?)?;
        if let Some(binding) = targets["targets"].as_array().and_then(|items| items.first()) { break binding["target"].clone(); }
        require(!cancelled.0.is_finished() && Instant::now() < deadline, "Cancellation fixture did not register a request")?;
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    drop(cancelled); // Closes only its HTTP wait, not the existing native job.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let targets = structured(&tool(client, url, "", "private-after-cancel", "runner_context_targets", protocol.clone()).await?)?;
        if targets["targets"].as_array().is_some_and(|items| items.iter().all(|item| item["target"] != closed_target)) { break; }
        require(Instant::now() < deadline, "Private disconnect left its exact receiver open")?;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let stale = json!({"protocol":PROTOCOL,"message_id":format!("closed-private-{}",uuid::Uuid::new_v4()),
        "target":closed_target,"content":{"kind":"agent_information","text":"must not spill","references":[]},
        "origin":{"commission_ref":format!("runner:job:{job_id}")},
        "delivery":{"requirement":"same_active_turn","mechanism":"next_runner_result","on_target_end":"fail"}});
    let refused = structured(&tool(client, url, "", "private-closed-target", "runner_context_notify", stale).await?)?;
    require(refused["admitted"] == false && scheduler.result(job_id, None)?["terminal"] == false,
        "Closed private request spilled or stopped the original job")?;
    Ok(())
}

async fn exercise(client: &reqwest::Client, url: &str, tokens: &[&str; 3], root: &Path,
    python: &Path, scheduler: &Scheduler, events: &crate::linux_events::LinuxEvents,
    dispatch: &Path, authority_observations: &AtomicUsize, private_client: &reqwest::Client,
    private_socket: &Path, tunnel: Option<&InstalledTunnelFixture>) -> Result<Value> {
    let [receiver_token, sender_token, stranger_token] = *tokens;
    let protocol = json!({"protocol":PROTOCOL});
    let event_database = root.join("state/events/events.sqlite");
    let initial = rpc(client, url, receiver_token, "init", "initialize",
        json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"context-fixture","version":"1"}})).await?;
    // No callback/receiving-host grant exists in this production composition.
    // Listing the definition must not falsely advertise the webhook branch.
    require(initial["result"]["capabilities"].get("events").is_none(), "Unqualified Events callback capability advertised")?;
    let listed = rpc(client, url, receiver_token, "event-list", "events/list", json!({})).await?;
    require(listed.to_string().contains(crate::agent_context::REQUEST_EVENT_NAME), "Request event definition is not discoverable")?;
    let subscription = rpc(client, url, receiver_token, "no-callback-grant", "events/subscribe", json!({})).await?;
    require(subscription["error"]["code"] == -32003, "Unqualified callback subscription was not refused")?;
    let duplicate = r#"{"jsonrpc":"2.0","id":"duplicate-job","method":"tools/call","params":{"name":"runner_context_receive","arguments":{"protocol":"runner.context-notify/v1","job_id":"first","job_id":"second","wait_seconds":0}}}"#;
    let invalid = client.post(url).bearer_auth(receiver_token).header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream").header("MCP-Protocol-Version", "2025-11-25")
        .body(duplicate).send().await.map_err(|error| error.to_string())?;
    require(invalid.status() == reqwest::StatusCode::BAD_REQUEST, "Authenticated duplicate job_id reached the handler")?;
    require(invalid.json::<Value>().await.map_err(|error| error.to_string())?["error"]["code"] == -32600,
        "Duplicate job_id did not fail at the raw context boundary")?;
    require(source_count(&event_database)? == 0, "Malformed receive created a source message")?;

    let job_id = "context-http-existing-job";
    let started = root.join("started-pid");
    let release = root.join("release-job");
    let completed = root.join("completed-by-original-job");
    let nonce = uuid::Uuid::new_v4().to_string();
    let script = "import os,sys,time\nfrom pathlib import Path\nstarted,release,done=map(Path,sys.argv[1:4])\nstarted.write_text(str(os.getpid()))\nwhile not release.exists(): time.sleep(0.025)\ndone.write_text(sys.argv[4])\nprint('original job continued')\n";
    let envelope = json!({"version":3,"id":job_id,"task":"Isolated HTTP context integration",
        "lane":"context-http-fixture","cwd":root,"read_only":false,"resources":[],
        "touches":{"read":[release],"write":[started,completed]},
        "operations":[{"type":"exec","argv":[python,"-I","-B","-c",script,started,release,completed,nonce],
            "timeout_seconds":120,"process_limits":{"memory_mib":128,"process_limit":32}}]});
    let submitted = structured(&tool(client, url, receiver_token, "submit-existing-job", "runner_job_submit",
        json!({"envelope":envelope,"wait_seconds":0})).await?)?;
    require(submitted["status"] != "not_found", "Native job was not durably admitted")?;
    // This isolated router fixture drives the existing owner explicitly. A
    // zero-wait submission only admits the job; it does not run a scheduler tick.
    scheduler.tick_native().await?;
    wait_for_file(&started).await?;
    let original_pid = fs::read_to_string(&started).map_err(|error| error.to_string())?;
    require(scheduler.result(job_id, None)?["terminal"] == false, "Native job ended before receive")?;

    // The original native effect holds the real canonical writer fence. Verify
    // it independently, then exercise the same initialize readiness budget used
    // by the installed handover helper. Query-only authority reads do not form a
    // SQLite writer cycle, but discovery must not start them for a capability
    // that this production policy has already denied at subscription scope.
    let contender = rusqlite::Connection::open_with_flags(dispatch,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(|error| error.to_string())?;
    contender.busy_timeout(Duration::ZERO).map_err(|error| error.to_string())?;
    match contender.execute_batch("BEGIN IMMEDIATE") {
        Err(rusqlite::Error::SqliteFailure(error, _))
            if error.code == rusqlite::ErrorCode::DatabaseBusy => {},
        Ok(()) => {
            contender.execute_batch("ROLLBACK").map_err(|error| error.to_string())?;
            return Err("Original native job did not retain the canonical writer fence".into());
        },
        Err(error) => return Err(format!("Canonical writer fence observation failed: {error}")),
    }
    let before_discovery = authority_observations.load(Ordering::SeqCst);
    require(before_discovery > 0, "Canonical authority observation counter was not exercised")?;
    let readiness = tokio::time::timeout(Duration::from_secs(2), rpc(client, url, receiver_token,
        "initialize-during-native-effect", "initialize", json!({"protocolVersion":"2025-11-25",
            "capabilities":{},"clientInfo":{"name":"runner-existing-unit-handover","version":"1"}})))
        .await.map_err(|_| "Initialize exceeded the installed handover readiness budget")??;
    require(readiness["result"]["serverInfo"].is_object()
        && readiness["result"]["capabilities"].get("events").is_none(),
        "Readiness reply changed or advertised an unqualified Events capability")?;
    require(authority_observations.load(Ordering::SeqCst) == before_discovery,
        "Unadvertised Events capability performed a canonical authority observation")?;
    require(!completed.exists() && fs::read_to_string(&started).map_err(|error| error.to_string())? == original_pid
        && scheduler.result(job_id, None)?["terminal"] == false,
        "Readiness check disturbed the original native execution")?;

    // A different authenticated client cannot claim this existing execution.
    let foreign_receive = tool(client, url, stranger_token, "foreign-receive", "runner_context_receive",
        json!({"protocol":PROTOCOL,"job_id":job_id,"wait_seconds":0})).await?;
    require(foreign_receive["result"]["isError"] == true, "Foreign principal acquired this execution")?;

    let mut waiting = PendingHttp(tokio::spawn({
        let client = client.clone(); let url = url.to_owned(); let token = receiver_token.to_owned();
        async move { tool(&client, &url, &token, "original-pending-call", "runner_context_receive",
            json!({"protocol":PROTOCOL,"job_id":job_id,"wait_seconds":60})).await }
    }));
    let deadline = Instant::now() + Duration::from_secs(20);
    let binding = loop {
        let targets = structured(&tool(client, url, sender_token, "find-pending", "runner_context_targets", protocol.clone()).await?)?;
        if let Some(binding) = targets["targets"].as_array().and_then(|items| items.first()) { break binding.clone(); }
        require(!waiting.0.is_finished() && Instant::now() < deadline, "Receive did not register a live request binding")?;
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    require(binding["target"]["fence_kind"] == "runner_request", "Binding invented a native turn")?;
    require(binding["recipient"]["execution_id"] == job_id && binding["recipient"]["lane_id"] == "context-http-fixture",
        "Binding did not use the retained job identity")?;
    require(binding["recipient"].get("native_turn_id").is_none() && binding["recipient"].get("native_session_id").is_none(),
        "Request recipient contains fabricated provider identity")?;
    require(source_count(&event_database)? == 0, "Target discovery created a message")?;

    let note_text = format!("Unseen sender note {}\nExact UTF-8: λ", uuid::Uuid::new_v4());
    let message_id = format!("context-note-{}", uuid::Uuid::new_v4());
    let request = json!({"protocol":PROTOCOL,"message_id":message_id,"target":binding["target"],
        "content":{"kind":"agent_information","text":note_text,"references":[]},
        "origin":{"commission_ref":format!("runner:job:{job_id}")},
        "delivery":{"requirement":"same_active_turn","mechanism":"next_runner_result","on_target_end":"fail"}});
    let denied = structured(&tool(client, url, stranger_token, "foreign-note", "runner_context_notify", request.clone()).await?)?;
    require(denied["admitted"] == false && source_count(&event_database)? == 0,
        "Foreign sender admitted a note for another principal")?;
    let admitted = structured(&tool(client, url, sender_token, "send-note", "runner_context_notify", request.clone()).await?)?;
    require(admitted["admitted"] == true, "Authorised note was not admitted")?;
    let received = tokio::time::timeout(Duration::from_secs(20), &mut waiting.0).await
        .map_err(|_| "Original HTTP response did not finish after its note")?
        .map_err(|error| error.to_string())??;
    require(received["id"] == "original-pending-call", "Note moved into a different HTTP request")?;
    let response = structured(&received)?;
    require(response["target"] == binding["target"] && response["recipient"] == binding["recipient"],
        "Response changed the bound request identity")?;
    require(response["context_updates"].as_array().is_some_and(|items| items.len() == 1)
        && response["context_updates"][0]["content"]["text"] == note_text, "Exact note bytes did not reach the pending response")?;
    require(received["result"]["content"][0]["text"] == response.to_string(), "Model-visible text differs from structured note")?;
    require(scheduler.result(job_id, None)?["terminal"] == false && !completed.exists()
        && fs::read_to_string(&started).map_err(|error| error.to_string())? == original_pid,
        "Notification ended or replaced the existing native job")?;

    // Exercise the real incumbent host recovery entry point; this is not a
    // public impersonation of the sender or a second queue/scheduler.
    events.deliver_due().await?;
    let status_params = json!({"protocol":PROTOCOL,"message_id":message_id});
    let status = structured(&tool(client, url, sender_token, "inspect-note", "runner_context_status", status_params).await?)?;
    require(status["state"] == "response_committed" && status["terminal"] == true,
        "Frozen response was not reconciled by the canonical owner")?;
    require(status["response_evidence"]["kind"] == "runner_response_record"
        && status.get("attachment_evidence").is_none(), "Response was incorrectly promoted to provider attachment")?;
    let duplicate = structured(&tool(client, url, sender_token, "same-message-retry", "runner_context_notify", request).await?)?;
    require(duplicate == status && source_count(&event_database)? == 1, "Retry changed the immutable message or created a duplicate")?;

    let record_paths = fs::read_dir(root.join("state/events/responses")).map_err(|error| error.to_string())?
        .map(|entry| entry.map(|value| value.path())).collect::<std::io::Result<Vec<_>>>().map_err(|error| error.to_string())?;
    require(record_paths.len() == 1, "Unexpected response record count")?;
    let record: Value = serde_json::from_slice(&fs::read(&record_paths[0]).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    require(record["response"] == received["result"] && record["note_included"] == true,
        &format!("Independent frozen response does not equal the actual HTTP result: {}",
            json!({"note_included":record["note_included"],
                "response_comparison":frozen_response_difference(&record["response"], &received["result"])})))?;
    let db = rusqlite::Connection::open_with_flags(&event_database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| error.to_string())?;
    let (state, attempts): (String, i64) = db.query_row("SELECT state,attempts FROM mcp_event_outbox", [],
        |row| Ok((row.get(0)?, row.get(1)?))).map_err(|error| error.to_string())?;
    require(state == "context_request_response_committed" && attempts == 1, "Canonical request delivery was replayed or misclassified")?;
    require(db.query_row("SELECT count(*) FROM mcp_event_subscriptions", [], |row| row.get::<_, i64>(0))
        .map_err(|error| error.to_string())? == 0, "Pending request manufactured a webhook subscription")?;
    drop(db);

    private_proxy_roundtrip(private_client, root, job_id, scheduler, &original_pid).await?;
    let tunnel_proof = if let Some(tunnel) = tunnel {
        Some(installed_tunnel_roundtrip(tunnel, python, root, private_socket, job_id, scheduler, &original_pid).await?)
    } else { None };

    // The ordinary existing result tool must also expose an exact pending
    // response, without making its caller adopt the dedicated receive API.
    let mut ordinary = PendingHttp(tokio::spawn({
        let client = client.clone(); let url = url.to_owned(); let token = receiver_token.to_owned();
        async move { tool(&client, &url, &token, "ordinary-pending-job-result", "runner_job_result",
            json!({"job_id":job_id,"wait_seconds":30})).await }
    }));
    let deadline = Instant::now() + Duration::from_secs(20);
    let next_binding = loop {
        let targets = structured(&tool(client, url, sender_token, "find-ordinary-pending", "runner_context_targets", protocol.clone()).await?)?;
        if let Some(binding) = targets["targets"].as_array().and_then(|items| items.first()) { break binding.clone(); }
        require(!ordinary.0.is_finished() && Instant::now() < deadline, "Ordinary job-result wait did not register its request")?;
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    require(next_binding["target"]["expected_request_id"] != binding["target"]["expected_request_id"],
        "Later request reused the retired request fence")?;
    let next_message = format!("ordinary-note-{}", uuid::Uuid::new_v4());
    let next_text = format!("A different note for the existing result call {}", uuid::Uuid::new_v4());
    let next_request = json!({"protocol":PROTOCOL,"message_id":next_message,"target":next_binding["target"],
        "content":{"kind":"agent_information","text":next_text,"references":[]},
        "origin":{"commission_ref":format!("runner:job:{job_id}")},
        "delivery":{"requirement":"same_active_turn","mechanism":"next_runner_result","on_target_end":"fail"}});
    let next_admitted = structured(&tool(client, url, sender_token, "send-ordinary-note", "runner_context_notify", next_request).await?)?;
    require(next_admitted["admitted"] == true && !ordinary.0.is_finished(),
        "Ordinary wait ended before its original job result")?;
    fs::write(&release, b"finish original job").map_err(|error| error.to_string())?;
    let ordinary_response = tokio::time::timeout(Duration::from_secs(20), &mut ordinary.0).await
        .map_err(|_| "Original job-result wait did not settle")?.map_err(|error| error.to_string())??;
    let finished = structured(&ordinary_response)?;
    require(finished["terminal"] == true && finished["success"] == true,
        "Original job did not continue to its real completion")?;
    require(finished["runner_context_updates"].as_array().is_some_and(|items| items.len() == 1)
        && finished["runner_context_updates"][0]["content"]["text"] == next_text,
        "Ordinary existing tool response did not include its exact note")?;
    require(ordinary_response["result"]["content"].as_array().is_some_and(|blocks| blocks.iter().any(|block|
        block["text"].as_str().is_some_and(|text| text.contains(&next_text)))), "Ordinary note is not model-visible content")?;
    let next_status = structured(&tool(client, url, sender_token, "inspect-ordinary-note", "runner_context_status",
        json!({"protocol":PROTOCOL,"message_id":next_message})).await?)?;
    require(next_status["state"] == "response_committed" && next_status.get("attachment_evidence").is_none(),
        "Ordinary frozen response was not reconciled distinctly")?;
    let later = structured(&tool(client, url, receiver_token, "later-job-result", "runner_job_result",
        json!({"job_id":job_id,"wait_seconds":0})).await?)?;
    require(later.get("runner_context_updates").is_none(), "A note spilled into a later Runner response")?;
    require(source_count(&event_database)? == 3, "Three request-bound notes created an unexpected message count")?;
    require(fs::read_to_string(completed).map_err(|error| error.to_string())? == nonce,
        "Independent original-job completion bytes differ")?;
    let journal = rusqlite::Connection::open_with_flags(root.join("native-runtime.sqlite"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| error.to_string())?;
    require(journal.query_row("SELECT count(*) FROM jobs", [], |row| row.get::<_, i64>(0))
        .map_err(|error| error.to_string())? == 1, "Context notification created another native job")?;
    let mut proof = json!({"http_same_request_note":true,"ordinary_job_result_note":true,"current_oauth_scope":true,"foreign_principal_denied":true,
        "canonical_attempts":attempts,"frozen_response_matches_http":true,"native_job_continued":true,
        "new_native_jobs":0,"later_response_spill":false,"authenticated_raw_duplicate_rejected_before_handler":true,
        "private_unix_http_receive_targets_overlap":true,"private_unix_http_exact_frozen_response":true,
        "private_disconnect_closes_exact_request":true,"private_context_preserves_original_native_job":true,
        "initialise_with_native_writer_fence":true,"initialise_authority_observations":0,"standard_webhook_qualified":false});
    if let Some(tunnel) = tunnel_proof { proof["installed_tunnel_http"] = tunnel; }
    Ok(proof)
}

#[tokio::test(flavor="multi_thread", worker_threads=2)]
#[ignore="requires canonical Control Plane source, native Python and delegated cgroup; uses only isolated fixture state"]
async fn production_context_policy_http_preserves_one_pending_request_and_running_job() {
    production_fixture(None).await;
}

#[tokio::test(flavor="multi_thread", worker_threads=2)]
#[ignore="requires the pinned installed tunnel and diagnostic driver in addition to the existing isolated production fixture"]
async fn installed_http_tunnel_reaches_real_gateway_while_original_job_result_is_pending() {
    production_fixture(Some(InstalledTunnelFixture::required().expect("Installed tunnel fixture inputs required"))).await;
}

async fn production_fixture(tunnel: Option<InstalledTunnelFixture>) {
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let control = PathBuf::from(std::env::var_os("RUNNER_DISPATCH_TEST_CONTROL_PLANE").expect("canonical test source required"));
    let python = fs::canonicalize("/usr/bin/python3").unwrap();
    let bridge = control.join("tools/claude-code-context-relay/pi-durable/owner_bridge.py");
    let dispatch = root.path().join("dispatch.db");
    let output = std::process::Command::new(&python).args(["-I","-B","-c",SETUP]).arg(&control).arg(&dispatch).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let canonical: Value = serde_json::from_slice(&output.stdout).unwrap();
    let task = canonical["snapshot"]["taskId"].as_str().unwrap().to_owned();
    let tokens = ["synthetic-context-receiver", "synthetic-context-sender", "synthetic-context-stranger"];
    let expires = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 3600;
    let mut token_rows = serde_json::Map::new();
    for (index, token) in tokens.iter().enumerate() {
        token_rows.insert(hex::encode(Sha256::digest(token.as_bytes())), json!({"client":if index==2{"stranger"}else{"caller"},
            "kind":"access","family":format!("fixture-{index}"),"expires":expires}));
    }
    let oauth = root.path().join("oauth.json");
    let client = json!({"redirects":["https://claude.ai/api/mcp/auth_callback"],"secret_hash":null,"auth_method":"none"});
    fs::write(&oauth, json!({"owner_key":"synthetic-isolated-context-owner","clients":{"caller":client,"stranger":client},
        "tokens":token_rows,"passkeys":[]}).to_string()).unwrap();
    fs::set_permissions(&oauth, fs::Permissions::from_mode(0o600)).unwrap();
    let grants = Arc::new(LinuxOAuthGrantOwner::from_host(oauth.clone(), "https://runner.example".into(), unsafe{libc::geteuid()}).unwrap());
    let authority_observations = Arc::new(AtomicUsize::new(0));
    let observed = authority_observations.clone();
    let authority = LinuxExecutionAuthority::from_canonical_owner(dispatch.clone(), python.clone(), bridge.clone(),
        task.clone(), Some("Harbour".into()), canonical["epoch"].clone()).unwrap().with_provider(grants.clone()).pin_current().unwrap()
        .with_source_check(move || {
            // Observe entry into the real authority path; the canonical bridge,
            // current grant, owner binding and production ContextPolicy remain real.
            observed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
    for directory in ["inbox","outbox","archive"] { fs::create_dir(root.path().join(directory)).unwrap(); }
    let config_value = json!({"execution_mode":"native_production","schema_version":1,"runtime_root":root.path(),
        "state_dir":root.path().join("state"),"default_cwd":root.path(),"codex_config":root.path().join("unused"),
        "alias_identity":root.path().join("unused-alias"),"max_kernels":0,"idle_seconds":0,"kernel_memory_mib":128,
        "kernel_process_limit":32,"decision":{"base_url":"http://127.0.0.1:1","token_file":root.path().join("unused-token"),
            "expected_implementation":"native-rust","timeout_ms":1000}});
    let config: crate::config::Config = serde_json::from_value(config_value.clone()).unwrap();
    let config_path = root.path().join("config.json");
    let config_bytes = serde_json::to_vec(&config_value).unwrap(); fs::write(&config_path, &config_bytes).unwrap();
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let installed: Installation = serde_json::from_value(json!({"schema":"runner.user-installation/v1","config":config_path,
        "config_sha256":crate::files::hash_bytes(&config_bytes),"database":dispatch,"python":python,
        "python_sha256":crate::files::hash_bytes(&fs::read(&python).unwrap()),"owner_bridge":bridge,
        "owner_bridge_sha256":crate::files::hash_bytes(&fs::read(&bridge).unwrap()),"task_id":task,"project":"Harbour",
        "expected_epoch":canonical["epoch"],"oauth_state":oauth,"issuer":"https://runner.example",
        "passkey_origins":["https://runner.example"],"public_hosts":[],"port":port})).unwrap();
    let (events, pending) = installed_context(&config, &installed, &authority, grants.clone()).unwrap();
    let app = App::production_with_authority(config, config_path, authority).unwrap();
    let scheduler = app.scheduler.clone();
    let router = crate::oauth_origin::router_with_context(app, grants, port, "https://runner.example", &[], &events, pending).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let mut server = tokio::spawn(async move { axum::serve(listener, router).with_graceful_shutdown(async{let _=stopped.await;}).await });
    let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(90)).build().unwrap();
    let local_client = root.path().join("local-client.json");
    crate::local_credentials::persist(&local_client, &crate::local_credentials::Credentials {
        client_id:"caller".into(), access_token:tokens[0].into(), refresh_token:"unused-private-fixture-refresh".into(),
        expires_at:expires, refresh_pending:false, reissue:None,
    }).unwrap();
    let private = crate::local_proxy_http::Gateway::prepare(&local_client, port).unwrap();
    let private_socket = PathBuf::from(crate::local_proxy_http::channel(&local_client).unwrap());
    let private_client = reqwest::Client::builder().unix_socket(private_socket.clone())
        .timeout(Duration::from_secs(90)).build().unwrap();
    let (private_stop, private_stopped) = tokio::sync::oneshot::channel();
    let mut private_server = tokio::spawn(private.serve(async { let _ = private_stopped.await; }));
    let result = exercise(&client, &format!("http://127.0.0.1:{port}/mcp"), &tokens, root.path(),
        &python, &scheduler, &events, &dispatch, authority_observations.as_ref(), &private_client,
        &private_socket, tunnel.as_ref()).await;
    // Cleanup executes before surfacing an exercise error; no live or unrelated
    // process is signalled, and the real fixture job gets its normal exit gate.
    let _ = fs::write(root.path().join("release-job"), b"fixture cleanup");
    scheduler.shutdown_native().await;
    let _ = private_stop.send(());
    let private_stopped = tokio::time::timeout(Duration::from_secs(30), &mut private_server).await;
    if private_stopped.is_err() { private_server.abort(); let _ = private_server.await; }
    let _ = stop.send(());
    let stopped = tokio::time::timeout(Duration::from_secs(30), &mut server).await;
    if stopped.is_err() { server.abort(); let _ = server.await; }
    assert!(private_stopped.is_ok(), "Private proxy did not drain while its token gateway remained available");
    assert!(stopped.is_ok(), "Fixture HTTP server did not settle its owned requests");
    println!("{}", result.expect("production HTTP context integration failed"));
}
