//! The real OAuth HTTP boundary and canonical owned Python Events worker.
//! All state is disposable. No callback is sent and no agent turn is opened.
use super::*;
use crate::{
    linux_events::{HostEventAuthority, LinuxEventPolicy, LinuxEvents, NativeLinuxEventWorker},
    native_events::{AuthenticatedLocalPeer, HostRouteGrant, HostRouteResolver, EVENT_METHODS},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::Mutex,
    time::Duration,
};

const TOKEN: &str = "isolated-oauth-events-fixture";
const EVENT: &str = "fixture.context-information";
const CALLBACK: &str = "https://receiver.invalid/context-fixture";

// An HTTP request cannot obtain a local peer grant from this resolver.
struct NoLocalRoute;
impl HostRouteResolver for NoLocalRoute {
    fn bind(&self, _: &AuthenticatedLocalPeer) -> Option<HostRouteGrant> { None }
    fn is_current(&self, _: &AuthenticatedLocalPeer, _: &HostRouteGrant, _: &str) -> bool { false }
}

struct Policy {
    path: PathBuf,
    principal: String,
    observed: Mutex<Vec<Value>>,
}
impl Policy {
    fn current(&self, method: &str) -> bool {
        serde_json::from_slice::<Value>(&fs::read(&self.path).unwrap()).unwrap()["methods"]
            .as_array().unwrap().iter().any(|value| value == method)
    }
}
impl LinuxEventPolicy for Policy {
    fn allow(&self, principal: &str, method: &str, kind: &str, request: &Value) -> bool {
        self.observed.lock().unwrap().push(json!({
            "principal": principal, "method": method, "kind": kind, "request": request,
        }));
        if principal != self.principal || !self.current(method) { return false; }
        match kind {
            "principal" => request == &json!({"method": method}),
            "subscription" => method == "events/unsubscribe"
                && request["name"] == EVENT && request["arguments"] == json!({"lane": "fixture"})
                && request["callback_url"] == CALLBACK,
            "event" => request["name"] == EVENT && match method {
                "events/list" => request["action"] == "discover",
                "events/unsubscribe" => request["action"] == "unsubscribe",
                _ => false,
            },
            _ => false,
        }
    }
}

struct Fixture {
    _root: tempfile::TempDir,
    app: App,
    grants: Arc<LinuxOAuthGrantOwner>,
    policy: Arc<Policy>,
    events: LinuxEvents,
    oauth_state: PathBuf,
    database: PathBuf,
}
impl Fixture {
    async fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["inbox", "outbox", "archive", "events"] {
            fs::create_dir(root.path().join(name)).unwrap();
        }
        fs::set_permissions(root.path().join("events"), fs::Permissions::from_mode(0o700)).unwrap();
        let oauth_state = root.path().join("oauth.json");
        let key = hex::encode(Sha256::digest(TOKEN.as_bytes()));
        let expires = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 3600;
        fs::write(&oauth_state, json!({
            "owner_key": "isolated-http-event-owner",
            "clients": {"fixture-client": {"redirects": ["https://claude.ai/api/mcp/auth_callback"],
                "secret_hash": null, "auth_method": "none"}},
            "tokens": {(key): {"client": "fixture-client", "kind": "access", "family": "fixture", "expires": expires}},
            "passkeys": [],
        }).to_string()).unwrap();
        fs::set_permissions(&oauth_state, fs::Permissions::from_mode(0o600)).unwrap();
        let grants = Arc::new(LinuxOAuthGrantOwner::from_host(oauth_state.clone(),
            "https://runner.example".into(), unsafe { libc::geteuid() }).unwrap());
        // Resolve the test principal through the actual opaque OAuth owner.
        let principal = grants.with_bearer(TOKEN, async {
            Ok(grants.current_request()?.principal().to_owned())
        }).await.unwrap();
        let policy = Arc::new(Policy { path: root.path().join("policy.json"), principal,
            observed: Mutex::new(Vec::new()) });
        fs::write(&policy.path, json!({"owner_current": true, "methods": EVENT_METHODS}).to_string()).unwrap();
        let database = root.path().join("events/events.sqlite");
        let python = fs::canonicalize("/usr/bin/python3").unwrap();
        let worker = NativeLinuxEventWorker::from_host_installation(&python, root.path().join("events"),
            json!({"database": database, "vault_namespace": "Runner.OAuthEventsFixture",
                "definitions": [{"name": EVENT, "description": "Isolated HTTP Events route",
                    "input_schema": {"type": "object", "additionalProperties": false,
                        "properties": {"lane": {"type": "string"}}, "required": ["lane"]},
                    "payload_schema": {"type": "object"}}],
                "default_ttl_ms": 60000, "http_timeout_seconds": 1, "allowed_hosts": null}),
            BTreeMap::new(), policy.clone(), Duration::from_secs(10)).unwrap();
        let host_state = policy.path.clone();
        let events = LinuxEvents::with_host_runtime(Arc::new(NoLocalRoute), worker,
            HostEventAuthority::from_current_owner("isolated-event-owner".into(),
                Arc::new(move || fs::read(&host_state).ok().and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok()).is_some_and(|value| value["owner_current"] == true))).unwrap()).unwrap();
        let config = serde_json::from_value(json!({"execution_mode": "external_resident", "schema_version": 1,
            "runtime_root": root.path(), "state_dir": root.path().join("state"), "default_cwd": root.path(),
            "codex_config": root.path().join("unused"), "alias_identity": root.path().join("unused-alias"),
            "max_kernels": 0, "idle_seconds": 0, "kernel_memory_mib": 128, "kernel_process_limit": 16,
            "decision": {"base_url": "http://127.0.0.1:1", "token_file": root.path().join("unused-token"),
                "expected_implementation": "native-rust", "timeout_ms": 1000}})).unwrap();
        let app = App::new(config, root.path().join("config.json")).unwrap();
        Self { _root: root, app, grants, policy, events, oauth_state, database }
    }

    async fn serve(&self, bound: bool) -> Server {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let router = if bound {
            router_with_events(self.app.clone(), self.grants.clone(), port, "https://runner.example", &[], &self.events)
        } else {
            router(self.app.clone(), self.grants.clone(), port, "https://runner.example", &[])
        }.unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, router).with_graceful_shutdown(async { let _ = stopped.await; }).await.unwrap();
        });
        Server { url: format!("http://127.0.0.1:{port}/mcp"), stop, task }
    }
}
struct Server { url: String, stop: tokio::sync::oneshot::Sender<()>, task: tokio::task::JoinHandle<()> }
impl Server {
    async fn call(&self, method: &str, mut params: Value, modern: bool) -> (StatusCode, Value) {
        let version = if modern { "2026-07-28" } else { "2025-11-25" };
        params["_meta"] = if modern {
            json!({"io.modelcontextprotocol/protocolVersion": version,
                "io.modelcontextprotocol/clientCapabilities": {}, "principal": "forged-metadata-principal"})
        } else { json!({"principal": "forged-metadata-principal"}) };
        let mut call = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(15)).build().unwrap()
            .post(&self.url).bearer_auth(TOKEN).header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", version)
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}));
        if modern { call = call.header("Mcp-Method", method); }
        let response = call.send().await.unwrap();
        let status = response.status();
        let bytes = response.bytes().await.unwrap();
        let body = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap() };
        (status, body)
    }
    async fn stop(self) { self.stop.send(()).unwrap(); self.task.await.unwrap(); }
}

#[tokio::test]
async fn http_events_discovery_is_optional_and_requires_every_current_method() {
    let fixture = Fixture::new().await;
    let unbound = fixture.serve(false).await;
    let bound = fixture.serve(true).await;
    let initialize = json!({"protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "isolated-events-fixture", "version": "1"}});
    for (server, expected) in [(&unbound, false), (&bound, true)] {
        for (method, params, modern) in [("initialize", initialize.clone(), false), ("server/discover", json!({}), true)] {
            let (status, body) = server.call(method, params, modern).await;
            assert_eq!(status, StatusCode::OK, "{method}: {body}");
            assert!(body["result"].is_object(), "{method}: {body}");
            assert_eq!(body["result"]["capabilities"]["events"].is_object(), expected, "{method}: {body}");
            assert!(body["result"]["capabilities"]["tools"].is_object(), "{method}: {body}");
        }
    }
    let (_, absent) = unbound.call("events/list", json!({}), true).await;
    assert_eq!(absent["error"]["code"], -32601, "{absent}");
    // Discovery uses current policy, never a startup-wide or session flag.
    fs::write(&fixture.policy.path, json!({"owner_current": true, "methods": ["events/list", "events/unsubscribe"]}).to_string()).unwrap();
    let (_, changed) = bound.call("server/discover", json!({}), true).await;
    assert!(changed["result"]["capabilities"].get("events").is_none(), "{changed}");
    let mut state: Value = serde_json::from_slice(&fs::read(&fixture.oauth_state).unwrap()).unwrap();
    state["tokens"] = json!({}); fs::write(&fixture.oauth_state, state.to_string()).unwrap();
    let (status, body) = bound.call("server/discover", json!({}), true).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED); assert!(body.is_null());
    assert!(!fixture.database.exists(), "discovery must not spawn a worker or initialise EventService");
    unbound.stop().await; bound.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the existing isolated delegated cgroup wrapper; no installed host or provider session"]
async fn real_http_events_use_request_bearer_and_the_same_owned_worker() {
    assert!(std::env::var_os("RUNNER_CGROUP_ROOT").is_some());
    let fixture = Fixture::new().await;
    let server = fixture.serve(true).await;
    for modern in [false, true] {
        let (status, body) = server.call("events/list", json!({}), modern).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["result"]["events"][0]["name"], EVENT, "{body}");
        assert_eq!(body["result"]["events"][0]["delivery"], json!(["webhook"]), "{body}");
    }
    let (_, bad) = server.call("events/list", json!({"principal": "forged"}), true).await;
    assert_eq!(bad["error"]["code"], -32602, "{bad}");
    let (_, unknown) = server.call("events/deliver", json!({}), true).await;
    assert_eq!(unknown["error"]["code"], -32601, "{unknown}");
    let intent = json!({"name": EVENT, "arguments": {"lane": "fixture"},
        "delivery": {"mode": "webhook", "url": CALLBACK}});
    let (_, removed) = server.call("events/unsubscribe", intent.clone(), true).await;
    assert_eq!(removed["result"], json!({}), "{removed}");
    let mut subscribe = intent;
    subscribe["delivery"]["secret"] = json!("whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    subscribe["ttlMs"] = json!(60000);
    let (_, denied) = server.call("events/subscribe", subscribe, true).await;
    assert!(denied["error"].is_object(), "{denied}");
    let observed = fixture.policy.observed.lock().unwrap().clone();
    assert!(observed.iter().all(|call| call["principal"] == fixture.policy.principal));
    assert!(observed.iter().any(|call| call["method"] == "events/subscribe" && call["kind"] == "subscription"
        && call["request"]["callback_url"] == CALLBACK && call["request"]["effective_ttl_ms"] == 60000));
    assert!(observed.iter().all(|call| !call["request"].to_string().contains("forged-metadata-principal")));
    // Independent durable readback proves the compiled core ran, with no
    // callback or subscription admitted by this denied request.
    let db = rusqlite::Connection::open_with_flags(&fixture.database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let definitions: i64 = db.query_row("SELECT count(*) FROM mcp_event_definitions WHERE name=?1", [EVENT], |row| row.get(0)).unwrap();
    let subscriptions: i64 = db.query_row("SELECT count(*) FROM mcp_event_subscriptions", [], |row| row.get(0)).unwrap();
    assert_eq!(definitions, 1); assert_eq!(subscriptions, 0);
    // Transport support cannot manufacture a receiving runtime binding.
    let (_, targets) = server.call("tools/call", json!({"name": "runner_context_targets",
        "arguments": {"protocol": "runner.context-notify/v1"}}), false).await;
    assert_eq!(targets["result"]["structuredContent"]["coverage"]["reason"], "context_receiver_unbound", "{targets}");
    let cgroup = PathBuf::from(std::env::var_os("RUNNER_CGROUP_ROOT").unwrap());
    assert!(fs::read_dir(cgroup).unwrap().all(|entry| !entry.unwrap().file_name().to_string_lossy().starts_with("runner-job-")),
        "owned Events workers must settle before the outer fixture cleanup");
    server.stop().await;
}
