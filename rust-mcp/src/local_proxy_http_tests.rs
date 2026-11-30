use super::*;
use crate::local_credentials::{Credentials, persist, read};
use axum::{extract::State, http::HeaderMap};
use std::{fs, os::{fd::AsRawFd, unix::fs::{MetadataExt, PermissionsExt}},
    sync::atomic::{AtomicUsize, Ordering}, time::Duration};
use tokio::io::AsyncWriteExt;

#[derive(Clone)]
struct Issuer {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    rotations: Arc<AtomicUsize>,
    effects: Arc<Mutex<Vec<Value>>>,
}
async fn token(State(issuer): State<Issuer>) -> Json<Value> {
    issuer.rotations.fetch_add(1, Ordering::SeqCst);
    issuer.entered.notify_one();
    issuer.release.notified().await;
    Json(json!({"access_token":"private-http-new-access","refresh_token":"private-http-new-refresh",
        "expires_in":3600,"token_type":"Bearer","scope":"ACCESS_VIEW_MANAGE_MCP_CONTENT"}))
}
async fn mcp(State(issuer): State<Issuer>, headers: HeaderMap, Json(request): Json<Value>) -> Json<Value> {
    issuer.effects.lock().unwrap().push(json!({"id":request["id"],
        "authorization":headers.get("authorization").unwrap().to_str().unwrap(),
        "protocol":headers.get("MCP-Protocol-Version").unwrap().to_str().unwrap(),
        "method":headers.get("Mcp-Method").and_then(|value|value.to_str().ok()),
        "name":headers.get("Mcp-Name").and_then(|value|value.to_str().ok())}));
    Json(json!({"jsonrpc":"2.0","id":request["id"],"result":{"observed":request["id"]}}))
}

async fn call(client: &reqwest::Client, request: Value, version: &str) -> reqwest::Response {
    client.post("http://localhost/mcp").header("MCP-Protocol-Version", version)
        .json(&request).send().await.unwrap()
}

#[tokio::test(flavor="multi_thread", worker_threads=2)]
async fn disconnected_unix_http_call_keeps_rotation_owned_and_drainable() {
    for stop_during_refresh in [false, true] {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let credentials = root.path().join("local-client.json");
        persist(&credentials, &Credentials { client_id:"private-http-client".into(),
            access_token:"private-http-old-access".into(), refresh_token:"private-http-old-refresh".into(),
            expires_at:0, refresh_pending:false, reissue:None }).unwrap();
        let issuer = Issuer { entered:Arc::new(Notify::new()), release:Arc::new(Notify::new()),
            rotations:Arc::new(AtomicUsize::new(0)), effects:Arc::new(Mutex::new(Vec::new())) };
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let (issuer_stop, issuer_stopped) = oneshot::channel();
        let state = issuer.clone();
        let issuer_task = tokio::spawn(async move {
            axum::serve(upstream, Router::new().route("/token", post(token)).route("/mcp", post(mcp)).with_state(state))
                .with_graceful_shutdown(async { let _ = issuer_stopped.await; }).await.unwrap();
        });
        let gateway = Gateway::prepare(&credentials, port).unwrap();
        let work = gateway.state.work.clone();
        let socket = channel(&credentials).unwrap();
        assert_eq!(fs::metadata(Path::new(&socket).parent().unwrap()).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&socket).unwrap().mode() & 0o777, 0o600);
        assert!(Gateway::prepare(&credentials, port).is_err(), "another owner must not replace the active socket");
        let (stop, stopped) = oneshot::channel();
        let gateway_task = tokio::spawn(gateway.serve(async { let _ = stopped.await; }));
        // Raw HTTP makes disconnect explicit, independent of a client's pool.
        let mut stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
        assert_eq!(stream.peer_cred().unwrap().pid(), Some(std::process::id() as i32));
        let body = json!({"jsonrpc":"2.0","id":"cancelled-original","method":"tools/list","params":{}}).to_string();
        stream.write_all(format!("POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), issuer.entered.notified()).await.unwrap();
        assert!(read(&credentials).unwrap().refresh_pending);
        drop(stream);
        // Observe actual request cancellation, while its admitted rotation
        // remains in the owner's registry and the issuer has not replied yet.
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let cancelled = {
                    let state = work.state.lock().unwrap();
                    state.requests.len() == 1 && state.requests.values().all(|control| *control.borrow())
                };
                if cancelled { break; }
                tokio::task::yield_now().await;
            }
        }).await.expect("HTTP disconnect did not cancel its own forwarding request");
        let mut stop = Some(stop);
        if stop_during_refresh {
            stop.take().unwrap().send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if work.state.lock().unwrap().closed { break; }
                    tokio::task::yield_now().await;
                }
            }).await.unwrap();
            assert!(!gateway_task.is_finished(), "shutdown abandoned a token rotation before settlement");
        }
        issuer.release.notify_one();
        tokio::time::timeout(Duration::from_secs(3), work.drain()).await.unwrap();
        let settled = read(&credentials).unwrap();
        assert!(!settled.refresh_pending);
        assert_eq!(settled.access_token, "private-http-new-access");
        assert_eq!(settled.refresh_token, "private-http-new-refresh");
        assert_eq!(issuer.rotations.load(Ordering::SeqCst), 1);
        assert!(issuer.effects.lock().unwrap().is_empty(), "cancelled call was forwarded after token rotation");
        if !stop_during_refresh {
            let client = reqwest::Client::builder().unix_socket(socket.clone()).build().unwrap();
            let response = call(&client, json!({"jsonrpc":"2.0","id":"next","method":"tools/list","params":{}}), "2025-11-25").await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.json::<Value>().await.unwrap()["result"]["observed"], "next");
            assert_eq!(issuer.effects.lock().unwrap()[0]["authorization"], "Bearer private-http-new-access");
            stop.take().unwrap().send(()).unwrap();
        }
        tokio::time::timeout(Duration::from_secs(3), gateway_task).await
            .unwrap_or_else(|_| panic!("gateway did not settle; stop_during_refresh={stop_during_refresh}"))
            .unwrap().unwrap();
        assert!(!Path::new(&socket).exists());
        issuer_stop.send(()).unwrap(); issuer_task.await.unwrap();
    }
}

#[tokio::test(flavor="multi_thread", worker_threads=2)]
async fn unix_http_protocol_is_per_request_and_ambiguous_context_never_forwards() {
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let credentials = root.path().join("local-client.json");
    persist(&credentials, &Credentials { client_id:"private-http-client".into(),
        access_token:"private-http-new-access".into(), refresh_token:"unused-refresh".into(),
        expires_at:u64::MAX, refresh_pending:false, reissue:None }).unwrap();
    let issuer = Issuer { entered:Arc::new(Notify::new()), release:Arc::new(Notify::new()),
        rotations:Arc::new(AtomicUsize::new(0)), effects:Arc::new(Mutex::new(Vec::new())) };
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let (issuer_stop, issuer_stopped) = oneshot::channel();
    let state = issuer.clone();
    let issuer_task = tokio::spawn(async move {
        axum::serve(upstream, Router::new().route("/mcp", post(mcp)).with_state(state))
            .with_graceful_shutdown(async { let _ = issuer_stopped.await; }).await.unwrap();
    });
    let gateway = Gateway::prepare(&credentials, port).unwrap();
    let socket = channel(&credentials).unwrap();
    let (stop, stopped) = oneshot::channel();
    let gateway_task = tokio::spawn(gateway.serve(async { let _ = stopped.await; }));
    let client = reqwest::Client::builder().unix_socket(socket).build().unwrap();
    for (id, version) in [("modern", "2026-07-28"), ("legacy", "2025-11-25")] {
        let response = call(&client, json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":"runner_job_result","arguments":{"job_id":"existing","wait_seconds":0}}}), version).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.json::<Value>().await.unwrap()["id"], id);
    }
    let duplicate = r#"{"jsonrpc":"2.0","id":"duplicate","method":"tools/call","params":{"name":"runner_context_receive","arguments":{"protocol":"runner.context-notify/v1","job_id":"a","job_id":"b","wait_seconds":0}}}"#;
    assert_eq!(client.post("http://localhost/mcp").body(duplicate).send().await.unwrap().status(), StatusCode::BAD_REQUEST);
    assert_eq!(client.get("http://localhost/mcp").send().await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(client.delete("http://localhost/mcp").send().await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(client.get("http://localhost/.well-known/oauth-protected-resource").send().await.unwrap().status(), StatusCode::NOT_FOUND);
    let effects = issuer.effects.lock().unwrap().clone();
    assert_eq!(effects.len(), 2, "invalid or non-MCP request reached the protected gateway");
    assert_eq!(effects[0]["protocol"], "2026-07-28"); assert_eq!(effects[0]["method"], "tools/call");
    assert_eq!(effects[0]["name"], "runner_job_result");
    assert_eq!(effects[1]["protocol"], "2025-11-25"); assert!(effects[1]["method"].is_null());
    stop.send(()).unwrap(); gateway_task.await.unwrap().unwrap();
    issuer_stop.send(()).unwrap(); issuer_task.await.unwrap();
}

#[tokio::test(flavor="multi_thread", worker_threads=2)]
async fn service_drain_polls_token_gateway_and_cancels_incomplete_body() {
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let credentials = root.path().join("local-client.json");
    persist(&credentials, &Credentials { client_id:"private-http-client".into(),
        access_token:"private-http-old-access".into(), refresh_token:"private-http-old-refresh".into(),
        expires_at:0, refresh_pending:false, reissue:None }).unwrap();
    let issuer = Issuer { entered:Arc::new(Notify::new()), release:Arc::new(Notify::new()),
        rotations:Arc::new(AtomicUsize::new(0)), effects:Arc::new(Mutex::new(Vec::new())) };
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway = Gateway::prepare(&credentials, upstream.local_addr().unwrap().port()).unwrap();
    let work = gateway.state.work.clone();
    let socket = channel(&credentials).unwrap();
    let (stop, stopped) = oneshot::channel();
    let private = tokio::spawn(gateway.serve(async { let _ = stopped.await; }));
    let mut complete = tokio::net::UnixStream::connect(&socket).await.unwrap();
    let body = json!({"jsonrpc":"2.0","id":"refresh-owned","method":"tools/list","params":{}}).to_string();
    complete.write_all(format!("POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            // Observe the real refresh connection without accepting it or
            // polling the token gateway. refresh() persists pending before
            // starting this connection, so the strict file read below cannot
            // open the predecessor while persist_at() replaces its pathname.
            let mut ready = libc::pollfd { fd:upstream.as_raw_fd(), events:libc::POLLIN, revents:0 };
            let count = unsafe { libc::poll(&mut ready, 1, 0) };
            if count < 0 {
                assert_eq!(std::io::Error::last_os_error().kind(), std::io::ErrorKind::Interrupted);
            } else if count > 0 {
                assert_eq!(ready.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL), 0);
                if ready.revents & libc::POLLIN != 0 { break; }
            }
            tokio::task::yield_now().await;
        }
    }).await.expect("refresh never reached the still-unpolled token listener");
    assert!(read(&credentials).unwrap().refresh_pending);
    // The token listener is bound but deliberately unpolled. A rotation is
    // already admitted; the service drain must keep this exact future running.
    assert_eq!(issuer.rotations.load(Ordering::SeqCst), 0);
    let mut partial = tokio::net::UnixStream::connect(&socket).await.unwrap();
    partial.write_all(b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999\r\n\r\n{").await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if work.state.lock().unwrap().requests.len() == 2 { break; }
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    stop.send(()).unwrap();
    let shutdown = Arc::new(Notify::new());
    let closing = shutdown.clone();
    let state = issuer.clone();
    issuer.release.notify_one();
    let protected = async move {
        axum::serve(upstream, Router::new().route("/token", post(token)).route("/mcp", post(mcp)).with_state(state))
            .with_graceful_shutdown(async move { closing.notified().await }).await.map_err(|error| error.to_string())
    };
    let private = async move { private.await.map_err(|error| error.to_string())? };
    tokio::time::timeout(Duration::from_secs(3),
        crate::linux_service::drain_local_http(private, protected, shutdown)).await
        .expect("service drain stranded a refresh or incomplete HTTP body").unwrap();
    // Both clients remain open until after drain. Their requests reached no MCP
    // effect, and the independently issued credential pair was retained first.
    assert!(issuer.effects.lock().unwrap().is_empty());
    assert_eq!(issuer.rotations.load(Ordering::SeqCst), 1);
    let settled = read(&credentials).unwrap();
    assert!(!settled.refresh_pending);
    assert_eq!(settled.access_token, "private-http-new-access");
    assert_eq!(settled.refresh_token, "private-http-new-refresh");
    assert!(!Path::new(&socket).exists());
    drop((complete, partial));
}
