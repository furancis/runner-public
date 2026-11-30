//! Observe credential rotation at the HTTP server while a stdio request ends.
use super::*;
use axum::{extract::State, http::{HeaderMap, StatusCode}, response::IntoResponse, routing::post, Form, Json, Router};
use std::{collections::HashMap, future::{Future, IntoFuture}, pin::Pin, sync::{Arc, Mutex, atomic::{AtomicBool, AtomicUsize, Ordering}}, task::{Context, Poll}, time::Duration};
use tokio::{io::{AsyncRead, AsyncWrite, ReadBuf}, sync::{Notify, oneshot}};

#[derive(Default)]
struct Issuer {
    rotated: AtomicBool,
    refreshes: AtomicUsize,
    entered: Notify,
    release: Notify,
    reply_kind: AtomicUsize,
    requests: Mutex<Vec<Value>>,
}
async fn token(State(issuer): State<Arc<Issuer>>, Form(form): Form<HashMap<String, String>>) -> axum::response::Response {
    issuer.refreshes.fetch_add(1, Ordering::SeqCst);
    if issuer.reply_kind.load(Ordering::SeqCst)==4 {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"invalid_grant"}))).into_response();
    }
    if form.get("refresh_token").map(String::as_str) != Some("original-refresh")
        || issuer.rotated.swap(true, Ordering::SeqCst)
    {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"invalid_grant"}))).into_response();
    }
    // The old family is already invalid, independently of response delivery.
    issuer.entered.notify_one();
    issuer.release.notified().await;
    match issuer.reply_kind.load(Ordering::SeqCst) {
        1 => axum::response::Response::builder().header("Content-Type","application/json")
            .body(axum::body::Body::from_stream(futures_util::stream::once(async {
                Err::<String,_>(std::io::Error::new(std::io::ErrorKind::ConnectionReset,"fixture lost token reply"))
            }))).unwrap(),
        2 => (StatusCode::INTERNAL_SERVER_ERROR,Json(serde_json::json!({"error":"unclassified_failure"}))).into_response(),
        3 => Json(serde_json::json!({"access_token":"current-access","refresh_token":"current-refresh","expires_in":"invalid"})).into_response(),
        _ => Json(serde_json::json!({"access_token":"current-access","refresh_token":"current-refresh","expires_in":3600,"token_type":"Bearer","scope":"ACCESS_VIEW_MANAGE_MCP_CONTENT"})).into_response(),
    }
}
async fn mcp(State(issuer): State<Arc<Issuer>>, headers: HeaderMap, Json(request): Json<Value>) -> axum::response::Response {
    if headers.get("authorization").and_then(|value| value.to_str().ok()) != Some("Bearer current-access") {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    issuer.requests.lock().unwrap().push(request.clone());
    if request.get("id").is_none() { return StatusCode::ACCEPTED.into_response(); }
    Json(serde_json::json!({"jsonrpc":"2.0","id":request["id"],"result":"ok"})).into_response()
}
struct Fixture {
    issuer: Arc<Issuer>,
    base: String,
    path: std::path::PathBuf,
    client: reqwest::Client,
    server: tokio::task::JoinHandle<std::io::Result<()>>,
    _directory: tempfile::TempDir,
}
impl Fixture {
    async fn new() -> Self {
        let issuer = Arc::new(Issuer::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(axum::serve(listener, Router::new().route("/token", post(token)).route("/mcp", post(mcp)).with_state(issuer.clone())).into_future());
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("credentials.json");
        // Write the public on-disk contract, not a production Rust struct.
        fs::write(&path, br#"{"client_id":"fixture","access_token":"expired-access","refresh_token":"original-refresh","expires_at":0}"#).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(3)).build().unwrap();
        Self { issuer, base, path, client, server, _directory: directory }
    }
    fn settled(&self) {
        let disk: Value = serde_json::from_slice(&fs::read(&self.path).unwrap()).unwrap();
        assert_eq!(disk["refresh_token"], "current-refresh", "the issuer rotated but the new credentials were lost");
        assert_eq!(disk["access_token"], "current-access");
        assert_eq!(self.issuer.refreshes.load(Ordering::SeqCst), 1, "rotation was repeated");
        assert!(self.issuer.requests.lock().unwrap().iter().all(|request| request["id"] != 41), "cancelled request reached MCP after rotation");
    }
}
impl Drop for Fixture { fn drop(&mut self) { self.server.abort(); } }

const REQUEST: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":41,\"method\":\"tools/call\",\"params\":{\"name\":\"must_not_send\"}}\n";
const CANCEL_AND_FENCE: &[u8] = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":41}}\ninvalid-json\n";

async fn cancelled_rotation(close_input: bool) {
    let fixture = Fixture::new().await;
    let (mut input, receiver) = tokio::io::duplex(4096);
    let (writer, output) = tokio::io::duplex(4096);
    let mut output = tokio::io::BufReader::new(output).lines();
    let frontend = serve_io(&fixture.path, &fixture.base, &fixture.client, tokio::io::BufReader::new(receiver), writer);
    let exercise = async {
        input.write_all(REQUEST).await.unwrap();
        fixture.issuer.entered.notified().await;
        input.write_all(CANCEL_AND_FENCE).await.unwrap();
        // A subsequent parse-error response proves the cancellation was read.
        let fence: Value = serde_json::from_str(&output.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(fence["error"]["code"], -32700);
        if close_input {
            drop(input);
            fixture.issuer.release.notify_one();
        } else {
            fixture.issuer.release.notify_one();
            input.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"tools/list\"}\n").await.unwrap();
            let reply: Value = serde_json::from_str(&output.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(reply["id"], 42);
            assert_eq!(reply["result"], "ok", "an unrelated request lost the shared OAuth credentials: {reply}");
            drop(input);
        }
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(4), async { tokio::join!(frontend, exercise) }).await.unwrap();
    result.unwrap();
    fixture.settled();
}
#[tokio::test]
async fn cancellation_during_rotation_preserves_other_requests() { cancelled_rotation(false).await; }
#[tokio::test]
async fn eof_drains_cancelled_rotation() { cancelled_rotation(true).await; }

struct FailingInput { input: tokio::io::DuplexStream, fail: oneshot::Receiver<()>, observed: Arc<Notify> }
impl AsyncRead for FailingInput {
    fn poll_read(mut self: Pin<&mut Self>, context: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if Pin::new(&mut self.fail).poll(context).is_ready() {
            self.observed.notify_one();
            return Poll::Ready(Err(std::io::Error::other("fixture input failure")));
        }
        Pin::new(&mut self.input).poll_read(context, buffer)
    }
}
struct FailingOutput(Arc<Notify>);
impl AsyncWrite for FailingOutput {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<std::io::Result<usize>> {
        self.0.notify_one();
        Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "fixture output failure")))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> { Poll::Ready(Ok(())) }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> { Poll::Ready(Ok(())) }
}
async fn failed_stdio_drains_rotation(input_failure: bool) {
    let fixture = Fixture::new().await;
    let (mut input, receiver) = tokio::io::duplex(4096);
    let observed = Arc::new(Notify::new());
    let (fail_input, failed) = oneshot::channel();
    let reader = FailingInput { input: receiver, fail: failed, observed: observed.clone() };
    let output: Box<dyn AsyncWrite + Unpin> = if input_failure { Box::new(tokio::io::sink()) } else { Box::new(FailingOutput(observed.clone())) };
    let frontend = serve_io(&fixture.path, &fixture.base, &fixture.client, tokio::io::BufReader::new(reader), output);
    let exercise = async {
        input.write_all(REQUEST).await.unwrap();
        fixture.issuer.entered.notified().await;
        if input_failure { fail_input.send(()).unwrap(); } else {
            input.write_all(b"invalid-json\n").await.unwrap();
            // Keep the input-error trigger alive until the output error occurs.
            observed.notified().await;
            fixture.issuer.release.notify_one();
            drop(fail_input);
            return;
        }
        observed.notified().await;
        fixture.issuer.release.notify_one();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(4), async { tokio::join!(frontend, exercise) }).await.unwrap();
    assert_eq!(result.unwrap_err(), if input_failure { "frontend_input_failed" } else { "frontend_output_failed" });
    fixture.settled();
}
#[tokio::test]
async fn input_error_drains_rotation() { failed_stdio_drains_rotation(true).await; }
#[tokio::test]
async fn output_error_drains_rotation() { failed_stdio_drains_rotation(false).await; }

#[tokio::test]
async fn uncertain_rotation_is_not_automatically_repeated() {
    for reply_kind in [1,2,3] {
        let fixture=Fixture::new().await;
        fixture.issuer.reply_kind.store(reply_kind,Ordering::SeqCst);
        let request=serde_json::json!({"jsonrpc":"2.0","id":42,"method":"tools/list"});
        let first=forward(&fixture.client,&fixture.base,&fixture.path,&request,"2025-11-25");
        let release=async {fixture.issuer.entered.notified().await;fixture.issuer.release.notify_one();};
        let (result,())=tokio::time::timeout(Duration::from_secs(4),async{tokio::join!(first,release)}).await.unwrap();
        // A fresh frontend reads only the durable file. It must not retry the old
        // token merely because an unrelated RPC arrives after the first failed.
        let fresh=reqwest::Client::builder().no_proxy().build().unwrap();
        let later=forward(&fresh,&fixture.base,&fixture.path,&request,"2025-11-25").await;
        assert_eq!(fixture.issuer.refreshes.load(Ordering::SeqCst),1,"unknown rotation was sent again");
        assert_eq!(result.unwrap_err(),"local_oauth_refresh_outcome_unknown_reconnect_required","reply kind {reply_kind}");
        assert_eq!(later.unwrap_err(),"local_oauth_refresh_outcome_unknown_reconnect_required");
        assert!(fixture.issuer.requests.lock().unwrap().is_empty());
        let disk:Value=serde_json::from_slice(&fs::read(&fixture.path).unwrap()).unwrap();
        assert_eq!(disk["refresh_token"],"original-refresh");
    }
}

#[tokio::test]
async fn legacy_credentials_and_conclusive_refusal_remain_retryable() {
    let fixture=Fixture::new().await;
    let credentials=read(&fixture.path).unwrap();
    assert_eq!(credentials.client_id,"fixture");
    assert_eq!(credentials.refresh_token,"original-refresh");
    fixture.issuer.reply_kind.store(4,Ordering::SeqCst);
    let request=serde_json::json!({"jsonrpc":"2.0","id":42,"method":"tools/list"});
    for _ in 0..2 {
        assert_eq!(forward(&fixture.client,&fixture.base,&fixture.path,&request,"2025-11-25").await.unwrap_err(),"local_oauth_refresh_denied");
    }
    assert_eq!(fixture.issuer.refreshes.load(Ordering::SeqCst),2);
    assert!(!fixture.issuer.rotated.load(Ordering::SeqCst));
}

#[tokio::test]
async fn refresh_settles_only_its_original_directory_generation() {
    use std::os::unix::fs::PermissionsExt;
    let fixture=Fixture::new().await;
    // Normal frontends historically accept a private file under a traversable,
    // non-private parent. Recovery's installed-parent policy must not leak here.
    fs::set_permissions(fixture._directory.path(),fs::Permissions::from_mode(0o755)).unwrap();
    let backup=tempfile::tempdir().unwrap();
    let original=fixture._directory.path().to_owned();
    let retained=backup.path().join("retained-generation");
    let (mut input,receiver)=tokio::io::duplex(4096);
    let (writer,output)=tokio::io::duplex(4096);
    let mut output=tokio::io::BufReader::new(output).lines();
    let frontend=serve_io(&fixture.path,&fixture.base,&fixture.client,tokio::io::BufReader::new(receiver),writer);
    let exercise=async {
        input.write_all(REQUEST).await.unwrap();
        fixture.issuer.entered.notified().await;
        // The issuer has already invalidated the original refresh token. Swap
        // the real directory before it delivers the successful replacement.
        fs::rename(&original,&retained).unwrap();
        fs::create_dir(&original).unwrap();
        let replacement=br#"{"client_id":"different-client","access_token":"different-access","refresh_token":"different-refresh","expires_at":18446744073709551615}"#;
        fs::write(&fixture.path,replacement).unwrap();
        fs::set_permissions(&fixture.path,fs::Permissions::from_mode(0o600)).unwrap();
        fixture.issuer.release.notify_one();
        let reply:Value=serde_json::from_str(&output.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(reply["id"],41);
        assert_eq!(reply["error"]["message"],"local_credentials_directory_changed");
        let saved:Value=serde_json::from_slice(&fs::read(retained.join("credentials.json")).unwrap()).unwrap();
        assert_eq!(saved["access_token"],"current-access");
        assert_eq!(saved["refresh_token"],"current-refresh");
        assert_eq!(saved["refresh_pending"],false,"a known successful pair was lost");
        assert!(fs::read(&fixture.path).unwrap()==replacement);
        assert_eq!(fs::read_dir(&original).unwrap().count(),1,"a lock or candidate reached the replacement directory");
        // Both later parallel requests and initialize retain the frontend's
        // original generation rather than adopting the same pathname again.
        for (id,method) in [(42,"tools/list"),(43,"initialize")] {
            input.write_all(format!("{}\n",serde_json::json!({"jsonrpc":"2.0","id":id,"method":method})).as_bytes()).await.unwrap();
            let reply:Value=serde_json::from_str(&output.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(reply["id"],id);
            assert_eq!(reply["error"]["message"],"local_credentials_directory_changed");
        }
        assert!(fixture.issuer.requests.lock().unwrap().is_empty());
        assert_eq!(fixture.issuer.refreshes.load(Ordering::SeqCst),1);
        assert!(fs::read(&fixture.path).unwrap()==replacement);
        fs::remove_dir_all(&original).unwrap();
        fs::rename(&retained,&original).unwrap();
        input.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":44,\"method\":\"tools/list\"}\n").await.unwrap();
        let reply:Value=serde_json::from_str(&output.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(reply["id"],44);assert_eq!(reply["result"],"ok");
        assert_eq!(fixture.issuer.refreshes.load(Ordering::SeqCst),1,"restored generation rotated again");
        drop(input);
    };
    let (result,())=tokio::time::timeout(Duration::from_secs(5),async{tokio::join!(frontend,exercise)}).await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn refused_connection_before_refresh_is_not_uncertain() {
    // After a reboot the service and this frontend start together, so the first
    // refresh can reach a port nobody listens on yet. The refresh token never
    // left this process; that is not an unknown rotation.
    let fixture=Fixture::new().await;
    let closed=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let absent=format!("http://{}",closed.local_addr().unwrap());
    drop(closed);
    let request=serde_json::json!({"jsonrpc":"2.0","id":42,"method":"tools/list"});
    let early=forward(&fixture.client,&absent,&fixture.path,&request,"2025-11-25").await;
    assert_eq!(early.unwrap_err(),"local_runner_unavailable");
    let disk:Value=serde_json::from_slice(&fs::read(&fixture.path).unwrap()).unwrap();
    assert_eq!(disk["refresh_pending"],false,"an unsent refresh left the uncertainty marker");
    assert_eq!(disk["refresh_token"],"original-refresh");
    assert_eq!(fixture.issuer.refreshes.load(Ordering::SeqCst),0);
    // Once the issuer listens, the same file rotates once and the request completes.
    let later=forward(&fixture.client,&fixture.base,&fixture.path,&request,"2025-11-25");
    let release=async {fixture.issuer.entered.notified().await;fixture.issuer.release.notify_one();};
    let (result,())=tokio::time::timeout(Duration::from_secs(4),async{tokio::join!(later,release)}).await.unwrap();
    assert_eq!(result.unwrap().unwrap()["result"],"ok");
    fixture.settled();
}
