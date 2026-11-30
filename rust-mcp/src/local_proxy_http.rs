//! Concurrent private HTTP frontend for the existing local OAuth client.
//! The protected gateway, credential generation and scheduler remain unchanged.
use crate::{local_credentials::CredentialStore, Result};
use axum::{body::Body, extract::{Request, State}, http::StatusCode,
    response::{IntoResponse, Response}, routing::post, Json, Router};
use serde_json::{json, Value};
use std::{collections::HashMap, future::Future, path::Path, sync::{Arc, Mutex}};
use tokio::sync::{oneshot, watch, Notify};

/// Same private socket directory and owner lock as the native transport. The
/// installation supplies this existing credential path; HTTP callers cannot.
pub(crate) fn channel(credentials: &Path) -> Result<String> {
    if !credentials.is_absolute() { return Err("local_http_credentials_path_required".into()); }
    let binding = credentials.to_str().ok_or("local_http_credentials_path_invalid")?;
    Ok(crate::unix_socket::channel("oauth-http", binding))
}

struct OwnedListener(crate::unix_socket::Listener);
impl axum::serve::Listener for OwnedListener {
    type Io = tokio::net::UnixStream;
    type Addr = ();
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.0.inner.accept().await {
                Ok((stream, _)) if crate::unix_socket::peer(&stream).is_ok() => return (stream, ()),
                Ok(_) => {}, // A rejected peer never reaches HTTP or credentials.
                Err(_) => tokio::time::sleep(std::time::Duration::from_secs(1)).await,
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<()> { Ok(()) }
}

#[derive(Default)]
struct WorkSet {
    closed: bool,
    requests: HashMap<uuid::Uuid, watch::Sender<bool>>,
}
#[derive(Default)]
struct Work {
    state: Mutex<WorkSet>,
    settled: Notify,
}
impl Work {
    fn register(self: &Arc<Self>, control: watch::Sender<bool>) -> Result<Tracked> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.closed { return Err("local_http_stopping".into()); }
        let id = uuid::Uuid::new_v4();
        state.requests.insert(id, control);
        Ok(Tracked { owner: self.clone(), id })
    }
    fn stop(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.closed = true;
        for control in state.requests.values() { let _ = control.send(true); }
    }
    async fn drain(&self) {
        loop {
            let settled = self.settled.notified();
            tokio::pin!(settled);
            // Register before observing the predicate: the last worker may
            // settle between this check and await, and all drainers must wake.
            settled.as_mut().enable();
            if self.state.lock().unwrap_or_else(|error| error.into_inner()).requests.is_empty() { return; }
            settled.await;
        }
    }
}
struct Tracked { owner: Arc<Work>, id: uuid::Uuid }
impl Drop for Tracked {
    fn drop(&mut self) {
        let mut state = self.owner.state.lock().unwrap_or_else(|error| error.into_inner());
        state.requests.remove(&self.id);
        if state.requests.is_empty() { self.owner.settled.notify_waiters(); }
    }
}
struct CancelOnDrop(watch::Sender<bool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) { let _ = self.0.send(true); }
}
struct StopOnDrop(Arc<Work>);
impl Drop for StopOnDrop {
    fn drop(&mut self) { self.0.stop(); }
}

struct Forwarder {
    store: CredentialStore,
    client: reqwest::Client,
    base: String,
    work: Arc<Work>,
}
pub(crate) struct Gateway {
    listener: OwnedListener,
    state: Arc<Forwarder>,
}
impl Gateway {
    /// Prepared before the resident starts its native execution tasks. There is
    /// no TCP listener or caller-supplied upstream/credential choice here.
    pub(crate) fn prepare(credentials: &Path, port: u16) -> Result<Self> {
        if port == 0 { return Err("local_http_port_required".into()); }
        let store = CredentialStore::private(credentials)?;
        let client = reqwest::Client::builder().no_proxy()
            .redirect(reqwest::redirect::Policy::none()).build().map_err(|_| "local_http_client_failed")?;
        let listener = OwnedListener(crate::unix_socket::Listener::bind(&channel(credentials)?)?);
        Ok(Self { listener, state: Arc::new(Forwarder { store, client,
            base: format!("http://127.0.0.1:{port}"), work: Arc::new(Work::default()) }) })
    }

    pub(crate) async fn serve(self, shutdown: impl Future<Output = ()> + Send + 'static) -> Result<()> {
        let work = self.state.work.clone();
        let _lifetime = StopOnDrop(work.clone());
        let closing = work.clone();
        let router = Router::new().route("/mcp", post(forward)).with_state(self.state);
        let result = axum::serve(self.listener, router).with_graceful_shutdown(async move {
            shutdown.await;
            closing.stop();
        }).await;
        work.stop();
        // A dropped HTTP caller only signals cancellation. An already-started
        // token rotation stays owned until the original generation is settled.
        work.drain().await;
        result.map_err(|_| "local_http_listener_failed".into())
    }
}

async fn forward(State(state): State<Arc<Forwarder>>, request: Request) -> Response {
    let (control, mut cancelled) = watch::channel(false);
    let _cancel_on_disconnect = CancelOnDrop(control.clone());
    // Include incomplete bodies in the same shutdown fence. No credential
    // refresh starts until the full, bounded request has passed validation.
    let tracked = match state.work.register(control) {
        Ok(tracked) => tracked,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let (parts, body) = request.into_parts();
    let version = match parts.headers.get("MCP-Protocol-Version") {
        Some(value) => match value.to_str() {
            Ok(value) => value.to_owned(),
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        },
        None => "2025-11-25".to_owned(),
    };
    let limit = rmcp::transport::streamable_http_server::StreamableHttpServerConfig::default().max_request_body_bytes;
    let body = tokio::select! { biased;
        _ = cancelled.wait_for(|value| *value) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        body = axum::body::to_bytes(body, limit) => body,
    };
    let bytes = match body {
        Ok(bytes) => bytes,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    // Inspect original bytes before serde can discard a duplicate target or
    // provenance field. This is the same guard as the existing HTTP/stdio path.
    if crate::context_ingress::validate(&bytes).is_err() {
        return (StatusCode::BAD_REQUEST, Json(crate::context_ingress::invalid_request())).into_response();
    }
    let request: Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(_) => return (StatusCode::BAD_REQUEST,
            Json(json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}))).into_response(),
    };
    let version = if request["method"] == "initialize" {
        request.pointer("/params/protocolVersion").and_then(Value::as_str).unwrap_or(&version).to_owned()
    } else { version };
    let id = request.get("id").cloned();
    // Registration and the shutdown fence share one lock. Even a worker that
    // completes immediately cannot escape tracking or enter after stop begins.
    let (send, receive) = oneshot::channel();
    tokio::spawn(async move {
        let _tracked = tracked;
        let result = crate::local_proxy::forward_controlled(&state.client, &state.base,
            &state.store, &request, &version, cancelled).await;
        let _ = send.send(result);
    });
    match receive.await {
        Ok(Ok(Some(reply))) => Json(reply).into_response(),
        Ok(Ok(None)) if id.is_none() => (StatusCode::ACCEPTED, Body::empty()).into_response(),
        Ok(Ok(None)) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Ok(Err(error)) => match id {
            Some(id) => Json(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":error}})).into_response(),
            None => StatusCode::BAD_GATEWAY.into_response(),
        },
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}

#[cfg(test)]
#[path = "local_proxy_http_tests.rs"]
mod tests;
