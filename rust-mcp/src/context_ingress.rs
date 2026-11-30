//! Validate context-message JSON before an MCP argument map can discard duplicate keys.
use serde::{Deserialize, Deserializer, de::{self, MapAccess, SeqAccess, Visitor}};
use serde_json::Value;
use std::{collections::HashSet, fmt, pin::Pin, task::{Context, Poll}};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, ReadBuf};

const DUPLICATE: &str = "context_duplicate_json_key";

/// Routing information observed from the same raw JSON as RMCP, not identity.
/// Only an authenticated host composition can use it to extend discovery.
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub(crate) struct DiscoveryRequest {pub id:Value}

fn context_request(bytes: &[u8]) -> bool {
    // Do not use Value for route selection: its arbitrary-precision/raw-value
    // magic keys can reinterpret a map that the typed SDK simply ignores.
    // Borrow opaque field bytes and decode only the actual route strings.
    type RawObject<'a> = std::collections::BTreeMap<String, &'a serde_json::value::RawValue>;
    let Ok(root) = serde_json::from_slice::<RawObject<'_>>(bytes) else { return false };
    let text = |raw: Option<&&serde_json::value::RawValue>| raw.and_then(|raw| serde_json::from_str::<String>(raw.get()).ok());
    let context_method = |method: &str| method.starts_with("runner.context.");
    let method = text(root.get("method"));
    if method.as_deref().is_some_and(context_method) {
        return true;
    }
    if method.as_deref() != Some("tools/call") {
        return false;
    }
    let Some(params) = root.get("params").and_then(|raw| serde_json::from_str::<RawObject<'_>>(raw.get()).ok()) else { return false };
    let Some(name) = text(params.get("name")) else { return false };
    if name.starts_with("runner_context_") { return true; }
    if name != "runner_rpc_call" { return false; }
    let Some(args) = params.get("arguments").and_then(|raw| serde_json::from_str::<RawObject<'_>>(raw.get()).ok()) else { return false };
    text(args.get("method")).as_deref().is_some_and(context_method)
}

struct UniqueKeys;
impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Check;
        impl<'de> Visitor<'de> for Check {
            type Value = UniqueKeys;
            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result { formatter.write_str("JSON with unique object keys") }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<UniqueKeys, E> { Ok(UniqueKeys) }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<UniqueKeys, E> { Ok(UniqueKeys) }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<UniqueKeys, E> { Ok(UniqueKeys) }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<UniqueKeys, E> { Ok(UniqueKeys) }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<UniqueKeys, E> { Ok(UniqueKeys) }
            fn visit_unit<E: de::Error>(self) -> Result<UniqueKeys, E> { Ok(UniqueKeys) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<UniqueKeys, A::Error> {
                while sequence.next_element::<UniqueKeys>()?.is_some() {}
                Ok(UniqueKeys)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<UniqueKeys, A::Error> {
                let mut keys = HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !keys.insert(key) { return Err(de::Error::custom(DUPLICATE)); }
                    map.next_value::<UniqueKeys>()?;
                }
                Ok(UniqueKeys)
            }
        }
        deserializer.deserialize_any(Check)
    }
}

/// Only context routes gain the strict rule. The original SDK still owns JSON-RPC parsing.
pub(crate) fn validate(bytes: &[u8]) -> Result<(), &'static str> {
    // AsyncRwTransport accepts a UTF-8 BOM. Inspect the same effective JSON,
    // but retain the original bytes for forwarding.
    let json = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    if !context_request(json) { return Ok(()); }
    serde_json::from_slice::<UniqueKeys>(json).map(|_| ()).map_err(|_| DUPLICATE)
}

pub(crate) fn invalid_request() -> Value {
    // A duplicated envelope id is ambiguous too; never choose one of its values.
    serde_json::json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":DUPLICATE}})
}

#[cfg(target_os = "linux")]
pub(crate) async fn http(
    axum::extract::State(limit): axum::extract::State<usize>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use futures_util::StreamExt;
    use axum::{body::Body, http::StatusCode, response::Response};
    if request.method() != axum::http::Method::POST { return next.run(request).await; }
    let (mut parts, body) = request.into_parts();
    let mut stream = body.into_data_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            return Response::builder().status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::from("Failed to read request body")).unwrap();
        };
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Response::builder().status(StatusCode::PAYLOAD_TOO_LARGE)
                .body(Body::from(format!("Payload Too Large: request body exceeds {limit} bytes"))).unwrap();
        }
        bytes.extend_from_slice(&chunk);
    }
    if validate(&bytes).is_err() {
        return Response::builder().status(StatusCode::BAD_REQUEST)
            .header("Content-Type", "application/json").header("Cache-Control", "no-store")
            .body(Body::from(invalid_request().to_string())).unwrap();
    }
    let json=bytes.strip_prefix(&[0xef,0xbb,0xbf]).unwrap_or(&bytes);
    if let Ok(value)=serde_json::from_slice::<Value>(json) {
        if matches!(value["method"].as_str(),Some("initialize"|"server/discover")) {
            if let Some(id)=value.get("id") {parts.extensions.insert(DiscoveryRequest{id:id.clone()});}
        }
    }
    next.run(axum::extract::Request::from_parts(parts, Body::from(bytes))).await
}

/// A bounded, cancellation-safe prefilter, followed by the unchanged RMCP transport.
pub(crate) struct ContextRead<R> {
    inner: BufReader<R>,
    line: Vec<u8>,
    ready: Vec<u8>,
    offset: usize,
    oversized: bool,
}
impl<R: AsyncRead> ContextRead<R> {
    fn new(inner: R) -> Self { Self { inner: BufReader::new(inner), line: Vec::new(), ready: Vec::new(), offset: 0, oversized: false } }
}
impl<R: AsyncRead + Unpin> AsyncRead for ContextRead<R> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 { return Poll::Ready(Ok(())); }
        loop {
            if this.offset < this.ready.len() {
                let count = output.remaining().min(this.ready.len() - this.offset);
                output.put_slice(&this.ready[this.offset..this.offset + count]);
                this.offset += count;
                if this.offset == this.ready.len() { this.ready.clear(); this.offset = 0; }
                return Poll::Ready(Ok(()));
            }
            let available = match Pin::new(&mut this.inner).poll_fill_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(bytes)) => bytes,
            };
            if available.is_empty() {
                // RMCP ignores an incomplete trailing line without its delimiter.
                this.line.clear();
                return Poll::Ready(Ok(()));
            }
            let newline = available.iter().position(|byte| *byte == b'\n');
            let count = newline.map_or(available.len(), |index| index + 1);
            let complete = newline.is_some();
            if this.oversized {
                this.ready.extend_from_slice(&available[..count]);
                this.oversized = !complete;
            } else {
                this.line.extend_from_slice(&available[..count]);
                if this.line.len() > rmcp::transport::async_rw::DEFAULT_MAX_LINE_LENGTH {
                    // Preserve the SDK's existing oversize discard and recovery;
                    // never keep buffering an unbounded line in this prefilter.
                    std::mem::swap(&mut this.line, &mut this.ready);
                    this.oversized = !complete;
                } else if complete {
                    if validate(&this.line).is_err() {
                        this.line.clear();
                        // A well-formed invalid frame uses RMCP's existing -32600
                        // response path, retaining its writer and live connection.
                        this.ready.extend_from_slice(b"{}\n");
                    } else {
                        std::mem::swap(&mut this.line, &mut this.ready);
                    }
                }
            }
            Pin::new(&mut this.inner).consume(count);
        }
    }
}

pub(crate) fn server_transport<R, W>(read: R, write: W)
    -> rmcp::transport::async_rw::AsyncRwTransport<rmcp::RoleServer, ContextRead<R>, W>
where R: AsyncRead + Send + Unpin + 'static, W: AsyncWrite + Send + Unpin + 'static {
    rmcp::transport::async_rw::AsyncRwTransport::new_server(ContextRead::new(read), write)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::{ServerHandler, ServiceExt};
    use serde_json::json;
    use std::{path::PathBuf, sync::Arc, time::Duration};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    #[derive(Clone)]
    struct Recorder { database: PathBuf, entered: Arc<tokio::sync::Notify>, release: Arc<tokio::sync::Notify> }
    impl ServerHandler for Recorder {
        async fn call_tool(&self, request: rmcp::model::CallToolRequestParams, _: rmcp::service::RequestContext<rmcp::RoleServer>)
            -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
            let args = Value::Object(request.arguments.unwrap_or_default());
            rusqlite::Connection::open(&self.database).unwrap().execute(
                "INSERT INTO effects(name,payload) VALUES (?1,?2)", [request.name.as_ref(), &args.to_string()]).unwrap();
            if args["hold"] == true { self.entered.notify_one(); self.release.notified().await; }
            let result: rmcp::model::CallToolResult = serde_json::from_value(json!({
                "resultType":"complete","content":[],"isError":false
            })).unwrap();
            Ok(result.into())
        }
    }
    async fn reply<R: AsyncBufRead + Unpin>(lines: &mut tokio::io::Lines<R>) -> Value {
        let line = tokio::time::timeout(Duration::from_secs(5), lines.next_line()).await.unwrap().unwrap().unwrap();
        serde_json::from_str(&line).unwrap()
    }

    #[tokio::test]
    async fn raw_stdio_rejects_duplicate_context_and_preserves_partial_reads_and_legacy() {
        let temp = tempfile::tempdir().unwrap();
        let database = temp.path().join("effects.db");
        rusqlite::Connection::open(&database).unwrap().execute("CREATE TABLE effects(name TEXT,payload TEXT)", []).unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let handler = Recorder { database: database.clone(), entered: entered.clone(), release: release.clone() };
        // A one-byte pipe proves the prefilter consumed part of the next frame
        // before the earlier response cancels RMCP's pending receive future.
        let (server_io, client_io) = tokio::io::duplex(1);
        let (read, write) = tokio::io::split(server_io);
        let server = tokio::spawn(async move { handler.serve(server_transport(read, write)).await.unwrap().waiting().await.unwrap(); });
        let (read, mut write) = tokio::io::split(client_io);
        let mut lines = BufReader::new(read).lines();
        write.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"raw-fixture\",\"version\":\"1\"}}}\n").await.unwrap();
        assert_eq!(reply(&mut lines).await["id"], 0);
        write.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"runner_ping\",\"arguments\":{\"hold\":true}}}\n").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.unwrap();
        let duplicate = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"runner_context_notify\",\"arguments\":{\"target\":{\"binding_id\":\"first\",\"binding_id\":\"second\"}}}}\n";
        let split = duplicate.len() / 2;
        write.write_all(&duplicate[..split]).await.unwrap();
        release.notify_one();
        assert_eq!(reply(&mut lines).await["id"], 1);
        write.write_all(&duplicate[split..]).await.unwrap();
        assert_eq!(reply(&mut lines).await["error"]["code"], -32600);
        for raw in [
            "\u{feff}{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"runner_context_notify\",\"arguments\":{\"origin\":{\"commission_ref\":\"a\",\"commission_ref\":\"b\"}}}}\r\n",
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"runner_rpc_call\",\"arguments\":{\"method\":\"runner.context.notify\",\"params\":{\"message_id\":\"a\",\"message_\\u0069d\":\"b\"}}}}\n",
            "{\"$serde_json::private::Number\":\"0\",\"jsonrpc\":\"2.0\",\"id\":40,\"method\":\"tools/call\",\"params\":{\"name\":\"runner_context_notify\",\"arguments\":{\"message_id\":\"a\",\"message_id\":\"b\"}}}\n",
        ] {
            write.write_all(raw.as_bytes()).await.unwrap();
            assert_eq!(reply(&mut lines).await["error"]["code"], -32600);
        }
        write.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"runner_ping\",\"arguments\":{\"legacy\":1,\"legacy\":2}}}\n").await.unwrap();
        assert_eq!(reply(&mut lines).await["id"], 5);
        let connection = rusqlite::Connection::open(&database).unwrap();
        let effects: Vec<(String, String)> = connection.prepare("SELECT name,payload FROM effects ORDER BY rowid").unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?))).unwrap().map(Result::unwrap).collect();
        assert_eq!(effects.len(), 2);
        assert!(effects.iter().all(|(name, _)| name == "runner_ping"));
        assert_eq!(serde_json::from_str::<Value>(&effects[1].1).unwrap()["legacy"], 2);
        drop(write); drop(lines);
        tokio::time::timeout(Duration::from_secs(5), server).await.unwrap().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn raw_http_rejects_duplicate_context_and_forwards_legacy_bytes_unchanged() {
        use axum::{body::Bytes, extract::State, http::StatusCode, middleware, routing::post};
        async fn persist(State(database): State<PathBuf>, body: Bytes) -> StatusCode {
            rusqlite::Connection::open(database).unwrap().execute("INSERT INTO effects(body) VALUES (?1)", [body.as_ref()]).unwrap();
            StatusCode::OK
        }
        let temp = tempfile::tempdir().unwrap();
        let database = temp.path().join("effects.db");
        rusqlite::Connection::open(&database).unwrap().execute("CREATE TABLE effects(body BLOB)", []).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let limit = rmcp::transport::streamable_http_server::StreamableHttpServerConfig::default().max_request_body_bytes;
        let router = axum::Router::new().route("/mcp", post(persist)).with_state(database.clone())
            .layer(middleware::from_fn_with_state(limit, http));
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move { axum::serve(listener, router).with_graceful_shutdown(async { let _ = stopped.await; }).await.unwrap(); });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://{address}/mcp");
        let bad = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"runner_context_notify","arguments":{"target":{"expected_turn_id":"one","expected_turn_id":"two"}}}}"#;
        let response = client.post(&url).header("Content-Type", "application/json").body(bad).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response.json::<Value>().await.unwrap()["error"]["code"], -32600);
        let connection = rusqlite::Connection::open(&database).unwrap();
        assert_eq!(connection.query_row("SELECT count(*) FROM effects", [], |row| row.get::<_, i64>(0)).unwrap(), 0);
        let legacy = b" { \"jsonrpc\": \"2.0\", \"id\": 2, \"method\": \"tools/call\", \"params\": {\"name\":\"runner_ping\",\"arguments\":{\"old\":1,\"old\":2}} }\r\n";
        assert_eq!(client.post(&url).header("Content-Type", "application/json").body(legacy.to_vec()).send().await.unwrap().status(), StatusCode::OK);
        let saved: Vec<u8> = connection.query_row("SELECT body FROM effects", [], |row| row.get(0)).unwrap();
        assert_eq!(saved, legacy);
        stop.send(()).unwrap(); server.await.unwrap();
    }
}
