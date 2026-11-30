//! Loopback-only DSH Web API adapter; never redirects or uses environment proxies.
use serde_json::{Value, json};
use std::{path::PathBuf, sync::atomic::{AtomicBool, Ordering}, time::{Duration, Instant}};
const CONTRACT: &str = "141eb6fef83422698aef7a981029e843e8161534";
#[derive(Debug)]
enum Error {
    Unavailable(String),
    Transport(String),
    Other(String),
    Stopped(&'static str),
}
impl Error {
    fn message(self) -> String {
        match self {
            Self::Unavailable(s) | Self::Transport(s) | Self::Other(s) => s,
            Self::Stopped(s) => s.into(),
        }
    }
}
// The scheduled caller supplies the original operation control. Direct reads
// retain their existing per-HTTP policy and do not manufacture a job budget.
#[derive(Clone, Copy)]
struct Control<'a> {
    deadline: Instant,
    cancel: &'a AtomicBool,
}
impl Control<'_> {
    fn check(self) -> Result<(), Error> {
        if self.cancel.load(Ordering::SeqCst) {
            return Err(Error::Stopped("native_rpc_outcome_unknown_cancelled"));
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Stopped("native_rpc_outcome_unknown_deadline"));
        }
        Ok(())
    }
    async fn stopped(self) -> Error {
        loop {
            if let Err(error) = self.check() { return error; }
            tokio::time::sleep(self.deadline.saturating_duration_since(Instant::now())
                .min(Duration::from_millis(25))).await;
        }
    }
}
fn check_control(control: Option<Control<'_>>) -> Result<(), Error> {
    control.map_or(Ok(()), Control::check)
}
fn text(p: &Value, k: &str) -> Result<String, String> {
    p[k].as_str()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("{k} must be non-empty text"))
}
fn integer(p: &Value, k: &str, default: i64) -> Result<i64, String> {
    if p[k].is_null() {
        return Ok(default);
    }
    if let Some(i) = p[k].as_i64() {
        return Ok(i);
    }
    if let Some(b) = p[k].as_bool() {
        return Ok(i64::from(b));
    }
    if let Some(n) = p[k].as_f64() {
        if n.is_finite() && n >= i64::MIN as f64 && n < i64::MAX as f64 {
            return Ok(n.trunc() as i64);
        }
    }
    if let Some(s) = p[k].as_str() {
        return s
            .trim()
            .parse()
            .map_err(|_| format!("{k} must be an integer"));
    }
    Err(format!("{k} must be an integer"))
}
pub fn access(method: &str) -> Option<&'static str> {
    match method {
        "dsh.host.describe" | "dsh.session.list" | "dsh.session.history" | "dsh.subagent.list" => {
            Some("read")
        }
        "dsh.session.send"
        | "dsh.session.steer"
        | "dsh.session.cancel"
        | "dsh.subagent.send"
        | "dsh.subagent.interrupt" => Some("write"),
        _ => None,
    }
}
fn request(method: &str, p: &Value) -> Result<(String, Value), String> {
    let mut q = json!({});
    let native = match method {
        "dsh.host.describe" => "host.describe",
        "dsh.session.list" => "session.list",
        "dsh.session.history" => {
            q = json!({"sessionId":text(p,"session_id")?,"maxMessages":integer(p,"max_messages",50)?.clamp(1,200)});
            if !p["before_seq"].is_null() {
                q["beforeSeq"] = json!(integer(p, "before_seq", 0)?)
            }
            "session.history"
        }
        "dsh.subagent.list" => {
            q = json!({"parentSessionId":text(p,"parent_session_id")?});
            "subagent.list"
        }
        "dsh.session.send" | "dsh.session.steer" => {
            q = json!({"sessionId":text(p,"session_id")?,"mode":if method.ends_with("steer"){"steer"}else{"queue"},"content":[{"type":"text","text":text(p,"text")?}]});
            "session.prompt"
        }
        "dsh.session.cancel" => {
            q = json!({"sessionId":text(p,"session_id")?});
            "session.cancel"
        }
        "dsh.subagent.send" | "dsh.subagent.interrupt" => {
            q = json!({"parentSessionId":text(p,"parent_session_id")?,"childSessionId":text(p,"child_session_id")?,"mode":"continuable"});
            if method.ends_with("send") {
                q["content"] = json!([{"type":"text","text":text(p,"text")?}]);
                "subagent.prompt"
            } else {
                "subagent.interrupt"
            }
        }
        _ => return Err("unknown DSH method".into()),
    };
    if matches!(native, "session.prompt" | "subagent.prompt")
        && p["client_time_zone"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    {
        q["clientTimeZone"] = json!(text(p, "client_time_zone")?)
    }
    Ok((native.into(), q))
}
fn envelope(v: Value, id: &str) -> Result<Value, Error> {
    let fail = |s: &str| Error::Other(s.into());
    if !v.is_object() {
        return Err(fail("DSH response is not an object"));
    }
    if v["type"] != "server-response" {
        return Err(fail("DSH response has unexpected envelope type"));
    }
    if v["rpcId"] != id {
        return Err(fail("DSH response rpcId mismatch"));
    }
    let r = &v["result"];
    let ok = r["ok"]
        .as_bool()
        .ok_or_else(|| fail("DSH response has invalid result envelope"))?;
    if !ok {
        return Err(Error::Other(format!(
            "DSH RPC {}: {}",
            r["error"]["code"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("internal"),
            r["error"]["message"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("DSH RPC failure")
        )));
    }
    if !r["value"].is_object() {
        return Err(fail("DSH RPC success value is not an object"));
    }
    Ok(r["value"].clone())
}
fn valid_method(method: &str) -> bool {
    let mut bytes = method.bytes();
    bytes.next().is_some_and(|c| c.is_ascii_lowercase())
        && bytes.all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.')
        && !method.contains("..")
}

#[cfg(test)]
mod method_grammar_tests {
    use super::valid_method;
    #[test]
    fn dsh_method_ascii_grammar() {
        for method in ["a", "abc", "a0_B.c", "z.", "a_", "a.A"] { assert!(valid_method(method), "{method:?}"); }
        for method in ["", "A", "0a", "_a", ".a", "a..b", "a-b", "a/b", "a b", "a\n", "aé", "α"] { assert!(!valid_method(method), "{method:?}"); }
    }
}

async fn raw(
    c: &reqwest::Client,
    port: u16,
    method: &str,
    payload: &Value,
    control: Option<Control<'_>>,
) -> Result<Value, Error> {
    check_control(control)?;
    if !valid_method(method) {
        return Err(Error::Other("invalid DSH method".into()));
    }
    let id = uuid::Uuid::new_v4().to_string();
    let mut r = c
        .post(format!("http://127.0.0.1:{port}/api/{method}"))
        .header("accept", "application/json")
        .json(&json!({"type":"client-request","rpcId":id,"method":method,"payload":payload}))
        .send()
        .await
        .map_err(|e| Error::Transport(e.to_string()))?;
    check_control(control)?;
    if r.status().is_redirection() {
        return Err(Error::Other("DSH redirects are not permitted".into()));
    }
    if !r.status().is_success() {
        return Err(Error::Transport(format!("HTTPError: {}", r.status())));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = r
        .chunk()
        .await
        .map_err(|e| Error::Transport(e.to_string()))?
    {
        if bytes.len() + chunk.len() > 1048576 {
            return Err(Error::Other("DSH response exceeds byte limit".into()));
        }
        check_control(control)?;
        bytes.extend_from_slice(&chunk)
    }
    check_control(control)?;
    let v = serde_json::from_slice(&bytes).map_err(|e| Error::Other(e.to_string()))?;
    envelope(v, &id)
}
fn host_valid(h: &Value) -> bool {
    h["version"].is_string()
        && h["cwd"].is_string()
        && h["home"].is_string()
        && (h["attachedSessions"].is_i64() || h["attachedSessions"].is_boolean())
        && h["canOpenPath"].is_boolean()
}
async fn rpc(method: &str, payload: &Value, p: &Value, control: Option<Control<'_>>) -> Result<Value, Error> {
    check_control(control)?;
    let c = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(2500))
        .build()
        .map_err(|e| Error::Other(e.to_string()))?;
    let explicit = !p["port"].is_null();
    let mut ports = vec![];
    if explicit {
        let n = integer(p, "port", 0).map_err(Error::Other)?;
        if !(1..=65535).contains(&n) {
            return Err(Error::Other("invalid DSH port".into()));
        }
        ports.push(n as u16)
    } else {
        if let Ok(raw) = std::env::var("DSH_WEB_PORT") {
            if let Ok(n) = raw.trim().parse::<u16>() {
                if n > 0 && raw.trim().bytes().all(|b| b.is_ascii_digit()) {
                    ports.push(n)
                }
            }
        }
        if !ports.contains(&3080) {
            ports.push(3080)
        }
    }
    let mut errors = vec![];
    for port in ports {
        check_control(control)?;
        let probe = raw(&c, port, "host.describe", &json!({}), control).await;
        let host = match probe {
            Ok(h) if host_valid(&h) => h,
            Ok(_) => {
                if explicit {
                    return Err(Error::Other(
                        "host.describe did not match DSH host contract".into(),
                    ));
                }
                errors.push(format!("{port}:ValueError"));
                continue;
            }
            Err(e) => {
                if explicit || matches!(&e, Error::Stopped(_)) {
                    return Err(e);
                }
                if matches!(&e,Error::Other(s) if s.starts_with("DSH RPC ")) {
                    return Err(e);
                }
                errors.push(format!(
                    "{port}:{}",
                    if matches!(e, Error::Transport(_)) {
                        "URLError"
                    } else {
                        "ValueError"
                    }
                ));
                continue;
            }
        };
        check_control(control)?;
        if method == "host.describe" {
            return Ok(json!({"port":port,"host":host,"contract_reference":CONTRACT}));
        }
        let value = raw(&c, port, method, payload, control).await?;
        return Ok(
            json!({"port":port,"host_version":host["version"],"method":method,"value":value,"contract_reference":CONTRACT}),
        );
    }
    Err(Error::Unavailable(format!(
        "No validated DSH Web API on loopback ({})",
        if errors.is_empty() {
            "no candidate ports".into()
        } else {
            errors.join(", ")
        }
    )))
}
fn fallback(limit: usize, error: String) -> Result<Value, String> {
    let root = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_default()
        .join(".dsh")
        .join("sessions");
    let mut rows = vec![];
    if root.exists() {
        for e in std::fs::read_dir(&root).map_err(|e| e.to_string())? {
            let e = e.map_err(|e| e.to_string())?;
            let m = e.metadata().map_err(|e| e.to_string())?;
            if m.is_dir() {
                let t: chrono::DateTime<chrono::Utc> =
                    m.modified().map_err(|e| e.to_string())?.into();
                rows.push(json!({"name":e.file_name().to_string_lossy(),"path":e.path().to_string_lossy(),"modified_at":t.to_rfc3339_opts(if t.timestamp_subsec_micros()==0{chrono::SecondsFormat::Secs}else{chrono::SecondsFormat::Micros},false)}))
            }
        }
    }
    rows.sort_by(|a, b| b["modified_at"].as_str().cmp(&a["modified_at"].as_str()));
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    Ok(
        json!({"source":"filesystem-fallback","api_unavailable":error,"root":root.to_string_lossy(),"sessions":rows,"truncated":truncated}),
    )
}
async fn call_inner(method: &str, p: &Value, control: Option<Control<'_>>) -> Result<Value, String> {
    check_control(control).map_err(Error::message)?;
    let (native, payload) = request(method, p)?;
    let limit = integer(p, "limit", 100)?.clamp(1, 500) as usize;
    match rpc(&native, &payload, p, control).await {
        Ok(v) if method == "dsh.session.list" => {
            let items = v["value"]["items"].as_array().cloned().unwrap_or_default();
            Ok(json!({"source":"dsh-web-api","port":v["port"],"host_version":v["host_version"],
                "sessions":items.iter().take(limit).collect::<Vec<_>>(),"truncated":items.len()>limit,
                "contract_reference":CONTRACT}))
        }
        Ok(v) => Ok(v),
        Err(Error::Unavailable(s)) if method == "dsh.session.list" && p["port"].is_null() => {
            check_control(control).map_err(Error::message)?;
            fallback(limit, s)
        }
        Err(e) => Err(e.message()),
    }
}
pub async fn call(method: &str, p: &Value) -> Option<Result<Value, String>> {
    access(method)?;
    Some(call_inner(method, p, None).await)
}
pub(crate) async fn call_controlled(
    method: &str, p: &Value, deadline: Instant, cancel: &AtomicBool,
) -> Result<Value, String> {
    access(method).ok_or("Unknown registered Runner method")?;
    let control = Control { deadline, cancel };
    control.check().map_err(Error::message)?;
    let result = tokio::select! {
        biased;
        error = control.stopped() => Err(error.message()),
        value = call_inner(method, p, Some(control)) => value,
    };
    // A ready response must not turn completion after the original boundary
    // into success. Dropping the other branch settles the local HTTP future.
    control.check().map_err(Error::message)?;
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dsh_write_payloads() {
        let p = json!({"session_id":" s ","text":"hello","client_time_zone":"Asia/Dubai","parent_session_id":"p","child_session_id":"c"});
        let (m, q) = request("dsh.session.steer", &p).unwrap();
        assert_eq!(m, "session.prompt");
        assert_eq!(q["mode"], "steer");
        assert_eq!(q["sessionId"], " s ");
        assert_eq!(q["clientTimeZone"], "Asia/Dubai");
        let (m, q) = request("dsh.subagent.interrupt", &p).unwrap();
        assert_eq!(m, "subagent.interrupt");
        assert_eq!(q["mode"], "continuable");
        assert!(q.get("content").is_none());
        assert!(request("dsh.session.send", &json!({"session_id":"s","text":" "})).is_err());
    }
    #[test]
    fn dsh_envelopes() {
        assert!(
            envelope(
                json!({"type":"server-response","rpcId":"wrong","result":{"ok":true,"value":{}}}),
                "id"
            )
            .is_err()
        );
        assert_eq!(
            envelope(
                json!({"type":"server-response","rpcId":"id","result":{"ok":true,"value":{"x":1}}}),
                "id"
            )
            .unwrap(),
            json!({"x":1})
        );
        assert!(
            envelope(
                json!({"type":"server-response","rpcId":"id","result":{"ok":true,"value":[]}}),
                "id"
            )
            .is_err()
        );
    }
    #[test]
    fn dsh_bounds_access() {
        let (_, q) = request(
            "dsh.session.history",
            &json!({"session_id":"s","max_messages":1000,"before_seq":-2}),
        )
        .unwrap();
        assert_eq!(q["maxMessages"], 200);
        assert_eq!(q["beforeSeq"], -2);
        assert_eq!(access("dsh.session.send"), Some("write"));
        assert_eq!(access("other"), None);
    }
    #[tokio::test]
    async fn dsh_transport_refuses_redirect_and_checks_rpc_id() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (status, body, expected) in [
            ("302 Found", String::new(), "redirects are not permitted"),
            (
                "200 OK",
                json!({"type":"server-response","rpcId":"wrong","result":{"ok":true,"value":{}}})
                    .to_string(),
                "rpcId mismatch",
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut input = vec![0; 16384];
                let _ = stream.read(&mut input).await.unwrap();
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nLocation: http://example.com/\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            });
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let err = raw(&client, port, "session.prompt", &json!({}), None)
                .await
                .unwrap_err()
                .message();
            assert!(err.contains(expected), "{err}");
            server.await.unwrap();
        }
    }
}
