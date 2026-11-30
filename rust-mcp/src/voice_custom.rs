//! Project API custom voice creation and bounded, inaudible preview. Never retries paid sessions.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    future::Future,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use futures_util::{SinkExt, StreamExt};
use tungstenite::{Message, client::IntoClientRequest};
type R<T> = Result<T, String>;
pub const SUPPORT_PROMPT: &str = "A calm, reassuring adult voice for a customer support assistant. Speak with an American English accent, a mid-range pitch, a smooth, warm tone, and a steady, conversational pace.";
const API: &str = "https://api.openai.com/v1";
const WS: &str = "wss://api.openai.com/v1/live/sessions";
fn public_error(s: impl std::fmt::Display) -> String {
    let text = s.to_string();
    let mut result = String::new();
    let mut rest = text.as_str();
    while !rest.is_empty() {
        let bearer = crate::files::ascii_case_prefix(rest, "bearer").and_then(|n| {
            let tail = &rest[n..];
            let spaced = tail.trim_start_matches(crate::char_classes::is_space);
            if spaced.len() == tail.len() { return None; }
            let value_len = spaced.char_indices().take_while(|(_, c)| !crate::char_classes::is_space(*c))
                .map(|(i,c)| i + c.len_utf8()).last().unwrap_or(0);
            (value_len > 0).then_some(n + tail.len() - spaced.len() + value_len)
        });
        let api_key = || crate::files::ascii_case_prefix(rest, "sk-").and_then(|n| {
            let end = rest[n..].char_indices().take_while(|(_, c)| {
                c.is_ascii_digit() || *c == '_' || *c == '-' ||
                    (b'a'..=b'z').any(|b| crate::char_classes::ascii_case_eq(*c,b))
            }).map(|(i,c)| i + c.len_utf8()).last().unwrap_or(0);
            (end > 0).then_some(n + end)
        });
        if let Some(end) = bearer.or_else(api_key) {
            result.push_str("[REDACTED]"); rest = &rest[end..];
        } else {
            let c = rest.chars().next().unwrap(); result.push(c); rest = &rest[c.len_utf8()..];
        }
    }
    result.chars().take(700).collect()
}
pub fn api_key() -> R<String> {
    if let Ok(v) = std::env::var("OPENAI_API_KEY") {
        if !v.trim().is_empty() {
            return Ok(v.trim().into());
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Registry::*;
        for (hive, sub) in [
            (HKEY_CURRENT_USER, "Environment"),
            (
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            ),
        ] {
            let sub: Vec<u16> = sub.encode_utf16().chain(Some(0)).collect();
            let name: Vec<u16> = "OPENAI_API_KEY".encode_utf16().chain(Some(0)).collect();
            let mut bytes = 0u32;
            unsafe {
                if RegGetValueW(
                    hive,
                    sub.as_ptr(),
                    name.as_ptr(),
                    RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut bytes,
                ) == 0
                    && bytes > 0
                {
                    let mut buf = vec![0u16; (bytes as usize + 1) / 2];
                    if RegGetValueW(
                        hive,
                        sub.as_ptr(),
                        name.as_ptr(),
                        RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                        std::ptr::null_mut(),
                        buf.as_mut_ptr().cast(),
                        &mut bytes,
                    ) == 0
                    {
                        let v = String::from_utf16_lossy(&buf)
                            .trim_end_matches('\0')
                            .trim()
                            .to_owned();
                        if !v.is_empty() {
                            return Ok(v);
                        }
                    }
                }
            }
        }
    }
    Err("OPENAI_API_KEY is not configured in the process or Windows user/machine environment; no API request was sent. Codex OAuth is not an API-key fallback.".into())
}
pub fn auth_status() -> Value {
    json!({"api_key_present":api_key().is_ok(),"authentication":"project_api_key","credential_disclosed":false})
}
fn valid_voice(v: &Value) -> bool {
    v["object"] == "audio.voice"
        && v["type"] == "prompt"
        && v["id"].as_str().is_some_and(|id| {
            id.strip_prefix("voice_").is_some_and(|suffix| !suffix.is_empty() &&
                suffix.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-'))
        })
}
#[cfg(test)]
mod parser_regression_tests {
    use super::{public_error, valid_voice};
    use serde_json::json;
    #[test]
    fn public_error_redacts_tokens_before_truncation() {
        for (input, expected) in [
            ("prefix Bearer synthetic-token;tail", "prefix [REDACTED]"),
            ("BEARER\u{2003}synthetic token", "[REDACTED] token"),
            ("xSK-synthetic_123!", "x[REDACTED]!"),
            ("sk-", "sk-"),
            ("ſk-Ksynthetic", "[REDACTED]"),
            ("Bearer ", "Bearer "),
            ("Bearer synthetic sk-synthetic", "[REDACTED] [REDACTED]"),
        ] { assert_eq!(public_error(input), expected, "{input:?}"); }
        let input = format!("{}Bearer synthetic", "é".repeat(699));
        assert_eq!(public_error(input), format!("{}[", "é".repeat(699)));
    }
    #[test]
    fn voice_validation_requires_ascii_identifier_and_fields() {
        for id in ["voice_a", "voice_ABC-0_", "voice_0"] {
            assert!(valid_voice(&json!({"object":"audio.voice","type":"prompt","id":id})), "{id:?}");
        }
        for id in ["voice_", "voice_é", "voice_a\n", "voice_a.b", "Voice_a", "voice_ a"] {
            assert!(!valid_voice(&json!({"object":"audio.voice","type":"prompt","id":id})), "{id:?}");
        }
        assert!(!valid_voice(&json!({"object":"audio.voice","type":"other","id":"voice_a"})));
        assert!(!valid_voice(&json!({"object":"audio.voice","type":"prompt","id":123})));
    }
}
pub fn load_voice(path: &Path) -> R<Value> {
    let v: Value = serde_json::from_slice(
        &fs::read(path).map_err(|e| format!("Cannot read saved voice: {}", public_error(e)))?,
    )
    .map_err(|e| format!("Cannot read saved voice: {}", public_error(e)))?;
    if !valid_voice(&v) {
        return Err(
            "Expected a provider audio.voice response with type=prompt and a voice_ ID".into(),
        );
    }
    Ok(v)
}
fn atomic_json(path: &Path, v: &Value) -> R<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?
    }
    let tmp = path.with_file_name(format!(
        "{}.{}.tmp",
        path.file_name().unwrap().to_string_lossy(),
        uuid::Uuid::new_v4().simple()
    ));
    let result = (|| {
        fs::write(
            &tmp,
            format!(
                "{}\n",
                serde_json::to_string_pretty(v).map_err(|e| e.to_string())?
            ),
        )
        .map_err(|e| e.to_string())?;
        for attempt in 0..5 {
            match replace(&tmp, path) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && attempt < 4 => {
                    std::thread::sleep(Duration::from_millis(20 * (attempt + 1)))
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        unreachable!()
    })();
    let _ = fs::remove_file(tmp);
    result
}
#[cfg(windows)]
fn replace(a: &Path, b: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MoveFileExW};
    let a: Vec<u16> = a.as_os_str().encode_wide().chain(Some(0)).collect();
    let b: Vec<u16> = b.as_os_str().encode_wide().chain(Some(0)).collect();
    if unsafe { MoveFileExW(a.as_ptr(), b.as_ptr(), MOVEFILE_REPLACE_EXISTING) } == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}
#[cfg(not(windows))]
fn replace(a: &Path, b: &Path) -> std::io::Result<()> {
    fs::rename(a, b)
}
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    path.with_file_name(format!(
        "{}{}",
        path.file_stem().unwrap_or_default().to_string_lossy(),
        suffix
    ))
}
fn state_dir() -> PathBuf {
    PathBuf::from(
        std::env::var_os("LOCALAPPDATA").unwrap_or_else(|| "C:/Users/User/AppData/Local".into()),
    )
    .join("codex-voice-port")
}
fn local_path(s: &str) -> R<PathBuf> {
    let s = if s == "~" || s.starts_with("~/") || s.starts_with("~\\") {
        format!(
            "{}{}",
            std::env::var("USERPROFILE")
                .or_else(|_| std::env::var("HOME"))
                .map_err(|e| e.to_string())?,
            &s[1..]
        )
    } else {
        s.into()
    };
    let s = s.replace('\\', "/");
    if s.contains('\0')
        || s.starts_with("//")
        || s.len() < 3
        || !matches!(s.as_bytes()[0], b'C' | b'c' | b'D' | b'd')
        || &s[1..3] != ":/"
    {
        return Err("An absolute local path within C:/D: is required".into());
    }
    let mut parts = Vec::new();
    for part in s[3..].split('/') {
        match part {
            "" | "." => (),
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let normalized = PathBuf::from(format!(
        "{}:/{}",
        s[..1].to_ascii_uppercase(),
        parts.join("/")
    ));
    #[cfg(windows)]
    {
        let mut existing = normalized.clone();
        let mut tail = Vec::new();
        while !existing.exists() {
            let Some(name) = existing.file_name() else {
                return Err("Cannot resolve local path".into());
            };
            tail.push(name.to_owned());
            if !existing.pop() {
                return Err("Cannot resolve local path".into());
            }
        }
        let resolved = fs::canonicalize(existing).map_err(|e| e.to_string())?;
        let raw = resolved.to_string_lossy().replace('\\', "/");
        let raw = raw.strip_prefix("//?/").unwrap_or(&raw);
        if raw.starts_with("UNC/")
            || raw.len() < 3
            || !matches!(raw.as_bytes()[0], b'C' | b'c' | b'D' | b'd')
            || &raw[1..3] != ":/"
        {
            return Err("Path is outside C:/D:".into());
        }
        let mut resolved = PathBuf::from(raw);
        for part in tail.into_iter().rev() {
            resolved.push(part)
        }
        return Ok(resolved);
    }
    #[cfg(not(windows))]
    Ok(normalized)
}
fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .replace('\\', "/")
        .eq_ignore_ascii_case(&b.to_string_lossy().replace('\\', "/"))
}
/// The scheduled native operation owns this control for its entire exchange.
/// Stop forbids new application work; the preview may still settle its existing
/// session for the established three-second finalisation grace before returning.
#[derive(Clone, Copy)]
pub(crate) struct Control<'a> {
    deadline: Instant,
    cancel: &'a AtomicBool,
}
impl<'a> Control<'a> {
    pub(crate) fn new(deadline: Instant, cancel: &'a AtomicBool) -> Self {
        Self { deadline, cancel }
    }
    fn check(self) -> R<()> {
        if self.cancel.load(Ordering::SeqCst) {
            Err("native_rpc_outcome_unknown_cancelled".into())
        } else if Instant::now() >= self.deadline {
            Err("native_rpc_outcome_unknown_deadline".into())
        } else {
            Ok(())
        }
    }
    async fn stopped(self) -> String {
        loop {
            if let Err(error) = self.check() {
                return error;
            }
            tokio::time::sleep(
                self.deadline.saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(25)),
            ).await;
        }
    }
}
fn check(control: Option<Control<'_>>) -> R<()> {
    control.map_or(Ok(()), Control::check)
}
async fn controlled<T>(control: Option<Control<'_>>, work: impl Future<Output = R<T>>) -> R<T> {
    check(control)?;
    if let Some(control) = control {
        tokio::select! {
            biased;
            error = control.stopped() => Err(error),
            result = work => result,
        }
    } else {
        work.await
    }
}
async fn until<T>(deadline: Instant, error: &'static str, work: impl Future<Output = R<T>>) -> R<T> {
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), work)
        .await.map_err(|_| error.to_string())?
}

#[derive(Debug)]
struct ApiError {
    message: String,
    status: Option<u16>,
}
async fn post_voice(body: &Value, key: &str, api: &str) -> Result<Value, ApiError> {
    let mut request = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| ApiError {
            message: public_error(e),
            status: None,
        })?
        .post(format!("{api}/audio/voices"))
        .bearer_auth(key)
        .json(body);
    for (env, header) in [
        ("OPENAI_PROJECT_ID", "OpenAI-Project"),
        ("OPENAI_ORG_ID", "OpenAI-Organization"),
    ] {
        if let Ok(v) = std::env::var(env) {
            if !v.is_empty() {
                request = request.header(header, v)
            }
        }
    }
    let response = request.send().await.map_err(|e| ApiError {
        message: format!("API result unconfirmed: {}", public_error(e)),
        status: None,
    })?;
    let status = response.status();
    let value = response.json::<Value>().await;
    if !status.is_success() {
        let detail = value.unwrap_or(Value::Null);
        return Err(ApiError {
            status: Some(status.as_u16()),
            message: format!(
                "OpenAI HTTP {}: {}: {}",
                status.as_u16(),
                public_error(
                    detail["error"]["code"]
                        .as_str()
                        .or(detail["error"]["type"].as_str())
                        .unwrap_or("request_failed")
                ),
                public_error(detail["error"]["message"].as_str().unwrap_or(""))
            ),
        });
    }
    let v = value.map_err(|e| ApiError {
        message: format!("API result unconfirmed: {}", public_error(e)),
        status: None,
    })?;
    if !v.is_object() {
        return Err(ApiError {
            message: "Unexpected API response; outcome unconfirmed".into(),
            status: None,
        });
    }
    Ok(v)
}
async fn create_voice(output: &Path, name: &str, prompt: &str, control: Option<Control<'_>>) -> R<Value> {
    create_voice_with(output, name, prompt, control, api_key, API).await
}
async fn create_voice_with(
    output: &Path, name: &str, prompt: &str, control: Option<Control<'_>>,
    credentials: impl FnOnce() -> R<String>, api: &str,
) -> R<Value> {
    check(control)?;
    if name.trim().is_empty() || prompt.trim().is_empty() {
        return Err("Nonempty voice name and prompt required".into());
    }
    let body = json!({"type":"prompt","name":name,"prompt":prompt,"model":"auto"});
    let request_file = sibling(output, ".request.json");
    let pending = sibling(output, ".pending.json");
    if output.exists() {
        let saved = load_voice(output)?;
        let prior = if request_file.exists() {
            serde_json::from_slice(&fs::read(&request_file).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?
        } else {
            saved.clone()
        };
        if prior["name"] != name || prior["prompt"] != prompt {
            return Err("Saved voice differs from requested design; it was not overwritten".into());
        }
        return Ok(
            json!({"ok":true,"reused":true,"voice_file":output,"voice_id":saved["id"],"api_request_sent":false}),
        );
    }
    let key = credentials()?;
    check(control)?;
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?
    }
    let mut record=OpenOptions::new().write(true).create_new(true).open(&pending).map_err(|e|if e.kind()==std::io::ErrorKind::AlreadyExists{"An earlier creation is still unconfirmed. Reconcile its saved pending record before creating another voice.".into()}else{e.to_string()})?;
    record.write_all(serde_json::to_string(&json!({"request":body,"created_at":chrono::Utc::now().timestamp_millis() as f64/1000.,"state":"outcome_unconfirmed"})).unwrap().as_bytes()).map_err(|e|e.to_string())?;
    drop(record);
    return settle_creation(
        output,
        &request_file,
        &pending,
        &body,
        if let Some(control) = control {
            tokio::select! {
                biased;
                message = control.stopped() => Err(ApiError { message, status: None }),
                result = post_voice(&body, &key, api) => result,
            }
        } else {
            post_voice(&body, &key, api).await
        },
    );
}
fn settle_creation(
    output: &Path,
    request_file: &Path,
    pending: &Path,
    body: &Value,
    result: Result<Value, ApiError>,
) -> R<Value> {
    let response = match result {
        Ok(v) => v,
        Err(e) => {
            if e.status
                .is_some_and(|s| (400..500).contains(&s) && s != 408)
            {
                let _ = fs::remove_file(&pending);
            }
            return Err(e.message);
        }
    };
    if !valid_voice(&response) {
        return Err(
            "Provider creation response lacked the expected prompt voice ID; do not retry blindly"
                .into(),
        );
    }
    atomic_json(&request_file, &body)?;
    atomic_json(output, &response)?;
    fs::remove_file(pending).map_err(|e| e.to_string())?;
    Ok(
        json!({"ok":true,"reused":false,"voice_file":output,"voice_id":response["id"],"api_request_sent":true}),
    )
}
pub fn live_config(voice: &Value, instructions: &str, pcm: bool) -> Value {
    let mut v = json!({"model":"gpt-live-1","store":false,"instructions":instructions,"audio":{"output":{"voice":{"id":voice["id"]}}},"delegation":{"type":"client"}});
    if pcm {
        v["audio"]["format"] = json!({"type":"audio/pcm","rate":24000})
    }
    v
}
trait Transport {
    async fn send(&mut self, v: Value) -> R<()>;
    async fn recv(&mut self) -> R<Option<Value>>;
    async fn close(&mut self) -> R<()>;
    fn abort(&mut self);
    fn is_open(&self) -> bool;
}
struct Socket(Option<tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>>);
impl Transport for Socket {
    async fn send(&mut self, v: Value) -> R<()> {
        self.0.as_mut().ok_or("Live connection closed")?
            .send(Message::Text(v.to_string().into())).await.map_err(public_error)
    }
    async fn recv(&mut self) -> R<Option<Value>> {
        let ws = self.0.as_mut().ok_or("Live connection closed")?;
        let receive = async {
            loop {
                match ws.next().await {
                    Some(Ok(Message::Text(t))) => {
                        return serde_json::from_str(&t).map(Some).map_err(public_error);
                    }
                    Some(Ok(Message::Binary(b))) => {
                        return serde_json::from_slice(&b).map(Some).map_err(public_error);
                    }
                    Some(Ok(Message::Close(_))) | None => return Err("Live connection closed".into()),
                    Some(Ok(_)) => continue,
                    Some(Err(error)) => return Err(public_error(error)),
                }
            }
        };
        match tokio::time::timeout(Duration::from_millis(100), receive).await {
            Ok(result) => result,
            Err(_) => Ok(None),
        }
    }
    async fn close(&mut self) -> R<()> {
        self.0.as_mut().ok_or("Live connection closed")?.close(None).await.map_err(public_error)
    }
    fn abort(&mut self) {
        // Dropping the exact stream also discards any partially queued frame.
        self.0.take();
    }
    fn is_open(&self) -> bool { self.0.is_some() }
}
async fn send_preview(
    ws: &mut impl Transport,
    value: Value,
    control: Option<Control<'_>>,
    deadline: Instant,
) -> R<()> {
    check(control)?;
    let result = controlled(control, until(deadline, "Live write timed out", ws.send(value))).await;
    if result.is_err() {
        // A cancelled send may already have queued part of the application frame.
        // A later close must not flush that frame as a new prompt/audio effect.
        ws.abort();
    }
    result
}
async fn connect(key: &str, control: Option<Control<'_>>) -> R<Socket> {
    let mut request = WS.into_client_request().map_err(public_error)?;
    request.headers_mut().insert(
        "Authorization",
        format!("Bearer {key}").parse().map_err(public_error)?,
    );
    request.headers_mut().insert("Content-Type", "application/json".parse().unwrap());
    for (env, header) in [
        ("OPENAI_PROJECT_ID", "OpenAI-Project"),
        ("OPENAI_ORG_ID", "OpenAI-Organization"),
    ] {
        if let Ok(v) = std::env::var(env) {
            if !v.is_empty() {
                request.headers_mut().insert(
                    tungstenite::http::header::HeaderName::from_bytes(header.as_bytes()).unwrap(),
                    v.parse().map_err(public_error)?,
                );
            }
        }
    }
    check(control)?;
    // Resolver work remains owned by this native worker/runtime through return.
    // It cannot lead to a new connection once the operation control has stopped.
    let addresses = tokio::net::lookup_host(("api.openai.com", 443)).await.map_err(public_error)?;
    check(control)?;
    let mut stream = None;
    for address in addresses {
        check(control)?;
        let attempt = controlled(control, until(
            Instant::now() + Duration::from_secs(10), "Live connection timed out",
            async { tokio::net::TcpStream::connect(address).await.map_err(public_error) },
        )).await;
        check(control)?;
        if let Ok(connected) = attempt {
            stream = Some(connected);
            break;
        }
    }
    let stream = stream.ok_or("Live connection failed")?;
    handshake(request, stream, control).await
}
async fn handshake(
    request: tungstenite::handshake::client::Request,
    stream: tokio::net::TcpStream,
    control: Option<Control<'_>>,
) -> R<Socket> {
    let (ws, _) = controlled(control, until(
        Instant::now() + Duration::from_secs(10), "Live handshake timed out",
        async { tokio_tungstenite::client_async_tls(request, stream).await.map_err(public_error) },
    )).await?;
    check(control)?;
    Ok(Socket(Some(ws)))
}
fn write_wav(path: &Path, pcm: &[u8]) -> R<()> {
    if pcm.len() > u32::MAX as usize - 36 {
        return Err("Preview audio too large".into());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?
    }
    let mut b = Vec::with_capacity(44 + pcm.len());
    b.extend(b"RIFF");
    b.extend((36 + pcm.len() as u32).to_le_bytes());
    b.extend(b"WAVEfmt ");
    b.extend(16u32.to_le_bytes());
    b.extend(1u16.to_le_bytes());
    b.extend(1u16.to_le_bytes());
    b.extend(24000u32.to_le_bytes());
    b.extend(48000u32.to_le_bytes());
    b.extend(2u16.to_le_bytes());
    b.extend(16u16.to_le_bytes());
    b.extend(b"data");
    b.extend((pcm.len() as u32).to_le_bytes());
    b.extend(pcm);
    fs::write(path, b).map_err(|e| e.to_string())
}
async fn preview_transport(
    ws: &mut impl Transport,
    voice: &Value,
    output: &Path,
    seconds: f64,
    text: &str,
    control: Option<Control<'_>>,
) -> R<Value> {
    let mut pcm = Vec::new();
    let mut transcript = String::new();
    let (mut started, mut finalized) = (false, false);
    let (mut usage, mut selected, mut session_id) = (Value::Null, Value::Null, Value::Null);
    let mut deadline = Instant::now() + Duration::from_secs(20);
    let mut next_audio = Instant::now();
    let silence = STANDARD.encode([0u8; 4800]);
    let mut operation = async {
        send_preview(ws, json!({"type":"session.start","event_id":"preview_start","session":live_config(voice,"Speak the supplied greeting once, then wait silently. Do not delegate this preview.",true)}), control, Instant::now() + Duration::from_secs(10)).await?;
        loop {
            check(control)?;
            let now = Instant::now();
            if now >= deadline { break; }
            if started && now >= next_audio {
                send_preview(ws, json!({"type":"session.input_audio.append","audio":silence}), control, deadline.min(Instant::now() + Duration::from_secs(10))).await?;
                next_audio = now + Duration::from_millis(100);
            }
            let Some(event) = controlled(control, ws.recv()).await? else { continue };
            match event["type"].as_str().unwrap_or("") {
                "session.started" => {
                    started = true;
                    session_id = event["session"]["id"].clone();
                    selected = event["session"]["audio"]["output"]["voice"].clone();
                    if selected != json!({"id":voice["id"]}) {
                        return Err("Provider did not confirm the requested custom voice ID".into());
                    }
                    deadline = Instant::now() + Duration::from_secs_f64(seconds);
                    send_preview(ws, json!({"type":"session.commentary.append","event_id":"preview_greeting","delegation_id":null,"content":text}), control, deadline.min(Instant::now() + Duration::from_secs(10))).await?;
                }
                "session.output_audio.delta" => pcm.extend(
                    STANDARD.decode(event["delta"].as_str().unwrap_or("")).map_err(public_error)?,
                ),
                "session.output_transcript.delta" => {
                    transcript.push_str(event["delta"].as_str().unwrap_or(""));
                }
                "session.usage.updated" => usage = event["usage"].clone(),
                "session.closed" => {
                    finalized = true;
                    usage = event["usage"].clone();
                    break;
                }
                "error" => return Err(public_error(event["error"]["message"].as_str().unwrap_or("Live error"))),
                _ => (),
            }
        }
        Ok::<(), String>(())
    }.await;

    // Stopping application work does not erase accounting for the session that
    // already started. Only close and usage settlement may use this grace. A
    // late session.started cannot trigger commentary or audio in this phase.
    let finalization_deadline = Instant::now() + Duration::from_secs(3);
    if !finalized && ws.is_open() {
        let _ = async {
            send_preview(ws, json!({"type":"session.close"}), None, finalization_deadline).await?;
            while Instant::now() < finalization_deadline {
                if let Some(event) = until(finalization_deadline, "Live finalization timed out", ws.recv()).await? {
                    if operation.is_ok() && event["type"] == "session.output_audio.delta" {
                        match STANDARD.decode(event["delta"].as_str().unwrap_or("")) {
                            Ok(bytes) => pcm.extend(bytes),
                            Err(error) => operation = Err(public_error(error)),
                        }
                    } else if operation.is_ok() && event["type"] == "session.output_transcript.delta" {
                        transcript.push_str(event["delta"].as_str().unwrap_or(""));
                    } else if operation.is_ok() && event["type"] == "error" {
                        operation = Err(public_error(event["error"]["message"].as_str().unwrap_or("Live error")));
                    } else if event["type"] == "session.usage.updated" {
                        usage = event["usage"].clone();
                    } else if event["type"] == "session.closed" {
                        finalized = true;
                        usage = event["usage"].clone();
                        break;
                    }
                }
            }
            Ok::<(), String>(())
        }.await;
    }
    if ws.is_open() {
        let _ = until(finalization_deadline, "Live close timed out", ws.close()).await;
    }
    ws.abort();
    if !pcm.is_empty() && pcm.len() % 2 == 0 {
        write_wav(output, &pcm)?;
    }
    let error = operation.err();
    let result = json!({"ok":started&&finalized&&pcm.iter().any(|b|*b!=0)&&error.is_none(),"voice_id":voice["id"],"selected_voice":selected,"session_id":session_id,"audio_bytes":pcm.len(),"audio_seconds":(pcm.len() as f64/48000.*1000.).round()/1000.,"transcript":transcript,"usage":usage,"finalization_confirmed":finalized,"error":error,"microphone_opened":false,"speaker_opened":false,"audio_file":if pcm.is_empty(){Value::Null}else{json!(output)}});
    atomic_json(&output.with_extension("result.json"), &result)?;
    Ok(result)
}
pub async fn command(params: &Value) -> R<Value> {
    command_inner(params, None).await
}
pub(crate) async fn command_controlled(params: &Value, deadline: Instant, cancel: &AtomicBool) -> R<Value> {
    let control = Control::new(deadline, cancel);
    let result = command_inner(params, Some(control)).await;
    // Ordinary local file/registry work remains owned through return. Check its
    // boundaries too, without claiming that those OS calls can be pre-empted.
    control.check()?;
    result
}
async fn command_inner(params: &Value, control: Option<Control<'_>>) -> R<Value> {
    check(control)?;
    let command = params["command"].as_str().unwrap_or("");
    let target = match params["voice_file"].as_str().filter(|s| !s.is_empty()) {
        Some(p) => local_path(p)?,
        None => state_dir().join("custom-voices/support-assistant/voice.json"),
    };
    match command {
        "inspect-voice" => {
            let mut result = auth_status();
            if target.exists() {
                result["voice"] = load_voice(&target)?
            }
            Ok(result)
        }
        "create-voice" => {
            let output = match params["output"].as_str().filter(|s| !s.is_empty()) {
                Some(p) => local_path(p)?,
                None => target,
            };
            if same_path(&output, &state_dir().join("voice.json")) {
                return Err(
                    "The existing voice.json is a live switch record, not a custom voice asset"
                        .into(),
                );
            }
            {
                let name = match params.get("name") {
                    None => "Support assistant",
                    Some(v) => v
                        .as_str()
                        .ok_or("Nonempty voice name and prompt required")?,
                };
                let prompt = match params.get("prompt") {
                    None | Some(Value::Null) => SUPPORT_PROMPT,
                    Some(v) => v
                        .as_str()
                        .ok_or("Nonempty voice name and prompt required")?,
                };
                create_voice(
                    &output,
                    name,
                    if prompt.is_empty() {
                        SUPPORT_PROMPT
                    } else {
                        prompt
                    },
                    control,
                )
                .await
            }
        }
        "preview" => {
            let seconds = params
                .get("seconds")
                .map(|v| v.as_f64().ok_or("Preview duration must be 1 to 30 seconds"))
                .transpose()?
                .unwrap_or(12.);
            if !(1.0..=30.0).contains(&seconds) {
                return Err("Preview duration must be 1 to 30 seconds".into());
            }
            let voice = load_voice(&target)?;
            let key = api_key()?;
            let output = match params["output"].as_str().filter(|s| !s.is_empty()) {
                Some(p) => local_path(p)?,
                None => target.with_file_name("preview.wav"),
            };
            let text = params["text"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("Hello Issa. I am ready to help.")
                .to_string();
            let mut ws = connect(&key, control).await?;
            let result = preview_transport(&mut ws, &voice, &output, seconds, &text, control).await?;
            if result["ok"] != true {
                return Err(format!(
                    "Preview failed; inspect {}: {}",
                    target.with_file_name("preview.result.json").display(),
                    result["error"].as_str().unwrap_or("None")
                ));
            }
            Ok(result)
        }
        _ => Err(format!("Unsupported custom voice command: {command}")),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    struct Mock {
        frames: VecDeque<Value>,
        sent: Vec<Value>,
        closed: bool,
    }
    impl Transport for Mock {
        async fn send(&mut self, v: Value) -> R<()> {
            self.sent.push(v);
            Ok(())
        }
        async fn recv(&mut self) -> R<Option<Value>> {
            self.frames
                .pop_front()
                .map(Some)
                .ok_or("connection lost".into())
        }
        async fn close(&mut self) -> R<()> {
            self.closed = true;
            Ok(())
        }
        fn abort(&mut self) { self.closed = true; }
        fn is_open(&self) -> bool { !self.closed }
    }
    fn voice() -> Value {
        json!({"object":"audio.voice","type":"prompt","id":"voice_test"})
    }
    fn started(id: &str) -> Value {
        json!({"type":"session.started","session":{"id":"session_test","audio":{"output":{"voice":{"id":id}}}}})
    }
    #[tokio::test]
    async fn voice_custom_preview_pcm_usage_and_wav() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("preview.wav");
        let pcm = [1, 0, 0, 0, 255, 127];
        let mut ws = Mock {
            frames: VecDeque::from(vec![
                started("voice_test"),
                json!({"type":"session.output_audio.delta","delta":STANDARD.encode(pcm)}),
                json!({"type":"session.output_transcript.delta","delta":"Hello"}),
                json!({"type":"session.closed","usage":{"total_tokens":3}}),
            ]),
            sent: vec![],
            closed: false,
        };
        let r = preview_transport(&mut ws, &voice(), &output, 12., "hello", None).await.unwrap();
        assert_eq!(r["ok"], true);
        assert_eq!(r["audio_bytes"], 6);
        assert_eq!(r["transcript"], "Hello");
        assert_eq!(r["usage"]["total_tokens"], 3);
        assert_eq!(&fs::read(&output).unwrap()[44..], &pcm);
        assert!(ws.closed);
        assert_eq!(ws.sent[0]["session"]["audio"]["format"]["rate"], 24000);
        assert!(
            ws.sent
                .iter()
                .any(|v| v["type"] == "session.commentary.append")
        );
        assert!(output.with_extension("result.json").exists())
    }
    #[tokio::test]
    async fn voice_custom_mismatch_closes_and_retains_final_usage() {
        let dir = tempfile::tempdir().unwrap();
        let mut ws = Mock {
            frames: VecDeque::from(vec![
                started("voice_wrong"),
                json!({"type":"session.closed","usage":{"total_tokens":2}}),
            ]),
            sent: vec![],
            closed: false,
        };
        let r =
            preview_transport(&mut ws, &voice(), &dir.path().join("out.wav"), 1., "hello", None).await.unwrap();
        assert_eq!(r["ok"], false);
        assert_eq!(r["finalization_confirmed"], true);
        assert!(
            r["error"]
                .as_str()
                .unwrap()
                .contains("requested custom voice")
        );
        assert!(ws.sent.iter().any(|v| v["type"] == "session.close"));
        assert!(ws.closed)
    }
    #[tokio::test]
    async fn voice_custom_silent_and_truncated_are_not_success() {
        for frames in [
            vec![
                started("voice_test"),
                json!({"type":"session.output_audio.delta","delta":STANDARD.encode([0u8,0])}),
                json!({"type":"session.closed"}),
            ],
            vec![
                started("voice_test"),
                json!({"type":"session.output_audio.delta","delta":"!bad"}),
            ],
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut ws = Mock {
                frames: frames.into(),
                sent: vec![],
                closed: false,
            };
            let r = preview_transport(&mut ws, &voice(), &dir.path().join("out.wav"), 1., "hello", None)
                .await.unwrap();
            assert_eq!(r["ok"], false);
            assert!(ws.closed)
        }
    }
    #[test]
    fn voice_custom_saved_validation_and_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("voice.json");
        atomic_json(&p, &voice()).unwrap();
        assert_eq!(load_voice(&p).unwrap(), voice());
        atomic_json(
            &p,
            &json!({"id":"voice_test","object":"audio.voice","type":"builtin"}),
        )
        .unwrap();
        assert!(load_voice(&p).is_err());
        assert_eq!(public_error("Bearer abc sk-test"), "[REDACTED] [REDACTED]");
        assert!(local_path("//host/share/a").is_err());
        assert!(local_path("E:/file").is_err());
    }
    #[tokio::test]
    async fn voice_custom_reuse_requires_same_design() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("voice.json");
        let mut v = voice();
        v["name"] = json!("Support assistant");
        v["prompt"] = json!(SUPPORT_PROMPT);
        atomic_json(&p, &v).unwrap();
        let r = create_voice(&p, "Support assistant", SUPPORT_PROMPT, None)
            .await
            .unwrap();
        assert_eq!(r["reused"], true);
        assert_eq!(r["api_request_sent"], false);
        assert!(create_voice(&p, "different", SUPPORT_PROMPT, None).await.is_err());
    }
    #[test]
    fn voice_custom_creation_rejection_and_uncertainty_journal() {
        for status in [Some(400), Some(401), Some(408), Some(429), Some(500), None] {
            let dir = tempfile::tempdir().unwrap();
            let output = dir.path().join("voice.json");
            let pending = sibling(&output, ".pending.json");
            let request = sibling(&output, ".request.json");
            fs::write(&pending, b"pending").unwrap();
            let error = ApiError {
                message: "mock rejection".into(),
                status,
            };
            assert!(settle_creation(&output, &request, &pending, &json!({}), Err(error)).is_err());
            let definitive = status.is_some_and(|s| (400..500).contains(&s) && s != 408);
            assert_eq!(pending.exists(), !definitive);
            assert!(!output.exists());
        }
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("voice.json");
        let pending = sibling(&output, ".pending.json");
        let request = sibling(&output, ".request.json");
        fs::write(&pending, b"pending").unwrap();
        assert!(
            settle_creation(
                &output,
                &request,
                &pending,
                &json!({}),
                Ok(json!({"id":"invalid"}))
            )
            .is_err()
        );
        assert!(pending.exists());
        let body = json!({"name":"Support assistant","prompt":SUPPORT_PROMPT});
        let r = settle_creation(&output, &request, &pending, &body, Ok(voice())).unwrap();
        assert_eq!(r["api_request_sent"], true);
        assert!(!pending.exists());
        assert_eq!(load_voice(&output).unwrap(), voice());
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(request).unwrap()).unwrap(),
            body
        );
    }
}

#[cfg(test)]
mod owned_exchange_tests {
    use super::*;
    use std::{io::Read, net::{SocketAddr, TcpListener, TcpStream}, sync::{Arc, mpsc}, thread};

    fn listener() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        (listener, address)
    }
    fn accept(listener: &TcpListener) -> TcpStream {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match listener.accept() {
                Ok((stream, address)) => {
                    assert!(address.ip().is_loopback());
                    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                    return stream;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "private peer was never connected");
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("private accept: {error}"),
            }
        }
    }
    fn read_event(ws: &mut tungstenite::WebSocket<TcpStream>) -> Value {
        serde_json::from_str(ws.read().unwrap().to_text().unwrap()).unwrap()
    }
    fn send_event(ws: &mut tungstenite::WebSocket<TcpStream>, value: Value) {
        ws.send(Message::Text(value.to_string().into())).unwrap();
    }
    fn voice() -> Value {
        json!({"object":"audio.voice","type":"prompt","id":format!("voice_{}",uuid::Uuid::new_v4().simple())})
    }
    fn started(voice: &Value) -> Value {
        json!({"type":"session.started","session":{"id":"private-fixture","audio":{"output":{"voice":{"id":voice["id"]}}}}})
    }
    async fn socket(address: SocketAddr, control: Option<Control<'_>>) -> R<Socket> {
        let stream = tokio::net::TcpStream::connect(address).await.map_err(public_error)?;
        handshake(format!("ws://{address}/private").into_client_request().unwrap(), stream, control).await
    }
    fn drain_close(ws: &mut tungstenite::WebSocket<TcpStream>) -> Vec<Value> {
        let mut frames = Vec::new();
        loop {
            match ws.read() {
                Ok(Message::Text(text)) => frames.push(serde_json::from_str(&text).unwrap()),
                Ok(Message::Close(_)) | Err(tungstenite::Error::ConnectionClosed) => break,
                other => panic!("private close did not settle: {other:?}"),
            }
        }
        frames
    }

    #[tokio::test]
    async fn voice_owned_actual_socket_preserves_normal_tail_output_and_errors() {
      for error_at_close in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("preview.wav");
        let voice = voice();
        let greeting = format!("Private greeting\n{}", uuid::Uuid::new_v4());
        let transcript = format!("Private transcript {}", uuid::Uuid::new_v4());
        let pcm = uuid::Uuid::new_v4().as_bytes().to_vec();
        let usage = json!({"total_tokens":17,"private_marker":uuid::Uuid::new_v4().to_string()});
        let tail_error = error_at_close.then(|| format!("Private closing error {}", uuid::Uuid::new_v4()));
        let peer_error = tail_error.clone();
        let (listener, address) = listener();
        let (expected_voice, expected_text, peer_pcm, peer_usage, peer_transcript) =
            (voice.clone(), greeting.clone(), pcm.clone(), usage.clone(), transcript.clone());
        let peer = thread::spawn(move || {
            let mut ws = tungstenite::accept(accept(&listener)).unwrap();
            let start = read_event(&mut ws);
            assert_eq!(start["type"], "session.start");
            assert_eq!(start["session"]["audio"]["output"]["voice"]["id"], expected_voice["id"]);
            assert_eq!(start["session"]["model"], "gpt-live-1");
            assert_eq!(start["session"]["store"], false);
            send_event(&mut ws, started(&expected_voice));
            let greeting = read_event(&mut ws);
            assert_eq!(greeting["type"], "session.commentary.append");
            assert_eq!(greeting["content"], expected_text);
            // Deliberately withhold final output until the normal duration has
            // elapsed and the actual client requests close. Closing may receive
            // the tail of an existing response without starting new work.
            loop {
                let frame = read_event(&mut ws);
                if frame["type"] == "session.close" { break; }
                assert_eq!(frame["type"], "session.input_audio.append");
                let bytes = STANDARD.decode(frame["audio"].as_str().unwrap()).unwrap();
                assert_eq!(bytes, vec![0u8; 4800]);
            }
            send_event(&mut ws, json!({"type":"session.output_audio.delta","delta":STANDARD.encode(peer_pcm)}));
            send_event(&mut ws, json!({"type":"session.output_transcript.delta","delta":peer_transcript}));
            if let Some(error) = peer_error {
                send_event(&mut ws, json!({"type":"error","error":{"message":error}}));
            }
            send_event(&mut ws, json!({"type":"session.closed","usage":peer_usage}));
            assert!(drain_close(&mut ws).is_empty());
        });
        let cancel = AtomicBool::new(false);
        let control = Some(Control::new(Instant::now() + Duration::from_secs(5), &cancel));
        let mut socket = socket(address, control).await.unwrap();
        let result = preview_transport(&mut socket, &voice, &output, 1., &greeting, control).await.unwrap();
        peer.join().unwrap();
        assert!(!socket.is_open());
        assert_eq!(&fs::read(&output).unwrap()[44..], pcm);
        let saved: Value = serde_json::from_slice(&fs::read(output.with_extension("result.json")).unwrap()).unwrap();
        assert_eq!(saved, result);
        assert_eq!(saved["ok"], !error_at_close);
        assert_eq!(saved["error"], json!(tail_error));
        assert_eq!(saved["selected_voice"], json!({"id":voice["id"]}));
        assert_eq!(saved["transcript"], transcript);
        assert_eq!(saved["usage"], usage);
        assert_eq!(saved["finalization_confirmed"], true);
        assert_eq!(saved["microphone_opened"], false);
        assert_eq!(saved["speaker_opened"], false);
      }
    }

    #[tokio::test]
    async fn voice_owned_stop_fences_late_start_but_settles_final_usage() {
        for cancelled in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let output = directory.path().join("preview.wav");
            let voice = voice();
            let greeting = uuid::Uuid::new_v4().to_string();
            let cancel = Arc::new(AtomicBool::new(false));
            let (listener, address) = listener();
            let (expected_voice, peer_cancel) = (voice.clone(), cancel.clone());
            let usage = json!({"total_tokens":3,"marker":uuid::Uuid::new_v4().to_string()});
            let peer_usage = usage.clone();
            let peer = thread::spawn(move || {
                let mut ws = tungstenite::accept(accept(&listener)).unwrap();
                let start = read_event(&mut ws);
                assert_eq!(start["type"], "session.start");
                assert_eq!(start["session"]["audio"]["output"]["voice"]["id"], expected_voice["id"]);
                if cancelled { peer_cancel.store(true, Ordering::SeqCst); }
                // The real close frame establishes that application work stopped
                // before this peer releases its late session.started response.
                let close = read_event(&mut ws);
                assert_eq!(close["type"], "session.close");
                send_event(&mut ws, started(&expected_voice));
                send_event(&mut ws, json!({"type":"session.usage.updated","usage":peer_usage}));
                send_event(&mut ws, json!({"type":"session.closed","usage":peer_usage}));
                assert!(drain_close(&mut ws).is_empty(), "application successor arrived during finalisation");
            });
            let budget = if cancelled { Duration::from_secs(5) } else { Duration::from_millis(200) };
            let control = Some(Control::new(Instant::now() + budget, &cancel));
            let mut socket = socket(address, control).await.unwrap();
            let before = Instant::now();
            let result = preview_transport(&mut socket, &voice, &output, 1., &greeting, control).await.unwrap();
            assert!(before.elapsed() < Duration::from_secs(2));
            peer.join().unwrap();
            assert!(!socket.is_open());
            assert_eq!(result["ok"], false);
            assert_eq!(result["error"], if cancelled { "native_rpc_outcome_unknown_cancelled" } else { "native_rpc_outcome_unknown_deadline" });
            assert_eq!(result["usage"], usage);
            assert_eq!(result["finalization_confirmed"], true);
            assert!(!output.exists());
            let saved: Value = serde_json::from_slice(&fs::read(output.with_extension("result.json")).unwrap()).unwrap();
            assert_eq!(saved, result);
        }
    }

    #[tokio::test]
    async fn voice_owned_handshake_obeys_original_deadline_and_drops_connection() {
        let (listener, address) = listener();
        let peer = thread::spawn(move || {
            let mut stream = accept(&listener);
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                request.push(byte[0]);
            }
            assert!(String::from_utf8(request).unwrap().starts_with("GET /private HTTP/1.1\r\n"));
            // Withhold the HTTP upgrade. No app frame can start, and the owned
            // connection must close without the fixture releasing a response.
            assert_eq!(stream.read(&mut byte).unwrap(), 0);
        });
        let cancel = AtomicBool::new(false);
        let start = Instant::now();
        let result = socket(address, Some(Control::new(start + Duration::from_millis(200), &cancel))).await;
        assert!(matches!(result, Err(ref error) if error == "native_rpc_outcome_unknown_deadline"));
        assert!(start.elapsed() < Duration::from_secs(1));
        peer.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn voice_owned_interrupted_write_does_not_flush_queued_commentary() {
        use std::os::fd::AsRawFd;
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("preview.wav");
        let voice = voice();
        let greeting = format!("{}{}", uuid::Uuid::new_v4(), "q".repeat(4 * 1024 * 1024));
        let (listener, address) = listener();
        let expected_voice = voice.clone();
        let (returned_tx, returned_rx) = mpsc::sync_channel(1);
        let peer = thread::spawn(move || {
            let mut ws = tungstenite::accept(accept(&listener)).unwrap();
            assert_eq!(read_event(&mut ws)["type"], "session.start");
            send_event(&mut ws, started(&expected_voice));
            // Hold the actual receiving socket until the operation has returned.
            returned_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let mut queued = Vec::new();
            let read = ws.get_mut().read_to_end(&mut queued);
            if let Err(error) = read {
                assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
            }
            queued
        });
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let send_bytes: libc::c_int = 4096;
        assert_eq!(unsafe { libc::setsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF,
            (&send_bytes as *const libc::c_int).cast(), std::mem::size_of_val(&send_bytes) as libc::socklen_t) }, 0);
        let cancel = AtomicBool::new(false);
        let control = Some(Control::new(Instant::now() + Duration::from_millis(250), &cancel));
        let mut socket = handshake(format!("ws://{address}/private").into_client_request().unwrap(), stream, control).await.unwrap();
        let result = preview_transport(&mut socket, &voice, &output, 1., &greeting, control).await.unwrap();
        assert_eq!(result["error"], "native_rpc_outcome_unknown_deadline");
        assert_eq!(result["selected_voice"], json!({"id":voice["id"]}));
        assert_eq!(result["finalization_confirmed"], false);
        assert!(!socket.is_open());
        returned_tx.send(()).unwrap();
        let queued = peer.join().unwrap();
        assert!(!queued.is_empty(), "the real commentary write did not start");
        assert!(queued.len() < greeting.len(), "a full queued commentary was flushed after stop");
        assert!(!output.exists());
    }

    fn read_http(stream: &mut TcpStream) -> (String, Value) {
        let mut headers = Vec::new();
        let mut byte = [0u8; 1];
        while !headers.ends_with(b"\r\n\r\n") {
            assert_eq!(stream.read(&mut byte).unwrap(), 1);
            headers.push(byte[0]);
        }
        let headers = String::from_utf8(headers).unwrap();
        let length: usize = headers.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length").then(|| value.trim().parse().unwrap())
        }).unwrap();
        let mut body = vec![0u8; length];
        stream.read_exact(&mut body).unwrap();
        (headers, serde_json::from_slice(&body).unwrap())
    }
    #[test]
    fn voice_owned_creation_stop_preserves_pending_and_refuses_replay() {
        for cancelled in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let output = directory.path().join("voice.json");
            let name = format!("Private {}", uuid::Uuid::new_v4());
            let prompt = format!("Private design {}", uuid::Uuid::new_v4());
            let (listener, address) = listener();
            let (peer_name, peer_prompt) = (name.clone(), prompt.clone());
            let cancel = Arc::new(AtomicBool::new(false));
            let peer_cancel = cancel.clone();
            let (retried_tx, retried_rx) = mpsc::sync_channel(1);
            let peer = thread::spawn(move || {
                let mut stream = accept(&listener);
                let (headers, body) = read_http(&mut stream);
                assert!(headers.starts_with("POST /audio/voices HTTP/1.1\r\n"));
                assert_eq!(body, json!({"type":"prompt","name":peer_name,"prompt":peer_prompt,"model":"auto"}));
                if cancelled { peer_cancel.store(true, Ordering::SeqCst); }
                let mut byte = [0u8; 1];
                assert_eq!(stream.read(&mut byte).unwrap(), 0, "unconfirmed HTTP exchange was not dropped");
                retried_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                assert!(matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock), "pending creation was replayed");
                body
            });
            let api = format!("http://{address}");
            let budget = if cancelled { Duration::from_secs(5) } else { Duration::from_millis(200) };
            let control = Some(Control::new(Instant::now() + budget, &cancel));
            // Match the native entry: its dedicated runtime, including reqwest's
            // local connection task, is dropped before the caller can return.
            let result = {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                runtime.block_on(create_voice_with(&output, &name, &prompt, control, || Ok("private-fixture".into()), &api))
            };
            assert_eq!(result.unwrap_err(), if cancelled { "native_rpc_outcome_unknown_cancelled" } else { "native_rpc_outcome_unknown_deadline" });
            let pending_path = sibling(&output, ".pending.json");
            let pending = fs::read(&pending_path).unwrap();
            assert!(!output.exists());
            let retry = {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                runtime.block_on(create_voice_with(&output, &name, &prompt, None, || Ok("private-fixture".into()), &api))
            };
            assert!(retry.unwrap_err().contains("earlier creation is still unconfirmed"));
            assert_eq!(fs::read(&pending_path).unwrap(), pending);
            retried_tx.send(()).unwrap();
            let actual_request = peer.join().unwrap();
            let saved: Value = serde_json::from_slice(&pending).unwrap();
            assert_eq!(saved["request"], actual_request);
            assert_eq!(saved["state"], "outcome_unconfirmed");
        }
    }
}
