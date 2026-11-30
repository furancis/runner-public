//! Read-only port of the installed Windows dot_client.py. No sends or inference.
use crate::dot_contract::HumanSource;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashSet,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

const API: &str = "https://chatgpt.com/backend-api/";
// Retain the recovered client's actual request headers; this is no browser launch.
const USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/143.0.0.0 Safari/537.36";
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RetryAfter {
    DelaySeconds { seconds: u64 },
    At { unix_seconds: u64 },
    Invalid,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Error {
    CredentialsUnavailable,
    NetworkUnavailable,
    InvalidResponse,
    BindingMismatch,
    PaginationCycle {
        pages: usize,
        items_read: usize,
    },
    MessageNotFound,
    NotHumanMessage,
    ClockUnavailable,
    Http {
        status: u16,
        observed_at: u64,
        retry_after: Option<RetryAfter>,
        request_id: Option<String>,
    },
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&serde_json::to_string(self).map_err(|_| std::fmt::Error)?)
    }
}
impl std::error::Error for Error {}
impl From<Error> for String {
    fn from(error: Error) -> Self {
        error.to_string()
    }
}

#[derive(Clone, Serialize)]
pub struct Binding {
    pub dot_id: String,
    pub room_id: String,
    pub root_thread_id: String,
    pub sender_account_user_id: String,
    pub dot_account_user_id: String,
    pub name: Option<String>,
    pub status: Option<String>,
    pub is_paused: Option<bool>,
    pub is_admin_paused: Option<bool>,
    pub is_safety_flagged: Option<bool>,
    pub observed_at: u64,
}
#[derive(Serialize)]
pub struct Inventory {
    pub binding: Binding,
    pub threads: Vec<Value>,
    pub observed_at: u64,
}

#[derive(Deserialize)]
struct AuthStore {
    tokens: Tokens,
}
#[derive(Deserialize)]
struct Tokens {
    access_token: String,
    account_id: String,
}

pub struct Client {
    http: reqwest::Client,
    base: reqwest::Url,
    auth_path: PathBuf,
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| Error::ClockUnavailable)
}
fn scalar(value: &Value, key: &str) -> Result<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.trim().is_empty())
        .map(str::to_owned)
        .ok_or(Error::InvalidResponse)
}
fn flag(value: &Value, key: &str) -> Result<Option<bool>> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        _ => Err(Error::InvalidResponse),
    }
}
fn retry_after(raw: &str) -> RetryAfter {
    let raw = raw.trim();
    if !raw.is_empty() && raw.bytes().all(|v| v.is_ascii_digit()) {
        return raw
            .parse()
            .map(|seconds| RetryAfter::DelaySeconds { seconds })
            .unwrap_or(RetryAfter::Invalid);
    }
    chrono::DateTime::parse_from_rfc2822(raw)
        .ok()
        .and_then(|time| u64::try_from(time.timestamp()).ok())
        .map(|unix_seconds| RetryAfter::At { unix_seconds })
        .unwrap_or(RetryAfter::Invalid)
}
fn validate_binding(
    primary: &Value,
    room: &Value,
    expected_dot_id: Option<&str>,
) -> Result<Binding> {
    let profile = primary.get("profile").ok_or(Error::InvalidResponse)?;
    let dot_id = scalar(profile, "id")?;
    let room_id = scalar(profile, "messaging_room_id")?;
    let root_thread_id = scalar(profile, "active_root_thread_id")?;
    if expected_dot_id.is_some_and(|expected| expected != dot_id)
        || primary.get("selection").is_some_and(|selection| {
            selection
                .get("aeon_id")
                .is_some_and(|id| id != &Value::String(dot_id.clone()))
                || selection
                    .get("messaging_room_id")
                    .is_some_and(|id| id != &Value::String(room_id.clone()))
        })
        || room.get("id") != Some(&Value::String(room_id.clone()))
        || room.get("aeon_id") != Some(&Value::String(dot_id.clone()))
        || room.get("type").and_then(Value::as_str) != Some("DM")
    {
        return Err(Error::BindingMismatch);
    }
    let members = room
        .get("members")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidResponse)?;
    let sender = scalar(room, "creator_account_user_id")?;
    let dot_members = members
        .iter()
        .filter(|member| member.get("aeon_id").and_then(Value::as_str) == Some(dot_id.as_str()))
        .collect::<Vec<_>>();
    if dot_members.len() != 1
        || !members.iter().any(|member| {
            member.get("account_user_id").and_then(Value::as_str) == Some(sender.as_str())
                && matches!(member.get("aeon_id"), None | Some(Value::Null))
        })
    {
        return Err(Error::BindingMismatch);
    }
    let dot_sender = scalar(dot_members[0], "account_user_id")?;
    if dot_sender == sender {
        return Err(Error::BindingMismatch);
    }
    Ok(Binding {
        dot_id,
        room_id,
        root_thread_id,
        sender_account_user_id: sender,
        dot_account_user_id: dot_sender,
        name: profile
            .get("display_name")
            .and_then(Value::as_str)
            .map(str::to_owned),
        status: profile
            .get("status")
            .and_then(Value::as_str)
            .map(str::to_owned),
        is_paused: flag(profile, "is_paused")?,
        is_admin_paused: flag(profile, "is_admin_paused")?,
        is_safety_flagged: flag(profile, "isSafetyFlagged")?,
        observed_at: now()?,
    })
}
fn page<'a>(value: &'a Value, cursor_name: &str) -> Result<(&'a Vec<Value>, Option<String>)> {
    let items = value
        .get("items")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidResponse)?;
    let cursor = match value.get(cursor_name) {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) if value.is_empty() => None,
        Some(Value::String(value)) => Some(value.clone()),
        _ => return Err(Error::InvalidResponse),
    };
    Ok((items, cursor))
}
fn source_message(binding: &Binding, message_id: &str, message: &Value) -> Result<HumanSource> {
    if message.get("id").and_then(Value::as_str) != Some(message_id)
        || message.get("account_user_id").and_then(Value::as_str)
            != Some(binding.sender_account_user_id.as_str())
        || message.get("deleted_at").is_some_and(|v| !v.is_null())
    {
        return Err(Error::NotHumanMessage);
    }
    let instruction = message
        .get("content")
        .and_then(|content| content.get("text"))
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
        .ok_or(Error::NotHumanMessage)?
        .to_owned();
    Ok(HumanSource {
        instruction,
        conversation_id: binding.room_id.clone(),
        message_id: Some(message_id.into()),
    })
}

impl Client {
    pub fn installed() -> Result<Self> {
        let codex = std::env::var_os("CODEX_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".codex")))
            .ok_or(Error::CredentialsUnavailable)?;
        Ok(Self {
            http: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .user_agent(USER_AGENT)
                .build()
                .map_err(|_| Error::NetworkUnavailable)?,
            base: reqwest::Url::parse(API).map_err(|_| Error::NetworkUnavailable)?,
            auth_path: codex.join("auth.json"),
        })
    }
    async fn get(&self, segments: &[&str], query: &[(&str, &str)]) -> Result<Value> {
        // Refreshes and account changes remain in the existing store; no exported copy.
        let credentials: AuthStore = serde_json::from_slice(
            &std::fs::read(&self.auth_path).map_err(|_| Error::CredentialsUnavailable)?,
        )
        .map_err(|_| Error::CredentialsUnavailable)?;
        if credentials.tokens.access_token.is_empty() || credentials.tokens.account_id.is_empty() {
            return Err(Error::CredentialsUnavailable);
        }
        let mut bearer = reqwest::header::HeaderValue::from_str(&format!(
            "Bearer {}",
            credentials.tokens.access_token
        ))
        .map_err(|_| Error::CredentialsUnavailable)?;
        bearer.set_sensitive(true);
        let mut account = reqwest::header::HeaderValue::from_str(&credentials.tokens.account_id)
            .map_err(|_| Error::CredentialsUnavailable)?;
        account.set_sensitive(true);
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| Error::InvalidResponse)?
            .pop_if_empty()
            .extend(segments.iter().copied());
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        let response = self
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, bearer)
            .header("ChatGPT-Account-Id", account)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .send()
            .await
            .map_err(|_| Error::NetworkUnavailable)?;
        if !response.status().is_success() {
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .map(|value| {
                    value
                        .to_str()
                        .map(retry_after)
                        .unwrap_or(RetryAfter::Invalid)
                });
            let request_id = response
                .headers()
                .get("x-request-id")
                .and_then(|value| value.to_str().ok())
                .filter(|value| {
                    !value.is_empty()
                        && value
                            .bytes()
                            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_' | b'.'))
                })
                .map(str::to_owned);
            return Err(Error::Http {
                status: response.status().as_u16(),
                observed_at: now()?,
                retry_after,
                request_id,
            });
        }
        response.json().await.map_err(|_| Error::InvalidResponse)
    }
    pub async fn binding(&self, expected_dot_id: Option<&str>) -> Result<Binding> {
        let primary = self.get(&["tbo", "primary"], &[]).await?;
        let room_id = scalar(
            primary.get("profile").ok_or(Error::InvalidResponse)?,
            "messaging_room_id",
        )?;
        let room = self.get(&["messaging", "rooms", &room_id], &[]).await?;
        validate_binding(&primary, &room, expected_dot_id)
    }
    pub async fn workers(&self, expected_dot_id: Option<&str>) -> Result<Inventory> {
        let binding = self.binding(expected_dot_id).await?;
        let (mut threads, mut cursor, mut seen, mut pages) =
            (Vec::new(), None::<String>, HashSet::new(), 0);
        loop {
            let mut query = vec![("limit", "100"), ("include_hidden", "true")];
            if let Some(cursor) = &cursor {
                query.push(("cursor", cursor));
            }
            let response = self
                .get(&["tbo", &binding.dot_id, "threads"], &query)
                .await?;
            let (items, next) = page(&response, "cursor")?;
            threads.extend(items.iter().cloned());
            pages += 1;
            match next {
                None => break,
                Some(next) if !seen.insert(next.clone()) => {
                    return Err(Error::PaginationCycle {
                        pages,
                        items_read: threads.len(),
                    });
                }
                Some(next) => cursor = Some(next),
            }
        }
        Ok(Inventory {
            binding,
            threads,
            observed_at: now()?,
        })
    }
    pub async fn human_source(
        &self,
        expected_dot_id: &str,
        room_id: &str,
        message_id: &str,
    ) -> Result<HumanSource> {
        self.human_source_with_evidence(expected_dot_id,room_id,message_id).await.map(|(source,_)|source)
    }
    pub(crate) async fn human_source_with_evidence(
        &self,
        expected_dot_id: &str,
        room_id: &str,
        message_id: &str,
    ) -> Result<(HumanSource,Value)> {
        let binding = self.binding(Some(expected_dot_id)).await?;
        if binding.room_id != room_id || message_id.trim().is_empty() {
            return Err(Error::BindingMismatch);
        }
        let (mut cursor, mut seen, mut pages, mut items_read) =
            (None::<String>, HashSet::new(), 0, 0);
        loop {
            let mut query = vec![("limit", "32")];
            if let Some(cursor) = &cursor {
                query.push(("before", cursor));
            }
            let response = self
                .get(&["messaging", "rooms", room_id, "messages"], &query)
                .await?;
            let (items, next) = page(&response, "prev_cursor")?;
            pages += 1;
            items_read += items.len();
            if let Some(message) = items
                .iter()
                .find(|message| message.get("id").and_then(Value::as_str) == Some(message_id))
            {
                let source=source_message(&binding, message_id, message)?;
                let evidence=serde_json::json!({"store":"dot_server_message","room_id":room_id,
                    "message_id":message_id,"record_sha256":crate::scheduler::digest(message).map_err(|_|Error::InvalidResponse)?,
                    "created_at":message.get("created_at").filter(|v|v.is_string() || v.is_number())});
                return Ok((source,evidence));
            }
            match next {
                None => return Err(Error::MessageNotFound),
                Some(next) if !seen.insert(next.clone()) => {
                    return Err(Error::PaginationCycle { pages, items_read });
                }
                Some(next) => cursor = Some(next),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    fn values() -> (Value, Value) {
        (
            json!({"profile":{"id":"dot-profile","messaging_room_id":"room-distinct","active_root_thread_id":"root-distinct","display_name":"Dot","is_paused":true,"is_admin_paused":false,"isSafetyFlagged":false},"selection":{"aeon_id":"dot-profile","messaging_room_id":"room-distinct"}}),
            json!({"id":"room-distinct","aeon_id":"dot-profile","type":"DM","creator_account_user_id":"human-user","members":[{"account_user_id":"human-user","aeon_id":null},{"account_user_id":"dot-user","aeon_id":"dot-profile"}]}),
        )
    }
    async fn server(
        responses: Vec<(u16, Vec<(&'static str, &'static str)>, Value)>,
    ) -> (
        Client,
        tempfile::TempDir,
        tokio::task::JoinHandle<Vec<String>>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            for (status, headers, body) in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).await.unwrap();
                    request.push(byte[0]);
                }
                requests.push(String::from_utf8(request).unwrap());
                let body = serde_json::to_vec(&body).unwrap();
                let extra = headers
                    .iter()
                    .map(|(key, value)| format!("{key}: {value}\r\n"))
                    .collect::<String>();
                stream.write_all(format!("HTTP/1.1 {status} fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",body.len()).as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            }
            requests
        });
        let directory = tempfile::tempdir().unwrap();
        let auth_path = directory.path().join("auth.json");
        std::fs::write(&auth_path,json!({"tokens":{"access_token":"synthetic-only-token","account_id":"synthetic-account"}}).to_string()).unwrap();
        let client = Client {
            http: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            base: reqwest::Url::parse(&format!("http://{address}/backend-api/")).unwrap(),
            auth_path,
        };
        (client, directory, task)
    }
    #[test]
    fn malformed_room_or_spoofed_membership_never_creates_a_binding() {
        let (primary, room) = values();
        let valid = validate_binding(&primary, &room, Some("dot-profile")).unwrap();
        assert_eq!(valid.is_paused, Some(true));
        assert_ne!(valid.dot_id, valid.room_id);
        assert_ne!(valid.room_id, valid.root_thread_id);
        for key in ["id", "aeon_id", "type", "creator_account_user_id"] {
            let mut broken = room.clone();
            broken[key] = json!("spoof");
            assert!(validate_binding(&primary, &broken, None).is_err());
        }
        let mut broken = room.clone();
        broken["members"][1]["aeon_id"] = json!("foreign-dot");
        assert!(validate_binding(&primary, &broken, None).is_err());
        let mut broken = room.clone();
        broken["members"][1]["account_user_id"] = json!("human-user");
        assert!(validate_binding(&primary, &broken, None).is_err());
        let mut broken = room.clone();
        broken["members"]
            .as_array_mut()
            .unwrap()
            .push(room["members"][1].clone());
        assert!(validate_binding(&primary, &broken, None).is_err());
        assert!(validate_binding(&primary, &room, Some("other-dot")).is_err());
    }
    #[tokio::test]
    async fn worker_pages_are_exhausted_and_cycles_fail_without_inventing_a_worker_count() {
        let (primary, room) = values();
        let responses = vec![
            (200, vec![], primary.clone()),
            (200, vec![], room.clone()),
            (200, vec![], json!({"items":[{"id":"one"}],"cursor":"next"})),
            (200, vec![], json!({"items":[{"id":"two"}],"cursor":null})),
        ];
        let (client, _directory, task) = server(responses).await;
        let inventory = client.workers(Some("dot-profile")).await.unwrap();
        assert_eq!(inventory.threads.len(), 2);
        assert_eq!(inventory.binding.is_paused, Some(true));
        let requests = task.await.unwrap();
        assert!(requests[3].contains("cursor=next"));
        let responses = vec![
            (200, vec![], primary),
            (200, vec![], room),
            (
                200,
                vec![],
                json!({"items":[{"id":"one"}],"cursor":"cycle"}),
            ),
            (
                200,
                vec![],
                json!({"items":[{"id":"two"}],"cursor":"cycle"}),
            ),
        ];
        let (client, _directory, task) = server(responses).await;
        assert!(matches!(
            client.workers(None).await,
            Err(Error::PaginationCycle {
                pages: 2,
                items_read: 2
            })
        ));
        task.await.unwrap();
    }
    #[tokio::test]
    async fn source_read_is_independent_paginated_and_preserves_exact_human_words() {
        let (primary, room) = values();
        let text = "  Exact human words\nincluding spacing. ";
        let message = json!({"id":"original-human-message","account_user_id":"human-user","deleted_at":null,
            "created_at":"2026-11-09T10:20:30Z","content":{"text":text}});
        let (client, _directory, task) = server(vec![
            (200, vec![], primary.clone()),
            (200, vec![], room.clone()),
            (200, vec![], json!({"items":[],"prev_cursor":"older"})),
            (
                200,
                vec![],
                json!({"items":[message.clone()],"prev_cursor":null}),
            ),
        ])
        .await;
        let (source,evidence) = client
            .human_source_with_evidence("dot-profile", "room-distinct", "original-human-message")
            .await
            .unwrap();
        assert_eq!(source.instruction, text);
        assert_eq!(evidence["created_at"],"2026-11-09T10:20:30Z");
        assert_eq!(evidence["record_sha256"],crate::scheduler::digest(&message).unwrap());
        assert_eq!(source.conversation_id, "room-distinct");
        assert_eq!(source.message_id.as_deref(), Some("original-human-message"));
        assert!(task.await.unwrap()[3].contains("before=older"));
        let binding = validate_binding(&primary, &room, None).unwrap();
        let mut spoof = message.clone();
        spoof["account_user_id"] = json!("dot-user");
        assert!(matches!(
            source_message(&binding, "original-human-message", &spoof),
            Err(Error::NotHumanMessage)
        ));
        spoof = message;
        spoof["deleted_at"] = json!("deleted");
        assert!(matches!(
            source_message(&binding, "original-human-message", &spoof),
            Err(Error::NotHumanMessage)
        ));
    }
    #[tokio::test]
    async fn http_failures_keep_actual_retry_metadata_without_body_or_redirect() {
        let (client, _directory, task) = server(vec![(
            429,
            vec![("Retry-After", "47"), ("x-request-id", "req_actual")],
            json!({"detail":"synthetic-canary-must-not-appear"}),
        )])
        .await;
        let error = client.binding(None).await.err().unwrap();
        assert!(matches!(
            error,
            Error::Http {
                status: 429,
                retry_after: Some(RetryAfter::DelaySeconds { seconds: 47 }),
                ..
            }
        ));
        assert!(!error.to_string().contains("synthetic-canary"));
        task.await.unwrap();
        let (client, _directory, task) = server(vec![(
            302,
            vec![("Location", "http://127.0.0.1:1/never-follow")],
            json!({}),
        )])
        .await;
        assert!(matches!(
            client.binding(None).await,
            Err(Error::Http { status: 302, .. })
        ));
        task.await.unwrap();
    }
}
