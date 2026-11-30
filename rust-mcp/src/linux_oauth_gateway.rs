//! Linux adaptation of the installed Rust OAuth issuer; no proxy subprocess.
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::HeaderMap,
    response::Response,
    routing::any,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use p256::ecdsa::{VerifyingKey, signature::Verifier};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::os::unix::fs::MetadataExt;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;
#[path = "local_client_reissue.rs"]
mod local_reissue;
pub(crate) use local_reissue::{LocalClientReissuer, Request as LocalReissueRequest, Predecessor as LocalReissuePredecessor};
pub(crate) use local_reissue::{CONTROL as LOCAL_REISSUE_CONTROL, BUDGET as LOCAL_REISSUE_BUDGET, request_for as local_reissue_request_for};
const SCOPE: &str = "ACCESS_VIEW_MANAGE_MCP_CONTENT";
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn secret() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
fn hash(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}
fn equal(left: &str, right: &str) -> bool {
    let left = Sha256::digest(left.as_bytes());
    let right = Sha256::digest(right.as_bytes());
    left.iter()
        .zip(right.iter())
        .fold(0u8, |sum, (left, right)| sum | (left ^ right))
        == 0
}
fn claude_callback(uri: &url::Url) -> bool {
    matches!(uri.host_str(), Some("claude.ai" | "claude.com"))
        && uri.path() == "/api/mcp/auth_callback"
        && uri.query().is_none()
        && uri.fragment().is_none()
}
// This callback belongs to the owner-authorized programmatic cloud client.
// Compare the spelling before URL normalization can accept alternate IP forms.
fn native_callback(value: &str) -> bool {
    let Some(port) = value
        .strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.strip_suffix("/runner/callback"))
    else {
        return false;
    };
    let Ok(number) = port.parse::<u16>() else {
        return false;
    };
    (49152..=65535).contains(&number) && port == number.to_string()
}
fn redirect_allowed(value: &str) -> bool {
    if native_callback(value) {
        return true;
    }
    let Ok(uri) = url::Url::parse(value) else {
        return false;
    };
    uri.scheme() == "https"
        && uri.port_or_known_default() == Some(443)
        && uri.username().is_empty()
        && uri.password().is_none()
        && (matches!(
            uri.host_str(),
            Some(
                "oauth-redirect.googleusercontent.com"
                    | "oauth-redirect-sandbox.googleusercontent.com"
                    | "oauth-redirect-test.googleusercontent.com"
                    | "gemini.google.com"
                    | "accounts.google.com"
            )
        ) || claude_callback(&uri))
}
fn claude_redirect(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|uri| claude_callback(&uri))
}
// Claude requests its own "claudeai" scope, with or without the advertised one; issued tokens still carry SCOPE only.
fn scope_allowed(scope: &str, redirect: &str) -> bool {
    scope == SCOPE
        || claude_redirect(redirect)
            && scope
                .split(' ')
                .filter(|item| !item.is_empty())
                .all(|item| item == SCOPE || item == "claudeai")
}
fn client_label(redirect: &str) -> &'static str {
    if native_callback(redirect) {
        "Runner Cloud"
    } else if claude_redirect(redirect) {
        "Claude"
    } else {
        "Gemini"
    }
}
#[derive(Serialize, Deserialize, Clone)]
struct Client {
    redirects: Vec<String>,
    secret_hash: Option<String>,
    auth_method: String,
}
pub(crate) const CLIENT_CAP: usize = 16;
// A fresh registration gets this long to finish consent before it may give way to another.
const CLIENT_GRACE: u64 = 900;
// Clients that never finished signing in (or whose every token has lapsed), in id order.
// The state file's format is shared with linux_oauth_grants (deny_unknown_fields), so
// registration times live in memory: `fresh` holds this process's recent registrations.
// Loopback clients belong to this machine's own installers and are never chosen.
fn idle_clients(
    data: &Database,
    busy: &std::collections::HashSet<String>,
    fresh: &HashMap<String, u64>,
    at: u64,
) -> Vec<String> {
    let mut idle: Vec<String> = data
        .clients
        .iter()
        .filter(|(id, client)| {
            fresh.get(*id).is_none_or(|issued| issued + CLIENT_GRACE <= at)
                && !busy.contains(*id)
                && !client.redirects.iter().any(|uri| uri.starts_with("http://127.0.0.1:"))
                && !data
                    .tokens
                    .values()
                    .any(|token| &token.client == *id && token.expires > at)
        })
        .map(|(id, _)| id.clone())
        .collect();
    idle.sort();
    idle
}
#[derive(Serialize, Deserialize, Clone)]
struct Token {
    client: String,
    kind: String,
    family: String,
    expires: u64,
}
#[derive(Serialize, Deserialize, Clone)]
struct Database {
    owner_key: String,
    clients: HashMap<String, Client>,
    tokens: HashMap<String, Token>,
    #[serde(default)]
    passkeys: Vec<Passkey>,
}
// id and public_key (SEC1 uncompressed P-256 point) are base64url; rp_id is the host the credential was created on.
#[derive(Serialize, Deserialize, Clone)]
struct Passkey {
    id: String,
    rp_id: String,
    public_key: String,
    count: u32,
}
#[derive(Clone)]
struct Pending {
    client: String,
    redirect: String,
    challenge: String,
    state: String,
    expires: u64,
    csrf: String,
    webauthn: String,
}
struct OAuth {
    path: PathBuf,
    data: Database,
    revision: Vec<u8>,
    parent_identity: (u64, u64),
    pending: HashMap<String, Pending>,
    codes: HashMap<String, Pending>,
    failures: u32,
    reset: u64,
    // Registration time of each client this process registered.
    fresh: HashMap<String, u64>,
}
impl OAuth {
    fn load(path: PathBuf) -> Result<Self, String> {
        let (data, revision) = read_database(&path)?;
        let parent = crate::linux_oauth_grants::open_directory(
            path.parent().ok_or("state_directory_required")?,
        )?
        .metadata()
        .map_err(|_| "issuer_state_unavailable")?;
        Ok(Self {
            path,
            data,
            revision,
            parent_identity: (parent.dev(), parent.ino()),
            pending: HashMap::new(),
            codes: HashMap::new(),
            failures: 0,
            reset: now() + 600,
            fresh: HashMap::new(),
        })
    }
    fn refresh(&mut self) -> Result<(), String> {
        let (data, revision) = read_database(&self.path)?;
        let parent = crate::linux_oauth_grants::open_directory(
            self.path.parent().ok_or("state_directory_required")?,
        )?
        .metadata()
        .map_err(|_| "issuer_state_unavailable")?;
        if self.parent_identity != (parent.dev(), parent.ino())
            || data.owner_key != self.data.owner_key
        {
            self.pending.clear();
            self.codes.clear();
            return Err("issuer_owner_changed".into());
        }
        if revision != self.revision {
            // Existing consent/code state was authorized by the old issuer state.
            // Clear it when owner/client/passkey metadata changes externally.
            if serde_json::to_value(&data.clients).ok()
                != serde_json::to_value(&self.data.clients).ok()
                || serde_json::to_value(&data.passkeys).ok()
                    != serde_json::to_value(&self.data.passkeys).ok()
            {
                self.pending.clear();
                self.codes.clear();
            }
            self.data = data;
            self.revision = revision;
        }
        Ok(())
    }
    fn persist(&self, proposed: &Database) -> Result<Vec<u8>, String> {
        use std::io::Write;
        use std::os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        };
        // Fixed, exclusive candidate name also makes persistence failures retryable.
        // Never open/truncate a candidate owned by another writer.
        let temporary = self.path.with_extension("tmp");
        let parent = crate::linux_oauth_grants::open_directory(
            self.path.parent().ok_or("state_directory_required")?,
        )?;
        let metadata = parent.metadata().map_err(|_| "issuer_state_unavailable")?;
        if self.parent_identity != (metadata.dev(), metadata.ino())
            || metadata.mode() & 0o7777 != 0o700
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err("issuer_owner_changed".into());
        }
        let candidate = std::ffi::CString::new(
            temporary
                .file_name()
                .ok_or("issuer_state_unavailable")?
                .as_bytes(),
        )
        .map_err(|_| "issuer_state_unavailable")?;
        let name = std::ffi::CString::new(
            self.path
                .file_name()
                .ok_or("issuer_state_unavailable")?
                .as_bytes(),
        )
        .map_err(|_| "issuer_state_unavailable")?;
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                candidate.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err("issuer_state_write_failed".into());
        }
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        let result = (|| {
            let bytes = serde_json::to_vec(proposed).map_err(|e| e.to_string())?;
            file.write_all(&bytes)
                .and_then(|_| file.sync_all())
                .map_err(|e| e.to_string())?;
            let (_, current) = read_database(&self.path)?;
            if current != self.revision {
                return Err("issuer_state_changed_retry".into());
            }
            if unsafe {
                libc::renameat(
                    parent.as_raw_fd(),
                    candidate.as_ptr(),
                    parent.as_raw_fd(),
                    name.as_ptr(),
                )
            } != 0
            {
                return Err("issuer_state_write_failed".into());
            }
            // The rename is the commit point. A directory sync cannot roll it back.
            let _ = parent.sync_all();
            Ok(Sha256::digest(&bytes).to_vec())
        })();
        if result.is_err() {
            unsafe {
                libc::unlinkat(parent.as_raw_fd(), candidate.as_ptr(), 0);
            }
        }
        result
    }
    // All persistent mutations run under the OAuth mutex. Publish the proposed
    // database only after its atomic file replacement succeeds; failed writes or
    // renames leave the previous in-memory and persisted state authoritative.
    fn transaction(&mut self, change: impl FnOnce(&mut Database)) -> Result<(), String> {
        let mut proposed = self.data.clone();
        change(&mut proposed);
        let revision = self.persist(&proposed)?;
        self.data = proposed;
        self.revision = revision;
        Ok(())
    }
    fn issue(&mut self, client: &str, family: Option<String>) -> Result<Value, String> {
        self.issue_registered(client, family, None)
    }
    fn issue_registered(
        &mut self,
        client: &str,
        family: Option<String>,
        registration: Option<Client>,
    ) -> Result<Value, String> {
        let family = family.unwrap_or_else(secret);
        let access = secret();
        let refresh = secret();
        self.transaction(|data| {
            if let Some(registration) = registration {
                data.clients.insert(client.into(), registration);
            }
            data.tokens
                .retain(|_, token| token.expires > now() && token.family != family);
            for (raw, kind, lifetime) in [(&access, "access", 3600), (&refresh, "refresh", 2592000)]
            {
                data.tokens.insert(
                    hash(raw),
                    Token {
                        client: client.into(),
                        kind: kind.into(),
                        family: family.clone(),
                        expires: now() + lifetime,
                    },
                );
            }
        })?;
        Ok(
            json!({"access_token":access,"refresh_token":refresh,"token_type":"Bearer","expires_in":3600,"scope":SCOPE}),
        )
    }
}
#[derive(Clone)]
struct App {
    base: String,
    oauth: Arc<Mutex<OAuth>>,
    passkey_origins: Vec<String>,
}
fn response(status: u16, body: impl Into<Body>, content_type: &str) -> Response {
    Response::builder()
        .status(status)
        .header("Content-Type", content_type)
        .header("Cache-Control", "no-store")
        .header("Referrer-Policy", "same-origin")
        .header(
            "Content-Security-Policy",
            "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        )
        .body(body.into())
        .unwrap()
}
fn json_response(status: u16, body: Value) -> Response {
    response(status, body.to_string(), "application/json")
}
fn fail(status: u16, error: &str) -> Response {
    json_response(status, json!({"error":error}))
}
fn form(raw: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(raw.as_bytes())
        .into_owned()
        .collect()
}
fn escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
fn client_auth(
    oauth: &OAuth,
    headers: &HeaderMap,
    fields: &HashMap<String, String>,
) -> Option<String> {
    let mut id = fields.get("client_id").cloned().unwrap_or_default();
    let mut password = fields.get("client_secret").cloned().unwrap_or_default();
    let mut basic = false;
    if let Some(value) = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Basic "))
    {
        let decoded = String::from_utf8(STANDARD.decode(value).ok()?).ok()?;
        let (client, key) = decoded.split_once(':')?;
        id = client.into();
        password = key.into();
        basic = true;
    }
    let client = oauth.data.clients.get(&id)?;
    let valid = match client.auth_method.as_str() {
        "none" => !basic && password.is_empty(),
        "client_secret_basic" => {
            basic
                && client
                    .secret_hash
                    .as_ref()
                    .is_some_and(|expected| equal(expected, &hash(&password)))
        }
        _ => {
            !basic
                && client
                    .secret_hash
                    .as_ref()
                    .is_some_and(|expected| equal(expected, &hash(&password)))
        }
    };
    valid.then_some(id)
}
// WebAuthn: the client data must name an accepted origin; its host is the relying party.
fn passkey_client(app: &App, raw: &[u8], kind: &str, challenge: &str) -> Option<String> {
    let value: Value = serde_json::from_slice(raw).ok()?;
    let origin = value["origin"].as_str()?;
    if value["type"] != kind
        || !value["challenge"]
            .as_str()
            .is_some_and(|value| equal(value, challenge))
        || value["crossOrigin"].as_bool() == Some(true)
        || !app.passkey_origins.iter().any(|allowed| allowed == origin)
    {
        return None;
    }
    url::Url::parse(origin).ok()?.host_str().map(str::to_owned)
}
// Returns (flags, signature counter) once the RP-ID hash matches and user presence and verification are both set.
fn passkey_data(data: &[u8], rp: &str) -> Option<(u8, u32)> {
    if data.len() < 37 || data[..32] != Sha256::digest(rp.as_bytes())[..] || data[32] & 0x05 != 0x05
    {
        return None;
    }
    Some((data[32], u32::from_be_bytes(data[33..37].try_into().ok()?)))
}
fn decoded(fields: &HashMap<String, String>, name: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(fields.get(name)?).ok()
}
fn passkey_register(
    app: &App,
    pending: &Pending,
    fields: &HashMap<String, String>,
) -> Option<Passkey> {
    use ciborium::Value as Cbor;
    let rp = passkey_client(
        app,
        &decoded(fields, "client_data")?,
        "webauthn.create",
        &pending.webauthn,
    )?;
    let object: Cbor = ciborium::from_reader(decoded(fields, "attestation")?.as_slice()).ok()?;
    let data = object
        .as_map()?
        .iter()
        .find(|(key, _)| key.as_text() == Some("authData"))?
        .1
        .as_bytes()?
        .clone();
    let (flags, count) = passkey_data(&data, &rp)?;
    if flags & 0x40 == 0 || data.len() < 55 {
        return None;
    }
    let length = u16::from_be_bytes([data[53], data[54]]) as usize;
    let end = 55 + length;
    if length == 0 || length > 1023 || data.len() <= end {
        return None;
    }
    let key: Cbor = ciborium::from_reader(&data[end..]).ok()?;
    let entries = key.as_map()?;
    let field = |label: i128| {
        entries
            .iter()
            .find(|(key, _)| {
                key.as_integer()
                    .is_some_and(|value| i128::from(value) == label)
            })
            .map(|(_, value)| value)
    };
    let integer = |label: i128| field(label).and_then(Cbor::as_integer).map(i128::from);
    if integer(1) != Some(2) || integer(3) != Some(-7) || integer(-1) != Some(1) {
        return None;
    }
    let (x, y) = (field(-2)?.as_bytes()?, field(-3)?.as_bytes()?);
    if x.len() != 32 || y.len() != 32 {
        return None;
    }
    let mut point = vec![4u8];
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    VerifyingKey::from_sec1_bytes(&point).ok()?;
    Some(Passkey {
        id: URL_SAFE_NO_PAD.encode(&data[55..end]),
        rp_id: rp,
        public_key: URL_SAFE_NO_PAD.encode(point),
        count,
    })
}
fn passkey_approve(
    app: &App,
    oauth: &mut OAuth,
    pending: &Pending,
    fields: &HashMap<String, String>,
) -> Option<()> {
    let id = fields.get("credential")?;
    let index = oauth
        .data
        .passkeys
        .iter()
        .position(|passkey| equal(&passkey.id, id))?;
    let passkey = oauth.data.passkeys[index].clone();
    let client = decoded(fields, "client_data")?;
    if passkey_client(app, &client, "webauthn.get", &pending.webauthn)? != passkey.rp_id {
        return None;
    }
    let data = decoded(fields, "authenticator_data")?;
    let (_, count) = passkey_data(&data, &passkey.rp_id)?;
    let key =
        VerifyingKey::from_sec1_bytes(&URL_SAFE_NO_PAD.decode(&passkey.public_key).ok()?).ok()?;
    let signature = p256::ecdsa::Signature::from_der(&decoded(fields, "signature")?).ok()?;
    let mut message = data;
    message.extend_from_slice(&Sha256::digest(&client));
    key.verify(&message, &signature).ok()?;
    // Synced passkeys (1Password) report 0; any authenticator that counts must move forward.
    if (count != 0 || passkey.count != 0) && count <= passkey.count {
        return None;
    }
    oauth
        .transaction(|data| data.passkeys[index].count = count)
        .ok()
}
// A local process grants one passkey enrolment by naming the pending consent: {"transaction_sha256", "expires" <= now+600}.
fn passkey_grant(path: &std::path::Path, transaction: &str) -> bool {
    private_read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .is_some_and(|grant| {
            grant["transaction_sha256"]
                .as_str()
                .is_some_and(|value| equal(value, &hash(transaction)))
                && grant["expires"]
                    .as_u64()
                    .is_some_and(|expires| expires > now() && expires <= now() + 600)
        })
}
const CONSENT_SCRIPT: &str = r#"(()=>{const form=document.getElementById('consent'),status=document.getElementById('status'),use=document.getElementById('use-passkey'),create=document.getElementById('new-passkey'),key=document.getElementById('owner-key');
const config=JSON.parse(document.getElementById('passkey-config').textContent);
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const bytes=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const set=(name,value)=>{form.elements[name].value=value;};
const mine=config.credentials.filter(c=>c.rp===location.hostname).map(c=>({type:'public-key',id:bytes(c.id)}));
if(!window.PublicKeyCredential||!navigator.credentials){create.hidden=true;return;}
const send=action=>{set('action',action);key.required=false;status.textContent='Approving...';form.submit();};
async function approve(){status.textContent='Waiting for your passkey...';
try{const c=await navigator.credentials.get({publicKey:{challenge:bytes(config.challenge),rpId:location.hostname,allowCredentials:mine,userVerification:'required',timeout:120000}});
set('credential',b64(c.rawId));set('client_data',b64(c.response.clientDataJSON));set('authenticator_data',b64(c.response.authenticatorData));set('signature',b64(c.response.signature));send('passkey');}
catch(e){status.textContent='Passkey not used ('+e.name+'). Approve with passkey to retry, or use the connection key.';}}
async function enroll(){status.textContent=key.value?'Creating a passkey...':'Creating a passkey (needs the connection key above or a local grant)...';
try{const c=await navigator.credentials.create({publicKey:{challenge:bytes(config.challenge),rp:{id:location.hostname,name:'Rust Runner'},user:{id:bytes(config.user),name:'rust-runner-owner',displayName:'Rust Runner owner'},pubKeyCredParams:[{type:'public-key',alg:-7}],authenticatorSelection:{residentKey:'required',requireResidentKey:true,userVerification:'required'},attestation:'none',excludeCredentials:mine,timeout:120000}});
set('client_data',b64(c.response.clientDataJSON));set('attestation',b64(c.response.attestationObject));send('register');}
catch(e){status.textContent='Passkey not created ('+e.name+').';}}
create.addEventListener('click',enroll);
if(mine.length){use.hidden=false;use.addEventListener('click',approve);approve();}})();"#;
async fn endpoint(State(app): State<App>, request: Request) -> Response {
    handle_request(app, request).await
}
async fn handle_request(app: App, request: Request) -> Response {
    let path = request.uri().path().to_string();
    let method = request.method().as_str().to_string();
    let query = form(request.uri().query().unwrap_or(""));
    let headers = request.headers().clone();
    if headers
        .get("origin")
        .is_some_and(|origin| origin.to_str().ok() != Some(app.base.as_str()))
    {
        return fail(403, "invalid_origin");
    }
    let bytes = match axum::body::to_bytes(request.into_body(), 1024 * 1024).await {
        Ok(bytes) => bytes,
        Err(_) => return fail(413, "request_limit"),
    };
    let raw = String::from_utf8_lossy(&bytes);
    let fields = form(&raw);
    if path == "/.well-known/oauth-protected-resource/mcp"
        || path == "/.well-known/oauth-protected-resource"
    {
        return json_response(
            200,
            json!({"resource":format!("{}/mcp",app.base),"authorization_servers":[app.base],"scopes_supported":[SCOPE],"bearer_methods_supported":["header"],"resource_name":"Runner"}),
        );
    }
    if path == "/.well-known/oauth-authorization-server" {
        return json_response(
            200,
            json!({"issuer":app.base,"authorization_endpoint":format!("{}/authorize",app.base),"token_endpoint":format!("{}/token",app.base),"registration_endpoint":format!("{}/register",app.base),"revocation_endpoint":format!("{}/revoke",app.base),"scopes_supported":[SCOPE],"response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["client_secret_post","client_secret_basic","none"]}),
        );
    }
    let mut oauth = app.oauth.lock().await;
    if oauth.refresh().is_err() {
        return fail(503, "issuer_state_unavailable");
    }
    oauth.pending.retain(|_, pending| pending.expires > now());
    oauth.codes.retain(|_, pending| pending.expires > now());
    if path == "/register" && method == "POST" {
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            return fail(400, "invalid_client_metadata");
        };
        let Some(redirects) = value["redirect_uris"].as_array() else {
            return fail(400, "invalid_redirect_uri");
        };
        if redirects.is_empty()
            || redirects.len() > 12
            || !redirects
                .iter()
                .all(|uri| uri.as_str().is_some_and(redirect_allowed))
        {
            return fail(400, "invalid_redirect_uri");
        }
        let auth_method = value["token_endpoint_auth_method"]
            .as_str()
            .unwrap_or("client_secret_basic");
        if !["none", "client_secret_post", "client_secret_basic"].contains(&auth_method) {
            return fail(400, "invalid_client_metadata");
        }
        // At the cap, the oldest client that never finished signing in gives way.
        // Clients holding live tokens or mid-consent are never displaced.
        let mut evict = None;
        if oauth.data.clients.len() >= CLIENT_CAP {
            let busy = oauth
                .pending
                .values()
                .chain(oauth.codes.values())
                .map(|pending| pending.client.clone())
                .collect();
            evict = idle_clients(&oauth.data, &busy, &oauth.fresh, now()).into_iter().next();
            if evict.is_none() {
                return fail(400, "invalid_client_metadata");
            }
        }
        let id = secret();
        let password = secret();
        if oauth
            .transaction(|data| {
                if let Some(old) = &evict {
                    data.clients.remove(old);
                    data.tokens.retain(|_, token| &token.client != old);
                }
                data.clients.insert(
                    id.clone(),
                    Client {
                        redirects: redirects
                            .iter()
                            .map(|value| value.as_str().unwrap().into())
                            .collect(),
                        secret_hash: (auth_method != "none").then(|| hash(&password)),
                        auth_method: auth_method.into(),
                    },
                );
            })
            .is_err()
        {
            return fail(500, "state_write_failed");
        }
        if let Some(old) = &evict {
            oauth.fresh.remove(old);
        }
        oauth.fresh.insert(id.clone(), now());
        let mut result = json!({"client_id":id,"client_id_issued_at":now(),"redirect_uris":redirects,"token_endpoint_auth_method":auth_method,"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"scope":SCOPE});
        if auth_method != "none" {
            result["client_secret"] = json!(password);
            result["client_secret_expires_at"] = json!(0);
        }
        return json_response(201, result);
    }
    if path == "/authorize" && method == "GET" {
        let get = |key: &str| query.get(key).cloned().unwrap_or_default();
        let id = get("client_id");
        let redirect = get("redirect_uri");
        let Some(client) = oauth.data.clients.get(&id) else {
            return fail(400, "invalid_client");
        };
        if !client.redirects.contains(&redirect)
            || !redirect_allowed(&redirect)
            || get("response_type") != "code"
            || get("code_challenge_method") != "S256"
            || get("code_challenge").len() != 43
            || !scope_allowed(&get("scope"), &redirect)
            || query
                .get("resource")
                .is_some_and(|resource| resource != &format!("{}/mcp", app.base))
        {
            return fail(400, "invalid_request");
        }
        if oauth.pending.len() >= 128 {
            return fail(429, "authorization_capacity");
        }
        let transaction = secret();
        let pending = Pending {
            client: id,
            redirect,
            challenge: get("code_challenge"),
            state: get("state"),
            expires: now() + 600,
            csrf: secret(),
            webauthn: secret(),
        };
        oauth.pending.insert(transaction.clone(), pending);
        let mut result = response(302, "", "text/plain");
        result.headers_mut().insert(
            "Location",
            format!("{}/consent?transaction={transaction}", app.base)
                .parse()
                .unwrap(),
        );
        return result;
    }
    if path == "/consent" && ["GET", "POST"].contains(&method.as_str()) {
        let transaction = query.get("transaction").cloned().unwrap_or_default();
        let Some(pending) = oauth.pending.get(&transaction).cloned() else {
            return fail(400, "authorization_expired");
        };
        let label = client_label(&pending.redirect);
        if method == "GET" {
            let credentials: Vec<Value> = oauth
                .data
                .passkeys
                .iter()
                .map(|passkey| json!({"id":passkey.id,"rp":passkey.rp_id}))
                .collect();
            let config = json!({"challenge":pending.webauthn,"user":URL_SAFE_NO_PAD.encode(b"rust-runner-owner"),"credentials":credentials}).to_string().replace('<',"\\u003c");
            let nonce = secret();
            let mut result = response(
                200,
                format!(
                    "<!doctype html><html lang=\"en\"><title>Connect {label} to Rust Runner</title><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><h1>Connect {label} to Rust Runner</h1><p>Authorize {label} to use your existing native Rust Runner. Its execution checks remain in place.</p><form id=\"consent\" method=\"post\" action=\"/consent?transaction={}\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"action\" value=\"key\"><input type=\"hidden\" name=\"credential\"><input type=\"hidden\" name=\"client_data\"><input type=\"hidden\" name=\"authenticator_data\"><input type=\"hidden\" name=\"signature\"><input type=\"hidden\" name=\"attestation\"><p><button type=\"button\" id=\"use-passkey\" hidden>Approve with passkey</button></p><p><label for=\"owner-key\">Runner connection key</label> <input id=\"owner-key\" name=\"owner_key\" type=\"password\" required autocomplete=\"off\"><button type=\"submit\">Connect {label}</button></p><p><button type=\"button\" id=\"new-passkey\">Set up a passkey</button></p><p id=\"status\" role=\"status\"></p></form><script type=\"application/json\" id=\"passkey-config\">{config}</script><script nonce=\"{nonce}\">{CONSENT_SCRIPT}</script></html>",
                    escape(&transaction),
                    escape(&pending.csrf)
                ),
                "text/html; charset=utf-8",
            );
            result.headers_mut().insert("Content-Security-Policy",format!("default-src 'none'; script-src 'nonce-{nonce}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'").parse().unwrap());
            return result;
        }
        if headers.get("origin").and_then(|value| value.to_str().ok()) != Some(&app.base)
            || !fields
                .get("csrf")
                .is_some_and(|value| equal(value, &pending.csrf))
        {
            return fail(403, "invalid_origin_or_csrf");
        }
        if raw.len() > 16384 {
            return fail(413, "request_limit");
        }
        if oauth.reset <= now() {
            oauth.failures = 0;
            oauth.reset = now() + 600;
        }
        if oauth.failures >= 5 {
            return fail(429, "too_many_attempts");
        }
        let owner = fields
            .get("owner_key")
            .is_some_and(|value| equal(value, &oauth.data.owner_key));
        let (approved, error) = match fields.get("action").map(String::as_str).unwrap_or("key") {
            "passkey" => (
                passkey_approve(&app, &mut oauth, &pending, &fields).is_some(),
                "invalid_passkey",
            ),
            "register" => {
                let grant = oauth.path.with_file_name("passkey-enroll.json");
                let granted = passkey_grant(&grant, &transaction);
                let registered = (owner || granted)
                    && oauth.data.passkeys.len() < 16
                    && match passkey_register(&app, &pending, &fields) {
                        Some(passkey)
                            if !oauth
                                .data
                                .passkeys
                                .iter()
                                .any(|saved| saved.id == passkey.id) =>
                        {
                            oauth
                                .transaction(|data| data.passkeys.push(passkey))
                                .is_ok()
                        }
                        _ => false,
                    };
                if registered && granted {
                    let _ = std::fs::remove_file(&grant);
                }
                (registered, "passkey_registration_rejected")
            }
            _ => (owner, "invalid_connection_key"),
        };
        if !approved {
            oauth.failures += 1;
            return fail(403, error);
        }
        oauth.pending.remove(&transaction);
        let code = secret();
        let mut accepted = pending.clone();
        accepted.expires = now() + 120;
        oauth.codes.insert(hash(&code), accepted);
        let mut callback = url::Url::parse(&pending.redirect).unwrap();
        callback
            .query_pairs_mut()
            .append_pair("code", &code)
            .append_pair("state", &pending.state);
        let destination = escape(callback.as_str());
        let mut result = response(
            200,
            format!(
                "<!doctype html><html lang=\"en\"><title>Return to {label}</title><meta http-equiv=\"refresh\" content=\"0;url={destination}\"><h1>Runner authorized</h1><p><a href=\"{destination}\">Continue to {label}</a></p></html>"
            ),
            "text/html; charset=utf-8",
        );
        result.headers_mut().insert(
            "Content-Security-Policy",
            "default-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
                .parse()
                .unwrap(),
        );
        return result;
    }
    if path == "/token" && method == "POST" {
        let Some(client) = client_auth(&oauth, &headers, &fields) else {
            return fail(401, "invalid_client");
        };
        if fields
            .get("resource")
            .is_some_and(|resource| resource != &format!("{}/mcp", app.base))
        {
            return fail(400, "invalid_target");
        }
        let kind = fields.get("grant_type").map(String::as_str).unwrap_or("");
        let mut issued_code = None;
        let family = if kind == "authorization_code" {
            let raw_code = fields.get("code").cloned().unwrap_or_default();
            let code_hash = hash(&raw_code);
            let Some(code) = oauth.codes.get(&code_hash).cloned() else {
                return fail(400, "invalid_grant");
            };
            let verifier = fields.get("code_verifier").cloned().unwrap_or_default();
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if code.client != client
                || code.expires <= now()
                || fields.get("redirect_uri") != Some(&code.redirect)
                || !(43..=128).contains(&verifier.len())
                || !equal(&challenge, &code.challenge)
            {
                return fail(400, "invalid_grant");
            }
            issued_code = Some(code_hash);
            None
        } else if kind == "refresh_token" {
            let key = hash(
                fields
                    .get("refresh_token")
                    .map(String::as_str)
                    .unwrap_or(""),
            );
            let Some(token) = oauth.data.tokens.get(&key).cloned() else {
                return fail(400, "invalid_grant");
            };
            if token.kind != "refresh" || token.client != client || token.expires <= now() {
                return fail(400, "invalid_grant");
            }
            Some(token.family)
        } else {
            return fail(400, "unsupported_grant_type");
        };
        return match oauth.issue(&client, family) {
            Ok(tokens) => {
                if let Some(code_hash) = issued_code {
                    oauth.codes.remove(&code_hash);
                }
                json_response(200, tokens)
            }
            Err(_) => fail(500, "state_write_failed"),
        };
    }
    if path == "/revoke" && method == "POST" {
        let Some(client) = client_auth(&oauth, &headers, &fields) else {
            return fail(401, "invalid_client");
        };
        let key = hash(fields.get("token").map(String::as_str).unwrap_or(""));
        if let Some(token) = oauth
            .data
            .tokens
            .get(&key)
            .cloned()
            .filter(|token| token.client == client)
        {
            if oauth
                .transaction(|data| data.tokens.retain(|_, entry| entry.family != token.family))
                .is_err()
            {
                return fail(500, "state_write_failed");
            }
        }
        return json_response(200, json!({}));
    }
    fail(404, "not_found")
}
/// Serve the recovered issuer and maintained native MCP transport on loopback.
/// The trusted grant owner supplies the existing canonical issuer file.
pub(crate) struct Gateway {
    app: App,
    router: Router,
    port: u16,
}
impl Gateway {
pub(crate) fn prepare(
    runner_app: crate::server::App,
    grants: Arc<crate::linux_oauth_grants::LinuxOAuthGrantOwner>,
    issuer_base: String,
    passkey_origins: Vec<String>,
    public_hosts: Vec<String>,
    port: u16,
) -> crate::Result<Self> {
    Self::prepare_inner(runner_app, grants, issuer_base, passkey_origins, public_hosts, port, None)
}
pub(crate) fn prepare_with_context(
    runner_app: crate::server::App,
    grants: Arc<crate::linux_oauth_grants::LinuxOAuthGrantOwner>,
    issuer_base: String, passkey_origins: Vec<String>, public_hosts: Vec<String>, port: u16,
    events: &crate::linux_events::LinuxEvents,
    pending_context: Arc<crate::pending_context::PendingContextHost>,
) -> crate::Result<Self> {
    Self::prepare_inner(runner_app, grants, issuer_base, passkey_origins, public_hosts, port,
        Some((events, pending_context)))
}
fn prepare_inner(
    runner_app: crate::server::App,
    grants: Arc<crate::linux_oauth_grants::LinuxOAuthGrantOwner>,
    issuer_base: String, mut passkey_origins: Vec<String>, public_hosts: Vec<String>, port: u16,
    context: Option<(&crate::linux_events::LinuxEvents, Arc<crate::pending_context::PendingContextHost>)>,
) -> crate::Result<Self> {
    let base = https_origin(&issuer_base)?;
    passkey_origins = passkey_origins
        .iter()
        .map(|value| https_origin(value))
        .collect::<Result<Vec<_>, _>>()?;
    if !passkey_origins.contains(&base) {
        passkey_origins.push(base.clone());
    }
    let oauth = OAuth::load(grants.state_path().to_path_buf())?;
    let app = App {
        base: base.clone(),
        oauth: Arc::new(Mutex::new(oauth)),
        passkey_origins,
    };
    let mcp = if let Some((events, pending)) = context {
        crate::oauth_origin::router_with_context(runner_app, grants, port, &base, &public_hosts, events, pending)?
    } else {
        crate::oauth_origin::router(runner_app, grants, port, &base, &public_hosts)?
    };
    let router =
        Router::new()
            .fallback(any(endpoint))
            .with_state(app.clone())
            .merge(mcp);
    Ok(Self { app, router, port })
}
pub(crate) fn local_reissuer(&self, path: PathBuf,
    authority: impl Fn() -> crate::Result<()> + Send + Sync + 'static) -> crate::Result<LocalClientReissuer> {
    LocalClientReissuer::new(self.app.oauth.clone(), path, Arc::new(authority))
}
pub(crate) async fn serve(self,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static) -> crate::Result<()> {
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, self.port))
        .await
        .map_err(|e| e.to_string())?;
    axum::serve(listener, self.router)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| e.to_string())
}
}
pub(crate) async fn serve(
    runner_app: crate::server::App,
    grants: Arc<crate::linux_oauth_grants::LinuxOAuthGrantOwner>,
    issuer_base: String,
    passkey_origins: Vec<String>,
    public_hosts: Vec<String>,
    port: u16,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> crate::Result<()> {
    Gateway::prepare(runner_app, grants, issuer_base, passkey_origins, public_hosts, port)?.serve(shutdown).await
}
fn https_origin(value: &str) -> Result<String, String> {
    let value = value.trim_end_matches('/');
    let parsed = url::Url::parse(value).map_err(|_| "invalid_https_origin")?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.origin().ascii_serialization() != value
    {
        return Err("canonical_https_origin_required".into());
    }
    Ok(value.into())
}
// Open without following symlinks and validate the file actually read. Neither
// startup nor an HTTP request creates a replacement identity when state is absent.
fn private_read(path: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    };
    let parent = path.parent().ok_or("state_directory_required")?;
    let held = crate::linux_oauth_grants::open_directory(parent)?;
    let directory = held.metadata().map_err(|_| "issuer_state_unavailable")?;
    if directory.uid() != unsafe { libc::geteuid() } || directory.mode() & 0o7777 != 0o700 {
        return Err("private_state_directory_required".into());
    }
    let name = std::ffi::CString::new(
        path.file_name()
            .ok_or("issuer_state_unavailable")?
            .as_bytes(),
    )
    .map_err(|_| "issuer_state_unavailable")?;
    let open = || {
        let fd = unsafe {
            libc::openat(
                held.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err("issuer_state_unavailable");
        }
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    };
    let mut file = open()?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || !matches!(metadata.mode() & 0o7777, 0o600 | 0o400)
        || metadata.nlink() != 1
        || metadata.len() > 4 * 1024 * 1024
    {
        return Err("private_issuer_file_required".into());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "issuer_state_unavailable")?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err("issuer_state_limit".into());
    }
    let after = file.metadata().map_err(|_| "issuer_state_unavailable")?;
    let current = open()?.metadata().map_err(|_| "issuer_state_unavailable")?;
    let parent_now = crate::linux_oauth_grants::open_directory(parent)?
        .metadata()
        .map_err(|_| "issuer_state_unavailable")?;
    if metadata.dev() != current.dev()
        || metadata.ino() != current.ino()
        || metadata.len() != bytes.len() as u64
        || metadata.len() != after.len()
        || metadata.mtime() != after.mtime()
        || metadata.mtime_nsec() != after.mtime_nsec()
        || metadata.ctime() != after.ctime()
        || metadata.ctime_nsec() != after.ctime_nsec()
        || directory.dev() != parent_now.dev()
        || directory.ino() != parent_now.ino()
        || after.uid() != metadata.uid()
        || after.mode() != metadata.mode()
        || after.nlink() != 1
        || parent_now.mode() != directory.mode()
        || parent_now.uid() != directory.uid()
    {
        return Err("issuer_state_changed_retry".into());
    }
    Ok(bytes)
}
fn read_database(path: &std::path::Path) -> Result<(Database, Vec<u8>), String> {
    let bytes = private_read(path)?;
    let data: Database = serde_json::from_slice(&bytes).map_err(|_| "issuer_state_invalid")?;
    if data.owner_key.is_empty() {
        return Err("existing_issuer_owner_required".into());
    }
    Ok((data, Sha256::digest(&bytes).to_vec()))
}

/// Intentional installer transition only; normal runtime loading never creates
/// state. Mounted Windows file modes/hardlinks differ from Linux runtime state.
pub(crate) fn migrate_state(
    source: &std::path::Path,
    destination: &std::path::Path,
) -> crate::Result<()> {
    use std::io::{Read, Write};
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    };
    const ERROR: &str = "issuer_state_migration_failed";
    let source_parent = crate::linux_oauth_grants::open_directory(source.parent().ok_or(ERROR)?)?;
    let source_name =
        std::ffi::CString::new(source.file_name().ok_or(ERROR)?.as_bytes()).map_err(|_| ERROR)?;
    let open_source = || {
        let fd = unsafe {
            libc::openat(
                source_parent.as_raw_fd(),
                source_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(ERROR);
        }
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    };
    let mut input = open_source()?;
    let before = input.metadata().map_err(|_| ERROR)?;
    if !before.is_file() || before.len() == 0 || before.len() > 4 * 1024 * 1024 {
        return Err(ERROR.into());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut input)
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ERROR)?;
    let after = input.metadata().map_err(|_| ERROR)?;
    let current = open_source()?.metadata().map_err(|_| ERROR)?;
    let held_source_parent = source_parent.metadata().map_err(|_| ERROR)?;
    let current_source_parent =
        crate::linux_oauth_grants::open_directory(source.parent().ok_or(ERROR)?)?
            .metadata()
            .map_err(|_| ERROR)?;
    if before.dev() != current.dev()
        || before.ino() != current.ino()
        || before.len() != bytes.len() as u64
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
        || held_source_parent.dev() != current_source_parent.dev()
        || held_source_parent.ino() != current_source_parent.ino()
    {
        return Err(ERROR.into());
    }
    let data: Database = serde_json::from_slice(&bytes).map_err(|_| ERROR)?;
    if data.owner_key.is_empty() {
        return Err(ERROR.into());
    }
    let parent = crate::linux_oauth_grants::open_directory(destination.parent().ok_or(ERROR)?)?;
    let metadata = parent.metadata().map_err(|_| ERROR)?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o7777 != 0o700 {
        return Err(ERROR.into());
    }
    let name = std::ffi::CString::new(destination.file_name().ok_or(ERROR)?.as_bytes())
        .map_err(|_| ERROR)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(ERROR.into());
    }
    let mut output = unsafe { std::fs::File::from_raw_fd(fd) };
    if output
        .write_all(&bytes)
        .and_then(|_| output.sync_all())
        .and_then(|_| parent.sync_all())
        .is_err()
    {
        unsafe {
            libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0);
        }
        return Err(ERROR.into());
    }
    Ok(())
}

/// The user-authorized installer provisions its own local CLI client. This is
/// not an HTTP endpoint and does not impersonate consent by an external client.
/// Removes every idle client (see `idle_clients`) through the gateway's own atomic,
/// revision-checked write. A running gateway re-reads the file on its next request.
/// Run it while no connector is part-way through signing in: this process cannot see the
/// serving gateway's in-memory registration times, so a just-registered client counts as idle.
pub fn prune_idle_clients(state_path: &std::path::Path) -> crate::Result<usize> {
    let mut oauth = OAuth::load(state_path.to_path_buf())?;
    let idle = idle_clients(&oauth.data, &Default::default(), &Default::default(), now());
    if !idle.is_empty() {
        oauth.transaction(|data| {
            for id in &idle {
                data.clients.remove(id);
                data.tokens.retain(|_, token| &token.client != id);
            }
        })?;
    }
    Ok(idle.len())
}
pub(crate) fn create_local_client(
    state_path: &std::path::Path,
    credentials_path: &std::path::Path,
) -> crate::Result<()> {
    use std::io::Write;
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    };
    const ERROR: &str = "local_oauth_client_install_failed";
    let mut oauth = OAuth::load(state_path.to_path_buf()).map_err(|_| ERROR)?;
    let parent =
        crate::linux_oauth_grants::open_directory(credentials_path.parent().ok_or(ERROR)?)?;
    let metadata = parent.metadata().map_err(|_| ERROR)?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o7777 != 0o700 {
        return Err(ERROR.into());
    }
    let name = std::ffi::CString::new(credentials_path.file_name().ok_or(ERROR)?.as_bytes())
        .map_err(|_| ERROR)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(ERROR.into());
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let previous = oauth.data.clone();
    let mut committed = false;
    let result = (|| -> crate::Result<()> {
        let id = secret();
        let tokens = oauth
            .issue_registered(
                &id,
                None,
                Some(Client {
                    redirects: vec!["http://127.0.0.1:51743/runner/callback".into()],
                    secret_hash: None,
                    auth_method: "none".into(),
                }),
            )
            .map_err(|_| ERROR)?;
        committed = true;
        let expires_at = oauth
            .data
            .tokens
            .get(&hash(tokens["access_token"].as_str().ok_or(ERROR)?))
            .ok_or(ERROR)?
            .expires;
        let bytes = serde_json::to_vec(&json!({"client_id":id,
            "access_token":tokens["access_token"], "refresh_token":tokens["refresh_token"], "expires_at":expires_at})).map_err(|_| ERROR)?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .and_then(|_| parent.sync_all())
            .map_err(|_| ERROR)?;
        Ok(())
    })();
    if result.is_err() {
        // The ordinary revision fence prevents rollback over a concurrent issuer.
        let rollback_failed = committed && oauth.transaction(|data| *data = previous).is_err();
        unsafe {
            libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0);
        }
        if rollback_failed {
            return Err("local_oauth_client_install_failed_issuer_reconcile_required".into());
        }
    }
    result
}
#[cfg(test)]
fn fixture_oauth(path: PathBuf) -> Result<OAuth, String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    std::fs::set_permissions(
        path.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let data = Database {
        owner_key: secret(),
        clients: HashMap::new(),
        tokens: HashMap::new(),
        passkeys: Vec::new(),
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| e.to_string())?;
    file.write_all(&serde_json::to_vec(&data).unwrap())
        .map_err(|e| e.to_string())?;
    OAuth::load(path)
}
#[cfg(test)]
fn write_private_fixture(path: &std::path::Path, bytes: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::elliptic_curve::Generate;

    #[tokio::test]
    async fn installed_local_client_uses_real_issuer_rotation_and_preserves_failed_installs() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("oauth-state.json");
        fixture_oauth(state.clone()).unwrap();
        let credentials = root.path().join("local-client.json");
        create_local_client(&state, &credentials).unwrap();
        assert_eq!(
            std::fs::metadata(&credentials).unwrap().mode() & 0o7777,
            0o600
        );
        let saved = std::fs::read(&state).unwrap();
        let installed: Value =
            serde_json::from_slice(&std::fs::read(&credentials).unwrap()).unwrap();
        assert!(installed["expires_at"].as_u64().unwrap() > now());
        assert!(
            !String::from_utf8_lossy(&saved).contains(installed["access_token"].as_str().unwrap())
        );
        let grants = crate::linux_oauth_grants::LinuxOAuthGrantOwner::from_host(
            state.clone(),
            "https://runner.example".into(),
            unsafe { libc::geteuid() },
        )
        .unwrap();
        grants
            .with_bearer(installed["access_token"].as_str().unwrap(), async {
                Ok(())
            })
            .await
            .unwrap();
        assert!(create_local_client(&state, &credentials).is_err());
        assert_eq!(std::fs::read(&state).unwrap(), saved);
        let second = root.path().join("second-client.json");
        std::fs::create_dir(state.with_extension("tmp")).unwrap();
        assert!(create_local_client(&state, &second).is_err());
        assert!(!second.exists());
        assert_eq!(std::fs::read(&state).unwrap(), saved);
        std::fs::remove_dir(state.with_extension("tmp")).unwrap();
        let app = App {
            base: "https://runner.example".into(),
            oauth: Arc::new(Mutex::new(OAuth::load(state).unwrap())),
            passkey_origins: vec!["https://runner.example".into()],
        };
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("client_id", installed["client_id"].as_str().unwrap())
            .append_pair("grant_type", "refresh_token")
            .append_pair(
                "refresh_token",
                installed["refresh_token"].as_str().unwrap(),
            );
        let (status, renewed, _) = request(&app, "POST", "/token", &form.finish(), None).await;
        assert_eq!(status, 200);
        assert!(
            grants
                .with_bearer(installed["access_token"].as_str().unwrap(), async {
                    Ok(())
                })
                .await
                .is_err()
        );
        grants
            .with_bearer(renewed["access_token"].as_str().unwrap(), async { Ok(()) })
            .await
            .unwrap();
    }

    #[test]
    fn intentional_migration_preserves_existing_issuer_and_refuses_replacement_or_invalid_source() {
        use std::os::unix::fs::PermissionsExt;
        let source_root = tempfile::tempdir().unwrap();
        let source = source_root.path().join("oauth-state.json");
        let mut oauth = fixture_oauth(source.clone()).unwrap();
        oauth
            .transaction(|data| {
                data.clients.insert(
                    "synthetic-client".into(),
                    Client {
                        redirects: vec!["https://claude.ai/api/mcp/auth_callback".into()],
                        secret_hash: None,
                        auth_method: "none".into(),
                    },
                );
            })
            .unwrap();
        oauth.issue("synthetic-client", None).unwrap();
        std::fs::hard_link(&source, source_root.path().join("ntfs-alias")).unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o700)).unwrap();
        let original = std::fs::read(&source).unwrap();
        assert!(OAuth::load(source.clone()).is_err());
        let target_root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(target_root.path(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let target = target_root.path().join("oauth-state.json");
        migrate_state(&source, &target).unwrap();
        assert_eq!(std::fs::read(&source).unwrap(), original);
        assert_eq!(std::fs::read(&target).unwrap(), original);
        assert_eq!(std::fs::metadata(&target).unwrap().mode() & 0o7777, 0o600);
        let migrated = OAuth::load(target.clone()).unwrap();
        assert_eq!(migrated.data.tokens.len(), 2);
        assert!(migrated.data.clients.contains_key("synthetic-client"));
        assert!(migrate_state(&source, &target).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), original);
        std::fs::write(&source, b"{\"owner_key\":true}").unwrap();
        let invalid_target = target_root.path().join("invalid.json");
        assert!(migrate_state(&source, &invalid_target).is_err());
        assert!(!invalid_target.exists());
        assert_eq!(std::fs::read(&target).unwrap(), original);
    }

    #[test]
    fn issuer_reads_reject_symlink_ancestors_and_private_identity_replacements() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = tempfile::tempdir().unwrap();
        let container = root.path().join("issuer");
        std::fs::create_dir(&container).unwrap();
        let directory = container.join("private");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("oauth-state.json");
        let mut oauth = fixture_oauth(path.clone()).unwrap();
        let alias = root.path().join("alias");
        symlink(&container, &alias).unwrap();
        assert!(OAuth::load(alias.join("private/oauth-state.json")).is_err());
        let original = std::fs::read(&path).unwrap();
        let mut changed = oauth.data.clone();
        changed.owner_key = "synthetic-replacement-owner".into();
        write_private_fixture(&path, &serde_json::to_vec(&changed).unwrap());
        assert_eq!(oauth.refresh().unwrap_err(), "issuer_owner_changed");
        write_private_fixture(&path, &original);
        oauth.refresh().unwrap();
        std::fs::rename(&directory, root.path().join("old-issuer")).unwrap();
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        write_private_fixture(&path, &original);
        assert_eq!(oauth.refresh().unwrap_err(), "issuer_owner_changed");
        assert!(oauth.issue("synthetic-client", None).is_err());
        assert!(!path.with_extension("tmp").exists());
        assert_eq!(std::fs::read(path).unwrap(), original);
    }

    #[test]
    fn exact_google_callbacks_only() {
        for host in [
            "oauth-redirect.googleusercontent.com",
            "oauth-redirect-sandbox.googleusercontent.com",
            "oauth-redirect-test.googleusercontent.com",
        ] {
            assert!(redirect_allowed(&format!("https://{host}/callback")));
        }
        for uri in [
            "https://attacker.example/callback",
            "https://oauth-redirect-evil.googleusercontent.com/callback",
            "https://oauth-redirect.googleusercontent.com.attacker.example/callback",
            "http://oauth-redirect.googleusercontent.com/callback",
            "https://oauth-redirect.googleusercontent.com:444/callback",
            "https://user@oauth-redirect.googleusercontent.com/callback",
        ] {
            assert!(!redirect_allowed(uri));
        }
    }
    #[test]
    fn exact_claude_callbacks_and_scopes() {
        for uri in [
            "https://claude.ai/api/mcp/auth_callback",
            "https://claude.com/api/mcp/auth_callback",
        ] {
            assert!(redirect_allowed(uri));
            assert_eq!(client_label(uri), "Claude");
            for scope in [
                "claudeai",
                "",
                SCOPE,
                "ACCESS_VIEW_MANAGE_MCP_CONTENT claudeai",
            ] {
                assert!(scope_allowed(scope, uri));
            }
            assert!(!scope_allowed("claudeai admin", uri));
        }
        for uri in [
            "https://claude.ai/api/mcp/other",
            "https://claude.ai/api/mcp/auth_callback?next=x",
            "https://claude.ai/api/mcp/auth_callback#x",
            "https://claude.ai.attacker.example/api/mcp/auth_callback",
            "https://evil.claude.ai/api/mcp/auth_callback",
            "http://claude.ai/api/mcp/auth_callback",
            "https://claude.ai:444/api/mcp/auth_callback",
            "https://user@claude.ai/api/mcp/auth_callback",
        ] {
            assert!(!redirect_allowed(uri));
        }
        let google = "https://oauth-redirect.googleusercontent.com/callback";
        assert!(scope_allowed(SCOPE, google));
        assert!(!scope_allowed("claudeai", google));
        assert_eq!(client_label(google), "Gemini");
    }
    #[test]
    fn secrets_and_comparison() {
        let value = secret();
        assert_eq!(value.len(), 43);
        assert!(equal(&value, &value));
        assert!(!equal(&value, &secret()));
        assert_ne!(hash(&value), value);
    }
    async fn request(
        app: &App,
        method: &str,
        uri: &str,
        body: &str,
        origin: Option<&str>,
    ) -> (u16, Value, HeaderMap) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(origin) = origin {
            builder = builder.header("Origin", origin);
        }
        let response = handle_request(
            app.clone(),
            builder.body(Body::from(body.to_owned())).unwrap(),
        )
        .await;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
            headers,
        )
    }

    #[tokio::test]
    async fn oauth_pkce_consent_rotation_and_replay() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("oauth-state.json");
        let app = App {
            base: "https://runner.example".into(),
            oauth: Arc::new(Mutex::new(fixture_oauth(path.clone()).unwrap())),
            passkey_origins: vec!["https://runner.example".into()],
        };
        assert_eq!(
            request(
                &app,
                "POST",
                "/register",
                r#"{"redirect_uris":["https://attacker.example/callback"]}"#,
                None
            )
            .await
            .0,
            400
        );
        let redirect = "https://oauth-redirect.googleusercontent.com/callback";
        let registration = json!({"redirect_uris":[redirect,"https://oauth-redirect-test.googleusercontent.com/callback","https://oauth-redirect-sandbox.googleusercontent.com/callback"],"token_endpoint_auth_method":"client_secret_post"});
        let (status, client, _) =
            request(&app, "POST", "/register", &registration.to_string(), None).await;
        assert_eq!(status, 201);
        let id = client["client_id"].as_str().unwrap();
        let password = client["client_secret"].as_str().unwrap();
        let verifier = secret();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut authorize = url::Url::parse("https://runner.example/authorize").unwrap();
        authorize
            .query_pairs_mut()
            .append_pair("client_id", id)
            .append_pair("redirect_uri", redirect)
            .append_pair("response_type", "code")
            .append_pair("scope", SCOPE)
            .append_pair("state", "original-state")
            .append_pair("code_challenge_method", "S256")
            .append_pair("code_challenge", &challenge);
        let (_, _, headers) = request(&app, "GET", authorize.as_str(), "", None).await;
        let location = headers["location"].to_str().unwrap();
        let transaction =
            form(url::Url::parse(location).unwrap().query().unwrap())["transaction"].clone();
        let (_, _, consent_headers) = request(&app, "GET", location, "", None).await;
        let policy = consent_headers["content-security-policy"].to_str().unwrap();
        let nonce = policy
            .strip_prefix("default-src 'none'; script-src 'nonce-")
            .and_then(|rest| {
                rest.strip_suffix("'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            })
            .unwrap();
        assert_eq!(nonce.len(), 43);
        let oauth = app.oauth.lock().await;
        let key = oauth.data.owner_key.clone();
        let csrf = oauth.pending[&transaction].csrf.clone();
        drop(oauth);
        let consent = format!("owner_key={key}&csrf={csrf}");
        assert_eq!(request(&app, "POST", location, &consent, None).await.0, 403);
        assert_eq!(
            request(
                &app,
                "POST",
                location,
                &consent,
                Some("https://attacker.example")
            )
            .await
            .0,
            403
        );
        assert_eq!(
            request(
                &app,
                "POST",
                location,
                &format!("owner_key={key}"),
                Some(&app.base)
            )
            .await
            .0,
            403
        );
        assert_eq!(
            request(
                &app,
                "POST",
                location,
                &format!("owner_key=wrong&csrf={csrf}"),
                Some(&app.base)
            )
            .await
            .0,
            403
        );
        let (status, body, headers) =
            request(&app, "POST", location, &consent, Some(&app.base)).await;
        assert_eq!(status, 200);
        assert_eq!(
            headers["content-security-policy"],
            "default-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
        );
        let destination = body
            .as_str()
            .unwrap()
            .split("href=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .replace("&amp;", "&");
        assert!(
            body.as_str()
                .unwrap()
                .contains(&format!("content=\"0;url={}\"", escape(&destination)))
        );
        let callback = form(url::Url::parse(&destination).unwrap().query().unwrap());
        assert_eq!(callback["state"], "original-state");
        assert_eq!(
            request(&app, "POST", location, &consent, Some(&app.base))
                .await
                .0,
            400
        );
        let mut fields = url::form_urlencoded::Serializer::new(String::new());
        fields
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", id)
            .append_pair("client_secret", password)
            .append_pair("redirect_uri", redirect)
            .append_pair("code", &callback["code"]);
        let token_body = fields.finish();
        assert_eq!(
            request(
                &app,
                "POST",
                "/token",
                &format!("{token_body}&code_verifier=wrong"),
                None
            )
            .await
            .0,
            400
        );
        let token_body = format!("{token_body}&code_verifier={verifier}");
        let (status, tokens, _) = request(&app, "POST", "/token", &token_body, None).await;
        assert_eq!(status, 200);
        assert_eq!(
            request(&app, "POST", "/token", &token_body, None).await.0,
            400
        );
        let refresh = format!(
            "grant_type=refresh_token&client_id={id}&client_secret={password}&refresh_token={}",
            tokens["refresh_token"].as_str().unwrap()
        );
        let (status, renewed, _) = request(&app, "POST", "/token", &refresh, None).await;
        assert_eq!(status, 200);
        assert_eq!(request(&app, "POST", "/token", &refresh, None).await.0, 400);
        let persisted = OAuth::load(path.clone()).unwrap();
        assert!(
            !persisted
                .data
                .tokens
                .contains_key(&hash(tokens["access_token"].as_str().unwrap()))
        );
        assert!(
            persisted
                .data
                .tokens
                .contains_key(&hash(renewed["access_token"].as_str().unwrap()))
        );
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains(renewed["access_token"].as_str().unwrap())
        );
        let revoke = format!(
            "client_id={id}&client_secret={password}&token={}",
            renewed["access_token"].as_str().unwrap()
        );
        assert_eq!(request(&app, "POST", "/revoke", &revoke, None).await.0, 200);
        assert!(OAuth::load(path).unwrap().data.tokens.is_empty());
    }
    #[tokio::test]
    async fn native_public_client_flow() {
        let directory = tempfile::tempdir().unwrap();
        let app = App {
            base: "https://runner.example".into(),
            oauth: Arc::new(Mutex::new(
                fixture_oauth(directory.path().join("oauth-state.json")).unwrap(),
            )),
            passkey_origins: vec!["https://runner.example".into()],
        };
        super::native_client_tests::exercise_native_public_client(app).await;
    }
    #[tokio::test]
    async fn claude_public_client_flow() {
        let directory = tempfile::tempdir().unwrap();
        let app = App {
            base: "https://runner.example".into(),
            oauth: Arc::new(Mutex::new(
                fixture_oauth(directory.path().join("oauth-state.json")).unwrap(),
            )),
            passkey_origins: vec!["https://runner.example".into()],
        };
        let redirect = "https://claude.ai/api/mcp/auth_callback";
        let registration = json!({"client_name":"claudeai","grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none","scope":"claudeai","redirect_uris":[redirect]});
        let (status, client, _) =
            request(&app, "POST", "/register", &registration.to_string(), None).await;
        assert_eq!(status, 201);
        assert!(client.get("client_secret").is_none());
        let id = client["client_id"].as_str().unwrap();
        let verifier = secret();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let authorize = |scope: &str| {
            let mut url = url::Url::parse("https://runner.example/authorize").unwrap();
            url.query_pairs_mut()
                .append_pair("client_id", id)
                .append_pair("redirect_uri", redirect)
                .append_pair("response_type", "code")
                .append_pair("scope", scope)
                .append_pair("state", "claude-state")
                .append_pair("code_challenge_method", "S256")
                .append_pair("code_challenge", &challenge)
                .append_pair("resource", "https://runner.example/mcp");
            url.to_string()
        };
        assert_eq!(
            request(&app, "GET", &authorize("claudeai admin"), "", None)
                .await
                .0,
            400
        );
        let (status, _, headers) = request(&app, "GET", &authorize("claudeai"), "", None).await;
        assert_eq!(status, 302);
        let location = headers["location"].to_str().unwrap().to_owned();
        let transaction =
            form(url::Url::parse(&location).unwrap().query().unwrap())["transaction"].clone();
        let (_, page, _) = request(&app, "GET", &location, "", None).await;
        assert!(
            page.as_str()
                .unwrap()
                .contains("Connect Claude to Rust Runner")
        );
        let oauth = app.oauth.lock().await;
        let consent = format!(
            "owner_key={}&csrf={}",
            oauth.data.owner_key, oauth.pending[&transaction].csrf
        );
        drop(oauth);
        let (status, body, _) = request(&app, "POST", &location, &consent, Some(&app.base)).await;
        assert_eq!(status, 200);
        assert!(body.as_str().unwrap().contains("Continue to Claude"));
        let destination = body
            .as_str()
            .unwrap()
            .split("href=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .replace("&amp;", "&");
        assert!(destination.starts_with(redirect));
        let callback = form(url::Url::parse(&destination).unwrap().query().unwrap());
        assert_eq!(callback["state"], "claude-state");
        let mut fields = url::form_urlencoded::Serializer::new(String::new());
        fields
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", id)
            .append_pair("redirect_uri", redirect)
            .append_pair("code", &callback["code"])
            .append_pair("code_verifier", &verifier)
            .append_pair("resource", "https://runner.example/mcp");
        let (status, tokens, _) = request(&app, "POST", "/token", &fields.finish(), None).await;
        assert_eq!(status, 200);
        assert_eq!(tokens["scope"], SCOPE);
        let saved = OAuth::load(directory.path().join("oauth-state.json")).unwrap();
        assert!(
            saved
                .data
                .tokens
                .contains_key(&hash(tokens["access_token"].as_str().unwrap()))
        );
    }
    fn authenticator(rp: &str, flags: u8, count: u32) -> Vec<u8> {
        let mut data = Sha256::digest(rp.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&count.to_be_bytes());
        data
    }
    fn attestation(key: &p256::ecdsa::SigningKey, rp: &str, credential: &[u8]) -> Vec<u8> {
        use ciborium::Value as Cbor;
        let point = key.verifying_key().to_sec1_point(false);
        let cose = Cbor::Map(vec![
            (Cbor::Integer(1.into()), Cbor::Integer(2.into())),
            (Cbor::Integer(3.into()), Cbor::Integer((-7).into())),
            (Cbor::Integer((-1).into()), Cbor::Integer(1.into())),
            (
                Cbor::Integer((-2).into()),
                Cbor::Bytes(point.x().unwrap().to_vec()),
            ),
            (
                Cbor::Integer((-3).into()),
                Cbor::Bytes(point.y().unwrap().to_vec()),
            ),
        ]);
        let mut data = authenticator(rp, 0x45, 0);
        data.extend_from_slice(&[0u8; 16]);
        data.extend_from_slice(&(credential.len() as u16).to_be_bytes());
        data.extend_from_slice(credential);
        ciborium::into_writer(&cose, &mut data).unwrap();
        let mut object = Vec::new();
        ciborium::into_writer(
            &Cbor::Map(vec![
                (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
                (Cbor::Text("attStmt".into()), Cbor::Map(vec![])),
                (Cbor::Text("authData".into()), Cbor::Bytes(data)),
            ]),
            &mut object,
        )
        .unwrap();
        object
    }
    fn client(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        json!({"type":kind,"challenge":challenge,"origin":origin,"crossOrigin":false})
            .to_string()
            .into_bytes()
    }
    async fn begin(app: &App, id: &str, redirect: &str) -> (String, String, String, String) {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(secret().as_bytes()));
        let mut url = url::Url::parse("https://runner.example/authorize").unwrap();
        url.query_pairs_mut()
            .append_pair("client_id", id)
            .append_pair("redirect_uri", redirect)
            .append_pair("response_type", "code")
            .append_pair("scope", "claudeai")
            .append_pair("state", "s")
            .append_pair("code_challenge_method", "S256")
            .append_pair("code_challenge", &challenge);
        let (_, _, headers) = request(app, "GET", url.as_str(), "", None).await;
        let location = headers["location"].to_str().unwrap().to_owned();
        let transaction =
            form(url::Url::parse(&location).unwrap().query().unwrap())["transaction"].clone();
        let oauth = app.oauth.lock().await;
        let (csrf, webauthn) = (
            oauth.pending[&transaction].csrf.clone(),
            oauth.pending[&transaction].webauthn.clone(),
        );
        drop(oauth);
        (location, transaction, csrf, webauthn)
    }
    fn body(pairs: &[(&str, String)]) -> String {
        let mut fields = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in pairs {
            fields.append_pair(key, value);
        }
        fields.finish()
    }
    #[tokio::test]
    async fn passkey_enrollment_and_approval() {
        use p256::ecdsa::{SigningKey, signature::Signer};
        let directory = tempfile::tempdir().unwrap();
        let app = App {
            base: "https://runner.example".into(),
            oauth: Arc::new(Mutex::new(
                fixture_oauth(directory.path().join("oauth-state.json")).unwrap(),
            )),
            passkey_origins: vec![
                "https://runner.example".into(),
                "https://edge.example".into(),
            ],
        };
        let redirect = "https://claude.ai/api/mcp/auth_callback";
        let (_,client_info,_) = request(&app,"POST","/register",&json!({"token_endpoint_auth_method":"none","scope":"claudeai","redirect_uris":[redirect]}).to_string(),None).await;
        let id = client_info["client_id"].as_str().unwrap().to_owned();
        let owner = app.oauth.lock().await.data.owner_key.clone();
        let edge = "https://edge.example";
        let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        let key = SigningKey::generate();
        let (location, _, csrf, challenge) = begin(&app, &id, redirect).await;
        let register =
            |csrf: &str, challenge: &str, key: &SigningKey, credential: &[u8], owner: &str| {
                body(&[
                    ("csrf", csrf.into()),
                    ("action", "register".into()),
                    ("owner_key", owner.into()),
                    (
                        "client_data",
                        b64(&client("webauthn.create", challenge, edge)),
                    ),
                    (
                        "attestation",
                        b64(&attestation(key, "edge.example", credential)),
                    ),
                ])
            };
        assert_eq!(
            request(
                &app,
                "POST",
                &location,
                &register(&csrf, &challenge, &key, b"credential-1", ""),
                Some(&app.base)
            )
            .await
            .0,
            403
        );
        let (status, page, _) = request(
            &app,
            "POST",
            &location,
            &register(&csrf, &challenge, &key, b"credential-1", &owner),
            Some(&app.base),
        )
        .await;
        assert_eq!(status, 200);
        assert!(page.as_str().unwrap().contains("Continue to Claude"));
        assert_eq!(
            OAuth::load(directory.path().join("oauth-state.json"))
                .unwrap()
                .data
                .passkeys[0]
                .rp_id,
            "edge.example"
        );
        let assertion = |csrf: &str, challenge: &str, origin: &str, flags: u8, count: u32| {
            let data = authenticator("edge.example", flags, count);
            let client_data = client("webauthn.get", challenge, origin);
            let mut message = data.clone();
            message.extend_from_slice(&Sha256::digest(&client_data));
            let signature: p256::ecdsa::Signature = key.sign(&message);
            body(&[
                ("csrf", csrf.into()),
                ("action", "passkey".into()),
                ("credential", b64(b"credential-1")),
                ("client_data", b64(&client_data)),
                ("authenticator_data", b64(&data)),
                ("signature", b64(signature.to_der().as_bytes())),
            ])
        };
        let (location, _, csrf, challenge) = begin(&app, &id, redirect).await;
        let (_, page, _) = request(&app, "GET", &location, "", None).await;
        assert!(page.as_str().unwrap().contains(&b64(b"credential-1")));
        assert_eq!(
            request(
                &app,
                "POST",
                &location,
                &assertion(&csrf, &challenge, "https://attacker.example", 0x05, 0),
                Some(&app.base)
            )
            .await
            .0,
            403
        );
        assert_eq!(
            request(
                &app,
                "POST",
                &location,
                &assertion(&csrf, &challenge, edge, 0x01, 0),
                Some(&app.base)
            )
            .await
            .0,
            403
        );
        assert_eq!(
            request(
                &app,
                "POST",
                &location,
                &assertion(&csrf, "wrong-challenge", edge, 0x05, 0),
                Some(&app.base)
            )
            .await
            .0,
            403
        );
        assert_eq!(
            request(
                &app,
                "POST",
                &location,
                &assertion(&csrf, &challenge, edge, 0x05, 0),
                Some(&app.base)
            )
            .await
            .0,
            200
        );
        app.oauth.lock().await.failures = 0;
        let (location, transaction, csrf, challenge) = begin(&app, &id, redirect).await;
        write_private_fixture(
            &directory.path().join("passkey-enroll.json"),
            json!({"transaction_sha256":hash(&transaction),"expires":now()+300})
                .to_string()
                .as_bytes(),
        );
        let second = SigningKey::generate();
        assert_eq!(
            request(
                &app,
                "POST",
                &location,
                &register(&csrf, &challenge, &second, b"credential-2", ""),
                Some(&app.base)
            )
            .await
            .0,
            200
        );
        assert!(!directory.path().join("passkey-enroll.json").exists());
        assert_eq!(app.oauth.lock().await.data.passkeys.len(), 2);
        let (location, _, csrf, challenge) = begin(&app, &id, redirect).await;
        assert_eq!(
            request(
                &app,
                "POST",
                &location,
                &register(&csrf, &challenge, &second, b"credential-3", ""),
                Some(&app.base)
            )
            .await
            .0,
            403
        );
    }
}

#[cfg(test)]
mod native_client_tests {
    // Recovered native cloud OAuth contract; maintained rmcp tests own transport.
    use super::*;

    #[test]
    fn native_redirect_is_an_exact_canonical_loopback_address() {
        for port in [49152, 51743, 65535] {
            let uri = format!("http://127.0.0.1:{port}/runner/callback");
            assert!(redirect_allowed(&uri), "{uri}");
            assert_eq!(client_label(&uri), "Runner Cloud");
            assert!(scope_allowed(SCOPE, &uri));
            for scope in [
                "",
                "claudeai",
                "admin",
                "ACCESS_VIEW_MANAGE_MCP_CONTENT claudeai",
            ] {
                assert!(!scope_allowed(scope, &uri));
            }
        }
        for uri in [
            "http://127.0.0.1:49151/runner/callback",
            "http://127.0.0.1:65536/runner/callback",
            "http://127.0.0.1:051743/runner/callback",
            "http://127.0.0.1:+51743/runner/callback",
            "http://127.0.0.1/runner/callback",
            "http://localhost:51743/runner/callback",
            "http://127.1:51743/runner/callback",
            "http://0x7f000001:51743/runner/callback",
            "http://2130706433:51743/runner/callback",
            "http://127.0.0.1.attacker.example:51743/runner/callback",
            "http://user@127.0.0.1:51743/runner/callback",
            "https://127.0.0.1:51743/runner/callback",
            "http://127.0.0.1:51743/runner/other",
            "http://127.0.0.1:51743/runner/%63allback",
            "http://127.0.0.1:51743/runner/../runner/callback",
            "http://127.0.0.1:51743/runner/callback/",
            "http://127.0.0.1:51743/runner/callback?x=y",
            "http://127.0.0.1:51743/runner/callback#x",
            "HTTP://127.0.0.1:51743/runner/callback",
            " http://127.0.0.1:51743/runner/callback",
        ] {
            assert!(!redirect_allowed(uri), "accepted {uri}");
        }
    }

    async fn request(
        app: &App,
        method: &str,
        uri: &str,
        body: &str,
        origin: Option<&str>,
        bearer: Option<&str>,
    ) -> (u16, Value, HeaderMap) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(origin) = origin {
            builder = builder.header("Origin", origin);
        }
        if let Some(bearer) = bearer {
            builder = builder.header("Authorization", format!("Bearer {bearer}"));
        }
        let response = handle_request(
            app.clone(),
            builder.body(Body::from(body.to_owned())).unwrap(),
        )
        .await;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
            headers,
        )
    }

    fn encoded(pairs: &[(&str, &str)]) -> String {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in pairs {
            form.append_pair(key, value);
        }
        form.finish()
    }

    // The inline test in main.rs supplies the same isolated App fixture used by the
    // established Google/Claude tests. No native process or live OAuth state is used.
    pub(super) async fn exercise_native_public_client(app: App) {
        let redirect = "http://127.0.0.1:51743/runner/callback";
        let resource = format!("{}/mcp", app.base);
        let registration = json!({"client_name":"Runner Cloud", "token_endpoint_auth_method":"none",
        "grant_types":["authorization_code","refresh_token"], "response_types":["code"],
        "scope":SCOPE, "redirect_uris":[redirect]});
        let (status, registered, _) = request(
            &app,
            "POST",
            "/register",
            &registration.to_string(),
            None,
            None,
        )
        .await;
        assert_eq!(status, 201);
        assert!(registered.get("client_secret").is_none());
        let id = registered["client_id"].as_str().unwrap();
        let verifier = secret();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let authorize = |target: &str, requested_resource: &str, scope: &str, method: &str| {
            format!(
                "/authorize?{}",
                encoded(&[
                    ("client_id", id),
                    ("redirect_uri", target),
                    ("response_type", "code"),
                    ("scope", scope),
                    ("state", "native-contract-state"),
                    ("code_challenge_method", method),
                    ("code_challenge", &challenge),
                    ("resource", requested_resource)
                ])
            )
        };
        for bad in [
            authorize(
                "http://127.0.0.1:51744/runner/callback",
                &resource,
                SCOPE,
                "S256",
            ),
            authorize(redirect, "https://attacker.example/mcp", SCOPE, "S256"),
            authorize(redirect, &resource, "claudeai", "S256"),
            authorize(redirect, &resource, SCOPE, "plain"),
        ] {
            assert_eq!(request(&app, "GET", &bad, "", None, None).await.0, 400);
        }
        let (status, _, headers) = request(
            &app,
            "GET",
            &authorize(redirect, &resource, SCOPE, "S256"),
            "",
            None,
            None,
        )
        .await;
        assert_eq!(status, 302);
        let location = headers["location"].to_str().unwrap();
        let transaction =
            form(url::Url::parse(location).unwrap().query().unwrap())["transaction"].clone();
        let (_, page, _) = request(&app, "GET", location, "", None, None).await;
        assert!(
            page.as_str()
                .unwrap()
                .contains("Connect Runner Cloud to Rust Runner")
        );
        let oauth = app.oauth.lock().await;
        let owner = oauth.data.owner_key.clone();
        let csrf = oauth.pending[&transaction].csrf.clone();
        drop(oauth);
        let consent = encoded(&[("owner_key", &owner), ("csrf", &csrf), ("action", "key")]);
        assert_eq!(
            request(&app, "POST", location, &consent, None, None)
                .await
                .0,
            403
        );
        assert_eq!(
            request(
                &app,
                "POST",
                location,
                &consent,
                Some("https://attacker.example"),
                None
            )
            .await
            .0,
            403
        );
        let wrong_csrf = encoded(&[("owner_key", &owner), ("csrf", "wrong"), ("action", "key")]);
        assert_eq!(
            request(&app, "POST", location, &wrong_csrf, Some(&app.base), None)
                .await
                .0,
            403
        );
        let (status, body, _) =
            request(&app, "POST", location, &consent, Some(&app.base), None).await;
        assert_eq!(status, 200);
        let destination = body
            .as_str()
            .unwrap()
            .split("href=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .replace("&amp;", "&");
        let url = url::Url::parse(&destination).unwrap();
        assert_eq!(
            format!(
                "{}://{}:{}{}",
                url.scheme(),
                url.host_str().unwrap(),
                url.port().unwrap(),
                url.path()
            ),
            redirect
        );
        let callback = form(url.query().unwrap());
        assert_eq!(callback["state"], "native-contract-state");
        assert_eq!(
            request(&app, "POST", location, &consent, Some(&app.base), None)
                .await
                .0,
            400
        );
        let exchange = |proof: &str, target: &str, requested_resource: &str| {
            encoded(&[
                ("grant_type", "authorization_code"),
                ("client_id", id),
                ("redirect_uri", target),
                ("code", &callback["code"]),
                ("code_verifier", proof),
                ("resource", requested_resource),
            ])
        };
        for bad in [
            exchange(&secret(), redirect, &resource),
            exchange(
                &verifier,
                "http://127.0.0.1:51744/runner/callback",
                &resource,
            ),
            exchange(&verifier, redirect, "https://attacker.example/mcp"),
        ] {
            assert_eq!(
                request(&app, "POST", "/token", &bad, None, None).await.0,
                400
            );
        }
        let token_body = exchange(&verifier, redirect, &resource);
        let (status, tokens, _) = request(&app, "POST", "/token", &token_body, None, None).await;
        assert_eq!(status, 200);
        assert_eq!(tokens["scope"], SCOPE);
        assert_eq!(
            request(&app, "POST", "/token", &token_body, None, None)
                .await
                .0,
            400
        );
        let access = tokens["access_token"].as_str().unwrap();
        assert!(
            OAuth::load(app.oauth.lock().await.path.clone())
                .unwrap()
                .data
                .tokens
                .contains_key(&hash(access))
        );
        let refresh = tokens["refresh_token"].as_str().unwrap();
        let refresh_body = encoded(&[
            ("grant_type", "refresh_token"),
            ("client_id", id),
            ("refresh_token", refresh),
            ("resource", &resource),
        ]);
        let (status, renewed, _) = request(&app, "POST", "/token", &refresh_body, None, None).await;
        assert_eq!(status, 200);
        assert_eq!(
            request(&app, "POST", "/token", &refresh_body, None, None)
                .await
                .0,
            400
        );
        let fresh_access = renewed["access_token"].as_str().unwrap();
        let saved = OAuth::load(app.oauth.lock().await.path.clone()).unwrap();
        assert!(!saved.data.tokens.contains_key(&hash(access)));
        assert!(saved.data.tokens.contains_key(&hash(fresh_access)));
        let revoke = encoded(&[
            ("client_id", id),
            ("token", renewed["refresh_token"].as_str().unwrap()),
        ]);
        assert_eq!(
            request(&app, "POST", "/revoke", &revoke, None, None)
                .await
                .0,
            200
        );
        let oauth = app.oauth.lock().await;
        assert!(oauth.data.tokens.is_empty());
        let persisted = std::fs::read_to_string(&oauth.path).unwrap();
        assert!(!persisted.contains(access));
        assert!(!persisted.contains(fresh_access));
    }
}
#[cfg(test)]
mod oauth_transaction_tests {
    // Persistence failures must not publish credentials or mutate the live database.
    // All state, clients, passkeys and request handlers in these tests are isolated.
    use super::*;
    use p256::elliptic_curve::Generate;

    const REDIRECT: &str = "http://127.0.0.1:51743/runner/callback";

    fn fixture() -> (tempfile::TempDir, App, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("oauth-state.json");
        let app = App {
            base: "https://runner.example".into(),
            oauth: Arc::new(Mutex::new(fixture_oauth(path.clone()).unwrap())),
            passkey_origins: vec!["https://runner.example".into()],
        };
        (directory, app, path)
    }

    async fn request(
        app: &App,
        method: &str,
        uri: &str,
        body: &str,
        origin: bool,
    ) -> (u16, Value, HeaderMap) {
        let mut builder = Request::builder().method(method).uri(uri);
        if origin {
            builder = builder.header("Origin", app.base.as_str());
        }
        let response = handle_request(
            app.clone(),
            builder.body(Body::from(body.to_owned())).unwrap(),
        )
        .await;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, value, headers)
    }

    fn encoded(pairs: &[(&str, &str)]) -> String {
        let mut body = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in pairs {
            body.append_pair(key, value);
        }
        body.finish()
    }

    fn registration() -> String {
        json!({"redirect_uris":[REDIRECT], "token_endpoint_auth_method":"none"}).to_string()
    }

    async fn register(app: &App) -> String {
        let (status, value, _) = request(app, "POST", "/register", &registration(), false).await;
        assert_eq!(status, 201);
        value["client_id"].as_str().unwrap().to_owned()
    }

    async fn snapshot(app: &App) -> (Value, Vec<u8>) {
        let oauth = app.oauth.lock().await;
        (
            serde_json::to_value(&oauth.data).unwrap(),
            std::fs::read(&oauth.path).unwrap(),
        )
    }

    async fn assert_unchanged(app: &App, before: &(Value, Vec<u8>)) {
        let after = snapshot(app).await;
        assert_eq!(
            after.0, before.0,
            "failed persistence changed the live database"
        );
        assert_eq!(
            after.1, before.1,
            "failed persistence changed the authoritative file"
        );
    }

    fn block_temporary_write(path: &std::path::Path) -> PathBuf {
        let temporary = path.with_extension("tmp");
        std::fs::create_dir(&temporary).unwrap();
        temporary
    }

    fn assert_state_write_failure(status: u16, value: &Value) {
        assert_eq!(status, 500);
        assert_eq!(value, &json!({"error":"state_write_failed"}));
    }

    async fn begin(app: &App, id: &str) -> (String, String, Pending, String) {
        let verifier = secret();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let query = encoded(&[
            ("client_id", id),
            ("redirect_uri", REDIRECT),
            ("response_type", "code"),
            ("scope", SCOPE),
            ("state", "transaction-test"),
            ("code_challenge_method", "S256"),
            ("code_challenge", &challenge),
        ]);
        let (status, _, headers) =
            request(app, "GET", &format!("/authorize?{query}"), "", false).await;
        assert_eq!(status, 302);
        let location = headers["location"].to_str().unwrap().to_owned();
        let transaction =
            form(url::Url::parse(&location).unwrap().query().unwrap())["transaction"].clone();
        let pending = app.oauth.lock().await.pending[&transaction].clone();
        (location, transaction, pending, verifier)
    }

    #[tokio::test]
    async fn failed_revoke_remains_retryable_until_persisted_and_does_not_resurrect() {
        let (_directory, app, path) = fixture();
        let id = register(&app).await;
        let tokens = app.oauth.lock().await.issue(&id, None).unwrap();
        let unrelated = app.oauth.lock().await.issue(&id, None).unwrap();
        let access_hash = hash(tokens["access_token"].as_str().unwrap());
        let refresh_hash = hash(tokens["refresh_token"].as_str().unwrap());
        let other_hash = hash(unrelated["access_token"].as_str().unwrap());
        let revoke = encoded(&[
            ("client_id", &id),
            ("token", tokens["refresh_token"].as_str().unwrap()),
        ]);
        let before = snapshot(&app).await;
        let blocked = block_temporary_write(&path);
        for _ in 0..2 {
            let (status, value, _) = request(&app, "POST", "/revoke", &revoke, false).await;
            assert_state_write_failure(status, &value);
            assert_unchanged(&app, &before).await;
        }
        std::fs::remove_dir(blocked).unwrap();
        assert_eq!(
            request(&app, "POST", "/revoke", &revoke, false).await.0,
            200
        );
        let persisted = OAuth::load(path).unwrap();
        assert!(!persisted.data.tokens.contains_key(&access_hash));
        assert!(!persisted.data.tokens.contains_key(&refresh_hash));
        assert!(persisted.data.tokens.contains_key(&other_hash));
        assert_eq!(
            snapshot(&app).await.0,
            serde_json::to_value(&persisted.data).unwrap()
        );
        assert_eq!(
            request(&app, "POST", "/revoke", &revoke, false).await.0,
            200
        );
    }

    #[tokio::test]
    async fn failed_issue_and_refresh_preserve_prior_family_until_successful_rotation() {
        let (_directory, app, path) = fixture();
        let id = register(&app).await;
        let original = app.oauth.lock().await.issue(&id, None).unwrap();
        let before = snapshot(&app).await;
        let refresh = encoded(&[
            ("grant_type", "refresh_token"),
            ("client_id", &id),
            ("refresh_token", original["refresh_token"].as_str().unwrap()),
        ]);
        let blocked = block_temporary_write(&path);
        assert!(app.oauth.lock().await.issue(&id, None).is_err());
        assert_unchanged(&app, &before).await;
        let (status, value, _) = request(&app, "POST", "/token", &refresh, false).await;
        assert_state_write_failure(status, &value);
        assert_unchanged(&app, &before).await;
        std::fs::remove_dir(blocked).unwrap();
        let (status, rotated, _) = request(&app, "POST", "/token", &refresh, false).await;
        assert_eq!(status, 200);
        assert_ne!(rotated["access_token"], original["access_token"]);
        assert_ne!(rotated["refresh_token"], original["refresh_token"]);
        assert_eq!(
            request(&app, "POST", "/token", &refresh, false).await.0,
            400
        );
        let persisted = OAuth::load(path).unwrap();
        assert_eq!(persisted.data.tokens.len(), 2);
        for key in ["access_token", "refresh_token"] {
            assert!(
                !persisted
                    .data
                    .tokens
                    .contains_key(&hash(original[key].as_str().unwrap()))
            );
            assert!(
                persisted
                    .data
                    .tokens
                    .contains_key(&hash(rotated[key].as_str().unwrap()))
            );
        }
        assert_eq!(
            snapshot(&app).await.0,
            serde_json::to_value(&persisted.data).unwrap()
        );
    }

    #[tokio::test]
    async fn authorization_code_is_consumed_only_after_issuance_commits() {
        let (_directory, app, path) = fixture();
        let id = register(&app).await;
        let (location, _, pending, verifier) = begin(&app, &id).await;
        let owner = app.oauth.lock().await.data.owner_key.clone();
        let consent = encoded(&[("csrf", &pending.csrf), ("owner_key", &owner)]);
        let (status, body, _) = request(&app, "POST", &location, &consent, true).await;
        assert_eq!(status, 200);
        let destination = body
            .as_str()
            .unwrap()
            .split("href=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .replace("&amp;", "&");
        let code = form(url::Url::parse(&destination).unwrap().query().unwrap())["code"].clone();
        let code_hash = hash(&code);
        let exchange = encoded(&[
            ("grant_type", "authorization_code"),
            ("client_id", &id),
            ("redirect_uri", REDIRECT),
            ("code", &code),
            ("code_verifier", &verifier),
        ]);
        let before = snapshot(&app).await;
        let blocked = block_temporary_write(&path);
        let (status, value, _) = request(&app, "POST", "/token", &exchange, false).await;
        assert_state_write_failure(status, &value);
        assert_unchanged(&app, &before).await;
        assert!(app.oauth.lock().await.codes.contains_key(&code_hash));
        std::fs::remove_dir(blocked).unwrap();
        let (status, tokens, _) = request(&app, "POST", "/token", &exchange, false).await;
        assert_eq!(status, 200);
        assert!(!app.oauth.lock().await.codes.contains_key(&code_hash));
        assert_eq!(
            request(&app, "POST", "/token", &exchange, false).await.0,
            400
        );
        let persisted = OAuth::load(path).unwrap();
        assert!(
            persisted
                .data
                .tokens
                .contains_key(&hash(tokens["access_token"].as_str().unwrap()))
        );
    }

    async fn seed_clients(app: &App, count: usize, issued: Option<u64>) -> Vec<String> {
        let mut oauth = app.oauth.lock().await;
        let ids: Vec<String> = (0..count).map(|n| format!("seed-{n:02}")).collect();
        oauth
            .transaction(|data| {
                for id in &ids {
                    data.clients.insert(
                        id.clone(),
                        Client {
                            redirects: vec!["https://claude.ai/api/mcp/auth_callback".into()],
                            secret_hash: None,
                            auth_method: "none".into(),
                        },
                    );
                }
            })
            .unwrap();
        if let Some(issued) = issued {
            for id in &ids {
                oauth.fresh.insert(id.clone(), issued);
            }
        }
        ids
    }

    async fn give_live_token(app: &App, client: &str) {
        let mut oauth = app.oauth.lock().await;
        oauth
            .transaction(|data| {
                data.tokens.insert(
                    format!("hash-{client}"),
                    Token {
                        client: client.into(),
                        kind: "refresh".into(),
                        family: format!("family-{client}"),
                        expires: now() + 3600,
                    },
                );
            })
            .unwrap();
    }

    fn claude_registration() -> String {
        json!({"redirect_uris":["https://claude.ai/api/mcp/auth_callback"], "token_endpoint_auth_method":"none"}).to_string()
    }

    #[tokio::test]
    async fn a_full_list_of_abandoned_clients_still_admits_a_new_connector() {
        let (_directory, app, path) = fixture();
        let ids = seed_clients(&app, 16, None).await;
        // seed-00 comes first but holds a live token, so seed-01 is the one to go.
        give_live_token(&app, &ids[0]).await;
        let (status, value, _) =
            request(&app, "POST", "/register", &claude_registration(), false).await;
        assert_eq!(status, 201, "{value}");
        let persisted = OAuth::load(path).unwrap();
        assert_eq!(persisted.data.clients.len(), 16);
        assert!(persisted.data.clients.contains_key(&ids[0]));
        assert!(!persisted.data.clients.contains_key(&ids[1]));
        assert!(persisted.data.clients.contains_key(value["client_id"].as_str().unwrap()));
        assert!(persisted.data.tokens.values().any(|token| token.client == ids[0]));
    }

    #[tokio::test]
    async fn fresh_signed_in_or_mid_consent_clients_are_never_displaced() {
        let (_directory, app, _path) = fixture();
        // Fresh registrations are still inside their consent window.
        seed_clients(&app, 16, Some(now())).await;
        let (status, _, _) = request(&app, "POST", "/register", &claude_registration(), false).await;
        assert_eq!(status, 400);

        let (_directory, app, _path) = fixture();
        let ids = seed_clients(&app, 16, None).await;
        for id in &ids[..15] {
            give_live_token(&app, id).await;
        }
        {
            let mut oauth = app.oauth.lock().await;
            oauth.pending.insert(
                "request".into(),
                Pending {
                    client: ids[15].clone(),
                    redirect: String::new(),
                    challenge: String::new(),
                    state: String::new(),
                    expires: now() + 600,
                    csrf: String::new(),
                    webauthn: String::new(),
                },
            );
        }
        let (status, _, _) = request(&app, "POST", "/register", &claude_registration(), false).await;
        assert_eq!(status, 400);
        assert_eq!(app.oauth.lock().await.data.clients.len(), 16);
    }

    #[tokio::test]
    async fn prune_removes_only_abandoned_clients_and_a_live_gateway_sees_it() {
        let (_directory, app, path) = fixture();
        let local = register(&app).await; // loopback: this machine's own client
        let ids = seed_clients(&app, 3, None).await;
        give_live_token(&app, &ids[2]).await;
        assert_eq!(prune_idle_clients(&path).unwrap(), 2);
        let persisted = OAuth::load(path.clone()).unwrap();
        assert!(persisted.data.clients.contains_key(&local));
        assert!(persisted.data.clients.contains_key(&ids[2]));
        assert!(!persisted.data.clients.contains_key(&ids[0]));
        // The serving gateway picks the external write up on its next request.
        let (status, _, _) = request(&app, "POST", "/register", &claude_registration(), false).await;
        assert_eq!(status, 201);
        assert!(!app.oauth.lock().await.data.clients.contains_key(&ids[0]));
        // A separate process cannot see the serving gateway's registration times, so a
        // connector that registered but has not signed in yet counts as abandoned to it.
        assert_eq!(prune_idle_clients(&path).unwrap(), 1);
        assert_eq!(prune_idle_clients(&path).unwrap(), 0);
    }

    #[tokio::test]
    async fn failed_registration_does_not_publish_a_client_or_consume_capacity() {
        let (_directory, app, path) = fixture();
        for _ in 0..15 {
            register(&app).await;
        }
        let before = snapshot(&app).await;
        let blocked = block_temporary_write(&path);
        for _ in 0..2 {
            let (status, value, _) =
                request(&app, "POST", "/register", &registration(), false).await;
            assert_state_write_failure(status, &value);
            assert_unchanged(&app, &before).await;
        }
        std::fs::remove_dir(blocked).unwrap();
        let id = register(&app).await;
        assert_eq!(
            request(&app, "POST", "/register", &registration(), false)
                .await
                .0,
            400
        );
        let persisted = OAuth::load(path).unwrap();
        assert_eq!(persisted.data.clients.len(), 16);
        assert!(persisted.data.clients.contains_key(&id));
    }

    fn authenticator(count: u32, flags: u8) -> Vec<u8> {
        let mut data = Sha256::digest(b"runner.example").to_vec();
        data.push(flags);
        data.extend_from_slice(&count.to_be_bytes());
        data
    }

    fn client_data(kind: &str, challenge: &str) -> Vec<u8> {
        json!({"type":kind, "challenge":challenge, "origin":"https://runner.example", "crossOrigin":false}).to_string().into_bytes()
    }

    fn enrollment_body(key: &p256::ecdsa::SigningKey, pending: &Pending, owner: &str) -> String {
        use ciborium::Value as Cbor;
        let point = key.verifying_key().to_sec1_point(false);
        let cose = Cbor::Map(vec![
            (Cbor::Integer(1.into()), Cbor::Integer(2.into())),
            (Cbor::Integer(3.into()), Cbor::Integer((-7).into())),
            (Cbor::Integer((-1).into()), Cbor::Integer(1.into())),
            (
                Cbor::Integer((-2).into()),
                Cbor::Bytes(point.x().unwrap().to_vec()),
            ),
            (
                Cbor::Integer((-3).into()),
                Cbor::Bytes(point.y().unwrap().to_vec()),
            ),
        ]);
        let credential = b"transaction-test-passkey";
        let mut data = authenticator(0, 0x45);
        data.extend_from_slice(&[0u8; 16]);
        data.extend_from_slice(&(credential.len() as u16).to_be_bytes());
        data.extend_from_slice(credential);
        ciborium::into_writer(&cose, &mut data).unwrap();
        let object = Cbor::Map(vec![
            (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
            (Cbor::Text("attStmt".into()), Cbor::Map(vec![])),
            (Cbor::Text("authData".into()), Cbor::Bytes(data)),
        ]);
        let mut attestation = Vec::new();
        ciborium::into_writer(&object, &mut attestation).unwrap();
        encoded(&[
            ("csrf", &pending.csrf),
            ("action", "register"),
            ("owner_key", owner),
            (
                "client_data",
                &URL_SAFE_NO_PAD.encode(client_data("webauthn.create", &pending.webauthn)),
            ),
            ("attestation", &URL_SAFE_NO_PAD.encode(attestation)),
        ])
    }

    fn assertion_body(key: &p256::ecdsa::SigningKey, pending: &Pending, count: u32) -> String {
        use p256::ecdsa::signature::Signer;
        let authenticator = authenticator(count, 0x05);
        let client = client_data("webauthn.get", &pending.webauthn);
        let mut message = authenticator.clone();
        message.extend_from_slice(&Sha256::digest(&client));
        let signature: p256::ecdsa::Signature = key.sign(&message);
        encoded(&[
            ("csrf", &pending.csrf),
            ("action", "passkey"),
            (
                "credential",
                &URL_SAFE_NO_PAD.encode(b"transaction-test-passkey"),
            ),
            ("client_data", &URL_SAFE_NO_PAD.encode(client)),
            ("authenticator_data", &URL_SAFE_NO_PAD.encode(authenticator)),
            (
                "signature",
                &URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
            ),
        ])
    }

    #[tokio::test]
    async fn failed_passkey_enrollment_preserves_grant_pending_consent_and_database() {
        let (_directory, app, path) = fixture();
        let id = register(&app).await;
        let (location, transaction, pending, _) = begin(&app, &id).await;
        let grant = path.with_file_name("passkey-enroll.json");
        write_private_fixture(
            &grant,
            json!({"transaction_sha256":hash(&transaction), "expires":now()+300})
                .to_string()
                .as_bytes(),
        );
        let key = p256::ecdsa::SigningKey::generate();
        let enrollment = enrollment_body(&key, &pending, "");
        let before = snapshot(&app).await;
        let blocked = block_temporary_write(&path);
        let (status, value, _) = request(&app, "POST", &location, &enrollment, true).await;
        assert_eq!(status, 403);
        assert_eq!(value, json!({"error":"passkey_registration_rejected"}));
        assert_unchanged(&app, &before).await;
        assert!(grant.exists());
        {
            let oauth = app.oauth.lock().await;
            assert!(oauth.pending.contains_key(&transaction));
            assert!(oauth.codes.is_empty());
        }
        std::fs::remove_dir(blocked).unwrap();
        assert_eq!(
            request(&app, "POST", &location, &enrollment, true).await.0,
            200
        );
        assert!(!grant.exists());
        let oauth = app.oauth.lock().await;
        assert!(!oauth.pending.contains_key(&transaction));
        assert_eq!(oauth.codes.len(), 1);
        assert_eq!(oauth.data.passkeys.len(), 1);
        assert_eq!(OAuth::load(path).unwrap().data.passkeys.len(), 1);
    }

    #[tokio::test]
    async fn failed_passkey_counter_write_keeps_the_same_valid_assertion_retryable() {
        let (_directory, app, path) = fixture();
        let id = register(&app).await;
        let key = p256::ecdsa::SigningKey::generate();
        let (location, _, pending, _) = begin(&app, &id).await;
        let owner = app.oauth.lock().await.data.owner_key.clone();
        let enrollment = enrollment_body(&key, &pending, &owner);
        assert_eq!(
            request(&app, "POST", &location, &enrollment, true).await.0,
            200
        );
        let (location, transaction, pending, _) = begin(&app, &id).await;
        let assertion = assertion_body(&key, &pending, 1);
        let codes_before = app.oauth.lock().await.codes.len();
        let before = snapshot(&app).await;
        let blocked = block_temporary_write(&path);
        let (status, value, _) = request(&app, "POST", &location, &assertion, true).await;
        assert_eq!(status, 403);
        assert_eq!(value, json!({"error":"invalid_passkey"}));
        assert_unchanged(&app, &before).await;
        {
            let oauth = app.oauth.lock().await;
            assert_eq!(oauth.data.passkeys[0].count, 0);
            assert!(oauth.pending.contains_key(&transaction));
            assert_eq!(oauth.codes.len(), codes_before);
        }
        std::fs::remove_dir(blocked).unwrap();
        assert_eq!(
            request(&app, "POST", &location, &assertion, true).await.0,
            200
        );
        assert_eq!(OAuth::load(path).unwrap().data.passkeys[0].count, 1);
        let (location, _, pending, _) = begin(&app, &id).await;
        assert_eq!(
            request(
                &app,
                "POST",
                &location,
                &assertion_body(&key, &pending, 1),
                true
            )
            .await
            .0,
            403
        );
    }
}
