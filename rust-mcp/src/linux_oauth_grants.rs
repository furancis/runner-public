//! Host-owned opaque OAuth provenance. Nothing in this module trusts MCP JSON
//! identity, an asserted boolean grant, or the uid of a connecting process.
use crate::{
    Result,
    dispatch_mutation::LinuxJobGrantSource,
    scheduler::{checked_id, digest},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    ffi::CString,
    fs::File,
    future::Future,
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;
const DENIED: &str = "linux_oauth_request_not_current_or_granted";

// Recovered from the actual existing gemini-rust issuer, not an invented grant
// file. The database indexes SHA256(raw bearer); only access tokens authorize.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Database {
    owner_key: String,
    clients: HashMap<String, Client>,
    tokens: HashMap<String, Token>,
    #[serde(default, rename = "passkeys")]
    _passkeys: Vec<Passkey>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Client {
    redirects: Vec<String>,
    secret_hash: Option<String>,
    auth_method: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Token {
    client: String,
    kind: String,
    family: String,
    expires: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Passkey {
    #[serde(rename = "id")]
    _id: String,
    #[serde(rename = "rp_id")]
    _rp_id: String,
    #[serde(rename = "public_key")]
    _public_key: String,
    #[serde(rename = "count")]
    _count: u32,
}

#[derive(Clone, PartialEq, Eq)]
struct VerifiedToken {
    fingerprint: String,
    principal: String,
    revision: String,
    expires: u64,
}
#[derive(Clone)]
struct RequestScope {
    owner: String,
    token: VerifiedToken,
}
struct RequestRecord {
    token: VerifiedToken,
    projection: Value,
}
tokio::task_local! { static AUTHENTICATED_REQUEST: RequestScope; }

/// Propagate verified HTTP origin into retained browser work. Its grant owner
/// rechecks identity, expiry and request hash at effect admission and execution.
pub(crate) fn retain_authenticated_request<F,T>(future:F)->Result<impl Future<Output=Result<T>>>
where F:Future<Output=Result<T>> {
    let scope=AUTHENTICATED_REQUEST.try_with(Clone::clone).map_err(|_| DENIED)?;
    Ok(AUTHENTICATED_REQUEST.scope(scope,future))
}


/// A private capability for the exact authenticated HTTP request. It contains
/// no public bearer access and cannot be constructed from tool JSON or a PID.
/// Receiver/commission permission is checked separately by the context host.
#[derive(Clone)]
pub(crate) struct OAuthRequestAuthority {
    owner: Arc<LinuxOAuthGrantOwner>,
    token: VerifiedToken,
}
impl OAuthRequestAuthority {
    pub(crate) fn principal(&self) -> &str { &self.token.principal }
    pub(crate) fn route(&self) -> &str { &self.owner.issuer }
    pub(crate) fn revision(&self) -> &str { &self.token.revision }
    pub(crate) fn is_current(&self) -> bool {
        self.owner.verify_fingerprint(&self.token.fingerprint).as_ref().ok() == Some(&self.token)
    }

    /// Re-enter just this authenticated request on the resident JS worker's
    /// runtime. Recheck the original token, not a new bearer or client claim.
    pub(crate) async fn with_request<T>(&self, future: impl Future<Output = Result<T>>) -> Result<T> {
        if !self.is_current() { return Err(DENIED.into()); }
        AUTHENTICATED_REQUEST.scope(RequestScope {
            owner: self.owner.generation.clone(), token: self.token.clone(),
        }, future).await
    }
}

/// Construct only from a host-selected protected installation descriptor. The
/// issuer argument is installed identity, never an HTTP Host header or MCP data.
/// No Debug or Serialize implementation may expose owner or token fingerprints.
pub(crate) struct LinuxOAuthGrantOwner {
    state_path: PathBuf,
    parent: File,
    file_name: CString,
    expected_uid: u32,
    issuer: String,
    generation: String,
    owner_identity: String,
    invalidated: AtomicBool,
    requests: Mutex<HashMap<(String, String), RequestRecord>>,
}

fn hash(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes.as_ref()))
}
fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| DENIED.into())
}
fn hash_key(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn bounded_text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}
pub(crate) fn open_directory(path: &Path) -> Result<File> {
    if !path.is_absolute() {
        return Err(DENIED.into());
    }
    let root = CString::new("/").unwrap();
    // O_NOFOLLOW applies to every component, rather than just the final file.
    let fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(DENIED.into());
    }
    let mut directory = unsafe { File::from_raw_fd(fd) };
    for component in path.components() {
        let name = match component {
            Component::RootDir => continue,
            Component::Normal(name) => name,
            _ => return Err(DENIED.into()),
        };
        let name = CString::new(name.as_bytes()).map_err(|_| DENIED)?;
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(DENIED.into());
        }
        directory = unsafe { File::from_raw_fd(fd) };
    }
    Ok(directory)
}
fn same_file(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}
fn allowed_redirect(value: &str) -> bool {
    if let Some(port) = value
        .strip_prefix("http://127.0.0.1:")
        .and_then(|s| s.strip_suffix("/runner/callback"))
    {
        return port
            .parse::<u16>()
            .is_ok_and(|number| (49152..=65535).contains(&number) && port == number.to_string());
    }
    let Ok(uri) = reqwest::Url::parse(value) else {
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
        ) || matches!(uri.host_str(), Some("claude.ai" | "claude.com"))
            && uri.path() == "/api/mcp/auth_callback"
            && uri.query().is_none()
            && uri.fragment().is_none())
}

impl LinuxOAuthGrantOwner {
    /// Called inside the existing with_bearer scope by the trusted HTTP handler.
    /// The owner and exact token revision must still match the retained request.
    pub(crate) fn current_request(self: &Arc<Self>) -> Result<OAuthRequestAuthority> {
        let (owner, token) = AUTHENTICATED_REQUEST
            .try_with(|scope| (scope.owner.clone(), scope.token.clone())).map_err(|_| DENIED)?;
        if owner != self.generation || self.verify_fingerprint(&token.fingerprint)? != token {
            return Err(DENIED.into());
        }
        Ok(OAuthRequestAuthority { owner: self.clone(), token })
    }

    /// The already selected host path; never a transport or discovery input.
    pub(crate) fn state_path(&self) -> &Path {
        &self.state_path
    }

    pub(crate) fn from_host(
        state_path: PathBuf,
        issuer: String,
        expected_uid: u32,
    ) -> Result<Self> {
        let parsed = reqwest::Url::parse(&issuer).map_err(|_| DENIED)?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || issuer.ends_with('/')
            || expected_uid != unsafe { libc::geteuid() }
            || !state_path.is_absolute()
            || state_path
                .components()
                .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
        {
            return Err(DENIED.into());
        }
        let parent = open_directory(state_path.parent().ok_or(DENIED)?)?;
        let file_name =
            CString::new(state_path.file_name().ok_or(DENIED)?.as_bytes()).map_err(|_| DENIED)?;
        let mut owner = Self {
            state_path,
            parent,
            file_name,
            expected_uid,
            issuer,
            generation: uuid::Uuid::new_v4().to_string(),
            owner_identity: String::new(),
            invalidated: AtomicBool::new(false),
            requests: Mutex::new(HashMap::new()),
        };
        let database = owner.read_database()?;
        owner.owner_identity = hash(database.owner_key.as_bytes());
        Ok(owner)
    }

    /// The only first-admission route. Call with the actual Authorization bearer
    /// extracted by the trusted HTTP transport, never a JSON `_meta` field.
    /// Tokio task-local scope does not propagate into spawned tasks or processes.
    pub(crate) async fn with_bearer<T, F>(&self, bearer: &str, future: F) -> Result<T>
    where
        F: Future<Output = Result<T>>,
    {
        if !bounded_text(bearer, 4096) || bearer.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return Err(DENIED.into());
        }
        let token = self.verify_fingerprint(&hash(bearer.as_bytes()))?;
        AUTHENTICATED_REQUEST
            .scope(
                RequestScope {
                    owner: self.generation.clone(),
                    token,
                },
                future,
            )
            .await
    }

    fn check_parent(&self) -> Result<()> {
        if self.invalidated.load(Ordering::SeqCst) {
            return Err(DENIED.into());
        }
        let held = self.parent.metadata().map_err(|_| DENIED)?;
        let current = open_directory(self.state_path.parent().ok_or(DENIED)?)?
            .metadata()
            .map_err(|_| DENIED)?;
        if !same_file(&held, &current)
            || held.uid() != self.expected_uid
            || held.mode() & 0o7777 != 0o700
        {
            self.invalidated.store(true, Ordering::SeqCst);
            return Err(DENIED.into());
        }
        Ok(())
    }

    fn read_database(&self) -> Result<Database> {
        self.check_parent()?;
        let fd = unsafe {
            libc::openat(
                self.parent.as_raw_fd(),
                self.file_name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(DENIED.into());
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        let before = file.metadata().map_err(|_| DENIED)?;
        if !before.is_file()
            || before.uid() != self.expected_uid
            || !matches!(before.mode() & 0o7777, 0o600 | 0o400)
            || before.nlink() != 1
            || before.len() == 0
            || before.len() > MAX_STATE_BYTES
        {
            return Err(DENIED.into());
        }
        let mut bytes = Vec::with_capacity(before.len() as usize);
        Read::by_ref(&mut file)
            .take(MAX_STATE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| DENIED)?;
        let after = file.metadata().map_err(|_| DENIED)?;
        // An atomic replacement is permitted between calls, never during this
        // read: prove the bytes still name the current regular private file.
        let current_fd = unsafe {
            libc::openat(
                self.parent.as_raw_fd(),
                self.file_name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
        };
        if current_fd < 0 {
            return Err(DENIED.into());
        }
        let current = unsafe { File::from_raw_fd(current_fd) }
            .metadata()
            .map_err(|_| DENIED)?;
        self.check_parent()?;
        if bytes.len() as u64 != before.len()
            || !same_file(&before, &after)
            || !same_file(&after, &current)
            || before.len() != after.len()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
            || after.uid() != self.expected_uid
            || !matches!(after.mode() & 0o7777, 0o600 | 0o400)
            || after.nlink() != 1
        {
            return Err(DENIED.into());
        }
        let database: Database = serde_json::from_slice(&bytes).map_err(|_| DENIED)?;
        if !bounded_text(&database.owner_key, 4096) {
            return Err(DENIED.into());
        }
        if !self.owner_identity.is_empty()
            && self.owner_identity != hash(database.owner_key.as_bytes())
        {
            self.invalidated.store(true, Ordering::SeqCst);
            return Err(DENIED.into());
        }
        Ok(database)
    }

    fn verify_fingerprint(&self, fingerprint: &str) -> Result<VerifiedToken> {
        let database = self.read_database()?;
        let token = database.tokens.get(fingerprint).ok_or(DENIED)?;
        let client = database.clients.get(&token.client).ok_or(DENIED)?;
        if !hash_key(fingerprint)
            || token.kind != "access"
            || token.expires <= now()?
            || !bounded_text(&token.client, 512)
            || !bounded_text(&token.family, 512)
            || client.redirects.is_empty()
            || client.redirects.len() > 12
            || !client
                .redirects
                .iter()
                .all(|uri| uri.len() <= 4096 && allowed_redirect(uri))
            || match client.auth_method.as_str() {
                "none" => client.secret_hash.is_some(),
                "client_secret_basic" | "client_secret_post" => {
                    !client.secret_hash.as_deref().is_some_and(hash_key)
                }
                _ => true,
            }
        {
            return Err(DENIED.into());
        }
        let principal = digest(&json!([
            "runner.oauth.principal/v1",
            self.issuer,
            self.owner_identity,
            token.client
        ]))?;
        let revision = digest(&json!([
            "runner.oauth.revision/v1",
            self.generation,
            self.state_path,
            self.parent.metadata().map_err(|_| DENIED)?.dev(),
            self.parent.metadata().map_err(|_| DENIED)?.ino(),
            self.issuer,
            self.owner_identity,
            fingerprint,
            token,
            client
        ]))?;
        Ok(VerifiedToken {
            fingerprint: fingerprint.into(),
            principal,
            revision,
            expires: token.expires,
        })
    }
}

impl LinuxJobGrantSource for LinuxOAuthGrantOwner {
    fn authorize(&self, task: &str, job: &Value, previous: Option<&Value>) -> Result<Value> {
        checked_id(task).map_err(|_| DENIED)?;
        if !job.is_object() || job.get("execution_guard").is_some() {
            return Err(DENIED.into());
        }
        let request_hash = digest(job)?;
        let key = (task.to_owned(), request_hash.clone());
        let scope = AUTHENTICATED_REQUEST
            .try_with(|scope| (scope.owner.clone(), scope.token.clone()))
            .ok();
        let mut requests = self.requests.lock().map_err(|_| DENIED)?;
        let timestamp = now()?;
        requests.retain(|_, record| record.token.expires > timestamp);
        match previous {
            None => {
                let (owner, token) = scope.ok_or(DENIED)?;
                if owner != self.generation {
                    return Err(DENIED.into());
                }
                let current = self.verify_fingerprint(&token.fingerprint)?;
                if current != token {
                    return Err(DENIED.into());
                }
                let projection = json!({"principal":current.principal,"revision":current.revision,
                    "task_id":task,"request_hash":request_hash});
                if let Some(record) = requests.get(&key) {
                    if record.token != current || record.projection != projection {
                        return Err(DENIED.into());
                    }
                } else {
                    requests.insert(
                        key,
                        RequestRecord {
                            token: current,
                            projection: projection.clone(),
                        },
                    );
                }
                Ok(projection)
            }
            Some(previous) => {
                let record = requests.get(&key).ok_or(DENIED)?;
                if previous != &record.projection
                    || scope.as_ref().is_some_and(|(owner, token)| {
                        owner != &self.generation || token != &record.token
                    })
                {
                    return Err(DENIED.into());
                }
                let current = self.verify_fingerprint(&record.token.fingerprint);
                if current.as_ref().ok() != Some(&record.token) {
                    requests.remove(&key);
                    return Err(DENIED.into());
                }
                Ok(record.projection.clone())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    struct Fixture {
        root: tempfile::TempDir,
        path: PathBuf,
        state: Value,
    }
    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let path = root.path().join("oauth-state.json");
            let state = json!({"owner_key":"synthetic-owner-only", "clients":{
                "synthetic-client":{"redirects":["https://claude.ai/api/mcp/auth_callback"],"secret_hash":null,"auth_method":"none"}},
                "tokens":{(hash("synthetic-access")):{"client":"synthetic-client","kind":"access","family":"synthetic-family","expires":now().unwrap()+3600},
                    (hash("synthetic-refresh")):{"client":"synthetic-client","kind":"refresh","family":"synthetic-family","expires":now().unwrap()+7200}},
                "passkeys":[]});
            let fixture = Self { root, path, state };
            fixture.persist();
            fixture
        }
        fn persist(&self) {
            let next = self.path.with_extension("new");
            std::fs::write(&next, serde_json::to_vec(&self.state).unwrap()).unwrap();
            std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::rename(next, &self.path).unwrap();
        }
        fn owner(&self) -> LinuxOAuthGrantOwner {
            LinuxOAuthGrantOwner::from_host(
                self.path.clone(),
                "https://synthetic-issuer.example".into(),
                unsafe { libc::geteuid() },
            )
            .unwrap()
        }
        fn job(&self) -> Value {
            json!({"version":3,"id":"synthetic-job","task":"Exact request","cwd":self.root.path(),
            "touches":{"read":[],"write":[self.root.path()]},"operations":[{"type":"write_file","path":self.root.path().join("effect"),"content":"first"}]})
        }
        async fn grant(&self, owner: &LinuxOAuthGrantOwner, job: &Value) -> Value {
            owner
                .with_bearer("synthetic-access", async {
                    owner.authorize("task-a", job, None)
                })
                .await
                .unwrap()
        }
    }
    // An unchanged access token is denied once its expiry has passed.
    #[tokio::test]
    async fn context_capability_requires_this_request_owner_and_rechecks_actual_revocation() {
        let mut fixture=Fixture::new();
        let owner=Arc::new(fixture.owner());
        let other_owner=Arc::new(fixture.owner());
        assert!(owner.current_request().is_err());
        let capability=owner.with_bearer("synthetic-access",async {
            assert!(other_owner.current_request().is_err());
            let spawned=owner.clone();
            assert!(tokio::spawn(async move {spawned.current_request().is_err()}).await.unwrap());
            owner.current_request()
        }).await.unwrap();
        assert!(capability.is_current());
        assert_eq!(capability.route(),"https://synthetic-issuer.example");
        assert!(!capability.principal().contains("synthetic-access"));
        fixture.state["tokens"]=json!({});fixture.persist();
        assert!(!capability.is_current());
        assert!(owner.current_request().is_err());
    }

    #[tokio::test]
    async fn reviewer_probe_naturally_expired_unchanged_access_token_is_denied() {
        let mut fixture = Fixture::new();
        fixture.state["tokens"][hash("synthetic-access")]["expires"] = json!(now().unwrap() - 1);
        fixture.persist();
        let owner = fixture.owner();
        let job = fixture.job();
        assert!(owner.with_bearer("synthetic-access", async { owner.authorize("task-a", &job, None) }).await.is_err());
        assert!(owner.with_bearer("synthetic-access", async { Ok(()) }).await.is_err());
    }

    #[tokio::test]
    async fn real_opaque_format_admits_only_in_authenticated_scope_and_rechecks_effect() {
        let fixture = Fixture::new();
        let owner = fixture.owner();
        let job = fixture.job();
        assert!(owner.authorize("task-a", &job, None).is_err());
        for token in ["", "synthetic-wrong", "synthetic-refresh"] {
            assert!(
                owner
                    .with_bearer(token, async { owner.authorize("task-a", &job, None) })
                    .await
                    .is_err()
            );
        }
        let grant = fixture.grant(&owner, &job).await;
        assert_eq!(grant.as_object().unwrap().len(), 4);
        assert!(!grant.to_string().contains("synthetic-access"));
        assert!(!grant.to_string().contains(&hash("synthetic-access")));
        assert_eq!(
            owner.authorize("task-a", &job, Some(&grant)).unwrap(),
            grant
        );
        assert!(owner.authorize("task-a", &job, None).is_err());
        let mut forged = job.clone();
        forged["operations"][0]["content"] = json!("different");
        assert!(owner.authorize("task-a", &forged, Some(&grant)).is_err());
        assert!(owner.authorize("task-b", &job, Some(&grant)).is_err());
        let restarted = fixture.owner();
        assert!(restarted.authorize("task-a", &job, Some(&grant)).is_err());
        assert_ne!(fixture.grant(&restarted, &job).await, grant);
    }
    #[tokio::test]
    async fn revoke_expire_rotate_or_remove_registration_denies_original_grant() {
        for change in 0..7 {
            let mut fixture = Fixture::new();
            let owner = fixture.owner();
            let job = fixture.job();
            let grant = fixture.grant(&owner, &job).await;
            let fingerprint = hash("synthetic-access");
            match change {
                0 => {
                    fixture.state["tokens"]
                        .as_object_mut()
                        .unwrap()
                        .remove(&fingerprint);
                }
                1 => fixture.state["tokens"][&fingerprint]["expires"] = json!(now().unwrap()),
                2 => fixture.state["tokens"][&fingerprint]["family"] = json!("rotated"),
                3 => fixture.state["tokens"][&fingerprint]["client"] = json!("wrong-client"),
                4 => {
                    fixture.state["clients"].as_object_mut().unwrap().clear();
                }
                5 => {
                    fixture.state["clients"]["synthetic-client"]["redirects"] =
                        json!(["https://gemini.google.com/callback"])
                }
                _ => fixture.state["owner_key"] = json!("different-owner"),
            }
            fixture.persist();
            assert!(
                owner.authorize("task-a", &job, Some(&grant)).is_err(),
                "change {change}"
            );
        }
    }
    #[tokio::test]
    async fn scope_is_checked_again_at_admission_and_cannot_cross_owner_or_token() {
        let mut fixture = Fixture::new();
        let owner = fixture.owner();
        let other = fixture.owner();
        let job = fixture.job();
        assert!(
            owner
                .with_bearer("synthetic-access", async {
                    other.authorize("task-a", &job, None)
                })
                .await
                .is_err()
        );
        let original = fixture.state.clone();
        assert!(
            owner
                .with_bearer("synthetic-access", async {
                    fixture.state["tokens"].as_object_mut().unwrap().clear();
                    fixture.persist();
                    owner.authorize("task-a", &job, None)
                })
                .await
                .is_err()
        );
        fixture.state = original;
        fixture.state["tokens"][hash("synthetic-second-access")] = json!({"client":"synthetic-client","kind":"access","family":"second","expires":now().unwrap()+3600});
        fixture.persist();
        let grant = fixture.grant(&owner, &job).await;
        assert!(
            owner
                .with_bearer("synthetic-second-access", async {
                    owner.authorize("task-a", &job, Some(&grant))
                })
                .await
                .is_err()
        );
        assert!(
            owner
                .with_bearer("synthetic-second-access", async {
                    owner.authorize("task-a", &job, None)
                })
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn atomic_unrelated_issuer_updates_preserve_current_grant() {
        let mut fixture = Fixture::new();
        let owner = fixture.owner();
        let job = fixture.job();
        let grant = fixture.grant(&owner, &job).await;
        fixture.state["tokens"]
            .as_object_mut()
            .unwrap()
            .remove(&hash("synthetic-refresh"));
        fixture.persist();
        assert_eq!(
            owner.authorize("task-a", &job, Some(&grant)).unwrap(),
            grant
        );
        std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            owner.authorize("task-a", &job, Some(&grant)).unwrap(),
            grant
        );
    }
    #[tokio::test]
    async fn private_file_and_directory_identity_are_enforced() {
        let fixture = Fixture::new();
        let owner = fixture.owner();
        let job = fixture.job();
        let grant = fixture.grant(&owner, &job).await;
        std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(owner.authorize("task-a", &job, Some(&grant)).is_err());
        fixture.persist();
        let owner = fixture.owner();
        let grant = fixture.grant(&owner, &job).await;
        let target = fixture.path.with_extension("target");
        std::fs::rename(&fixture.path, &target).unwrap();
        symlink(&target, &fixture.path).unwrap();
        assert!(owner.authorize("task-a", &job, Some(&grant)).is_err());
        std::fs::remove_file(&fixture.path).unwrap();
        std::fs::rename(&target, &fixture.path).unwrap();
        let owner = fixture.owner();
        let grant = fixture.grant(&owner, &job).await;
        std::fs::set_permissions(fixture.root.path(), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(owner.authorize("task-a", &job, Some(&grant)).is_err());
        std::fs::set_permissions(fixture.root.path(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        assert!(owner.authorize("task-a", &job, Some(&grant)).is_err());
    }
    #[tokio::test]
    async fn spawned_tasks_do_not_inherit_http_authentication() {
        let fixture = Fixture::new();
        let owner = std::sync::Arc::new(fixture.owner());
        let job = fixture.job();
        let child = owner.clone();
        let result = owner
            .with_bearer("synthetic-access", async {
                tokio::spawn(async move { child.authorize("task-a", &job, None) })
                    .await
                    .unwrap()
            })
            .await;
        assert!(result.is_err());
    }
    #[tokio::test]
    async fn source_directory_replacement_and_restored_owner_key_remain_denied() {
        let root = tempfile::tempdir().unwrap();
        let state_dir = root.path().join("issuer");
        std::fs::create_dir(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut fixture = Fixture::new();
        fixture.path = state_dir.join("oauth-state.json");
        fixture.persist();
        let owner = fixture.owner();
        let job = fixture.job();
        let grant = fixture.grant(&owner, &job).await;
        std::fs::rename(&state_dir, root.path().join("previous")).unwrap();
        std::fs::create_dir(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        fixture.persist();
        assert!(owner.authorize("task-a", &job, Some(&grant)).is_err());
        let owner = fixture.owner();
        let grant = fixture.grant(&owner, &job).await;
        let original = fixture.state["owner_key"].clone();
        fixture.state["owner_key"] = json!("changed-owner");
        fixture.persist();
        assert!(owner.authorize("task-a", &job, Some(&grant)).is_err());
        fixture.state["owner_key"] = original;
        fixture.persist();
        assert!(
            owner
                .with_bearer("synthetic-access", async {
                    owner.authorize("task-a", &job, None)
                })
                .await
                .is_err()
        );
    }
    #[test]
    fn oversized_malformed_or_nonprivate_sources_fail_closed() {
        let fixture = Fixture::new();
        let construct = || {
            LinuxOAuthGrantOwner::from_host(
                fixture.path.clone(),
                "https://synthetic-issuer.example".into(),
                unsafe { libc::geteuid() },
            )
        };
        std::fs::write(&fixture.path, b"{\"owner_key\":true}").unwrap();
        assert!(construct().is_err());
        File::options()
            .write(true)
            .open(&fixture.path)
            .unwrap()
            .set_len(MAX_STATE_BYTES + 1)
            .unwrap();
        assert!(construct().is_err());
        fixture.persist();
        std::fs::hard_link(&fixture.path, fixture.path.with_extension("alias")).unwrap();
        assert!(construct().is_err());
    }
    #[tokio::test]
    async fn unknown_receipts_never_bootstrap_registry_and_admission_has_no_job_count_cap() {
        let fixture = Fixture::new();
        let owner = fixture.owner();
        let job = fixture.job();
        let grant = fixture.grant(&owner, &job).await;
        let mut forged = grant.clone();
        forged["revision"] = json!("caller-asserted");
        assert!(owner.authorize("task-a", &job, Some(&forged)).is_err());
        owner
            .with_bearer("synthetic-access", async {
                for index in 1..1026 {
                    let mut next = job.clone();
                    next["id"] = json!(format!("job-{index}"));
                    owner.authorize("task-a", &next, None)?;
                }
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(
            owner.authorize("task-a", &job, Some(&grant)).unwrap(),
            grant
        );
    }
}
