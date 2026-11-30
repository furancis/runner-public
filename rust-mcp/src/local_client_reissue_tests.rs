use super::*;
use crate::linux_oauth_gateway::{App as IssuerApp, Client, fixture_oauth, create_local_client, handle_request};
use std::{fs::File,os::unix::fs::MetadataExt,sync::{atomic::{AtomicBool, AtomicUsize, Ordering}, Condvar, Mutex as BlockingMutex}};

struct Fixture {
    _root: tempfile::TempDir,
    state: PathBuf,
    credentials: PathBuf,
    oauth: Arc<Mutex<OAuth>>,
    owner: LocalClientReissuer,
    current: Arc<AtomicBool>,
    native: crate::server::App,
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("oauth-state.json");
        fixture_oauth(state.clone()).unwrap();
        let credentials = root.path().join("local-client.json");
        create_local_client(&state, &credentials).unwrap();
        let mut oauth = OAuth::load(state.clone()).unwrap();
        oauth.issue_registered("unrelated-client", None, Some(Client {
            redirects: vec!["https://claude.ai/api/mcp/auth_callback".into()], secret_hash: None, auth_method: "none".into(),
        })).unwrap();
        // An unrelated family belonging to the SAME local client also survives.
        let saved = store::read(&credentials).unwrap();
        oauth.issue(&saved.client_id, None).unwrap();
        let oauth = Arc::new(Mutex::new(oauth));
        let current = Arc::new(AtomicBool::new(true));
        let check = current.clone();
        let owner = LocalClientReissuer::new(oauth.clone(), credentials.clone(), Arc::new(move ||
            if check.load(Ordering::SeqCst) { Ok(()) } else { Err("fixture_owner_changed".into()) })).unwrap();
        for name in ["inbox", "outbox", "archive", "state"] { std::fs::create_dir(root.path().join(name)).unwrap(); }
        let config = serde_json::from_value(json!({
            "execution_mode":"external_resident","schema_version":1,"runtime_root":root.path(),
            "state_dir":root.path().join("state"),"default_cwd":root.path(),"codex_config":root.path().join("unused"),
            "alias_identity":root.path().join("unused-alias"),"max_kernels":0,"idle_seconds":0,
            "kernel_memory_mib":0,"kernel_process_limit":0,
            "decision":{"base_url":"http://127.0.0.1:1","token_file":root.path().join("unused-token"),
                "expected_implementation":"native-rust","timeout_ms":1000}
        })).unwrap();
        let native = crate::server::App::new(config, root.path().join("config")).unwrap();
        Self { _root:root, state, credentials, oauth, owner, current, native }
    }
    fn pending(&self) {
        let mut credentials = store::read(&self.credentials).unwrap();
        credentials.refresh_pending = true;
        store::persist(&self.credentials, &credentials).unwrap();
    }
    async fn request(&self, id: &str) -> Request {
        request_for(&self.credentials, id.into(), None).await.unwrap()
    }
    fn reopen(&mut self) {
        self.oauth = Arc::new(Mutex::new(OAuth::load(self.state.clone()).unwrap()));
        let check = self.current.clone();
        self.owner = LocalClientReissuer::new(self.oauth.clone(), self.credentials.clone(), Arc::new(move ||
            if check.load(Ordering::SeqCst) { Ok(()) } else { Err("fixture_owner_changed".into()) })).unwrap();
    }
    fn disk(&self) -> Value {
        serde_json::from_slice(&std::fs::read(&self.state).unwrap()).unwrap()
    }
    fn issuer(&self) -> IssuerApp {
        IssuerApp { base:"https://runner.example".into(), oauth:self.oauth.clone(),
            passkey_origins:vec!["https://runner.example".into()] }
    }
    async fn native_call(&self, owner: LocalClientReissuer, request: Request) -> Result<Value> {
        let channel = crate::host::channel(&self.native.config).unwrap();
        let listener = crate::unix_socket::Listener::bind(&channel).unwrap();
        let native = self.native.clone();
        let server = tokio::spawn(async move {
            let (pipe, _) = listener.inner.accept().await.unwrap();
            crate::host::test_local_reissue_connection(pipe, native, owner, Arc::new(AtomicBool::new(true))).await
        });
        let result = crate::host::local_client_reissue(&self.native.config, request).await;
        let _ = server.await.unwrap();
        result
    }
    async fn http(&self, lose_first_token_reply: bool) -> Http {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let observed = count.clone();
        let issuer = self.issuer();
        let grants = Arc::new(crate::linux_oauth_grants::LinuxOAuthGrantOwner::from_host(
            self.state.clone(), issuer.base.clone(), unsafe { libc::geteuid() }).unwrap());
        let router = axum::Router::new().fallback(axum::routing::any(move |request:axum::extract::Request| {
            let issuer = issuer.clone(); let observed = observed.clone();
            async move {
                let token = request.uri().path() == "/token";
                let response = handle_request(issuer, request).await;
                if token && observed.fetch_add(1, Ordering::SeqCst) == 0 && lose_first_token_reply {
                    // The real issuer has committed; the real HTTP body fails.
                    return response.map(|_| axum::body::Body::from_stream(futures_util::stream::once(async {
                        Err::<String,_>(std::io::Error::new(std::io::ErrorKind::ConnectionReset,"fixture lost response"))
                    })));
                }
                response
            }
        })).merge(crate::oauth_origin::router(self.native.clone(), grants, port, "https://runner.example", &[]).unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap(); });
        Http { base:format!("http://127.0.0.1:{port}"), count, server,
            client:reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap() }
    }
}
struct Http { base:String, count:Arc<AtomicUsize>, server:tokio::task::JoinHandle<()>, client:reqwest::Client }
impl Drop for Http { fn drop(&mut self) { self.server.abort(); } }
fn preserves_entries(before: &Value, after: &Value) {
    assert!(before["clients"] == after["clients"], "existing client records changed");
    assert!(before["owner_key"] == after["owner_key"], "issuer owner changed");
    assert!(before["passkeys"] == after["passkeys"], "passkey records changed");
    for (key, value) in before["tokens"].as_object().unwrap() {
        assert!(after["tokens"].get(key) == Some(value), "an existing token family changed");
    }
}
fn no_secret_reply(value: &Value, credentials: &Credentials, oauth: &Value) {
    let public = value.to_string();
    assert!(!public.contains(&credentials.access_token));
    assert!(!public.contains(&credentials.refresh_token));
    assert!(!public.contains(oauth["owner_key"].as_str().unwrap()));
    if let Some(record) = &credentials.reissue {
        assert!(!public.contains(&record.pair.access_token));
        assert!(!public.contains(&record.pair.refresh_token));
    }
}

#[tokio::test(flavor="multi_thread", worker_threads=4)]
async fn lost_refresh_recovers_the_same_client_through_existing_native_ipc() {
    let fixture = Fixture::new();
    let original = store::read(&fixture.credentials).unwrap();
    let mut expired = original.clone(); expired.expires_at = 0;
    store::persist(&fixture.credentials, &expired).unwrap();
    let http = fixture.http(true).await;
    let ping = json!({"jsonrpc":"2.0","id":701,"method":"ping"});
    let failed = crate::local_proxy::test_forward(&http.client, &http.base, &fixture.credentials, &ping).await;
    assert_eq!(failed.unwrap_err(), "local_oauth_refresh_outcome_unknown_reconnect_required");
    assert!(store::read(&fixture.credentials).unwrap().refresh_pending);
    assert!(!fixture.disk()["tokens"].as_object().unwrap().contains_key(&hash(&original.refresh_token)));
    let before = fixture.disk();
    let request = fixture.request("fixture-local-reissue").await;
    let reply = fixture.native_call(fixture.owner.clone(), request.clone()).await.unwrap();
    assert_eq!(reply["phase"], "complete");
    let recovered = store::read(&fixture.credentials).unwrap();
    assert!(recovered.client_id == original.client_id && !recovered.refresh_pending);
    preserves_entries(&before, &fixture.disk());
    assert_eq!(fixture.disk()["tokens"].as_object().unwrap().len(), before["tokens"].as_object().unwrap().len()+2);
    no_secret_reply(&reply, &recovered, &fixture.disk());
    let result = crate::local_proxy::test_forward(&http.client, &http.base, &fixture.credentials, &ping).await.unwrap().unwrap();
    assert_eq!(result["id"], 701);
    assert!(result["result"].is_object());
    assert_eq!(http.count.load(Ordering::SeqCst), 1, "original uncertain refresh was sent again");
    let saved_issuer = std::fs::read(&fixture.state).unwrap();
    let saved_client = std::fs::read(&fixture.credentials).unwrap();
    let replay = fixture.native_call(fixture.owner.clone(), request).await.unwrap();
    assert_eq!(replay["outcome_sha256"], reply["outcome_sha256"]);
    assert!(std::fs::read(&fixture.state).unwrap() == saved_issuer);
    assert!(std::fs::read(&fixture.credentials).unwrap() == saved_client);
    // No public HTTP control route was introduced.
    let response = http.client.post(format!("{}/local-client-reissue",http.base)).json(&json!({"operation_id":"outside"})).send().await.unwrap();
    assert_eq!(response.status().as_u16(),404);
    assert!(std::fs::read(&fixture.state).unwrap() == saved_issuer);
}

async fn interrupted(fixture: &Fixture, phase: &'static str, request: Request) {
    let mut owner = fixture.owner.clone();
    owner.hook = Some(Arc::new(move |seen| { if seen == phase { panic!("fixture interruption at {phase}"); } }));
    let task = tokio::spawn(async move { owner.run(request, || Ok(())).await });
    assert!(task.await.unwrap_err().is_panic());
}

#[tokio::test]
async fn each_published_reissue_phase_has_exact_recovery_and_successor_binding() {
    for phase in ["prepared", "attempted", "issuer_committed", "settled"] {
        let mut fixture = Fixture::new();
        fixture.pending();
        let before = fixture.disk();
        let request = fixture.request("fixture-original").await;
        interrupted(&fixture, phase, request.clone()).await;
        let after_interruption = fixture.disk();
        fixture.reopen();
        let reply = fixture.owner.run(request.clone(), || Ok(())).await.unwrap();
        if phase == "attempted" {
            assert_eq!(reply["phase"], "absent");
            assert!(fixture.disk() == before);
            assert!(store::read(&fixture.credentials).unwrap().refresh_pending);
            let other = fixture.request("fixture-arbitrary-replacement").await;
            assert_eq!(fixture.owner.run(other, || Ok(())).await.unwrap_err(), "local_reissue_terminal_predecessor_required");
            let successor = request_for(&fixture.credentials, "fixture-explicit-successor".into(), Some(Predecessor {
                operation_id:request.operation_id.clone(), outcome_sha256:reply["outcome_sha256"].as_str().unwrap().into(),
            })).await.unwrap();
            assert_eq!(fixture.owner.run(successor, || Ok(())).await.unwrap()["phase"], "complete");
            let repeat = fixture.request("fixture-explicit-successor").await;
            assert_eq!(fixture.owner.run(repeat, || Ok(())).await.unwrap()["phase"], "complete");
            let completed = fixture.disk();
            assert_eq!(fixture.owner.run(request, || Ok(())).await.unwrap()["phase"], "absent");
            assert!(fixture.disk() == completed, "old operation replay created another family");
        } else {
            assert_eq!(reply["phase"], "complete");
            if phase != "prepared" { assert!(fixture.disk() == after_interruption); }
        }
        preserves_entries(&before, &fixture.disk());
        assert_eq!(fixture.disk()["tokens"].as_object().unwrap().len(), before["tokens"].as_object().unwrap().len()+2);
    }
}

#[tokio::test]
async fn pending_operation_cannot_be_replaced_and_revoked_pair_is_never_resurrected() {
    let mut fixture = Fixture::new(); fixture.pending();
    let request = fixture.request("fixture-accepted").await;
    interrupted(&fixture, "issuer_committed", request.clone()).await;
    let before_revoke = fixture.disk();
    let arbitrary = fixture.request("fixture-different").await;
    assert_eq!(fixture.owner.run(arbitrary, || Ok(())).await.unwrap_err(), "local_reissue_pending_operation_must_be_reconciled");
    let credentials = store::read(&fixture.credentials).unwrap();
    let pair = &credentials.reissue.as_ref().unwrap().pair;
    let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs([
        ("client_id",credentials.client_id.as_str()),("token",pair.refresh_token.as_str())
    ]).finish();
    let response = handle_request(fixture.issuer(), axum::extract::Request::builder().method("POST").uri("/revoke")
        .body(axum::body::Body::from(body)).unwrap()).await;
    assert_eq!(response.status().as_u16(),200);
    let revoked = fixture.disk();
    assert_eq!(revoked["tokens"].as_object().unwrap().len()+2,before_revoke["tokens"].as_object().unwrap().len());
    fixture.reopen();
    let reply = fixture.owner.run(request.clone(), || Ok(())).await.unwrap();
    assert_eq!(reply["phase"],"absent");
    assert!(fixture.disk() == revoked);
    assert_eq!(fixture.owner.run(request, || Ok(())).await.unwrap()["phase"],"absent");
    assert!(fixture.disk() == revoked, "revoked pair was recreated");
}

#[tokio::test]
async fn expired_access_with_current_prepared_refresh_promotes_then_uses_normal_refresh() {
    let mut fixture = Fixture::new(); fixture.pending();
    let request = fixture.request("fixture-aged-access").await;
    interrupted(&fixture,"issuer_committed",request.clone()).await;
    let mut credentials = store::read(&fixture.credentials).unwrap();
    let pair = &mut credentials.reissue.as_mut().unwrap().pair;
    pair.access_expires = now()-1;
    let access_hash = hash(&pair.access_token);
    let expiry = pair.access_expires;
    fixture.oauth.lock().await.transaction(|data| {data.tokens.get_mut(&access_hash).unwrap().expires=expiry;}).unwrap();
    store::persist(&fixture.credentials,&credentials).unwrap();
    fixture.reopen();
    assert_eq!(fixture.owner.run(request,||Ok(())).await.unwrap()["phase"],"complete");
    let http = fixture.http(false).await;
    let ping = json!({"jsonrpc":"2.0","id":702,"method":"ping"});
    let result = crate::local_proxy::test_forward(&http.client,&http.base,&fixture.credentials,&ping).await.unwrap().unwrap();
    assert_eq!(result["id"],702);
    assert!(result["result"].is_object());
    assert_eq!(http.count.load(Ordering::SeqCst),1);
    assert!(!store::read(&fixture.credentials).unwrap().refresh_pending);
}

#[tokio::test]
async fn expired_prepared_refresh_requires_an_exact_terminal_successor() {
    let mut fixture = Fixture::new(); fixture.pending();
    let request = fixture.request("fixture-expired-pair").await;
    interrupted(&fixture,"issuer_committed",request.clone()).await;
    let mut credentials = store::read(&fixture.credentials).unwrap();
    let pair = &mut credentials.reissue.as_mut().unwrap().pair;
    pair.access_expires = now()-2; pair.refresh_expires = now()-1;
    let (access,refresh)=(hash(&pair.access_token),hash(&pair.refresh_token));
    let (access_expiry,refresh_expiry)=(pair.access_expires,pair.refresh_expires);
    fixture.oauth.lock().await.transaction(|data| {
        data.tokens.get_mut(&access).unwrap().expires=access_expiry;
        data.tokens.get_mut(&refresh).unwrap().expires=refresh_expiry;
    }).unwrap();
    store::persist(&fixture.credentials,&credentials).unwrap();
    fixture.reopen();
    let before=fixture.disk();
    let outcome=fixture.owner.run(request,||Ok(())).await.unwrap();
    assert_eq!(outcome["phase"],"expired");
    assert!(fixture.disk()==before && store::read(&fixture.credentials).unwrap().refresh_pending);
    let successor=request_for(&fixture.credentials,"fixture-after-expiry".into(),Some(Predecessor{
        operation_id:"fixture-expired-pair".into(),outcome_sha256:outcome["outcome_sha256"].as_str().unwrap().into(),
    })).await.unwrap();
    assert_eq!(fixture.owner.run(successor,||Ok(())).await.unwrap()["phase"],"complete");
    preserves_entries(&before,&fixture.disk());
}

#[tokio::test]
async fn conclusive_issuer_write_failure_keeps_the_prepared_pair_retryable() {
    let fixture=Fixture::new();fixture.pending();
    let request=fixture.request("fixture-failed-issuer-write").await;
    let before=fixture.disk();
    let candidate=fixture.state.with_extension("tmp");
    std::fs::create_dir(&candidate).unwrap();
    assert_eq!(fixture.owner.run(request.clone(),||Ok(())).await.unwrap_err(),"local_reissue_issuer_write_failed");
    assert!(fixture.disk()==before);
    let prepared=store::read(&fixture.credentials).unwrap().reissue.unwrap();
    assert_eq!(prepared.phase,ReissuePhase::Prepared);
    std::fs::remove_dir(candidate).unwrap();
    assert_eq!(fixture.owner.run(request,||Ok(())).await.unwrap()["phase"],"complete");
    let completed=store::read(&fixture.credentials).unwrap();
    assert!(completed.access_token==prepared.pair.access_token && completed.refresh_token==prepared.pair.refresh_token);
    preserves_entries(&before,&fixture.disk());
}

#[tokio::test]
async fn changed_source_client_snapshot_and_partial_pair_refuse_before_reissue() {
    let fixture = Fixture::new(); fixture.pending();
    let request = fixture.request("fixture-refusal").await;
    let issuer = std::fs::read(&fixture.state).unwrap();
    let credentials = std::fs::read(&fixture.credentials).unwrap();
    fixture.current.store(false,Ordering::SeqCst);
    assert!(fixture.owner.run(request.clone(),||Ok(())).await.is_err());
    fixture.current.store(true,Ordering::SeqCst);
    assert!(fixture.owner.run(request.clone(),||Err("fixture_host_stopping".into())).await.is_err());
    let mut wrong = request.clone(); wrong.snapshot_sha256 = "0".repeat(64);
    assert_eq!(fixture.owner.run(wrong,||Ok(())).await.unwrap_err(),"local_reissue_credentials_changed");
    assert!(std::fs::read(&fixture.state).unwrap()==issuer);
    assert!(std::fs::read(&fixture.credentials).unwrap()==credentials);
    interrupted(&fixture,"issuer_committed",request.clone()).await;
    let record = store::read(&fixture.credentials).unwrap().reissue.unwrap();
    fixture.oauth.lock().await.transaction(|data| {data.tokens.remove(&hash(&record.pair.refresh_token));}).unwrap();
    let partial = std::fs::read(&fixture.state).unwrap();
    assert_eq!(fixture.owner.run(request.clone(),||Ok(())).await.unwrap_err(),"local_reissue_partial_pair_conflict");
    assert!(std::fs::read(&fixture.state).unwrap()==partial);
    let id = store::read(&fixture.credentials).unwrap().client_id;
    fixture.oauth.lock().await.transaction(|data| {data.clients.remove(&id);}).unwrap();
    assert_eq!(fixture.owner.run(request,||Ok(())).await.unwrap_err(),"local_reissue_installed_client_missing");
}

#[tokio::test]
async fn terminal_record_cannot_follow_a_different_native_client_with_identical_metadata() {
    let fixture=Fixture::new();fixture.pending();
    let original=fixture.request("fixture-first-native-client").await;
    let completed=fixture.owner.run(original.clone(),||Ok(())).await.unwrap();
    let first=store::read(&fixture.credentials).unwrap();
    let second_path=fixture._root.path().join("second-local-client.json");
    create_local_client(&fixture.state,&second_path).unwrap();
    let mut second=store::read(&second_path).unwrap();
    assert!(second.client_id!=first.client_id);
    let database=fixture.disk();
    assert!(database["clients"][&second.client_id]==database["clients"][&first.client_id],
        "fixture must use distinct identities with exactly equal registration metadata");
    second.refresh_pending=true;
    second.reissue=first.reissue;
    store::persist(&fixture.credentials,&second).unwrap();
    let issuer_before=std::fs::read(&fixture.state).unwrap();
    let credentials_before=std::fs::read(&fixture.credentials).unwrap();
    assert_eq!(fixture.owner.run(original,||Ok(())).await.unwrap_err(),"local_reissue_record_invalid_or_owner_changed");
    let successor=request_for(&fixture.credentials,"fixture-identity-substitution".into(),Some(Predecessor{
        operation_id:"fixture-first-native-client".into(),
        outcome_sha256:completed["outcome_sha256"].as_str().unwrap().into(),
    })).await.unwrap();
    assert_eq!(fixture.owner.run(successor,||Ok(())).await.unwrap_err(),"local_reissue_record_invalid_or_owner_changed");
    assert!(std::fs::read(&fixture.state).unwrap()==issuer_before);
    assert!(std::fs::read(&fixture.credentials).unwrap()==credentials_before);
}

#[tokio::test]
async fn directory_replacement_after_issuer_commit_preserves_both_generations() {
    use std::os::unix::fs::PermissionsExt;
    let mut fixture=Fixture::new();fixture.pending();
    let request=fixture.request("fixture-directory-generation").await;
    let backup=tempfile::tempdir().unwrap();
    let original=fixture._root.path().to_owned();
    let retained=backup.path().join("original-generation");
    let new_path=fixture.credentials.clone();
    let sentinel=b"unrelated replacement directory credential file".to_vec();
    let replacement_bytes=sentinel.clone();
    let moved=retained.clone();let replaced=original.clone();
    let mut owner=fixture.owner.clone();
    owner.hook=Some(Arc::new(move |phase| {
        if phase=="issuer_committed" {
            std::fs::rename(&replaced,&moved).unwrap();
            std::fs::create_dir(&replaced).unwrap();
            std::fs::set_permissions(&replaced,std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(&new_path,&replacement_bytes).unwrap();
            std::fs::set_permissions(&new_path,std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }));
    assert_eq!(owner.run(request.clone(),||Ok(())).await.unwrap_err(),"local_reissue_directory_changed");
    assert!(std::fs::read(&fixture.credentials).unwrap()==sentinel);
    assert_eq!(std::fs::read_dir(&original).unwrap().count(),1,"recovery wrote into the replacement directory");
    let retained_credentials=retained.join("local-client.json");
    let pending=store::read(&retained_credentials).unwrap();
    assert!(pending.refresh_pending);
    assert_eq!(pending.reissue.as_ref().unwrap().phase,ReissuePhase::Attempted);
    let issuer_committed=std::fs::read(retained.join("oauth-state.json")).unwrap();
    // Exercise the FD seam independently of check_parent: reads and atomic
    // replacement still reach the retained original after its pathname moves.
    let held=File::open(&retained_credentials).unwrap();
    let old_inode=held.metadata().unwrap().ino();
    let anchored=store::read_at(owner.store.retained_parent(),std::ffi::OsStr::new("local-client.json")).unwrap();
    assert!(anchored.client_id==pending.client_id);
    store::persist_at(owner.store.retained_parent(),std::ffi::OsStr::new("local-client.json"),&anchored).unwrap();
    assert_ne!(std::fs::metadata(&retained_credentials).unwrap().ino(),old_inode);
    assert!(std::fs::read(&fixture.credentials).unwrap()==sentinel);
    drop(held);
    std::fs::remove_dir_all(&original).unwrap();
    std::fs::rename(&retained,&original).unwrap();
    fixture.reopen();
    assert_eq!(fixture.owner.run(request,||Ok(())).await.unwrap()["phase"],"complete");
    assert!(std::fs::read(&fixture.state).unwrap()==issuer_committed,"recovery issued a second pair");
    let recovered=store::read(&fixture.credentials).unwrap();
    assert!(recovered.access_token==pending.reissue.as_ref().unwrap().pair.access_token);
    assert!(recovered.refresh_token==pending.reissue.as_ref().unwrap().pair.refresh_token);
}

#[tokio::test(flavor="multi_thread", worker_threads=4)]
async fn disconnect_and_host_task_abort_join_a_begun_synchronous_settlement() {
    let fixture = Fixture::new(); fixture.pending();
    let request = fixture.request("fixture-disconnect").await;
    let before = fixture.disk();
    let release = Arc::new((BlockingMutex::new(false),Condvar::new()));
    let expired=Arc::new(AtomicBool::new(false));
    struct Release(Arc<(BlockingMutex<bool>,Condvar)>);
    impl Drop for Release {
        fn drop(&mut self) {let (lock,signal)=&*self.0;*lock.lock().unwrap()=true;signal.notify_all();}
    }
    struct Controller {release:Arc<(BlockingMutex<bool>,Condvar)>,thread:Option<std::thread::JoinHandle<()>>}
    impl Drop for Controller {
        fn drop(&mut self) {
            drop(Release(self.release.clone()));
            if let Some(thread)=self.thread.take(){let _=thread.join();}
        }
    }
    // Both the test and independent controller release on every error path.
    // The hook also has an OS-clock deadline, so runtime teardown cannot depend
    // on a Tokio timer driven by the worker which this fixture deliberately parks.
    let mut controller=Controller{release:release.clone(),thread:None};
    let (entered_tx,entered_rx)=std::sync::mpsc::channel();
    let mut owner = fixture.owner.clone();
    let wait = release.clone();let hook_expired=expired.clone();
    owner.hook = Some(Arc::new(move |phase| {
        if phase=="prepared" {
            let _=entered_tx.send(tokio::task::try_id());
            let (lock,signal)=&*wait;
            let ready=lock.lock().unwrap();
            let (ready,timeout)=signal.wait_timeout_while(ready,Duration::from_secs(10),|ready|!*ready).unwrap();
            if timeout.timed_out() && !*ready {hook_expired.store(true,Ordering::SeqCst);}
        }
    }));
    let channel = crate::host::channel(&fixture.native.config).unwrap();
    let listener = crate::unix_socket::Listener::bind(&channel).unwrap();
    let accepting=Arc::new(AtomicBool::new(true));let gate=accepting.clone();
    let native=fixture.native.clone();
    let mut tasks=tokio::task::JoinSet::new();
    let abort=tasks.spawn(async move {
        let (pipe,_)=listener.inner.accept().await.unwrap();
        crate::host::test_local_reissue_connection(pipe,native,owner,gate).await
    });
    let config_hash=crate::scheduler::digest(&serde_json::to_value(&fixture.native.config).unwrap()).unwrap();
    let hello=serde_json::to_vec(&json!({"protocol":1,"config_hash":config_hash,
        "control":{"method":CONTROL,"request":request}})).unwrap();
    let (ready_tx,ready_rx)=tokio::sync::oneshot::channel::<Result<()>>();
    let (pending_tx,pending_rx)=std::sync::mpsc::channel();
    let (joined_tx,joined_rx)=std::sync::mpsc::channel();
    let (finished_tx,mut finished_rx)=tokio::sync::oneshot::channel::<Result<()>>();
    let controller_release=release.clone();
    let issuer_path=fixture.state.clone();let issuer_before=std::fs::read(&issuer_path).unwrap();
    // Real blocking socket I/O and barrier control belong to a separate OS
    // thread. They remain live even when the synchronous hook holds the Tokio
    // worker which last drove I/O or timers. Every wait has its own hard bound.
    controller.thread=Some(std::thread::spawn(move || {
        use std::io::{Read,Write};
        let release=Release(controller_release);
        let mut ready_tx=Some(ready_tx);
        let result=(|| -> Result<()> {
            let mut socket=std::os::unix::net::UnixStream::connect(&channel).map_err(|e|e.to_string())?;
            socket.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e|e.to_string())?;
            socket.set_write_timeout(Some(Duration::from_secs(5))).map_err(|e|e.to_string())?;
            socket.write_all(&(hello.len() as u32).to_le_bytes()).and_then(|_|socket.write_all(&hello))
                .and_then(|_|socket.flush()).map_err(|e|e.to_string())?;
            let mut length=[0;4];socket.read_exact(&mut length).map_err(|e|e.to_string())?;
            let length=u32::from_le_bytes(length) as usize;
            if length==0 || length>4096 {return Err("fixture_ack_length_invalid".into());}
            let mut ack=vec![0;length];socket.read_exact(&mut ack).map_err(|e|e.to_string())?;
            let ack:Value=serde_json::from_slice(&ack).map_err(|_|"fixture_ack_invalid")?;
            if ack["control"]!=CONTROL {return Err("fixture_control_not_admitted".into());}
            let settled_task=entered_rx.recv_timeout(Duration::from_secs(5)).map_err(|_|"fixture_checkpoint_not_entered")?;
            if settled_task!=Some(abort.id()) {return Err("fixture_settlement_detached_from_connection_task".into());}
            drop(socket);
            accepting.store(false,Ordering::SeqCst);
            abort.abort();
            ready_tx.take().unwrap().send(Ok(())).map_err(|_|"fixture_test_stopped")?;
            // Release follows a real Pending poll, not an elapsed sleep.
            pending_rx.recv_timeout(Duration::from_secs(5)).map_err(|_|"fixture_join_not_polled")?;
            if std::fs::read(&issuer_path).map_err(|_|"fixture_issuer_unavailable")?!=issuer_before {
                return Err("fixture_issuer_changed_while_settlement_blocked".into());
            }
            drop(release);
            joined_rx.recv_timeout(Duration::from_secs(10)).map_err(|_|"fixture_join_did_not_finish")?;
            Ok(())
        })();
        if let Some(ready)=ready_tx {let _=ready.send(Err(result.clone().err().unwrap_or("fixture_controller_stopped".into())));}
        let _=finished_tx.send(result);
    }));
    ready_rx.await.expect("fixture controller stopped before admission").unwrap();
    assert!(!*release.0.lock().unwrap(),"independent barrier released before the join observation");
    std::future::poll_fn(|context| match tasks.poll_join_next(context) {
        std::task::Poll::Pending=>std::task::Poll::Ready(()),
        std::task::Poll::Ready(_)=>panic!("host joined while synchronous settlement remained blocked"),
    }).await;
    pending_tx.send(()).unwrap();
    tokio::select! {
        result=tasks.join_next()=>{assert!(result.is_some());},
        result=&mut finished_rx=>panic!("independent fixture controller failed before join: {:?}",result),
    }
    joined_tx.send(()).unwrap();
    finished_rx.await.expect("fixture controller stopped after release").unwrap();
    controller.thread.take().unwrap().join().expect("fixture controller panicked");
    assert!(!expired.load(Ordering::SeqCst),"fixture used its emergency release deadline");
    assert!(tasks.is_empty());
    let credentials=store::read(&fixture.credentials).unwrap();
    assert!(!credentials.refresh_pending);
    assert_eq!(credentials.reissue.unwrap().phase,ReissuePhase::Complete);
    preserves_entries(&before,&fixture.disk());
    assert_eq!(fixture.disk()["tokens"].as_object().unwrap().len(),before["tokens"].as_object().unwrap().len()+2);
}

/// This test-only entry point is invoked by a fresh test process. exit bypasses
/// Rust destructors, so recovery cannot rely on panic unwinding or an old Arc.
#[test]
#[ignore = "subprocess entry point for process_death_retains_exact_reissue_recovery"]
fn process_crash_helper() {
    let root=PathBuf::from(std::env::var_os("RUNNER_REISSUE_FIXTURE_ROOT").expect("fixture root"));
    let phase=std::env::var("RUNNER_REISSUE_FIXTURE_PHASE").expect("fixture phase");
    let operation=std::env::var("RUNNER_REISSUE_FIXTURE_OPERATION").expect("fixture operation");
    let expected=std::env::var("RUNNER_REISSUE_FIXTURE_EXPECTED").expect("fixture expectation");
    let supersedes=std::env::var("RUNNER_REISSUE_FIXTURE_PREDECESSOR").ok().map(|operation_id|Predecessor{
        operation_id,outcome_sha256:std::env::var("RUNNER_REISSUE_FIXTURE_DIGEST").expect("fixture predecessor digest"),
    });
    let credentials=root.join("local-client.json");
    let oauth=Arc::new(Mutex::new(OAuth::load(root.join("oauth-state.json")).unwrap()));
    let mut owner=LocalClientReissuer::new(oauth,credentials.clone(),Arc::new(||Ok(()))).unwrap();
    if phase!="reconcile" {
        owner.hook=Some(Arc::new(move |observed|{if observed==phase{std::process::exit(86);}}));
    }
    let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let reply=runtime.block_on(async {
        let request=request_for(&credentials,operation,supersedes).await.unwrap();
        owner.run(request,||Ok(())).await.unwrap()
    });
    assert_eq!(reply["phase"],expected);
}

async fn child_process(root:&Path,phase:&str,operation:&str,expected:&str,prior:Option<(String,String)>)->std::process::ExitStatus {
    let test=module_path!().split_once("::").unwrap().1;
    let mut command=std::process::Command::new(std::env::current_exe().unwrap());
    command.arg("--exact").arg(format!("{test}::process_crash_helper")).arg("--ignored").arg("--test-threads=1")
        .env("RUNNER_REISSUE_FIXTURE_ROOT",root).env("RUNNER_REISSUE_FIXTURE_PHASE",phase)
        .env("RUNNER_REISSUE_FIXTURE_OPERATION",operation).env("RUNNER_REISSUE_FIXTURE_EXPECTED",expected)
        .env_remove("RUNNER_REISSUE_FIXTURE_PREDECESSOR").env_remove("RUNNER_REISSUE_FIXTURE_DIGEST")
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    if let Some((id,digest))=prior {
        command.env("RUNNER_REISSUE_FIXTURE_PREDECESSOR",id).env("RUNNER_REISSUE_FIXTURE_DIGEST",digest);
    }
    let mut child=command.spawn().unwrap();
    tokio::task::spawn_blocking(move || {
        let deadline=std::time::Instant::now()+Duration::from_secs(15);
        loop {
            if let Some(status)=child.try_wait().unwrap(){return status;}
            if std::time::Instant::now()>=deadline {
                let _=child.kill();let _=child.wait();panic!("reissue subprocess did not terminate");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }).await.unwrap()
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
async fn process_death_retains_exact_reissue_recovery() {
    for phase in ["prepared","attempted","issuer_committed","settled"] {
        let fixture=Fixture::new();fixture.pending();
        let before=fixture.disk();
        let count=before["tokens"].as_object().unwrap().len();
        let operation="fixture-process-death";
        let status=child_process(fixture._root.path(),phase,operation,"unused",None).await;
        assert_eq!(status.code(),Some(86),"subprocess did not die at {phase}");
        let interrupted=store::read(&fixture.credentials).unwrap();
        let record=interrupted.reissue.as_ref().unwrap();
        assert_eq!(record.operation_id,operation);
        assert_eq!(record.phase,match phase {
            "prepared"=>ReissuePhase::Prepared,"settled"=>ReissuePhase::Complete,_=>ReissuePhase::Attempted,
        });
        let committed=matches!(phase,"issuer_committed"|"settled");
        let issued=fixture.disk();
        assert_eq!(issued["tokens"].as_object().unwrap().len(),count+if committed{2}else{0});
        assert_eq!(issued["tokens"].get(&hash(&record.pair.refresh_token)).is_some(),committed);
        let expected=if phase=="attempted"{"absent"}else{"complete"};
        let issuer_after_death=std::fs::read(&fixture.state).unwrap();
        assert!(child_process(fixture._root.path(),"reconcile",operation,expected,None).await.success());
        let recovered=store::read(&fixture.credentials).unwrap();
        if phase=="attempted" {
            assert!(recovered.refresh_pending);
            assert_eq!(recovered.reissue.as_ref().unwrap().phase,ReissuePhase::Absent);
            assert!(std::fs::read(&fixture.state).unwrap()==issuer_after_death,"absent attempted pair was resurrected");
        } else {
            assert!(!recovered.refresh_pending);
            assert!(recovered.access_token==record.pair.access_token && recovered.refresh_token==record.pair.refresh_token);
            assert_eq!(fixture.disk()["tokens"].as_object().unwrap().len(),count+2);
            if committed {assert!(std::fs::read(&fixture.state).unwrap()==issuer_after_death,"recovery issued another pair");}
        }
        let settled_issuer=std::fs::read(&fixture.state).unwrap();
        let settled_credentials=std::fs::read(&fixture.credentials).unwrap();
        assert!(child_process(fixture._root.path(),"reconcile",operation,expected,None).await.success());
        assert!(std::fs::read(&fixture.state).unwrap()==settled_issuer);
        assert!(std::fs::read(&fixture.credentials).unwrap()==settled_credentials);
        if phase=="attempted" {
            let outcome=recovered.reissue.as_ref().unwrap().outcome.as_ref().unwrap();
            assert!(child_process(fixture._root.path(),"reconcile","fixture-process-successor","complete",
                Some((operation.into(),outcome_digest(outcome).unwrap()))).await.success());
            let successor=store::read(&fixture.credentials).unwrap();
            assert!(successor.refresh_token!=record.pair.refresh_token,"explicit successor resurrected the absent pair");
            assert_eq!(fixture.disk()["tokens"].as_object().unwrap().len(),count+2);
        }
        preserves_entries(&before,&fixture.disk());
    }
}
