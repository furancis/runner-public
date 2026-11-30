use super::*;
use std::os::unix::fs::PermissionsExt;

fn sh(dir: &Path, args: &[&str]) {
    let ok = Command::new(GIT).arg("-C").arg(dir).args(args)
        .env("GIT_AUTHOR_NAME", "t").env("GIT_AUTHOR_EMAIL", "t@t").env("GIT_COMMITTER_NAME", "t").env("GIT_COMMITTER_EMAIL", "t@t")
        .stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap().success();
    assert!(ok, "git {args:?}");
}

struct Fixture { _tmp: tempfile::TempDir, repo: PathBuf, installation: PathBuf }

fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("control-plane");
    fs::create_dir_all(repo.join(Path::new(BRIDGE).parent().unwrap())).unwrap();
    fs::create_dir_all(repo.join("master-kanban/dispatch")).unwrap();
    fs::create_dir_all(repo.join("objects")).unwrap();
    fs::write(repo.join(BRIDGE), b"print('bridge v1')\n").unwrap();
    fs::write(repo.join("master-kanban/dispatch/store.py"), b"STORE = 1\n").unwrap();
    fs::write(repo.join("unrelated.txt"), b"not deployed\n").unwrap();
    sh(&repo, &["init", "-q", "-b", "main"]);
    sh(&repo, &["add", "-A"]);
    sh(&repo, &["commit", "-q", "-m", "v1"]);
    let state = tmp.path().join("state");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let installation = state.join("installation.json");
    let inst = json!({"schema":"runner.user-installation/v1","owner_bridge":repo.join(BRIDGE),
        "owner_bridge_sha256":hash_bytes(b"print('bridge v1')\n"),"task_id":"tsk_x","port":1});
    put(&installation, serde_json::to_vec_pretty(&inst).unwrap().as_slice()).unwrap();
    Fixture { _tmp: tmp, repo, installation }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fn open(p: &Path) {
            if fs::symlink_metadata(p).map(|m| m.is_dir()).unwrap_or(false) {
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
                for e in fs::read_dir(p).into_iter().flatten().flatten() { open(&e.path()); }
            }
        }
        open(self._tmp.path());
    }
}

fn ok_probe(_: &Value, _: &Path) -> Result<()> { Ok(()) }
fn installed(f: &Fixture) -> Value { serde_json::from_slice(&fs::read(&f.installation).unwrap()).unwrap() }
fn deployment(f: &Fixture) -> Deployment { serde_json::from_value(installed(f)["deployment"].clone()).unwrap() }
fn generation(f: &Fixture) -> PathBuf { deploy_root(&f.installation).unwrap().join(deployment(f).version) }
fn writable(p: &Path) { fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap(); }

#[test]
fn deploy_binds_authority_to_the_generation_not_the_checkout() {
    let f = fixture();
    let j = deploy(&f.installation, "main", &ok_probe, None).unwrap();
    assert_eq!(j["state"], "committed");
    let inst = installed(&f);
    let d = deployment(&f);
    assert_eq!(verify(&f.installation, &d).unwrap(), hash_bytes(b"print('bridge v1')\n"));
    assert_eq!(inst["owner_bridge"].as_str().unwrap(), bridge_path(&f.installation, &d.version).unwrap().to_str().unwrap());
    assert_eq!(inst["owner_bridge_sha256"].as_str().unwrap(), hash_bytes(b"print('bridge v1')\n"));
    assert_eq!(inst["task_id"], "tsk_x");
    assert!(!generation(&f).join("control-plane/unrelated.txt").exists());
    // A development edit (committed or not) changes nothing the resident executes.
    fs::write(f.repo.join(BRIDGE), b"print('bridge v2 dev')\n").unwrap();
    assert!(verify(&f.installation, &d).is_ok());
    // Redeploying the same revision is idempotent.
    assert_eq!(deploy(&f.installation, "main", &ok_probe, None).unwrap()["state"], "already_deployed");
}

#[test]
fn legitimate_update_produces_a_new_generation_and_identity_is_kept() {
    let f = fixture();
    deploy(&f.installation, "main", &ok_probe, None).unwrap();
    let first = deployment(&f);
    fs::write(f.repo.join(BRIDGE), b"print('bridge v2')\n").unwrap();
    sh(&f.repo, &["commit", "-qam", "v2"]);
    deploy(&f.installation, "main", &ok_probe, None).unwrap();
    let second = deployment(&f);
    assert_ne!(first.version, second.version);
    assert_eq!(verify(&f.installation, &second).unwrap(), hash_bytes(b"print('bridge v2')\n"));
    assert!(verify(&f.installation, &first).is_ok(), "prior generation stays intact for rollback");
    assert_eq!(installed(&f)["task_id"], "tsk_x");
}

#[test]
fn tampered_unlisted_and_symlinked_generation_files_are_refused() {
    let f = fixture();
    deploy(&f.installation, "main", &ok_probe, None).unwrap();
    let d = deployment(&f);
    let dir = generation(&f).join("control-plane/master-kanban/dispatch");
    writable(&dir);
    fs::write(dir.join("evil.py"), b"x").unwrap();
    fs::set_permissions(dir.join("evil.py"), fs::Permissions::from_mode(0o444)).unwrap();
    assert_eq!(verify(&f.installation, &d).unwrap_err().to_string(), "linux_installation_deployment_invalid");
    fs::remove_file(dir.join("evil.py")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", dir.join("link.py")).unwrap();
    assert!(verify(&f.installation, &d).is_err());
    fs::remove_file(dir.join("link.py")).unwrap();
    let store = dir.join("store.py");
    fs::set_permissions(&store, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&store, b"STORE = 666\n").unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o444)).unwrap();
    assert!(verify(&f.installation, &d).is_err());
}

#[test]
fn non_main_revisions_and_tree_symlinks_are_rejected() {
    let f = fixture();
    sh(&f.repo, &["checkout", "-qb", "side"]);
    fs::write(f.repo.join(BRIDGE), b"print('untrusted')\n").unwrap();
    sh(&f.repo, &["commit", "-qam", "side"]);
    assert_eq!(deploy(&f.installation, "side", &ok_probe, None).unwrap_err().to_string(), "deploy_revision_not_on_canonical_main");
    assert!(deploy(&f.installation, "--help", &ok_probe, None).is_err());
    sh(&f.repo, &["checkout", "-q", "main"]);
    std::os::unix::fs::symlink("/etc/passwd", f.repo.join("master-kanban/dispatch/link.py")).unwrap();
    sh(&f.repo, &["add", "-A"]);
    sh(&f.repo, &["commit", "-qm", "link"]);
    assert!(deploy(&f.installation, "main", &ok_probe, None).unwrap_err().to_string().starts_with("deploy_tree_entry_refused"));
    assert!(installed(&f).get("deployment").is_none());
}

#[test]
fn failed_probe_leaves_installation_untouched() {
    let f = fixture();
    let before = fs::read(&f.installation).unwrap();
    let probe = |_: &Value, _: &Path| -> Result<()> { Err("probe_refused".into()) };
    assert_eq!(deploy(&f.installation, "main", &probe, None).unwrap_err().to_string(), "probe_refused");
    assert_eq!(fs::read(&f.installation).unwrap(), before);
}

#[test]
fn crash_before_rename_recovers_to_aborted_and_after_rename_to_committed() {
    let f = fixture();
    let before = fs::read(&f.installation).unwrap();
    assert!(deploy(&f.installation, "main", &ok_probe, Some("after_journal_committing")).is_err());
    assert_eq!(journal_state(&f.installation).unwrap().unwrap().0, "committing");
    assert_eq!(deploy(&f.installation, "main", &ok_probe, None).unwrap_err().to_string(), "deploy_interrupted_run_deploy_recover");
    assert_eq!(recover(&f.installation).unwrap()["state"], "aborted");
    assert_eq!(fs::read(&f.installation).unwrap(), before);

    assert!(deploy(&f.installation, "main", &ok_probe, Some("after_installation_rename")).is_err());
    assert_eq!(recover(&f.installation).unwrap()["state"], "committed");
    let (state, proposed) = journal_state(&f.installation).unwrap().unwrap();
    assert_eq!(state, "committed");
    assert_eq!(proposed, hash_bytes(&fs::read(&f.installation).unwrap()));
}

#[test]
fn rollback_restores_exact_prior_installation() {
    let f = fixture();
    let before = fs::read(&f.installation).unwrap();
    deploy(&f.installation, "main", &ok_probe, None).unwrap();
    assert!(rollback(&f.installation, Some("rollback_after_journal")).is_err());
    assert_eq!(recover(&f.installation).unwrap()["state"], "rolled_back");
    assert_eq!(fs::read(&f.installation).unwrap(), before);
    deploy(&f.installation, "main", &ok_probe, None).unwrap();
    assert_eq!(rollback(&f.installation, None).unwrap()["state"], "rolled_back");
    assert_eq!(fs::read(&f.installation).unwrap(), before);
    assert_eq!(rollback(&f.installation, None).unwrap_err().to_string(), "deploy_not_committed");
}

#[test]
fn same_identity_ignores_only_deployment_keys() {
    let a = json!({"task_id":"a","owner_bridge":"x","deployment":null});
    assert!(same_identity(&a, &json!({"task_id":"a","owner_bridge":"y"})));
    assert!(!same_identity(&a, &json!({"task_id":"b","owner_bridge":"x"})));
}
