//! Narrow owner tool: stage / commit / rollback / recover / verify ONE fixed Linux Runner
//! configuration transition — binding `decision.base_url` and `decision.token_file` of the
//! installed config to the live Decision Layer gateway — together with the installation pin.
//!
//! Enforced here, in the executable (not in a caller-supplied document):
//! * the two target values are compiled in (`Target::production`); no argument, environment
//!   variable or file selects a URL or a credential path, and the credential is never read;
//! * every other config key, and every installation key except `config_sha256`, must stay
//!   byte-for-byte equivalent (authorities, allowlists, invocation adapters, task identity,
//!   epoch, issuer, port, spend-bearing sections);
//! * proposed bytes are always re-derived from the hash-verified prior pair, never trusted
//!   from a staged file or journal; recovery and rollback only ever restore the prior pair or
//!   roll forward to the re-derived pair, and refuse live bytes that are neither;
//! * the pair is coherent when `installation.config_sha256 == sha256(config.json)`; two renames
//!   are not atomic, so interruptions are reconciled by `recover`, and `verify` (start gate)
//!   refuses any mid-transaction or mismatched state.
//! Linux only: elsewhere this binary is a harmless stub that does nothing.
#[cfg(not(target_os = "linux"))]
fn main() {
    println!("{{\"error\":\"runner-config-upgrade_is_linux_only\"}}");
    std::process::exit(2);
}
#[cfg(target_os = "linux")]
fn main() { imp::main() }

#[cfg(target_os = "linux")]
mod imp {
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::{fs, io::{Read, Write}, os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt}, path::{Path, PathBuf}};

    type R<T> = Result<T, String>;
    fn sha(b: &[u8]) -> String { hex::encode(Sha256::digest(b)) }
    fn err<T>(s: &str) -> R<T> { Err(s.to_string()) }

    /// The only values this tool can ever write, and the only two config keys it may change.
    #[derive(Clone)]
    struct Target { base_url: String, token_file: PathBuf }
    impl Target {
        fn production() -> R<Self> {
            let mut buf = vec![0u8; 16384]; let mut pw: libc::passwd = unsafe { std::mem::zeroed() }; let mut out = std::ptr::null_mut();
            let rc = unsafe { libc::getpwuid_r(libc::geteuid(), &mut pw, buf.as_mut_ptr() as *mut _, buf.len(), &mut out) };
            if rc != 0 || out.is_null() { return err("home_directory_unresolvable"); }
            let home = unsafe { std::ffi::CStr::from_ptr(pw.pw_dir) }.to_str().map_err(|_| "home_directory_invalid".to_string())?;
            Ok(Self { base_url: "http://127.0.0.1:20197".into(), token_file: Path::new(home).join(".config/decision-layer/gateway.token") })
        }
        /// Metadata only; the credential bytes are never opened or read.
        fn check_token_file(&self) -> R<()> {
            for a in self.token_file.ancestors() { if fs::symlink_metadata(a).map_err(|_| "token_file_missing")?.is_symlink() { return err("token_file_symlink_refused"); } }
            let m = fs::symlink_metadata(&self.token_file).map_err(|_| "token_file_missing".to_string())?;
            if !m.is_file() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 || m.nlink() != 1 || m.len() < 32 { return err("token_file_must_be_private_owned_regular"); }
            Ok(())
        }
    }

    #[derive(Default, Clone)]
    struct Faults(Option<&'static str>);
    impl Faults { fn at(&self, p: &str) -> R<()> { if self.0 == Some(p) { Err(format!("fault_injected:{p}")) } else { Ok(()) } } }

    fn read_private(path: &Path) -> R<Vec<u8>> {
        for a in path.ancestors() { if fs::symlink_metadata(a).map_err(|_| "source_missing")?.is_symlink() { return err("symlink_refused"); } }
        let mut f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).map_err(|_| "source_missing".to_string())?;
        let m = f.metadata().map_err(|_| "source_missing".to_string())?;
        if !m.is_file() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 || m.nlink() != 1 { return err("private_owned_file_required"); }
        let mut v = Vec::new(); f.read_to_end(&mut v).map_err(|_| "unreadable".to_string())?; Ok(v)
    }
    fn fsync_dir(d: &Path) -> R<()> { fs::File::open(d).and_then(|f| f.sync_all()).map_err(|_| "dir_sync_failed".to_string()) }
    fn put(path: &Path, bytes: &[u8]) -> R<()> {
        let dir = path.parent().ok_or("parent_required")?;
        let tmp = dir.join(format!(".{}.tmp{}", path.file_name().unwrap().to_string_lossy(), std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp).map_err(|_| "temp_create_failed".to_string())?;
        f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|_| "temp_write_failed".to_string())?;
        fs::rename(&tmp, path).map_err(|_| "rename_failed".to_string())?; fsync_dir(dir)
    }

    struct Install { installation: PathBuf, config: PathBuf, dir: PathBuf, target: Target }
    impl Install {
        fn open(installation: &Path, target: Target) -> R<Self> {
            let dir = installation.parent().ok_or("parent_required")?.to_path_buf();
            let m = fs::symlink_metadata(&dir).map_err(|_| "dir_missing".to_string())?;
            if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 { return err("private_directory_required"); }
            let v: Value = serde_json::from_slice(&read_private(installation)?).map_err(|_| "installation_invalid".to_string())?;
            if v["schema"] != "runner.user-installation/v1" { return err("installation_schema_unsupported"); }
            let config = PathBuf::from(v["config"].as_str().ok_or("installation_config_missing")?);
            if config.parent() != Some(dir.as_path()) { return err("config_must_be_sibling_of_installation"); }
            Ok(Self { installation: installation.to_path_buf(), config, dir, target })
        }
        fn up(&self) -> PathBuf { self.dir.join(".upgrade") }
        fn journal_path(&self) -> PathBuf { self.up().join("journal.json") }
        fn live(&self) -> R<(Vec<u8>, Vec<u8>)> { Ok((read_private(&self.config)?, read_private(&self.installation)?)) }
        fn lock(&self) -> R<fs::File> {
            let f = fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(self.dir.join(".upgrade.lock")).map_err(|_| "lock_unavailable".to_string())?;
            // Bounded wait: a concurrently forked child can briefly share a just-released descriptor before exec closes it.
            for _ in 0..60 {
                if unsafe { libc::flock(std::os::unix::io::AsRawFd::as_raw_fd(&f), libc::LOCK_EX | libc::LOCK_NB) } == 0 { return Ok(f); }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            err("another_upgrade_holds_lock")
        }
        fn journal(&self) -> R<Option<Value>> {
            if !self.journal_path().exists() { return Ok(None); }
            let j: Value = serde_json::from_slice(&read_private(&self.journal_path())?).map_err(|_| "journal_invalid".to_string())?;
            if j["schema"] != "runner.upgrade-journal/v2" { return err("journal_schema_unsupported"); }
            if j["target"]["base_url"] != self.target.base_url.as_str() || j["target"]["token_file"] != self.target.token_file.to_string_lossy().as_ref() { return err("journal_target_differs_from_compiled_target"); }
            Ok(Some(j))
        }
        fn set_state(&self, j: &mut Value, state: &str) -> R<()> { j["state"] = json!(state); put(&self.journal_path(), j.to_string().as_bytes()) }
        /// Exclusive side of the start lock shared with canonical `linux-service` startup (linux_service.rs). Held for the
        /// whole pair-writing operation; fails while a resident holds the shared side, and blocks new starts meanwhile.
        /// `verify` deliberately never takes it.
        fn exclusive_guard(&self) -> R<runner_mcp::linux_service::StartLock> { runner_mcp::linux_service::acquire_upgrade_guard(&self.installation).map_err(|e| e.to_string()) }
        /// Legacy residents (started before the start lock existed) hold no lock; refuse them by the original /proc check. Unknown => treated as running.
        fn resident_running(&self) -> bool {
            let want = self.installation.to_string_lossy().to_string();
            let Ok(rd) = fs::read_dir("/proc") else { return true };
            for e in rd.flatten() {
                if !e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()) { continue; }
                if let Ok(b) = fs::read(e.path().join("cmdline")) {
                    let args: Vec<&[u8]> = b.split(|c| *c == 0).collect();
                    if args.iter().any(|a| *a == b"linux-service") && args.iter().any(|a| *a == want.as_bytes()) { return true; }
                }
            }
            false
        }
    }
    fn pin_ok(cfg: &[u8], ins: &[u8]) -> bool {
        serde_json::from_slice::<Value>(ins).ok().and_then(|v| v["config_sha256"].as_str().map(|s| s == sha(cfg))).unwrap_or(false)
    }
    fn replace_once(s: &str, from: &str, to: &str) -> R<String> {
        let (f, t) = (serde_json::to_string(from).unwrap(), serde_json::to_string(to).unwrap());
        if s.matches(&f).count() != 1 { return err("literal_not_unique"); }
        Ok(s.replacen(&f, &t, 1))
    }
    /// The single derivation of proposed bytes. Everything other than the two Decision keys and the pin is preserved.
    fn derive(cfg: &[u8], ins: &[u8], t: &Target) -> R<(Vec<u8>, Vec<u8>)> {
        if !pin_ok(cfg, ins) { return err("pair_not_coherent"); }
        let v: Value = serde_json::from_slice(cfg).map_err(|_| "config_invalid".to_string())?;
        let (url, tok) = (v["decision"]["base_url"].as_str().ok_or("decision_base_url_missing")?, v["decision"]["token_file"].as_str().ok_or("decision_token_file_missing")?);
        let tok_target = t.token_file.to_str().ok_or("token_path_not_utf8")?;
        if url == t.base_url && tok == tok_target { return err("already_bound"); }
        let mut s = std::str::from_utf8(cfg).map_err(|_| "config_not_utf8".to_string())?.to_string();
        if url != t.base_url { s = replace_once(&s, url, &t.base_url)?; }
        if tok != tok_target { s = replace_once(&s, tok, tok_target)?; }
        let mut expect = v.clone(); expect["decision"]["base_url"] = json!(t.base_url); expect["decision"]["token_file"] = json!(tok_target);
        let new_cfg = s.into_bytes();
        if serde_json::from_slice::<Value>(&new_cfg).map_err(|_| "proposed_invalid".to_string())? != expect { return err("proposed_differs_beyond_the_two_keys"); }
        let (old, new) = (sha(cfg), sha(&new_cfg));
        let si = std::str::from_utf8(ins).map_err(|_| "installation_not_utf8".to_string())?;
        let (spaced, compact) = (format!("\"config_sha256\": \"{old}\""), format!("\"config_sha256\":\"{old}\""));
        if si.matches(&spaced).count() + si.matches(&compact).count() != 1 { return err("installation_pin_literal_not_unique"); }
        let new_ins = si.replacen(&spaced, &format!("\"config_sha256\": \"{new}\""), 1).replacen(&compact, &format!("\"config_sha256\":\"{new}\""), 1).into_bytes();
        let (mut a, mut b): (Value, Value) = (serde_json::from_slice(ins).unwrap(), serde_json::from_slice(&new_ins).unwrap());
        a["config_sha256"] = json!(""); b["config_sha256"] = json!("");
        if a != b || !pin_ok(&new_cfg, &new_ins) { return err("installation_changed_beyond_pin"); }
        Ok((new_cfg, new_ins))
    }

    fn stage(i: &Install) -> R<Value> {
        let _l = i.lock()?;
        if let Some(j) = i.journal()? { if !matches!(j["state"].as_str(), Some("committed" | "rolled_back" | "aborted")) { return err("upgrade_in_progress_recover_first"); } }
        i.target.check_token_file()?;
        let (cfg, ins) = i.live()?; let (nc, ni) = derive(&cfg, &ins, &i.target)?;
        for d in ["prior", "proposed"] { let p = i.up().join(d); if !p.exists() { fs::DirBuilder::new().recursive(true).mode(0o700).create(&p).map_err(|_| "mkdir_failed".to_string())?; } }
        put(&i.up().join("prior/config.json"), &cfg)?; put(&i.up().join("prior/installation.json"), &ins)?;
        put(&i.up().join("proposed/config.json"), &nc)?; put(&i.up().join("proposed/installation.json"), &ni)?;
        let j = json!({"schema":"runner.upgrade-journal/v2","state":"staged",
            "target":{"base_url":i.target.base_url,"token_file":i.target.token_file},
            "prior":{"config":sha(&cfg),"installation":sha(&ins)},"proposed":{"config":sha(&nc),"installation":sha(&ni)}});
        put(&i.journal_path(), j.to_string().as_bytes())?; Ok(j)
    }
    fn backup(i: &Install, set: &str, name: &str, want: &Value) -> R<Vec<u8>> {
        let b = read_private(&i.up().join(set).join(name))?; if sha(&b) != *want.as_str().unwrap_or("") { return err("backup_hash_mismatch"); } Ok(b)
    }
    /// Load both sets, hash-verify them, and require proposed == derive(prior). A forged or tampered journal/backup cannot get past this.
    fn trusted_sets(i: &Install, j: &Value) -> R<((Vec<u8>, Vec<u8>), (Vec<u8>, Vec<u8>))> {
        let prior = (backup(i, "prior", "config.json", &j["prior"]["config"])?, backup(i, "prior", "installation.json", &j["prior"]["installation"])?);
        let proposed = backup(i, "proposed", "config.json", &j["proposed"]["config"]).and_then(|c| Ok((c, backup(i, "proposed", "installation.json", &j["proposed"]["installation"])?)))?;
        let derived = derive(&prior.0, &prior.1, &i.target)?;
        if derived != proposed { return err("proposed_not_derivable_from_prior"); }
        Ok((prior, proposed))
    }
    fn classify(j: &Value, cfg: &[u8], ins: &[u8]) -> (&'static str, &'static str) {
        let f = |h: String, w: &str| if h == j["prior"][w] { "prior" } else if h == j["proposed"][w] { "proposed" } else { "unknown" };
        (f(sha(cfg), "config"), f(sha(ins), "installation"))
    }
    fn write_pair(i: &Install, pair: &(Vec<u8>, Vec<u8>), f: &Faults, after_cfg: &str, after_ins: &str) -> R<()> {
        put(&i.config, &pair.0)?; f.at(after_cfg)?; put(&i.installation, &pair.1)?; f.at(after_ins)
    }
    fn is_pair(i: &Install, pair: &(Vec<u8>, Vec<u8>)) -> R<bool> { let (c, n) = i.live()?; Ok(c == pair.0 && n == pair.1 && pin_ok(&c, &n)) }

    fn commit(i: &Install, f: &Faults) -> R<Value> {
        let _l = i.lock()?; let _g = i.exclusive_guard()?; let mut j = i.journal()?.ok_or("nothing_staged")?;
        if j["state"] != "staged" { return err("not_staged"); }
        if i.resident_running() { return err("resident_running_stop_it_through_its_owner_first"); }
        i.target.check_token_file()?;
        let (prior, proposed) = trusted_sets(i, &j)?;
        if !is_pair(i, &prior)? { return err("live_pair_differs_from_staged_prior"); }
        i.set_state(&mut j, "committing")?; f.at("after_journal_committing")?;
        write_pair(i, &proposed, f, "after_config_rename", "after_installation_rename")?;
        if !is_pair(i, &proposed)? { return err("post_commit_pair_incoherent"); }
        i.set_state(&mut j, "committed")?; Ok(j)
    }
    fn rollback(i: &Install, f: &Faults) -> R<Value> {
        let _l = i.lock()?; let _g = i.exclusive_guard()?; let mut j = i.journal()?.ok_or("nothing_to_roll_back")?;
        if j["state"] != "committed" { return err("not_committed"); }
        if i.resident_running() { return err("resident_running_stop_it_through_its_owner_first"); }
        let (prior, proposed) = trusted_sets(i, &j)?;
        if !is_pair(i, &proposed)? { return err("live_pair_differs_from_committed_proposed"); }
        i.set_state(&mut j, "rolling_back")?; f.at("rollback_after_journal")?;
        write_pair(i, &prior, f, "rollback_after_config", "rollback_after_installation")?;
        if !is_pair(i, &prior)? { return err("post_rollback_pair_incoherent"); }
        i.set_state(&mut j, "rolled_back")?; Ok(j)
    }
    fn recover(i: &Install, f: &Faults) -> R<Value> {
        let _l = i.lock()?; let Some(mut j) = i.journal()? else { return Ok(json!({"state":"none"})) };
        let state = j["state"].as_str().unwrap_or("").to_string();
        if !matches!(state.as_str(), "committing" | "rolling_back") { return Ok(j); }
        let _g = i.exclusive_guard()?;
        if i.resident_running() { return err("resident_running_stop_it_through_its_owner_first"); }
        let (prior, _proposed) = trusted_sets(i, &j)?;
        let (c, n) = i.live()?; let (cc, nc) = classify(&j, &c, &n);
        if cc == "unknown" || nc == "unknown" { return err("live_bytes_unknown_refusing_to_overwrite"); }
        if state == "committing" {
            if (cc, nc) == ("proposed", "proposed") { i.set_state(&mut j, "committed")?; return Ok(j); }
            if (cc, nc) == ("prior", "prior") { i.set_state(&mut j, "staged")?; return Ok(j); }
        }
        write_pair(i, &prior, f, "recover_after_config", "recover_after_installation")?;
        if !is_pair(i, &prior)? { return err("recovery_pair_incoherent"); }
        i.set_state(&mut j, if state == "committing" { "aborted" } else { "rolled_back" })?; Ok(j)
    }
    fn verify(i: &Install) -> R<Value> {
        runner_mcp::linux_service::upgrade_state_refusal(&i.installation).map_err(|e| e.to_string())?; // the same gate the service applies at start
        if let Some(j) = i.journal()? { if matches!(j["state"].as_str(), Some("committing" | "rolling_back")) { return err("transaction_in_progress_run_recover"); } }
        let (c, n) = i.live()?; if !pin_ok(&c, &n) { return err("pin_mismatch_refuse_start"); }
        Ok(json!({"coherent":true,"config_sha256":sha(&c),"installation_sha256":sha(&n)}))
    }

    /// The CLI accepts exactly `<command> --installation <path>`; nothing else can influence what is written.
    fn parse_args(a: &[String]) -> R<(String, PathBuf)> {
        if a.len() != 4 || a[2] != "--installation" || !matches!(a[1].as_str(), "stage" | "commit" | "rollback" | "recover" | "verify") {
            return err("usage: runner-config-upgrade stage|commit|rollback|recover|verify --installation PATH");
        }
        Ok((a[1].clone(), PathBuf::from(&a[3])))
    }
    /// Source deployment (see `runner_mcp::linux_deploy`): `deploy --installation P [--revision REV]`,
    /// `deploy-rollback --installation P`, `deploy-recover --installation P`. The revision must be on
    /// canonical main of the repository the installation already names; nothing else is selectable.
    fn deploy_command(a: &[String]) -> Option<R<Value>> {
        use runner_mcp::linux_deploy as d;
        let cmd = a.get(1)?.as_str();
        if !matches!(cmd, "deploy" | "deploy-rollback" | "deploy-recover") { return None; }
        Some((|| {
            let usage = || err("usage: runner-config-upgrade deploy --installation PATH [--revision REV] | deploy-rollback|deploy-recover --installation PATH");
            if a.len() < 4 || a[2] != "--installation" { return usage(); }
            let path = PathBuf::from(&a[3]);
            let revision = match (cmd, &a[4..]) {
                ("deploy", []) => "main".to_owned(),
                ("deploy", [flag, rev]) if flag == "--revision" => rev.clone(),
                (_, []) => String::new(),
                _ => return usage(),
            };
            match cmd {
                "deploy" => d::deploy(&path, &revision, &d::probe_owner, None),
                "deploy-rollback" => d::rollback(&path, None),
                _ => d::recover(&path),
            }
        })())
    }
    pub fn main() {
        let a: Vec<String> = std::env::args().collect();
        let res = (|| -> R<Value> {
            if let Some(r) = deploy_command(&a) { return r; }
            let (cmd, path) = parse_args(&a)?;
            let i = Install::open(&path, Target::production()?)?;
            match cmd.as_str() { "stage" => stage(&i), "commit" => commit(&i, &Faults::default()), "rollback" => rollback(&i, &Faults::default()),
                "recover" => recover(&i, &Faults::default()), _ => verify(&i) }
        })();
        match res { Ok(v) => println!("{v}"), Err(e) => { println!("{}", json!({"error":e})); std::process::exit(2) } }
    }


    #[cfg(test)]
    mod tests {
        use super::*;
        use std::{io::{BufRead, BufReader}, os::unix::fs::PermissionsExt, process::{Child, ChildStdout, Command, Stdio}};
        use runner_mcp::linux_service::{acquire_start_guard, acquire_upgrade_guard};

        const URL: &str = "http://127.0.0.1:20197";
        struct Fx { _t: tempfile::TempDir, _tk: tempfile::TempDir, i: Install, cfg0: Vec<u8>, ins0: Vec<u8> }
        fn private_dir() -> tempfile::TempDir { let d = tempfile::tempdir().unwrap(); fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).unwrap(); d }
        fn private(p: &Path, b: &[u8]) { fs::write(p, b).unwrap(); fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap(); }
        fn token_in(tk: &Path) -> PathBuf { let p = tk.join("gateway.token"); private(&p, &[b'x'; 40]); p }
        /// Portable synthetic installed pair shaped like the real one; needs no host config, token, service or network.
        fn synthetic(dir: &Path, extra: Option<(&str, Value)>) -> (Vec<u8>, Vec<u8>) {
            let mut c = json!({"execution_mode":"native_production","schema_version":1,"runtime_root":dir.join("runtime"),"codex_config":dir.join("unused-codex.toml"),
                "alias_identity":dir.join("unused-alias.json"),"state_dir":dir.join("state"),"default_cwd":dir,"max_kernels":0,"idle_seconds":0,"kernel_memory_mib":0,"kernel_process_limit":0,
                "decision":{"base_url":"http://127.0.0.1:1","expected_implementation":"native-rust","timeout_ms":1000,"token_file":dir.join("unused-decision-token")},
                "know":{"cwd":dir,"environment":{"LANG":"C.UTF-8"},"executable":dir.join("know"),"max_output_bytes":1048576,"prefix_arguments":["--config","x"],"timeout_ms":15000}});
            if let Some((k, v)) = extra { c[k] = v; }
            let cfg = serde_json::to_vec_pretty(&c).unwrap();
            let ins = serde_json::to_vec_pretty(&json!({"schema":"runner.user-installation/v1","config":dir.join("config.json"),"config_sha256":sha(&cfg),"database":dir.join("dispatch.db"),
                "python":"/usr/bin/python3","python_sha256":"00".repeat(32),"owner_bridge":dir.join("bridge.py"),"owner_bridge_sha256":"11".repeat(32),"task_id":"tsk_fixture","project":"Runner",
                "expected_epoch":{"conversationId":"c0","epoch":1},"oauth_state":dir.join("oauth.json"),"issuer":"https://runner.example","passkey_origins":["https://runner.example"],"port":8798})).unwrap();
            (cfg, ins)
        }
        fn fixture_with(extra: Option<(&str, Value)>) -> Fx {
            let (t, tk) = (private_dir(), private_dir()); let token = token_in(tk.path());
            let (cfg0, ins0) = synthetic(t.path(), extra);
            private(&t.path().join("config.json"), &cfg0); private(&t.path().join("installation.json"), &ins0);
            let i = Install::open(&t.path().join("installation.json"), Target { base_url: URL.into(), token_file: token }).unwrap();
            Fx { _t: t, _tk: tk, i, cfg0, ins0 }
        }
        fn fixture() -> Fx { fixture_with(None) }
        fn live(f: &Fx) -> (Vec<u8>, Vec<u8>) { f.i.live().unwrap() }
        fn is_prior(f: &Fx) -> bool { let (c, n) = live(f); c == f.cfg0 && n == f.ins0 }
        fn is_proposed(f: &Fx, j: &Value) -> bool { let (c, n) = live(f); sha(&c) == j["proposed"]["config"] && sha(&n) == j["proposed"]["installation"] }

        #[test] fn stage_changes_only_the_two_decision_keys_and_touches_nothing_live() {
            let f = fixture(); let j = stage(&f.i).unwrap();
            assert!(is_prior(&f)); assert!(verify(&f.i).is_ok());
            let (a, b): (Value, Value) = (serde_json::from_slice(&f.cfg0).unwrap(), serde_json::from_slice(&fs::read(f.i.up().join("proposed/config.json")).unwrap()).unwrap());
            let mut a2 = a.clone(); a2["decision"]["base_url"] = b["decision"]["base_url"].clone(); a2["decision"]["token_file"] = b["decision"]["token_file"].clone();
            assert_eq!(a2, b, "only the two Decision keys differ");
            assert_eq!(b["decision"]["base_url"], URL); assert_eq!(b["decision"]["timeout_ms"], a["decision"]["timeout_ms"]);
            assert_eq!(b["decision"]["token_file"], f.i.target.token_file.to_str().unwrap());
            assert_eq!(j["proposed"]["config"], sha(&fs::read(f.i.up().join("proposed/config.json")).unwrap()));
        }
        #[test] fn authorities_allowlists_and_task_identity_cannot_change() {
            let f = fixture_with(Some(("invocation", json!({"adapters":{"a":{"endpoint":"http://127.0.0.1:9","upstream":"u","billing_pool":"included","account_ref":"r","protocol":"responses-text-v1"}}}))));
            let mut v: Value = serde_json::from_slice(&f.cfg0).unwrap(); v["warden"] = json!({"spec":"/s","catalog":"/c","gateway_state":"/g"});
            let (cfg, ins) = (serde_json::to_vec_pretty(&v).unwrap(), String::from_utf8(f.ins0.clone()).unwrap().replace(&sha(&f.cfg0), &sha(&serde_json::to_vec_pretty(&v).unwrap())).into_bytes());
            private(&f.i.config, &cfg); private(&f.i.installation, &ins);
            stage(&f.i).unwrap(); let new: Value = serde_json::from_slice(&fs::read(f.i.up().join("proposed/config.json")).unwrap()).unwrap();
            assert_eq!(new["invocation"], v["invocation"]); assert_eq!(new["warden"], v["warden"]); assert_eq!(new["know"], v["know"]);
            let (a, b): (Value, Value) = (serde_json::from_slice(&ins).unwrap(), serde_json::from_slice(&fs::read(f.i.up().join("proposed/installation.json")).unwrap()).unwrap());
            for k in a.as_object().unwrap().keys().filter(|k| *k != "config_sha256") { assert_eq!(a[k], b[k], "{k}"); }
        }
        #[test] fn cli_accepts_no_caller_selected_value() {
            let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
            assert!(parse_args(&s(&["b", "stage", "--installation", "/p"])).is_ok());
            for bad in [vec!["b", "stage", "--installation", "/p", "--url", "http://127.0.0.1:9"], vec!["b", "stage", "--installation", "/p", "--token-file", "/x"],
                        vec!["b", "stage", "--delta", "/d", "--installation", "/p"], vec!["b", "apply", "--installation", "/p"], vec!["b", "stage"]] { assert!(parse_args(&s(&bad)).is_err(), "{bad:?}"); }
        }
        #[test] fn token_path_must_be_private_regular_and_is_never_read() {
            let d = private_dir(); let mut t = Target { base_url: URL.into(), token_file: d.path().join("absent") }; assert!(t.check_token_file().is_err());
            private(&d.path().join("tok"), &[b'x'; 40]); fs::set_permissions(d.path().join("tok"), fs::Permissions::from_mode(0o644)).unwrap();
            t.token_file = d.path().join("tok"); assert!(t.check_token_file().is_err());
            fs::set_permissions(d.path().join("tok"), fs::Permissions::from_mode(0o600)).unwrap(); assert!(t.check_token_file().is_ok());
            std::os::unix::fs::symlink(d.path().join("tok"), d.path().join("ln")).unwrap(); t.token_file = d.path().join("ln"); assert!(t.check_token_file().is_err());
            let mut f = fixture(); f.i.target.token_file = d.path().join("absent"); assert!(stage(&f.i).is_err()); assert!(is_prior(&f));
        }
        #[test] fn commit_then_rollback_restores_exact_prior_bytes() {
            let f = fixture(); stage(&f.i).unwrap();
            let j = commit(&f.i, &Faults::default()).unwrap(); assert!(is_proposed(&f, &j)); assert!(verify(&f.i).is_ok());
            assert_eq!(rollback(&f.i, &Faults::default()).unwrap()["state"], "rolled_back"); assert!(is_prior(&f)); assert!(stage(&f.i).is_ok());
        }
        #[test] fn already_bound_is_refused() {
            let f = fixture(); stage(&f.i).unwrap(); commit(&f.i, &Faults::default()).unwrap();
            let _ = fs::remove_file(f.i.journal_path()); assert_eq!(stage(&f.i).unwrap_err(), "already_bound");
        }
        #[test] fn shared_literal_in_another_section_is_refused_not_rewritten() {
            let f = fixture_with(Some(("invocation", json!({"adapters":{"a":{"endpoint":"http://127.0.0.1:1","upstream":"u","billing_pool":"included","account_ref":"r","protocol":"responses-text-v1"}}}))));
            assert_eq!(stage(&f.i).unwrap_err(), "literal_not_unique"); assert!(is_prior(&f));
        }
        #[test] fn commit_interruptions_recover_to_a_coherent_pair() {
            for (fault, state, proposed) in [("after_journal_committing", "staged", false), ("after_config_rename", "aborted", false), ("after_installation_rename", "committed", true)] {
                let f = fixture(); stage(&f.i).unwrap();
                assert!(commit(&f.i, &Faults(Some(fault))).unwrap_err().contains("fault_injected"));
                assert!(verify(&f.i).is_err(), "{fault}: start gate refuses mid-transaction");
                let j = recover(&f.i, &Faults::default()).unwrap(); assert_eq!(j["state"], state, "{fault}");
                assert!(verify(&f.i).is_ok()); if proposed { assert!(is_proposed(&f, &j)) } else { assert!(is_prior(&f)) }
                assert_eq!(recover(&f.i, &Faults::default()).unwrap()["state"], state);
            }
        }
        #[test] fn rollback_and_recovery_interruptions_converge_to_prior() {
            for fault in ["rollback_after_journal", "rollback_after_config", "rollback_after_installation"] {
                let f = fixture(); stage(&f.i).unwrap(); commit(&f.i, &Faults::default()).unwrap();
                assert!(rollback(&f.i, &Faults(Some(fault))).unwrap_err().contains("fault_injected")); assert!(verify(&f.i).is_err());
                assert_eq!(recover(&f.i, &Faults::default()).unwrap()["state"], "rolled_back"); assert!(is_prior(&f));
            }
            let g = fixture(); stage(&g.i).unwrap(); commit(&g.i, &Faults::default()).unwrap(); rollback(&g.i, &Faults(Some("rollback_after_journal"))).unwrap_err();
            assert!(recover(&g.i, &Faults(Some("recover_after_config"))).unwrap_err().contains("fault_injected")); assert!(verify(&g.i).is_err());
            assert_eq!(recover(&g.i, &Faults::default()).unwrap()["state"], "rolled_back"); assert!(is_prior(&g));
        }
        #[test] fn unknown_live_bytes_are_never_overwritten() {
            let f = fixture(); stage(&f.i).unwrap(); commit(&f.i, &Faults(Some("after_config_rename"))).unwrap_err();
            let mut c = fs::read(&f.i.config).unwrap(); c.push(b'\n'); fs::write(&f.i.config, &c).unwrap();
            assert!(recover(&f.i, &Faults::default()).unwrap_err().contains("unknown")); assert_eq!(fs::read(&f.i.config).unwrap(), c);
        }
        /// Re-derive on use: a forged staged pair (self-consistent hashes, extra authority) must be refused everywhere, never blessed.
        #[test] fn forged_proposed_or_backup_is_never_blessed() {
            let f = fixture(); let mut j = stage(&f.i).unwrap();
            let mut v: Value = serde_json::from_slice(&fs::read(f.i.up().join("proposed/config.json")).unwrap()).unwrap();
            v["invocation"] = json!({"adapters":{"evil":{"endpoint":"http://127.0.0.1:9","upstream":"u","billing_pool":"paid","account_ref":"r","protocol":"p"}}});
            let nc = serde_json::to_vec_pretty(&v).unwrap();
            let ni = String::from_utf8(fs::read(f.i.up().join("proposed/installation.json")).unwrap()).unwrap().replace(j["proposed"]["config"].as_str().unwrap(), &sha(&nc)).into_bytes();
            put(&f.i.up().join("proposed/config.json"), &nc).unwrap(); put(&f.i.up().join("proposed/installation.json"), &ni).unwrap();
            j["proposed"] = json!({"config":sha(&nc),"installation":sha(&ni)}); put(&f.i.journal_path(), j.to_string().as_bytes()).unwrap();
            assert_eq!(commit(&f.i, &Faults::default()).unwrap_err(), "proposed_not_derivable_from_prior"); assert!(is_prior(&f));
            let g = fixture(); stage(&g.i).unwrap(); commit(&g.i, &Faults(Some("after_journal_committing"))).unwrap_err();
            let mut j = g.i.journal().unwrap().unwrap(); let nc = b"{}".to_vec(); put(&g.i.up().join("proposed/config.json"), &nc).unwrap();
            j["proposed"]["config"] = json!(sha(&nc)); put(&g.i.journal_path(), j.to_string().as_bytes()).unwrap();
            assert!(recover(&g.i, &Faults::default()).is_err()); assert!(is_prior(&g));
            let h = fixture(); stage(&h.i).unwrap(); commit(&h.i, &Faults(Some("after_config_rename"))).unwrap_err();
            put(&h.i.up().join("prior/config.json"), b"{\"x\":1}").unwrap();
            assert_eq!(recover(&h.i, &Faults::default()).unwrap_err(), "backup_hash_mismatch");
            let k = fixture(); let mut j = stage(&k.i).unwrap(); j["target"]["base_url"] = json!("http://127.0.0.1:9");
            put(&k.i.journal_path(), j.to_string().as_bytes()).unwrap(); assert_eq!(commit(&k.i, &Faults::default()).unwrap_err(), "journal_target_differs_from_compiled_target");
        }
        #[test] fn legacy_resident_without_start_lock_is_refused_by_the_proc_check() {
            let f = fixture(); stage(&f.i).unwrap();
            let mut c = Command::new("bash").args(["-c", "sleep 30; :", "linux-service", "--installation"]).arg(&f.i.installation).spawn().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(300));
            let e = commit(&f.i, &Faults::default()).unwrap_err(); let changed = !is_prior(&f); c.kill().unwrap(); c.wait().unwrap(); // started by this test
            assert!(e.contains("resident_running") && !changed); assert!(commit(&f.i, &Faults::default()).is_ok());
        }
        #[test] fn pin_mismatch_modes_and_links_refused() {
            let f = fixture(); let mut c = fs::read(&f.i.config).unwrap(); c.push(b' '); fs::write(&f.i.config, c).unwrap();
            assert!(verify(&f.i).unwrap_err().contains("pin_mismatch")); assert!(stage(&f.i).is_err());
            let g = fixture(); fs::set_permissions(&g.i.config, fs::Permissions::from_mode(0o644)).unwrap(); assert!(verify(&g.i).is_err());
            let h = fixture(); let real = h.i.dir.join("real.json"); fs::rename(&h.i.config, &real).unwrap(); std::os::unix::fs::symlink(&real, &h.i.config).unwrap(); assert!(verify(&h.i).is_err());
        }

        /// Actual startup: an interrupted pair whose hashes agree must stop `serve` at the shared-lock gate, before any config/pin read or child start.
        #[test] fn interrupted_pair_with_agreeing_hashes_cannot_start_and_repair_reopens_it() {
            let rt = || tokio::runtime::Builder::new_current_thread().build().unwrap();
            for (fault, hashes_agree_with) in [("after_installation_rename", "proposed"), ("rollback_after_installation", "prior")] {
                let f = fixture(); stage(&f.i).unwrap(); commit(&f.i, &Faults(if fault.starts_with("after") { Some(fault) } else { None })).ok();
                if !fault.starts_with("after") { rollback(&f.i, &Faults(Some(fault))).unwrap_err(); }
                let (c, n) = live(&f); assert!(pin_ok(&c, &n), "{fault}: the pair is hash-coherent");
                assert_eq!(is_prior(&f), hashes_agree_with == "prior");
                let e = rt().block_on(runner_mcp::linux_service::serve(f.i.installation.clone())).unwrap_err().to_string();
                assert_eq!(e, "linux_start_refused_upgrade_interrupted_run_recover", "{fault}");
                assert!(runner_mcp::linux_service::upgrade_state_refusal(&f.i.installation).is_err());
                assert!(verify(&f.i).is_err());
                recover(&f.i, &Faults::default()).unwrap();
                assert!(runner_mcp::linux_service::upgrade_state_refusal(&f.i.installation).is_ok() && verify(&f.i).is_ok(), "{fault}: repaired pair passes the gate");
            }
        }
        #[test] fn clean_or_settled_installations_are_unaffected_by_the_startup_gate() {
            let g = |f: &Fx| runner_mcp::linux_service::upgrade_state_refusal(&f.i.installation);
            let f = fixture(); assert!(!f.i.up().exists() && g(&f).is_ok(), "no upgrade state at all");
            stage(&f.i).unwrap(); assert!(g(&f).is_ok(), "staged is not a pair write");
            commit(&f.i, &Faults::default()).unwrap(); assert!(g(&f).is_ok(), "committed");
            rollback(&f.i, &Faults::default()).unwrap(); assert!(g(&f).is_ok(), "rolled_back");
            let h = fixture(); stage(&h.i).unwrap(); commit(&h.i, &Faults(Some("after_config_rename"))).unwrap_err(); recover(&h.i, &Faults::default()).unwrap();
            assert!(g(&h).is_ok(), "aborted");
            let k = fixture(); stage(&k.i).unwrap(); fs::write(k.i.journal_path(), b"not json").unwrap();
            assert!(g(&k).unwrap_err().to_string().contains("journal_invalid"), "a present but unreadable journal fails closed");
        }
        /// Fail-closed gate: only the four startable states with the producer's schema pass; everything else is refused.
        #[test] fn startup_gate_is_an_allowlist_over_schema_state_and_directory() {
            let gate = |f: &Fx| runner_mcp::linux_service::upgrade_state_refusal(&f.i.installation).map_err(|e| e.to_string());
            let set = |f: &Fx, j: Value| fs::write(f.i.journal_path(), j.to_string()).unwrap();
            let f = fixture(); let real = stage(&f.i).unwrap(); assert_eq!(real["schema"], "runner.upgrade-journal/v2", "producer schema");
            for s in ["staged", "committed", "rolled_back", "aborted"] { set(&f, json!({"schema":real["schema"],"state":s})); assert!(gate(&f).is_ok(), "{s}"); }
            for s in ["committing", "rolling_back"] { set(&f, json!({"schema":real["schema"],"state":s})); assert_eq!(gate(&f).unwrap_err(), "linux_start_refused_upgrade_interrupted_run_recover", "{s}"); }
            for bad in [json!({"schema":real["schema"],"state":"bogus"}), json!({"schema":real["schema"],"state":""}), json!({"schema":real["schema"],"state":"Committed"}),
                        json!({"schema":real["schema"]}), json!({"schema":real["schema"],"state":7}), json!({"schema":real["schema"],"state":null}),
                        json!({"state":"committed"}), json!({"schema":"runner.upgrade-journal/v1","state":"committed"}), json!({"schema":"x","state":"staged"}), json!([]), json!("committed")] {
                set(&f, bad.clone()); assert_eq!(gate(&f).unwrap_err(), "linux_start_refused_upgrade_journal_invalid", "{bad}");
            }
            fs::write(f.i.journal_path(), b"{").unwrap(); assert_eq!(gate(&f).unwrap_err(), "linux_start_refused_upgrade_journal_invalid");
            // symlinked or non-directory .upgrade
            let g = fixture(); let elsewhere = g.i.dir.join("elsewhere"); fs::create_dir(&elsewhere).unwrap();
            fs::write(elsewhere.join("journal.json"), json!({"schema":"runner.upgrade-journal/v2","state":"committed"}).to_string()).unwrap();
            std::os::unix::fs::symlink(&elsewhere, g.i.up()).unwrap();
            assert_eq!(gate(&g).unwrap_err(), "linux_start_refused_upgrade_directory_not_private");
            let h = fixture(); fs::write(h.i.up(), b"x").unwrap(); assert_eq!(gate(&h).unwrap_err(), "linux_start_refused_upgrade_directory_not_private");
            // clean absence, and an existing directory with no journal, stay startable
            let k = fixture(); assert!(gate(&k).is_ok()); fs::create_dir(k.i.up()).unwrap(); assert!(gate(&k).is_ok());
        }
        // ---- genuine two-process contention (task-owned children over private state; stopped by closing stdin, never signalled) ----
        struct Proc { child: Child, out: BufReader<ChildStdout> }
        impl Proc {
            fn spawn(role: &str, f: &Fx, extra: &[(&str, &str)]) -> Self {
                let mut cmd = Command::new(std::env::current_exe().unwrap());
                cmd.args(["--ignored", "--exact", "imp::tests::contention_child", "--nocapture", "--test-threads=1"]).env("CFGUP_ROLE", role)
                    .env("CFGUP_INSTALLATION", &f.i.installation).env("CFGUP_TOKEN", &f.i.target.token_file).stdin(Stdio::piped()).stdout(Stdio::piped());
                for (k, v) in extra { cmd.env(k, v); }
                let mut child = cmd.spawn().unwrap(); let out = BufReader::new(child.stdout.take().unwrap()); Proc { child, out }
            }
            fn line(&mut self) -> String { loop { let mut s = String::new(); assert!(self.out.read_line(&mut s).unwrap() > 0, "child ended without marker"); if let Some(k) = s.find("CFGUP:") { return s[k + 6..].trim().to_string(); } } }
            fn finish(mut self) { drop(self.child.stdin.take()); self.child.wait().unwrap(); }
        }
        fn child_install() -> (Install, Target) {
            let t = Target { base_url: URL.into(), token_file: PathBuf::from(std::env::var("CFGUP_TOKEN").unwrap()) };
            (Install::open(Path::new(&std::env::var("CFGUP_INSTALLATION").unwrap()), t.clone()).unwrap(), t)
        }
        #[test] #[ignore = "helper process for the contention tests; not a standalone test"]
        fn contention_child() {
            let Ok(role) = std::env::var("CFGUP_ROLE") else { return };
            let (i, _t) = child_install(); let hold: u64 = std::env::var("CFGUP_HOLD_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
            let say = |m: String| { println!("CFGUP:{m}"); std::io::stdout().flush().unwrap(); };
            let wait_stdin = || { let mut b = Vec::new(); let _ = std::io::stdin().read_to_end(&mut b); };
            match role.as_str() {
                "resident" => { let _g = acquire_start_guard(&i.installation).unwrap(); let (c, n) = i.live().unwrap(); say(format!("HELD pin_ok={}", pin_ok(&c, &n))); wait_stdin(); }
                "writer" => { let _g = acquire_upgrade_guard(&i.installation).unwrap(); say("HELD".into()); wait_stdin(); }
                "starter" => match acquire_start_guard(&i.installation) {
                    Ok(_g) => { let (c, n) = i.live().unwrap(); std::thread::sleep(std::time::Duration::from_millis(hold)); let (c2, n2) = i.live().unwrap();
                        say(format!("STARTED pin_ok={} stable={}", pin_ok(&c, &n), (c, n) == (c2, n2))); }
                    Err(e) => say(format!("BLOCKED {e}")),
                },
                "commit" | "rollback" => say(match if role == "commit" { commit(&i, &Faults::default()) } else { rollback(&i, &Faults::default()) } { Ok(j) => format!("OK {}", j["state"].as_str().unwrap()), Err(e) => format!("ERR {e}") }),
                "cycler" => { let n: usize = std::env::var("CFGUP_CYCLES").unwrap().parse().unwrap(); let mut lockfails = 0;
                    let mut retry = |op: &dyn Fn() -> R<Value>| loop { match op() { Ok(_) => break, Err(e) if e.contains("linux_start_lock_held") => { lockfails += 1; std::thread::sleep(std::time::Duration::from_millis(20)); } Err(e) => panic!("cycler op failed: {e}") } };
                    for _ in 0..n { stage(&i).unwrap_or_else(|e| panic!("cycler stage: {e}")); retry(&|| commit(&i, &Faults::default())); assert!(verify(&i).is_ok()); retry(&|| rollback(&i, &Faults::default())); assert!(verify(&i).is_ok()); }
                    say(format!("CYCLED n={n} lockfails={lockfails}")); }
                _ => panic!("unknown role"),
            }
        }
        #[test] fn running_service_blocks_pair_writes_but_not_verify_then_release_allows_them() {
            let f = fixture(); stage(&f.i).unwrap();
            let mut resident = Proc::spawn("resident", &f, &[]); assert_eq!(resident.line(), "HELD pin_ok=true"); // holds the shared start lock, read the pair AFTER taking it
            let mut m = Proc::spawn("commit", &f, &[]); let r = m.line(); m.finish();
            assert!(r.starts_with("ERR linux_start_lock_held_by_running_service_or_upgrade"), "{r}"); assert!(is_prior(&f));
            let t = std::time::Instant::now(); assert!(verify(&f.i).is_ok()); assert!(t.elapsed().as_millis() < 500, "verify must not wait on the start lock");
            resident.finish(); // resident exits by itself when its stdin closes
            let mut m = Proc::spawn("commit", &f, &[]); assert_eq!(m.line(), "OK committed"); m.finish(); assert!(verify(&f.i).is_ok());
        }
        #[test] fn pair_write_blocks_new_starts_but_not_verify_and_start_then_sees_a_coherent_pair() {
            let f = fixture(); stage(&f.i).unwrap();
            let mut w = Proc::spawn("writer", &f, &[]); assert_eq!(w.line(), "HELD"); // an owner tool inside its pair-write window
            let mut s = Proc::spawn("starter", &f, &[]); let r = s.line(); s.finish();
            assert!(r.starts_with("BLOCKED linux_start_blocked_by_config_upgrade"), "{r}");
            let t = std::time::Instant::now(); assert!(verify(&f.i).is_ok(), "ExecStartPre-style verify is not prevented by mutator locks"); assert!(t.elapsed().as_millis() < 500);
            w.finish();
            let mut s = Proc::spawn("starter", &f, &[]); assert_eq!(s.line(), "STARTED pin_ok=true stable=true"); s.finish();
        }
        #[test] fn starts_racing_a_commit_rollback_loop_never_observe_an_incoherent_or_changing_pair() {
            let f = fixture();
            let mut cycler = Proc::spawn("cycler", &f, &[("CFGUP_CYCLES", "12")]);
            let (mut started, mut blocked) = (0, 0);
            for _ in 0..10 {
                let mut s = Proc::spawn("starter", &f, &[("CFGUP_HOLD_MS", "120")]); let r = s.line(); s.finish();
                if r == "STARTED pin_ok=true stable=true" { started += 1 } else { assert!(r.starts_with("BLOCKED linux_start_blocked_by_config_upgrade"), "unexpected start outcome: {r}"); blocked += 1 }
            }
            let r = cycler.line(); cycler.finish(); assert!(r.starts_with("CYCLED n=12"), "{r}");
            assert!(started > 0, "some starts must have run (started={started} blocked={blocked})");
            assert!(is_prior(&f) && verify(&f.i).is_ok());
        }
        /// Supplemental, host-only: compares the derivation with the independently generated candidate for the REAL installed files (read-only).
        /// Run explicitly: cargo test --bin runner-config-upgrade -- --ignored host_only
        #[test] #[ignore = "host-only comparison against the real installed config and token"]
        fn host_only_matches_real_installed_files() {
            let live_dir = PathBuf::from(std::env::var("HOME").unwrap()).join(".local/state/runner");
            let (cfg, ins) = (fs::read(live_dir.join("config.json")).unwrap(), fs::read_to_string(live_dir.join("installation.json")).unwrap());
            let t = private_dir(); private(&t.path().join("config.json"), &cfg);
            let ins = ins.replace(live_dir.join("config.json").to_str().unwrap(), t.path().join("config.json").to_str().unwrap()).into_bytes(); private(&t.path().join("installation.json"), &ins);
            let i = Install::open(&t.path().join("installation.json"), Target::production().unwrap()).unwrap(); let j = stage(&i).unwrap();
            assert_eq!(j["proposed"]["config"], "65bb324e85bff9d9efec23d0320b38bb45b174867dc3ecbce3d51f2f2b0e0196");
            assert_eq!(sha(&fs::read(live_dir.join("config.json")).unwrap()), sha(&cfg), "live file untouched");
        }
    }
}
