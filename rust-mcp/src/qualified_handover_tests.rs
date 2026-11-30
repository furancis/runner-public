use super::*;
use std::process::Command;

const CHILD_ROOT: &str = "RUNNER_HANDOVER_FIXTURE";
const CHILD_CRASH: &str = "RUNNER_HANDOVER_CRASH";

pub(super) fn crash_point(point: &str) {
    if std::env::var(CHILD_CRASH).as_deref() == Ok(point) {
        // No unwinding: the next process must recover the files actually left
        // by the production transaction, without an in-memory rollback guard.
        std::process::exit(86);
    }
}

struct Fixture {
    _directory: Option<tempfile::TempDir>,
    root: PathBuf,
    runtime: PathBuf,
    executable: PathBuf,
    pending: PathBuf,
}
impl Fixture {
    fn paths(root: PathBuf) -> Self {
        let runtime = root.join("runtime");
        Self { executable: runtime.join("native-mcp/runner-mcp.exe"),
            pending: runtime.join("native-mcp/pending-qualified.json"),
            runtime, root, _directory: None }
    }
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Self::paths(directory.path().into());
        fixture._directory = Some(directory);
        fs::create_dir_all(fixture.runtime.join("native-mcp")).unwrap();
        fs::create_dir(fixture.root.join("staging")).unwrap();
        for (name, bytes) in [("native-mcp/runner-mcp.exe", b"old binary".as_slice()),
            ("watched.py", b"old source"), ("native-mcp/config.json", b"old private config"),
            ("unrelated.txt", b"unrelated user bytes")] {
            fs::write(fixture.runtime.join(name), bytes).unwrap();
        }
        fs::write(fixture.runtime.join(".runner_native_launch.json"), json!({
            "schema_version":1,"enabled":true,"executable":fixture.executable,
            "config":fixture.runtime.join("native-mcp/config.json")}).to_string()).unwrap();
        for (name, bytes) in [("binary", b"new binary".as_slice()), ("source", b"new source"),
            ("config", b"new private config")] {
            fs::write(fixture.root.join("staging").join(name), bytes).unwrap();
        }
        let manifest = json!({"binary":fixture.root.join("staging/binary"),"sha256":digest(b"new binary"),
            "sources":[
                {"path":"watched.py","source":fixture.root.join("staging/source"),
                    "previous_sha256":digest(b"old source"),"sha256":digest(b"new source")},
                {"path":"native-mcp/config.json","source":fixture.root.join("staging/config"),
                    "previous_sha256":digest(b"old private config"),"sha256":digest(b"new private config")}]});
        fs::write(&fixture.pending, manifest.to_string()).unwrap();
        fixture
    }
    fn owner(&self) -> Owner<'_> {
        Owner { runtime: &self.runtime, executable: &self.executable, pending: &self.pending }
    }
    fn apply(&self) -> Result<Outcome> { apply(&self.runtime, &self.pending, |_| {}) }
    fn add_source(&self, relative: &str, bytes: &[u8]) {
        let mut manifest = decode(&fs::read(&self.pending).unwrap()).unwrap();
        let sources = manifest["sources"].as_array_mut().unwrap();
        let source = self.root.join("staging").join(format!("additional-{}", sources.len()));
        fs::write(&source, bytes).unwrap();
        sources.push(json!({"path":relative,"source":source,
            "previous_sha256":digest(&fs::read(self.runtime.join(relative)).unwrap()),"sha256":digest(bytes)}));
        fs::write(&self.pending, manifest.to_string()).unwrap();
    }
    fn assert_generation(&self, proposed: bool) {
        assert_eq!(fs::read(&self.executable).unwrap(), if proposed { b"new binary" } else { b"old binary" });
        assert_eq!(fs::read(self.runtime.join("watched.py")).unwrap(), if proposed { b"new source" } else { b"old source" });
        assert_eq!(fs::read(self.runtime.join("native-mcp/config.json")).unwrap(),
            if proposed { b"new private config" } else { b"old private config" });
        assert_eq!(fs::read(self.runtime.join("unrelated.txt")).unwrap(), b"unrelated user bytes");
    }
    fn crash(&self, point: &str) {
        let module = module_path!().split_once("::").unwrap().1;
        let test = format!("{module}::crash_child");
        let status = Command::new(std::env::current_exe().unwrap()).args(["--exact", &test, "--nocapture"])
            .env(CHILD_ROOT, &self.root).env(CHILD_CRASH, point).status().unwrap();
        assert_eq!(status.code(), Some(86), "child did not reach {point}");
    }
}

#[test]
fn crash_child() {
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let fixture = Fixture::paths(root.into());
        fixture.apply().unwrap();
        panic!("requested crash point was not reached");
    }
}

#[test]
fn complete_bundle_is_installed_once_and_prior_bytes_are_retained() {
    let fixture = Fixture::new();
    let outcome = fixture.apply().unwrap();
    let Outcome::Applied(detail) = outcome else { panic!("{outcome:?}"); };
    fixture.assert_generation(true);
    assert_eq!(fs::read(fixture.executable.with_extension("previous-qualified.exe")).unwrap(), b"old binary");
    let backup = PathBuf::from(detail["backup"].as_str().unwrap());
    assert_eq!(fs::read(backup.join("prior/0")).unwrap(), b"old source");
    assert_eq!(fs::read(backup.join("prior/1")).unwrap(), b"old private config");
    assert_eq!(fs::read(backup.join("prior/2")).unwrap(), b"old binary");
    assert!(!needs_recovery(&fixture.runtime));
    assert!(!fixture.pending.exists());
    assert!(matches!(fixture.apply().unwrap(), Outcome::Unchanged));
}

#[test]
fn atomic_claim_never_replaces_an_existing_supervisor_request() {
    let fixture = Fixture::new();
    let claim = claimed_path(&fixture.pending);
    fs::write(&claim, b"already owned request").unwrap();
    let pending = fs::read(&fixture.pending).unwrap();
    assert!(rename_without_replace(&fixture.pending, &claim).is_err());
    assert_eq!(fs::read(&claim).unwrap(), b"already owned request");
    assert_eq!(fs::read(&fixture.pending).unwrap(), pending);
}

#[test]
fn process_death_after_atomic_claim_resumes_it_and_preserves_the_next_pending_request() {
    let fixture = Fixture::new();
    let original = fs::read(&fixture.pending).unwrap();
    fixture.crash("request:claimed");
    assert_eq!(fs::read(claimed_path(&fixture.pending)).unwrap(), original);
    assert!(!fixture.pending.exists());
    assert!(!fixture.owner().active().exists());
    assert!(needs_recovery(&fixture.runtime));
    fixture.assert_generation(false);
    let next = b"independently published next request";
    fs::write(&fixture.pending, next).unwrap();
    assert!(matches!(fixture.apply().unwrap(), Outcome::Applied(_)));
    fixture.assert_generation(true);
    assert_eq!(fs::read(&fixture.pending).unwrap(), next);
    assert!(!claimed_path(&fixture.pending).exists());
    assert!(!needs_recovery(&fixture.runtime));
}

#[test]
fn real_binary_staging_failure_changes_no_live_file() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.root.join("staging/binary")).unwrap();
    fs::create_dir(fixture.root.join("staging/binary")).unwrap();
    assert!(matches!(fixture.apply().unwrap(), Outcome::Rejected { .. }));
    fixture.assert_generation(false);
    assert!(!needs_recovery(&fixture.runtime));
}

#[test]
fn recovery_executable_obstruction_rolls_back_without_starting_a_partial_generation() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.executable.with_extension("previous-qualified.exe")).unwrap();
    assert!(matches!(fixture.apply().unwrap(), Outcome::Rejected { .. }));
    fixture.assert_generation(false);
    assert!(!needs_recovery(&fixture.runtime));
}

#[test]
fn process_death_at_each_publication_boundary_recovers_a_complete_generation() {
    for (point, proposed) in [("phase:Prepared", false), ("phase:Installing", false),
        ("replace:0", false), ("replace:1", false), ("replace:2", true), ("phase:Committed", true)] {
        let fixture = Fixture::new();
        fixture.crash(point);
        assert!(needs_recovery(&fixture.runtime));
        let result = fixture.apply().unwrap();
        assert_eq!(matches!(result, Outcome::Applied(_)), proposed, "{point}: {result:?}");
        fixture.assert_generation(proposed);
        assert!(!needs_recovery(&fixture.runtime));
        assert!(matches!(fixture.apply().unwrap(), Outcome::Unchanged));
    }
}

#[test]
fn interrupted_rollback_keeps_its_direction_and_converges() {
    let fixture = Fixture::new();
    fixture.crash("replace:1");
    fixture.crash("rollback:1");
    assert_eq!(fs::read(fixture.runtime.join("watched.py")).unwrap(), b"new source");
    assert_eq!(fs::read(fixture.runtime.join("native-mcp/config.json")).unwrap(), b"old private config");
    assert!(matches!(fixture.apply().unwrap(), Outcome::Rejected { .. }));
    fixture.assert_generation(false);
}

#[test]
fn unknown_live_bytes_are_preserved_and_refuse_launch_until_reconciled() {
    let fixture = Fixture::new();
    fixture.crash("replace:0");
    let target = fixture.runtime.join("native-mcp/config.json");
    fs::write(&target, b"independent user correction").unwrap();
    assert!(fixture.apply().unwrap_err().contains("qualified_live_bytes_unknown"));
    assert_eq!(fs::read(&target).unwrap(), b"independent user correction");
    assert_eq!(fs::read(fixture.runtime.join("watched.py")).unwrap(), b"new source");
    assert!(needs_recovery(&fixture.runtime));
    // Only the fixture restores its own known bytes. The transaction must not
    // guess this correction or overwrite the independent bytes itself.
    fs::write(&target, b"old private config").unwrap();
    assert!(matches!(fixture.apply().unwrap(), Outcome::Rejected { .. }));
    fixture.assert_generation(false);
}

#[test]
fn changed_backups_are_never_blessed() {
    let fixture = Fixture::new();
    fixture.crash("replace:0");
    let tx = fixture.owner().load(read_transaction(&fixture.runtime).unwrap().unwrap()).unwrap();
    let backup = fixture.owner().snapshot(&tx, "prior", 0);
    fs::write(&backup, b"not the original source").unwrap();
    assert!(fixture.apply().unwrap_err().contains("qualified_hash_mismatch"));
    assert!(needs_recovery(&fixture.runtime));
    assert_eq!(fs::read(fixture.runtime.join("watched.py")).unwrap(), b"new source");

}

#[test]
fn settled_generation_preserves_a_newer_pending_request_for_the_next_handover() {
    for committed in [true, false] {
        let fixture = Fixture::new();
        if committed { fixture.crash("phase:Committed"); }
        else {
            fixture.crash("replace:1");
            fixture.crash("phase:RolledBack");
        }
        fs::write(fixture.root.join("staging/next-binary"), b"next qualified binary").unwrap();
        let next = json!({"binary":fixture.root.join("staging/next-binary"),
            "sha256":digest(b"next qualified binary"),"sources":[]}).to_string();
        fs::write(&fixture.pending, &next).unwrap();
        let outcome = fixture.apply().unwrap();
        assert_eq!(matches!(outcome, Outcome::Applied(_)), committed);
        fixture.assert_generation(committed);
        assert_eq!(fs::read(&fixture.pending).unwrap(), next.as_bytes());
        assert!(!needs_recovery(&fixture.runtime));
        assert!(matches!(fixture.apply().unwrap(), Outcome::Applied(_)));
        assert_eq!(fs::read(&fixture.executable).unwrap(), b"next qualified binary");
        assert!(!fixture.pending.exists());
    }
}

#[test]
fn partial_invalid_launch_metadata_recovers_using_retained_executable_identity() {
    let fixture = Fixture::new();
    let path = fixture.runtime.join(".runner_native_launch.json");
    let original = fs::read(&path).unwrap();
    fixture.add_source(".runner_native_launch.json", b"{invalid launch metadata");
    fixture.crash("replace:2");
    assert!(Launch::read(&path).is_err());
    assert!(matches!(fixture.apply().unwrap(), Outcome::Rejected { .. }));
    fixture.assert_generation(false);
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn changed_launch_path_must_select_the_qualified_image_and_survives_restart() {
    for qualified in [true, false] {
        let fixture = Fixture::new();
        let alternate = fixture.runtime.join("native-mcp/alternate.exe");
        fs::write(&alternate, if qualified { b"new binary".as_slice() } else { b"unrelated executable" }).unwrap();
        let metadata = json!({"schema_version":1,"enabled":true,"executable":alternate,
            "config":fixture.runtime.join("native-mcp/config.json")});
        fixture.add_source(".runner_native_launch.json", metadata.to_string().as_bytes());
        if qualified { fixture.crash("phase:Committed"); }
        let outcome = fixture.apply().unwrap();
        assert_eq!(matches!(outcome, Outcome::Applied(_)), qualified);
        fixture.assert_generation(qualified);
        let launch = Launch::read(&fixture.runtime.join(".runner_native_launch.json")).unwrap();
        assert_eq!(launch.exe, if qualified { alternate } else { fixture.executable.clone() });
        assert!(!needs_recovery(&fixture.runtime));
    }
}

#[test]
fn unresolved_transaction_blocks_the_actual_spawn_callback() {
    let fixture = Fixture::new();
    fixture.crash("replace:0");
    fs::write(fixture.runtime.join("native-mcp/config.json"), b"independent correction").unwrap();
    let witness = fixture.root.join("child-started");
    let result = start(&fixture.runtime, &fixture.pending, |_| {}, |_, _| {
        fs::write(&witness, b"child launch was attempted").map_err(|error| error.to_string())
    });
    assert!(result.unwrap_err().contains("qualified_live_bytes_unknown"));
    assert!(!witness.exists());
    assert!(needs_recovery(&fixture.runtime));
}

#[cfg(unix)]
#[test]
fn actual_child_observes_the_new_launch_configuration() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    let old_image = b"#!/bin/sh\nexit 63\n";
    let proposed_image = b"#!/bin/sh\ncat \"$1\" > \"$2\"\n";
    fs::write(&fixture.executable, old_image).unwrap();
    fs::set_permissions(&fixture.executable, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(fixture.root.join("staging/binary"), proposed_image).unwrap();
    let mut request = decode(&fs::read(&fixture.pending).unwrap()).unwrap();
    request["sha256"] = json!(digest(proposed_image));
    fs::write(&fixture.pending, request.to_string()).unwrap();
    let new_config = fixture.runtime.join("native-mcp/selected-config.json");
    fs::write(&new_config, b"contents of the newly selected configuration").unwrap();
    let metadata = json!({"schema_version":1,"enabled":true,"executable":fixture.executable,"config":new_config});
    fixture.add_source(".runner_native_launch.json", metadata.to_string().as_bytes());
    let witness = fixture.root.join("child-observation");
    let (launch, status) = start(&fixture.runtime, &fixture.pending, |_| {}, |_, launch| {
        Command::new(&launch.exe).arg(&launch.config).arg(&witness).status().map_err(|error| error.to_string())
    }).unwrap();
    assert!(status.success());
    assert_eq!(launch.config, new_config);
    assert_eq!(fs::read(&witness).unwrap(), b"contents of the newly selected configuration");
}

#[cfg(unix)]
#[test]
fn private_configuration_mode_and_backup_custody_are_preserved() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let fixture = Fixture::new();
    let config = fixture.runtime.join("native-mcp/config.json");
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let Outcome::Applied(detail) = fixture.apply().unwrap() else { panic!("not applied"); };
    assert_eq!(fs::metadata(config).unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(detail["backup"].as_str().unwrap()).unwrap().mode() & 0o777, 0o700);
}

#[cfg(windows)]
#[test]
fn real_second_source_sharing_failure_restores_the_first_source() {
    use std::os::windows::fs::OpenOptionsExt;
    let fixture = Fixture::new();
    let held = fs::OpenOptions::new().read(true).share_mode(1 | 2)
        .open(fixture.runtime.join("native-mcp/config.json")).unwrap();
    assert!(matches!(fixture.apply().unwrap(), Outcome::Rejected { .. }));
    fixture.assert_generation(false);
    assert!(!needs_recovery(&fixture.runtime));
    drop(held);
}
