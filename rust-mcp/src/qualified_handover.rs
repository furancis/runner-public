//! The supervisor's qualified file transaction. The supervisor still owns all
//! processes; this module owns staging, coherent publication and crash recovery.
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, path::{Component, Path, PathBuf}};

const SCHEMA: &str = "runner.qualified-handover/v1";

#[derive(Debug)]
pub(crate) enum Outcome {
    Unchanged,
    Applied(Value),
    Rejected { error: String, record: PathBuf },
}

/// The supervisor's launch settings. Read them after handover settlement: a
/// qualified source can itself be the launch manifest.
#[derive(Clone, Debug)]
pub struct Launch {
    pub exe: PathBuf,
    pub config: PathBuf,
}

impl Launch {
    pub fn read(path: &Path) -> Result<Self> {
        let value = fs::read(path).ok().and_then(|bytes| decode(&bytes).ok())
            .ok_or("native_launch_manifest_unreadable")?;
        if value["schema_version"].as_u64() != Some(1) || value["enabled"] != Value::Bool(true) {
            return Err("native_launch_manifest_disabled".into());
        }
        let exe = PathBuf::from(value["executable"].as_str().ok_or("native_launch_executable_missing")?);
        let config = PathBuf::from(value["config"].as_str().ok_or("native_launch_config_missing")?);
        if !exe.is_absolute() || !exe.is_file() || !config.is_absolute() || !config.is_file() {
            return Err("native_launch_requires_existing_absolute_paths".into());
        }
        Ok(Self { exe, config })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase { Prepared, Installing, RollingBack, Committed, RolledBack }

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    // None is the executable from the existing launch manifest. Source paths
    // are relative to the runtime, as in pending-qualified.json.
    relative: Option<PathBuf>,
    prior_sha256: String,
    proposed_sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Transaction {
    schema: String,
    generation: String,
    runtime: PathBuf,
    executable: PathBuf,
    manifest_sha256: String,
    phase: Phase,
    entries: Vec<Entry>,
    error: Option<String>,
}

struct Owner<'a> { runtime: &'a Path, executable: &'a Path, pending: &'a Path }

fn claimed_path(pending: &Path) -> PathBuf { pending.with_file_name("pending-qualified.claimed.json") }

// The request crosses the ownership boundary once, by rename without replace.
// Both paths use the same canonical parent, including on junction-based layouts.
fn rename_without_replace(source: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(windows)] {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};
        let source: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
        let target: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
        if unsafe { MoveFileExW(source.as_ptr(), target.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(target_os = "linux")] {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let source = CString::new(source.as_os_str().as_bytes())?;
        let target = CString::new(target.as_os_str().as_bytes())?;
        if unsafe { libc::renameat2(libc::AT_FDCWD, source.as_ptr(), libc::AT_FDCWD,
            target.as_ptr(), libc::RENAME_NOREPLACE) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))] {
        let _ = (source, target);
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "qualified supervisor platform unsupported"))
    }
}

fn claim_request(pending: &Path) -> Result<Option<PathBuf>> {
    let claim = claimed_path(pending);
    match fs::symlink_metadata(&claim) {
        Ok(metadata) if metadata.is_file() => return Ok(Some(claim)),
        Ok(_) => return Err("qualified_claim_requires_regular_file".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
        Err(error) => return Err(format!("qualified_claim_unavailable:{error}")),
    }
    match fs::symlink_metadata(pending) {
        Ok(metadata) if metadata.is_file() => {},
        Ok(_) => return Err("pending_requires_regular_file".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("pending_unreadable:{error}")),
    }
    let parent = pending.parent().ok_or("qualified_request_parent_missing")?.canonicalize()
        .map_err(|error| format!("qualified_request_parent:{error}"))?;
    let source = parent.join(pending.file_name().ok_or("qualified_request_name_missing")?);
    let target = parent.join(claim.file_name().ok_or("qualified_claim_name_missing")?);
    rename_without_replace(&source, &target).map_err(|error| format!("qualified_request_claim:{error}"))?;
    sync_parent(&target)?;
    #[cfg(test)]
    tests::crash_point("request:claimed");
    Ok(Some(claim))
}

fn read_transaction(runtime: &Path) -> Result<Option<Transaction>> {
    let bytes = match fs::read(runtime.join("delivery/native-handover/active.json")) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("qualified_recovery_journal_unavailable:{error}")),
    };
    let tx: Transaction = serde_json::from_slice(&bytes).map_err(|_| "qualified_recovery_journal_invalid")?;
    if tx.schema != SCHEMA || tx.generation.len() != 32
        || !tx.generation.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || key(&tx.runtime) != key(runtime) || !tx.executable.is_absolute() {
        return Err("qualified_recovery_identity_mismatch".into());
    }
    Ok(Some(tx))
}

fn digest(bytes: &[u8]) -> String { hex::encode(Sha256::digest(bytes)) }
fn read(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|error| format!("qualified_read:{}:{error}", path.display()))
}
fn decode(bytes: &[u8]) -> Result<Value> {
    serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes))
        .map_err(|_| "pending_unreadable".into())
}
fn normal(path: &Path) -> bool {
    !path.as_os_str().is_empty() && path.components().all(|part| matches!(part, Component::Normal(_)))
}
fn key(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/").trim_start_matches("//?/").to_lowercase()
}
fn location(path: &Path) -> Result<PathBuf> {
    path.canonicalize().or_else(|_| -> std::io::Result<PathBuf> {
        let parent = path.parent().ok_or_else(|| std::io::Error::other("parent missing"))?;
        Ok(parent.canonicalize()?.join(path.file_name().ok_or_else(|| std::io::Error::other("filename missing"))?))
    }).map_err(|error| format!("qualified_target_location:{error}"))
}
fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    fs::File::open(path.parent().ok_or("qualified_parent_missing")?)
        .and_then(|file| file.sync_all()).map_err(|error| format!("qualified_directory_sync:{error}"))?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::atomic_file::write_atomic(path, bytes)?;
    sync_parent(path)
}
fn checked_bytes(path: &Path, expected: &str) -> Result<Vec<u8>> {
    let bytes = read(path)?;
    if digest(&bytes) != expected { return Err(format!("qualified_hash_mismatch:{}", path.display())); }
    Ok(bytes)
}

impl Owner<'_> {
    fn root(&self) -> PathBuf { self.runtime.join("delivery/native-handover") }
    fn active(&self) -> PathBuf { self.root().join("active.json") }
    fn directory(&self, tx: &Transaction) -> PathBuf { self.root().join(&tx.generation) }
    fn snapshot(&self, tx: &Transaction, set: &str, index: usize) -> PathBuf {
        self.directory(tx).join(set).join(index.to_string())
    }
    fn target(&self, entry: &Entry) -> PathBuf {
        entry.relative.as_ref().map_or_else(|| self.executable.to_path_buf(), |path| self.runtime.join(path))
    }
    fn save(&self, tx: &Transaction) -> Result<()> {
        publish(&self.active(), &serde_json::to_vec(tx).map_err(|error| error.to_string())?)
    }
    fn state(&self, tx: &mut Transaction, phase: Phase) -> Result<()> {
        tx.phase = phase;
        self.save(tx)?;
        #[cfg(test)]
        tests::crash_point(&format!("phase:{phase:?}"));
        Ok(())
    }

    fn plan(&self, manifest: &Value) -> Result<Vec<(Option<PathBuf>, PathBuf, Option<String>, String)>> {
        let mut plan = Vec::new();
        let mut targets = BTreeSet::new();
        let root = self.runtime.canonicalize().map_err(|_| "qualified_runtime_unavailable")?;
        let executable = self.executable.canonicalize().map_err(|_| "qualified_executable_unavailable")?;
        targets.insert(key(&executable));
        targets.insert(key(&location(&executable.with_extension("previous-qualified.exe"))?));
        targets.insert(key(&location(self.pending)?));
        targets.insert(key(&location(&claimed_path(self.pending))?));
        targets.insert(key(&location(&self.pending.with_file_name("pending-qualified.applied.json"))?));
        for item in manifest["sources"].as_array().into_iter().flatten() {
            let relative = PathBuf::from(item["path"].as_str().ok_or("pending_source_path_missing")?);
            if !normal(&relative) { return Err("pending_source_path_outside_runtime".into()); }
            let target = self.runtime.join(&relative);
            // A source path must not escape through a junction or symlink.
            let actual = target.canonicalize().map_err(|_| "pending_source_unavailable")?;
            if !key(&actual).starts_with(&(key(&root) + "/")) {
                return Err("pending_source_path_outside_runtime".into());
            }
            let transaction_root = root.join("delivery/native-handover");
            if key(&actual).starts_with(&(key(&transaction_root) + "/")) || key(&actual) == key(&transaction_root)
                || !targets.insert(key(&actual)) {
                return Err("pending_source_target_conflict".into());
            }
            plan.push((Some(relative), PathBuf::from(item["source"].as_str().ok_or("pending_source_missing")?),
                Some(item["previous_sha256"].as_str().ok_or("pending_previous_hash_missing")?.to_owned()),
                item["sha256"].as_str().ok_or("pending_source_hash_missing")?.to_owned()));
        }
        let mut binary = PathBuf::from(manifest["binary"].as_str().ok_or("pending_binary_missing")?);
        if binary.is_relative() { binary = self.runtime.join(binary); }
        plan.push((None, binary, None, manifest["sha256"].as_str().ok_or("pending_sha256_missing")?.to_owned()));
        Ok(plan)
    }

    fn prepare(&self, bytes: &[u8]) -> Result<Transaction> {
        let manifest = decode(bytes)?;
        let plan = self.plan(&manifest)?;
        let mut tx = Transaction { schema: SCHEMA.into(), generation: uuid::Uuid::new_v4().simple().to_string(),
            runtime: self.runtime.to_path_buf(), executable: self.executable.to_path_buf(),
            manifest_sha256: digest(bytes), phase: Phase::Prepared, entries: Vec::new(), error: None };
        let directory = self.directory(&tx);
        fs::create_dir_all(self.root()).map_err(|error| format!("qualified_staging_directory:{error}"))?;
        let mut directory_builder = fs::DirBuilder::new();
        #[cfg(unix)]
        { use std::os::unix::fs::DirBuilderExt; directory_builder.mode(0o700); }
        directory_builder.create(&directory).map_err(|error| format!("qualified_private_staging:{error}"))?;
        // Every proposed file and every prior file is retained before the first
        // live replacement. A staging error cannot leave a mixed generation.
        for (index, (relative, source, expected_prior, proposed)) in plan.into_iter().enumerate() {
            let target = relative.as_ref().map_or_else(|| self.executable.to_path_buf(), |path| self.runtime.join(path));
            let prior = read(&target)?;
            let prior_hash = digest(&prior);
            if expected_prior.as_ref().is_some_and(|expected| *expected != prior_hash) {
                return Err("pending_source_changed_since_qualification".into());
            }
            let next = checked_bytes(&source, &proposed)?;
            publish(&self.snapshot(&tx, "prior", index), &prior)?;
            publish(&self.snapshot(&tx, "proposed", index), &next)?;
            tx.entries.push(Entry { relative, prior_sha256: prior_hash, proposed_sha256: proposed });
        }
        publish(&directory.join("request.json"), bytes)?;
        // Publish each newly created directory entry before the active journal
        // can refer to it. Windows atomic replacement already writes through.
        for child in [&directory, &self.root(), &self.runtime.join("delivery")] { sync_parent(child)?; }
        self.observe(&tx)?;
        if !self.coherent(&tx, false)? { return Err("qualified_prior_changed_during_staging".into()); }
        self.save(&tx)?;
        #[cfg(test)]
        tests::crash_point("phase:Prepared");
        Ok(tx)
    }

    fn load(&self, tx: Transaction) -> Result<Transaction> {
        if key(&tx.executable) != key(self.executable) {
            return Err("qualified_recovery_identity_mismatch".into());
        }
        let manifest = checked_bytes(&self.directory(&tx).join("request.json"), &tx.manifest_sha256)?;
        match fs::read(claimed_path(self.pending)) {
            Ok(bytes) if digest(&bytes) == tx.manifest_sha256 => {},
            Ok(_) => return Err("qualified_claim_identity_mismatch".into()),
            // Settlement can remove the claim before active-journal removal.
            // The retained request still supplies the exact recovery identity.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
            Err(error) => return Err(format!("qualified_claim_unavailable:{error}")),
        }
        let plan = self.plan(&decode(&manifest)?)?;
        if plan.len() != tx.entries.len() || tx.entries.is_empty() { return Err("qualified_recovery_plan_mismatch".into()); }
        for (index, ((relative, _, prior, proposed), entry)) in plan.iter().zip(&tx.entries).enumerate() {
            if relative != &entry.relative || proposed != &entry.proposed_sha256
                || prior.as_ref().is_some_and(|hash| hash != &entry.prior_sha256) {
                return Err("qualified_recovery_plan_mismatch".into());
            }
            checked_bytes(&self.snapshot(&tx, "prior", index), &entry.prior_sha256)?;
            checked_bytes(&self.snapshot(&tx, "proposed", index), &entry.proposed_sha256)?;
        }
        Ok(tx)
    }

    /// Read all live bytes before making a recovery decision. Unknown bytes are
    /// neither evidence of the old generation nor permission to overwrite them.
    fn observe(&self, tx: &Transaction) -> Result<Vec<String>> {
        tx.entries.iter().map(|entry| {
            let target = self.target(entry);
            let hash = digest(&read(&target)?);
            if hash != entry.prior_sha256 && hash != entry.proposed_sha256 {
                return Err(format!("qualified_live_bytes_unknown:{}", target.display()));
            }
            Ok(hash)
        }).collect()
    }
    fn coherent(&self, tx: &Transaction, proposed: bool) -> Result<bool> {
        Ok(self.observe(tx)?.iter().zip(&tx.entries).all(|(hash, entry)|
            hash == if proposed { &entry.proposed_sha256 } else { &entry.prior_sha256 }))
    }
    fn selected_launch(&self, tx: &Transaction, proposed: bool) -> Result<Launch> {
        let launch = Launch::read(&self.runtime.join(".runner_native_launch.json"))?;
        let binary = tx.entries.last().ok_or("qualified_recovery_plan_mismatch")?;
        let expected = if proposed { &binary.proposed_sha256 } else { &binary.prior_sha256 };
        // Moving the launch path is allowed, but it must still select the
        // exact qualified image. A config-path change is read back as well.
        checked_bytes(&launch.exe, expected)?;
        Ok(launch)
    }
    fn replace(&self, tx: &Transaction, index: usize, proposed: bool) -> Result<()> {
        let entry = &tx.entries[index];
        let target = self.target(entry);
        let current = digest(&read(&target)?);
        if current != entry.prior_sha256 && current != entry.proposed_sha256 {
            return Err(format!("qualified_live_bytes_unknown:{}", target.display()));
        }
        let expected = if proposed { &entry.proposed_sha256 } else { &entry.prior_sha256 };
        if current != *expected {
            let set = if proposed { "proposed" } else { "prior" };
            publish(&target, &checked_bytes(&self.snapshot(tx, set, index), expected)?)?;
        }
        checked_bytes(&target, expected)?;
        Ok(())
    }

    fn finish(&self, tx: &Transaction) -> Result<Outcome> {
        let applied = tx.phase == Phase::Committed;
        if !matches!(tx.phase, Phase::Committed | Phase::RolledBack) || !self.coherent(tx, applied)? {
            return Err("qualified_generation_unresolved_no_launch".into());
        }
        self.selected_launch(tx, applied)?;
        let bytes = checked_bytes(&self.directory(tx).join("request.json"), &tx.manifest_sha256)?;
        let record = if applied { self.pending.with_file_name("pending-qualified.applied.json") }
            else { self.pending.with_file_name(format!("pending-qualified.rejected-{}.json", tx.generation)) };
        publish(&record, &bytes)?;
        // Only consume the supervisor's claim. A producer can publish another
        // pending request at any time without this settlement reading its path.
        let claim = claimed_path(self.pending);
        match fs::read(&claim) {
            Ok(current) if digest(&current) == tx.manifest_sha256 => {
                fs::remove_file(&claim).map_err(|error| format!("qualified_request_settlement:{error}"))?;
                sync_parent(&claim)?;
            },
            Ok(_) => return Err("qualified_claim_identity_mismatch".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
            Err(error) => return Err(format!("qualified_request_settlement:{error}")),
        }
        publish(&self.directory(tx).join("transaction.json"), &serde_json::to_vec(tx).map_err(|error| error.to_string())?)?;
        fs::remove_file(self.active()).map_err(|error| format!("qualified_journal_settlement:{error}"))?;
        sync_parent(&self.active())?;
        Ok(if applied { Outcome::Applied(json!({"sha256":tx.entries.last().unwrap().proposed_sha256,
            "sources":tx.entries.len()-1,"backup":self.directory(tx),"generation":tx.generation})) }
            else { Outcome::Rejected { error: tx.error.clone().unwrap_or_else(|| "qualified_interrupted_rolled_back".into()), record } })
    }

    fn recover(&self, mut tx: Transaction) -> Result<Outcome> {
        self.observe(&tx)?;
        if matches!(tx.phase, Phase::Committed | Phase::RolledBack) { return self.finish(&tx); }
        let complete_proposed = tx.phase != Phase::RollingBack && self.coherent(&tx, true)?;
        let selected = complete_proposed.then(|| self.selected_launch(&tx, true));
        if matches!(&selected, Some(Ok(_))) {
            self.state(&mut tx, Phase::Committed)?;
        } else {
            if let Some(Err(error)) = selected { tx.error = Some(error); }
            self.state(&mut tx, Phase::RollingBack)?;
            for index in (0..tx.entries.len()).rev() {
                self.replace(&tx, index, false)?;
                #[cfg(test)]
                tests::crash_point(&format!("rollback:{index}"));
            }
            if !self.coherent(&tx, false)? { return Err("qualified_rollback_unresolved_no_launch".into()); }
            self.state(&mut tx, Phase::RolledBack)?;
        }
        self.finish(&tx)
    }

    fn install(&self, tx: &mut Transaction) -> Result<()> {
        if !self.coherent(tx, false)? { return Err("qualified_prior_changed_before_install".into()); }
        let binary = tx.entries.len() - 1;
        // Preserve the established recovery executable as well as the durable
        // per-generation backup. No live target has changed at this point.
        publish(&self.executable.with_extension("previous-qualified.exe"),
            &checked_bytes(&self.snapshot(tx, "prior", binary), &tx.entries[binary].prior_sha256)?)?;
        self.state(tx, Phase::Installing)?;
        for index in 0..tx.entries.len() {
            self.replace(tx, index, true)?;
            #[cfg(test)]
            tests::crash_point(&format!("replace:{index}"));
        }
        if !self.coherent(tx, true)? { return Err("qualified_install_unresolved_no_launch".into()); }
        self.selected_launch(tx, true)?;
        self.state(tx, Phase::Committed)
    }
}

pub(crate) fn needs_recovery(runtime: &Path) -> bool {
    runtime.join("delivery/native-handover/active.json").exists()
        || claimed_path(&runtime.join("native-mcp/pending-qualified.json")).exists()
}

/// Only the supervisor calls this, while no child runs. Err means it must not
/// launch a child; a rejected request is safe only after coherent prior readback.
pub(crate) fn apply(runtime: &Path, pending: &Path, before_install: impl FnOnce(&Path)) -> Result<Outcome> {
    // Recovery uses its retained executable identity, even if a partial
    // handover has changed or temporarily invalidated the live launch file.
    let recovery = read_transaction(runtime)?;
    let executable = match &recovery {
        Some(tx) => tx.executable.clone(),
        None => Launch::read(&runtime.join(".runner_native_launch.json"))?.exe,
    };
    let owner = Owner { runtime, executable: &executable, pending };
    if let Some(tx) = recovery {
        let tx = owner.load(tx)?;
        before_install(&executable);
        return owner.recover(tx);
    }
    let Some(claim) = claim_request(pending)? else { return Ok(Outcome::Unchanged); };
    let bytes = read(&claim)?;
    let mut tx = match owner.prepare(&bytes) {
        Ok(tx) => tx,
        Err(error) => {
            // No active journal means preparation made no live replacements.
            // If journal publication reached disk before reporting an I/O
            // failure, recovery owns it; never classify that as a safe rejection.
            if owner.active().exists() { return Err(error); }
            let record = pending.with_file_name(format!("pending-qualified.rejected-{}.json", uuid::Uuid::new_v4().simple()));
            if read(&claim)? != bytes { return Err("qualified_claim_identity_mismatch".into()); }
            rename_without_replace(&claim, &record).map_err(|failure| format!("qualified_rejection_unsettled:{failure}"))?;
            sync_parent(&record)?;
            return Ok(Outcome::Rejected { error, record });
        },
    };
    before_install(&executable);
    if let Err(error) = owner.install(&mut tx) {
        tx.error = Some(error);
        // Recovery uses the persisted phase plus actual bytes. Retain the
        // failure before rollback, including across another interrupted write.
        owner.save(&tx)?;
        return owner.recover(tx);
    }
    owner.finish(&tx)
}

/// The supervisor's actual spawn boundary. The callback cannot run until the
/// retained transaction settles and the resulting launch settings are reread.
/// Process ownership and the spawn implementation remain with the supervisor.
pub(crate) fn start<T>(runtime: &Path, pending: &Path, before_install: impl FnOnce(&Path),
    spawn: impl FnOnce(Outcome, &Launch) -> Result<T>) -> Result<(Launch, T)> {
    let outcome = apply(runtime, pending, before_install)?;
    let launch = Launch::read(&runtime.join(".runner_native_launch.json"))?;
    let child = spawn(outcome, &launch)?;
    Ok((launch, child))
}

#[cfg(test)]
#[path = "qualified_handover_tests.rs"]
mod tests;
