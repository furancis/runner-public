//! Kernel process identities, including procfs mounted from an ancestor PID namespace.
//! No process is signalled or moved. Unobservable or ambiguous identity fails closed.
use crate::Result;
use std::{fs::{self, File}, os::{fd::{AsRawFd, FromRawFd}, unix::fs::MetadataExt},
    path::{Path, PathBuf}, sync::atomic::{AtomicBool, Ordering}, time::{Duration, Instant}};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub local_pid: u32, pub proc_pid: u32, pub start_ticks: u64,
    pub pid_namespace: u64, pub executable_device: u64, pub executable_inode: u64,
}

/// A read-only kernel lifetime handle. Observed failure permanently revokes it.
/// A pidfd pins a process lifetime, not an unobserved same-image exec.
pub(crate) struct ProcessLease { pub pid: u32, handle: File, identity: ProcessIdentity, invalid: AtomicBool }
impl ProcessLease {
    pub(crate) fn from_handle(pid: u32, handle: File, expected_executable: &Path) -> Result<Self> {
        let identity=observe(pid,expected_executable)?;
        let lease=Self {pid,handle,identity,invalid:AtomicBool::new(false)};
        lease.verify_current(expected_executable)?;Ok(lease)
    }
    pub(crate) fn observe(pid: u32, expected_executable: &Path) -> Result<Self> {
        let fd=unsafe {libc::syscall(libc::SYS_pidfd_open,pid,0u32)};
        if fd<0 {return Err("native_process_pidfd_required".into());}
        Self::from_handle(pid,unsafe {File::from_raw_fd(fd as libc::c_int)},expected_executable)
    }
    pub(crate) fn identity(&self) -> &ProcessIdentity { &self.identity }
    pub(crate) fn alive(&self) -> bool {
        if self.invalid.load(Ordering::Acquire) {return false;}
        let mut descriptor=libc::pollfd {fd:self.handle.as_raw_fd(),events:libc::POLLIN,revents:0};
        let alive=unsafe {libc::poll(&mut descriptor,1,0)==0};
        if !alive {self.invalid.store(true,Ordering::Release);}
        alive
    }
    pub(crate) fn verify_current(&self, expected_executable: &Path) -> Result<()> {
        if !self.alive() {return Err("native_process_exited_or_unobservable".into());}
        let observed=observe(self.pid,expected_executable);
        if observed.as_ref()!=Ok(&self.identity) {
            self.invalid.store(true,Ordering::Release);
            return Err(observed.err().unwrap_or_else(||"native_process_identity_changed".into()));
        }
        if !self.alive() {return Err("native_process_exited_or_unobservable".into());}
        Ok(())
    }
}

fn matches_namespace(path: &Path, pid: u32, namespace: u64) -> bool {
    if !fs::metadata(path.join("ns/pid")).is_ok_and(|m| m.ino() == namespace) { return false; }
    fs::read_to_string(path.join("status")).ok().and_then(|s| s.lines()
        .find_map(|l| l.strip_prefix("NSpid:").and_then(|p| p.split_whitespace().last())
            .and_then(|p| p.parse::<u32>().ok()))) == Some(pid)
}

pub fn proc_path(pid: u32) -> Result<PathBuf> {
    if pid == 0 { return Err("native_process_pid_required".into()); }
    let namespace = fs::metadata("/proc/self/ns/pid").map_err(|_| "native_pid_namespace_unavailable")?.ino();
    let direct = Path::new("/proc").join(pid.to_string());
    if matches_namespace(&direct, pid, namespace) { return Ok(direct); }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut found = None;
    for entry in fs::read_dir("/proc").map_err(|_| "native_procfs_unavailable")? {
        if Instant::now() >= deadline { return Err("native_procfs_namespace_scan_incomplete".into()); }
        let Ok(entry) = entry else { continue; };
        if entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()).is_none() { continue; }
        if matches_namespace(&entry.path(), pid, namespace) {
            if found.is_some() { return Err("native_pid_namespace_identity_ambiguous".into()); }
            found = Some(entry.path());
        }
    }
    found.ok_or("native_process_identity_unavailable".into())
}

fn start_ticks(root: &Path) -> Result<u64> {
    fs::read_to_string(root.join("stat")).map_err(|_| "native_process_stat_unavailable")?
        .rsplit_once(") ").and_then(|(_, tail)| tail.split_whitespace().nth(19))
        .and_then(|n| n.parse().ok()).ok_or("native_process_start_identity_unavailable".into())
}

pub fn observe(pid: u32, expected_executable: &Path) -> Result<ProcessIdentity> {
    let root = proc_path(pid)?;
    let owner = fs::metadata(&root).map_err(|_| "native_process_identity_unavailable")?;
    if owner.uid() != unsafe { libc::geteuid() } { return Err("native_process_not_same_user".into()); }
    let before = start_ticks(&root)?;
    let expected = fs::metadata(expected_executable).map_err(|_| "native_expected_image_unavailable")?;
    let actual = fs::metadata(root.join("exe")).map_err(|_| "native_process_image_unavailable")?;
    if !expected.is_file() || (expected.dev(), expected.ino()) != (actual.dev(), actual.ino()) {
        return Err("host_peer_not_same_native_executable".into());
    }
    let namespace = fs::metadata("/proc/self/ns/pid").map_err(|_| "native_pid_namespace_unavailable")?.ino();
    if before != start_ticks(&root)? || !matches_namespace(&root, pid, namespace) {
        return Err("native_process_identity_changed".into());
    }
    Ok(ProcessIdentity { local_pid: pid,
        proc_pid: root.file_name().and_then(|s| s.to_str()).and_then(|s| s.parse().ok()).ok_or("native_proc_pid_invalid")?,
        start_ticks: before, pid_namespace: namespace, executable_device: actual.dev(), executable_inode: actual.ino() })
}

pub fn parent_local_is(pid: u32, expected_parent: u32) -> Result<bool> {
    let child = proc_path(pid)?;
    let parent = proc_path(expected_parent)?;
    let actual = fs::read_to_string(child.join("stat")).map_err(|_| "native_process_stat_unavailable")?
        .rsplit_once(") ").and_then(|(_, tail)| tail.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u32>().ok());
    Ok(actual == parent.file_name().and_then(|s| s.to_str()).and_then(|s| s.parse().ok()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::{BufRead,BufReader,Write}, process::{Child,Command,Stdio}};
    struct OwnedChild(Child);
    impl Drop for OwnedChild {fn drop(&mut self) {let _=self.0.kill();let _=self.0.wait();}}

    #[test]
    fn observed_exec_invalidates_a_lifetime_lease_permanently() {
        let python=fs::canonicalize("/usr/bin/python3").unwrap();
        let script="import os,sys; print('ready',flush=True); sys.stdin.readline(); os.execv('/usr/bin/sleep',['sleep','30'])";
        let mut child=OwnedChild(Command::new(&python).args(["-u","-c",script])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap());
        let mut line=String::new();BufReader::new(child.0.stdout.take().unwrap()).read_line(&mut line).unwrap();
        assert_eq!(line.trim(),"ready");
        let lease=ProcessLease::observe(child.0.id(),&python).unwrap();
        child.0.stdin.take().unwrap().write_all(b"exec\n").unwrap();
        let sleep=fs::canonicalize("/usr/bin/sleep").unwrap();let deadline=Instant::now()+Duration::from_secs(5);
        while observe(child.0.id(),&sleep).is_err() {
            assert!(Instant::now()<deadline,"owned fixture did not exec");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(lease.verify_current(&python).is_err());
        assert!(!lease.alive());
        assert!(child.0.try_wait().unwrap().is_none(),"read-only verification signalled the process");
        assert!(lease.verify_current(&sleep).is_err(),"a new expected image must not restore a failed lease");
    }
}
