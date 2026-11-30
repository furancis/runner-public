//! The existing private local-client file and its cross-process rotation lock.
use crate::Result;
use serde::{Deserialize, Serialize};
use std::{ffi::{CString,OsStr,OsString}, fs, io::{Read, Write},
    os::{fd::{AsRawFd,FromRawFd}, unix::{ffi::OsStrExt,fs::MetadataExt}},
    path::{Path,PathBuf}, sync::Arc};

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Credentials {
    pub client_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: u64,
    #[serde(default)] pub refresh_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reissue: Option<ReissueRecord>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReissuePhase { Prepared, Attempted, Complete, Absent, Expired }

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreparedPair {
    pub access_token: String,
    pub refresh_token: String,
    pub family: String,
    pub access_expires: u64,
    pub refresh_expires: u64,
}

/// A terminal observation contains no credential values. It stays in the same
/// file when an explicit, exactly linked successor is authorised.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReissueOutcome {
    pub operation_id: String,
    pub snapshot_sha256: String,
    pub owner_sha256: String,
    pub client_sha256: String,
    pub access_sha256: String,
    pub refresh_sha256: String,
    pub family_sha256: String,
    pub access_expires: u64,
    pub refresh_expires: u64,
    pub phase: ReissuePhase,
    pub issuer_revision: String,
    pub observed_at: u64,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReissueRecord {
    pub schema: u32,
    pub operation_id: String,
    pub snapshot_sha256: String,
    pub owner_sha256: String,
    pub client_sha256: String,
    pub phase: ReissuePhase,
    pub pair: PreparedPair,
    pub outcome: Option<ReissueOutcome>,
    pub history: Vec<ReissueOutcome>,
}

/// One frontend or installed reissuer retains one credential generation. The
/// pathname may be checked again, but never selects a different directory for
/// this owner's lock, read or write. O_PATH preserves the existing ability to
/// use a private credential file under a parent with only traversal permission.
#[derive(Clone)]
pub(crate) struct CredentialStore {
    parent_path: PathBuf,
    parent: Arc<fs::File>,
    name: OsString,
    lock_name: OsString,
    private_parent: bool,
}
impl CredentialStore {
    pub(crate) fn open(path:&Path) -> Result<Self> { Self::open_with_policy(path,false) }
    pub(crate) fn private(path:&Path) -> Result<Self> { Self::open_with_policy(path,true) }
    fn open_with_policy(path:&Path,private_parent:bool) -> Result<Self> {
        let name=path.file_name().ok_or("local_credentials_filename_invalid")?.to_owned();
        leaf(&name)?;
        let lock_name=path.with_extension("lock").file_name().ok_or("local_credentials_filename_invalid")?.to_owned();
        let parent=path.parent().filter(|parent|!parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let parent_path=if parent.is_absolute(){parent.to_owned()}else{
            std::env::current_dir().map_err(|_|"local_credentials_parent_unavailable")?.join(parent)
        };
        let parent=Arc::new(open_parent(&parent_path,private_parent)?);
        let store=Self{parent_path,parent,name,lock_name,private_parent};
        store.check_current()?;
        Ok(store)
    }
    pub(crate) fn check_current(&self) -> Result<()> {
        let failure=if self.private_parent{"local_reissue_directory_changed"}else{"local_credentials_directory_changed"};
        let held=self.parent.metadata().map_err(|_|failure)?;
        let current=open_parent(&self.parent_path,self.private_parent).and_then(|file|file.metadata().map_err(|_|failure.to_owned()))
            .map_err(|_|failure)?;
        if held.dev()!=current.dev() || held.ino()!=current.ino()
            || (self.private_parent && (held.uid()!=unsafe{libc::geteuid()} || held.mode()&0o7777!=0o700)) {
            return Err(failure.into());
        }
        Ok(())
    }
    pub(crate) fn read(&self) -> Result<Credentials> {
        self.check_current()?;
        let credentials=read_at(&self.parent,&self.name)?;
        self.check_current()?;
        Ok(credentials)
    }
    pub(crate) fn persist(&self,credentials:&Credentials) -> Result<()> {
        self.check_current()?;
        persist_at(&self.parent,&self.name,credentials)?;
        self.check_current()
    }
    /// A refresh already admitted under this generation's flock must retain a
    /// validated issuer reply even if the path has moved during HTTP. Settle
    /// only the retained generation, then refuse completion for a changed path.
    pub(crate) fn settle_refresh(&self,credentials:&Credentials) -> Result<()> {
        persist_at(&self.parent,&self.name,credentials)?;
        self.check_current()
    }
    pub(crate) async fn lock(&self) -> Result<fs::File> {
        self.check_current()?;
        let store=self.clone();
        let file=tokio::task::spawn_blocking(move || -> Result<fs::File> {
            let file=open_lock_at(&store.parent,&store.lock_name)?;
            if unsafe{libc::flock(file.as_raw_fd(),libc::LOCK_EX)}!=0 {
                return Err("local_credentials_lock_failed".into());
            }
            Ok(file)
        }).await.map_err(|_|"local_credentials_lock_failed")??;
        self.check_current()?;
        Ok(file)
    }
    pub(crate) async fn lock_until(&self,deadline:tokio::time::Instant) -> Result<fs::File> {
        self.check_current()?;
        let file=acquire_until(open_lock_at(&self.parent,&self.lock_name)?,deadline).await?;
        self.check_current()?;
        Ok(file)
    }
    #[cfg(test)]
    pub(crate) fn retained_parent(&self) -> &fs::File { &self.parent }
}
fn open_parent(path:&Path,private:bool) -> Result<fs::File> {
    if private { return crate::linux_oauth_grants::open_directory(path); }
    let path=CString::new(path.as_os_str().as_bytes()).map_err(|_|"local_credentials_parent_unavailable")?;
    // Parent aliases remain supported; the opened directory's identity is what
    // is retained. Final credential and lock entries still use O_NOFOLLOW.
    let fd=unsafe{libc::open(path.as_ptr(),libc::O_PATH|libc::O_DIRECTORY|libc::O_CLOEXEC)};
    if fd<0{return Err("local_credentials_parent_unavailable".into());}
    Ok(unsafe{fs::File::from_raw_fd(fd)})
}
#[cfg(test)]
pub(crate) fn read(path:&Path) -> Result<Credentials> { CredentialStore::open(path)?.read() }
#[cfg(test)]
pub(crate) fn persist(path:&Path,credentials:&Credentials) -> Result<()> { CredentialStore::open(path)?.persist(credentials) }
fn read_file(mut file:fs::File) -> Result<Credentials> {
    let metadata = file.metadata().map_err(|_| "local_credentials_unavailable")?;
    if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0 || metadata.nlink() != 1 {
        return Err("private_local_credentials_required".into());
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| "local_credentials_unavailable")?;
    serde_json::from_slice(&bytes).map_err(|_| "local_credentials_invalid".into())
}

fn leaf(name:&OsStr) -> Result<CString> {
    if name.is_empty() || name==OsStr::new(".") || name==OsStr::new("..") || name.as_bytes().contains(&b'/') {
        return Err("local_credentials_filename_invalid".into());
    }
    CString::new(name.as_bytes()).map_err(|_|"local_credentials_filename_invalid".into())
}
pub(crate) fn read_at(parent:&fs::File,name:&OsStr) -> Result<Credentials> {
    let name=leaf(name)?;
    let fd=unsafe{libc::openat(parent.as_raw_fd(),name.as_ptr(),
        libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if fd<0{return Err("local_credentials_unavailable".into());}
    read_file(unsafe{fs::File::from_raw_fd(fd)})
}

/// The owner retains this directory across every phase. Even if its pathname
/// is replaced, candidate creation, replacement and cleanup cannot reach the
/// replacement directory. The caller separately checks the current pathname.
pub(crate) fn persist_at(parent:&fs::File,name:&OsStr,credentials:&Credentials) -> Result<()> {
    let name=leaf(name)?;
    let candidate=CString::new(format!("local-client-{}.tmp",uuid::Uuid::new_v4())).unwrap();
    let fd=unsafe{libc::openat(parent.as_raw_fd(),candidate.as_ptr(),
        libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_CLOEXEC,0o600)};
    if fd<0{return Err("local_credentials_persist_failed".into());}
    let mut file=unsafe{fs::File::from_raw_fd(fd)};
    let result=(|| -> Result<()> {
        file.write_all(&serde_json::to_vec(credentials).map_err(|_|"local_credentials_persist_failed")?)
            .and_then(|_|file.sync_all()).map_err(|_|"local_credentials_persist_failed")?;
        if unsafe{libc::renameat(parent.as_raw_fd(),candidate.as_ptr(),parent.as_raw_fd(),name.as_ptr())}!=0 {
            return Err("local_credentials_persist_failed".into());
        }
        // O_PATH retains identity without imposing read access on every normal
        // request. Open the same retained directory for the publication fsync.
        let directory=unsafe{libc::openat(parent.as_raw_fd(),c".".as_ptr(),
            libc::O_RDONLY|libc::O_DIRECTORY|libc::O_CLOEXEC)};
        if directory<0{return Err("local_credentials_persist_failed".into());}
        unsafe{fs::File::from_raw_fd(directory)}.sync_all().map_err(|_|"local_credentials_persist_failed".into())
    })();
    if result.is_err(){unsafe{libc::unlinkat(parent.as_raw_fd(),candidate.as_ptr(),0);}}
    result
}

fn open_lock_at(parent:&fs::File,name:&OsStr) -> Result<fs::File> {
    let name=leaf(name)?;
    let fd=unsafe{libc::openat(parent.as_raw_fd(),name.as_ptr(),
        libc::O_WRONLY|libc::O_CREAT|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
    if fd<0{return Err("local_credentials_lock_failed".into());}
    let file=unsafe{fs::File::from_raw_fd(fd)};
    if !file.metadata().map_err(|_|"local_credentials_lock_failed")?.is_file() {
        return Err("local_credentials_lock_failed".into());
    }
    Ok(file)
}
async fn acquire_until(file:fs::File,deadline:tokio::time::Instant) -> Result<fs::File> {
    loop {
        if tokio::time::Instant::now() >= deadline { return Err("local_reissue_deadline".into()); }
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 { return Ok(file); }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::WouldBlock { return Err("local_credentials_lock_failed".into()); }
        tokio::time::sleep_until(deadline.min(tokio::time::Instant::now() + std::time::Duration::from_millis(25))).await;
    }
}

/// Bind the installed values, excluding this operation's own recovery record.
pub(crate) fn snapshot(credentials: &Credentials) -> Result<String> {
    crate::scheduler::digest(&serde_json::json!({
        "client_id": credentials.client_id, "access_token": credentials.access_token,
        "refresh_token": credentials.refresh_token, "expires_at": credentials.expires_at,
        "refresh_pending": credentials.refresh_pending,
    }))
}
