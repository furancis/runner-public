//! Per-user local sockets with an exclusive file lock and peer credentials.
use crate::Result;
use std::{fs::{self,File,OpenOptions},os::unix::fs::{FileTypeExt,MetadataExt,OpenOptionsExt,PermissionsExt},
    path::{Path,PathBuf}};
pub fn directory()->PathBuf {
    std::env::temp_dir().join(format!("runner-native-{}",unsafe{libc::geteuid()}))
}
pub fn channel(kind:&str,binding:&str)->String {
    directory().join(format!("{kind}-{}.sock",&crate::files::hash_bytes(binding.as_bytes())[..24]))
        .to_string_lossy().into_owned()
}
fn validate(path:&Path)->Result<()> {
    let dir=directory();
    if path.parent()!=Some(dir.as_path())||!path.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.ends_with(".sock")){
        return Err("invalid_local_runner_socket".into());
    }
    match fs::create_dir(&dir){
        Ok(())=>fs::set_permissions(&dir,fs::Permissions::from_mode(0o700)).map_err(|e|e.to_string())?,
        Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{},
        Err(e)=>return Err(e.to_string()),
    }
    let meta=fs::symlink_metadata(&dir).map_err(|e|e.to_string())?;
    if !meta.is_dir()||meta.uid()!=unsafe{libc::geteuid()}||meta.mode()&0o077!=0{
        return Err("runner_socket_directory_must_be_private_and_owned".into());
    }
    Ok(())
}
pub struct Listener {pub inner:tokio::net::UnixListener,path:PathBuf,_lock:File}
impl Listener {
    pub fn bind(channel:&str)->Result<Self>{
        let path=PathBuf::from(channel);validate(&path)?;
        let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path.with_extension("lock")).map_err(|e|e.to_string())?;
        crate::platform::lock_file(&lock).map_err(|_|"runner_socket_owner_already_active")?;
        if let Ok(meta)=fs::symlink_metadata(&path){
            if !meta.file_type().is_socket()||meta.uid()!=unsafe{libc::geteuid()}{
                return Err("runner_socket_path_contains_unowned_content".into());
            }
            fs::remove_file(&path).map_err(|e|e.to_string())?;
        }
        let inner=tokio::net::UnixListener::bind(&path).map_err(|e|e.to_string())?;
        fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).map_err(|e|e.to_string())?;
        Ok(Self{inner,path,_lock:lock})
    }
}
impl Drop for Listener {fn drop(&mut self){let _=fs::remove_file(&self.path);}}
pub async fn connect(channel:&str)->Result<tokio::net::UnixStream>{
    let path=Path::new(channel);validate(path)?;
    let meta=fs::symlink_metadata(path).map_err(|e|format!("existing_native_socket_unavailable_no_autostart:{e}"))?;
    if !meta.file_type().is_socket()||meta.uid()!=unsafe{libc::geteuid()}||meta.mode()&0o077!=0 {
        return Err("runner_socket_must_be_private_and_owned".into());
    }
    tokio::net::UnixStream::connect(path).await.map_err(|e|e.to_string())
}
pub fn peer(stream:&tokio::net::UnixStream)->Result<u32>{
    let credential=stream.peer_cred().map_err(|e|e.to_string())?;
    if credential.uid()!=unsafe{libc::geteuid()}{return Err("runner_socket_peer_not_same_user".into());}
    credential.pid().and_then(|p|u32::try_from(p).ok()).ok_or("runner_socket_peer_pid_unavailable".into())
}

/// A handle to the actual socket peer, retained through its connection. Unlike
/// reopening a numeric PID, SO_PEERPIDFD cannot silently bind a reused process.
pub type PeerGuard=crate::linux_identity::ProcessLease;
pub fn verified_peer(stream:&tokio::net::UnixStream,expected_executable:&Path)->Result<PeerGuard>{
    use std::os::fd::{AsRawFd,FromRawFd};
    let pid=peer(stream)?;
    let mut fd:libc::c_int=-1;
    let mut length=std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe{libc::getsockopt(stream.as_raw_fd(),libc::SOL_SOCKET,libc::SO_PEERPIDFD,
        (&mut fd as *mut libc::c_int).cast(),&mut length)}!=0 || fd<0 {
        return Err("native_socket_peer_pidfd_required_linux_6_5".into());
    }
    let handle=unsafe{File::from_raw_fd(fd)};
    PeerGuard::from_handle(pid,handle,expected_executable)
}
