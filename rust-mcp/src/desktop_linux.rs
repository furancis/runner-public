//! Read-only Hyprland desktop observations over its documented native IPC.
//! No shell, hyprctl child, screenshot portal, input injection, or focus change.
use crate::Result;
use serde_json::{json,Value};
use std::{os::unix::fs::{FileTypeExt,MetadataExt},path::{Path,PathBuf},time::Duration};
use tokio::io::{AsyncReadExt,AsyncWriteExt};

const MAX_RESPONSE:u64=4*1024*1024;
fn valid_signature(signature:&str)->bool{
    !signature.is_empty()&&signature.len()<=240&&signature.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))
}
/// The private, owned, symlink-free runtime directory. Shared by the pinned and discovered routes.
fn runtime_dir(runtime:PathBuf)->Result<PathBuf>{
    if !runtime.is_absolute(){return Err("native_desktop_runtime_must_be_absolute".into());}
    for component in runtime.ancestors(){
        if std::fs::symlink_metadata(component).map_err(|_|"native_desktop_runtime_unavailable")?.is_symlink(){
            return Err("native_desktop_runtime_symlink_refused".into());
        }
    }
    let metadata=std::fs::metadata(&runtime).map_err(|_|"native_desktop_runtime_unavailable")?;
    if !metadata.is_dir()||metadata.uid()!=unsafe{libc::geteuid()}||metadata.mode()&0o077!=0{
        return Err("private_owned_desktop_runtime_required".into());
    }
    Ok(runtime)
}
/// Strict path check for one instance signature under a validated runtime.
fn socket_in(runtime:&Path,signature:&str)->Result<PathBuf>{
    if !valid_signature(signature){return Err("invalid_hyprland_instance_signature".into());}
    let path=runtime.join("hypr").join(signature).join(".socket.sock");
    for component in path.ancestors().take_while(|p|*p!=runtime){
        let meta=std::fs::symlink_metadata(component).map_err(|_|"existing_hyprland_socket_required")?;
        if meta.is_symlink()||meta.uid()!=unsafe{libc::geteuid()}{return Err("hyprland_socket_identity_unavailable".into());}
    }
    if !std::fs::symlink_metadata(&path).map_err(|_|"existing_hyprland_socket_required")?.file_type().is_socket(){
        return Err("existing_hyprland_socket_required".into());
    }
    Ok(path)
}
/// The independently trusted compositor image: an installed, host-owned executable that
/// no unprivileged user can rewrite. Peers are bound to its device and inode, never to
/// a name or to whatever path the peer reports about itself.
struct Trust{path:PathBuf,owner:u32,floor:PathBuf}
impl Trust{
    fn installed()->Self{Self{path:PathBuf::from("/usr/bin/Hyprland"),owner:0,floor:PathBuf::from("/")}}
    fn resolve(&self)->Result<PathBuf>{
        let real=std::fs::canonicalize(&self.path).map_err(|_|"trusted_hyprland_executable_unavailable")?;
        let meta=std::fs::metadata(&real).map_err(|_|"trusted_hyprland_executable_unavailable")?;
        if !meta.is_file()||meta.uid()!=self.owner||meta.mode()&0o022!=0{return Err("trusted_hyprland_executable_untrusted".into());}
        for dir in real.ancestors().skip(1).take_while(|d|d.starts_with(&self.floor)){
            let m=std::fs::metadata(dir).map_err(|_|"trusted_hyprland_executable_unavailable")?;
            if m.uid()!=self.owner||m.mode()&0o022!=0{return Err("trusted_hyprland_executable_untrusted".into());}
        }
        Ok(real)
    }
}
/// Bind a connected peer to the trusted image before any request is sent.
fn bind_peer(socket:&tokio::net::UnixStream,trusted:&Path)->Result<(crate::linux_identity::ProcessIdentity,crate::unix_socket::PeerGuard)>{
    let pid=crate::unix_socket::peer(socket)?;
    let identity=crate::linux_identity::observe(pid,trusted)?;
    let guard=crate::unix_socket::verified_peer(socket,trusted)?;
    Ok((identity,guard))
}
enum Probe{Genuine,Stale,NotHyprland}
/// Passive liveness and identity probe: connect, read peer credentials, send nothing.
async fn probe(path:&Path,trusted:&Path)->Result<Probe>{
    tokio::time::timeout(Duration::from_secs(1),async{
        let socket=match tokio::net::UnixStream::connect(path).await{
            Ok(s)=>s,
            Err(e) if matches!(e.kind(),std::io::ErrorKind::ConnectionRefused|std::io::ErrorKind::NotFound)=>return Ok(Probe::Stale),
            Err(_)=>return Err("hyprland_candidate_unverifiable".into()),
        };
        match bind_peer(&socket,trusted){
            Ok(_)=>Ok(Probe::Genuine),
            // A different or replaced image, or a peer that exited meanwhile, is not the trusted compositor.
            Err(e) if ["host_peer_not_same_native_executable","native_process_image_unavailable","native_process_identity_unavailable"].contains(&e.to_string().as_str())=>Ok(Probe::NotHyprland),
            Err(e)=>Err(e),
        }
    }).await.map_err(|_|"hyprland_candidate_unverifiable")?
}
/// Exactly one genuine live Hyprland under the runtime; stale endpoints are ignored, ambiguity fails closed.
async fn discover(runtime:&Path,trusted:&Path)->Result<PathBuf>{
    let hypr=runtime.join("hypr");
    let meta=std::fs::symlink_metadata(&hypr).map_err(|_|"existing_hyprland_session_required")?;
    if meta.is_symlink()||!meta.is_dir()||meta.uid()!=unsafe{libc::geteuid()}{return Err("hyprland_socket_identity_unavailable".into());}
    let mut genuine=Vec::new();let mut foreign=false;
    for entry in std::fs::read_dir(&hypr).map_err(|_|"existing_hyprland_session_required")?{
        let Ok(entry)=entry else{continue};
        let Some(name)=entry.file_name().to_str().map(str::to_owned) else{continue};
        let Ok(path)=socket_in(runtime,&name) else{continue};
        match probe(&path,trusted).await?{Probe::Genuine=>genuine.push(path),Probe::NotHyprland=>foreign=true,Probe::Stale=>{}}
    }
    match genuine.len(){
        1=>Ok(genuine.remove(0)),
        0=>Err(if foreign{"desktop_socket_not_owned_by_hyprland"}else{"existing_hyprland_session_required"}.into()),
        _=>Err("hyprland_session_ambiguous".into()),
    }
}
/// An inherited signature is an explicit pin and keeps its strict semantics; only an absent one discovers.
async fn socket_path(trusted:&Path)->Result<PathBuf>{
    let runtime=runtime_dir(std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).ok_or("native_desktop_session_unavailable")?)?;
    match std::env::var("HYPRLAND_INSTANCE_SIGNATURE"){
        Ok(signature)=>socket_in(&runtime,&signature),
        Err(std::env::VarError::NotPresent)=>discover(&runtime,trusted).await,
        Err(_)=>Err("invalid_hyprland_instance_signature".into()),
    }
}
async fn query(path:&Path,trusted:&Path,command:&str)->Result<(Value,crate::linux_identity::ProcessIdentity)> {
    if !["clients","monitors","activewindow"].contains(&command){return Err("desktop_read_only_query_required".into());}
    tokio::time::timeout(Duration::from_secs(1),async{
        let mut socket=tokio::net::UnixStream::connect(path).await.map_err(|_|"hyprland_connection_unavailable")?;
        // The peer is bound to the trusted image before a single byte is sent. Hyprland
        // services this socket synchronously, so the fixed request follows immediately
        // and the connection closes promptly on success, failure, or the deadline.
        let (identity,guard)=bind_peer(&socket,trusted)?;
        socket.write_all(format!("j/{command}").as_bytes()).await.map_err(|_|"hyprland_request_failed")?;
        socket.shutdown().await.map_err(|_|"hyprland_request_failed")?;
        let mut bytes=Vec::new();
        (&mut socket).take(MAX_RESPONSE+1).read_to_end(&mut bytes).await.map_err(|_|"hyprland_reply_failed")?;
        drop(socket);
        if bytes.len()as u64>MAX_RESPONSE{return Err("hyprland_reply_limit".into());}
        guard.verify_current(trusted)?;
        if crate::linux_identity::observe(identity.local_pid,trusted)?!=identity{return Err("hyprland_session_changed_during_observation".into());}
        let value:Value=serde_json::from_slice(&bytes).map_err(|_|"hyprland_reply_invalid")?;
        if (command=="activewindow"&&!value.is_object())||(command!="activewindow"&&!value.is_array()){
            return Err("hyprland_reply_shape_changed".into());
        }
        Ok((value,identity))
    }).await.map_err(|_|"hyprland_observation_deadline")?
}
pub async fn observe()->Result<Value>{observe_with(&Trust::installed()).await}
async fn observe_with(trust:&Trust)->Result<Value>{
    let trusted=trust.resolve()?;
    let path=socket_path(&trusted).await?;
    // One connection at a time: do not stall the compositor with speculative
    // parallel requests. All three responses must name the same native owner.
    let (clients,identity)=query(&path,&trusted,"clients").await?;
    let (monitors,second)=query(&path,&trusted,"monitors").await?;
    let (active,third)=query(&path,&trusted,"activewindow").await?;
    if identity!=second||identity!=third{return Err("desktop_session_changed_between_queries".into());}
    Ok(json!({"adapter":"hyprland-native-ipc","implementation":"native-rust",
        "timestamp":chrono::Utc::now().to_rfc3339(),"windows":clients,"monitors":monitors,
        "active_window":active,"compositor":{"pid":identity.local_pid,"proc_pid":identity.proc_pid,
            "start_ticks":identity.start_ticks,"executable_device":identity.executable_device,
            "executable_inode":identity.executable_inode},
        "supported_operations":["window-list","monitor-list","active-window-observation"],
        "input_supported":false,"screenshot_supported":false,"focus_changed":false,
        "session_launched":false,"child_processes_started":0}))
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::{os::unix::fs::PermissionsExt,process::{Child,Command,Stdio}};
    /// A private (0700), uniquely named runtime owned by this test and removed by `TempDir`.
    struct Tmp(PathBuf,#[allow(dead_code)]tempfile::TempDir);
    impl Tmp{fn new(tag:&str)->Self{
        let dir=tempfile::Builder::new().prefix(&format!("desktop-linux-{tag}-")).tempdir().unwrap();
        std::fs::create_dir(dir.path().join("hypr")).unwrap();
        Self(dir.path().to_path_buf(),dir)}
        fn instance(&self,sig:&str)->PathBuf{let d=self.0.join("hypr").join(sig);std::fs::create_dir_all(&d).unwrap();d.join(".socket.sock")}}
    struct Kid(Child);
    impl Drop for Kid{fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}
    fn sleep()->PathBuf{std::fs::canonicalize("/usr/bin/sleep").unwrap()}
    #[tokio::test]
    async fn stale_endpoint_is_ignored_and_not_a_session(){
        let t=Tmp::new("stale");let p=t.instance("a_1_2");
        drop(std::os::unix::net::UnixListener::bind(&p).unwrap());
        assert_eq!(discover(&t.0,&sleep()).await.unwrap_err().to_string(),"existing_hyprland_session_required");
    }
    #[tokio::test]
    async fn live_socket_of_another_program_is_rejected(){
        let t=Tmp::new("fake");let p=t.instance("a_1_2");
        let _l=std::os::unix::net::UnixListener::bind(&p).unwrap();
        assert_eq!(discover(&t.0,&sleep()).await.unwrap_err().to_string(),"desktop_socket_not_owned_by_hyprland");
    }
    #[tokio::test]
    async fn symlinked_instance_is_not_followed(){
        let t=Tmp::new("link");let real=t.instance("real_1_2");
        let _l=std::os::unix::net::UnixListener::bind(&real).unwrap();
        std::os::unix::fs::symlink(t.0.join("hypr/real_1_2"),t.0.join("hypr/link_1_2")).unwrap();
        assert!(socket_in(&t.0,"link_1_2").is_err());
    }
    /// Run `exe` as a harmless listener that only accepts and closes; returns once it reports the socket bound.
    fn listen_with(exe:&Path,sock:&Path)->Kid{
        let script=format!("import socket\ns=socket.socket(socket.AF_UNIX);s.bind({:?});s.listen(4);print('r',flush=True)\nwhile True:\n c,_=s.accept();c.close()",sock.to_str().unwrap());
        let mut k=Kid(Command::new(exe).env("PYTHONHOME","/usr").args(["-u","-c",&script]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap());
        let out=k.0.stdout.take().unwrap();
        let (tx,rx)=std::sync::mpsc::channel();
        std::thread::spawn(move||{let mut line=String::new();let _=std::io::BufRead::read_line(&mut std::io::BufReader::new(out),&mut line);let _=tx.send(line);});
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)).expect("fixture listener ready").trim(),"r");
        k
    }
    /// A fixture compositor: a copy of python named Hyprland in `dir`.
    fn fake_hyprland(dir:&Path,sock:&Path)->(PathBuf,Kid){
        std::fs::create_dir_all(dir).unwrap();
        let exe=dir.join("Hyprland");std::fs::copy("/usr/bin/python3",&exe).unwrap();
        let k=listen_with(&exe,sock);
        (std::fs::canonicalize(&exe).unwrap(),k)
    }
    #[tokio::test]
    async fn only_the_trusted_image_binds_and_similar_names_or_replacements_are_refused(){
        let t=Tmp::new("genuine");
        let a=t.instance("a_1_2");let (trusted,_ka)=fake_hyprland(&t.0.join("bin-a"),&a);
        // stale sibling and a same-named but different binary do not disturb the genuine peer
        let s=t.instance("s_1_2");drop(std::os::unix::net::UnixListener::bind(&s).unwrap());
        let b=t.instance("b_1_2");let (other,_kb)=fake_hyprland(&t.0.join("bin-b"),&b);
        assert_ne!(trusted,other);
        assert_eq!(discover(&t.0,&trusted).await.unwrap(),a);
        // each request path binds before sending: the lookalike is refused outright
        let sock=tokio::net::UnixStream::connect(&b).await.unwrap();
        assert_eq!(bind_peer(&sock,&trusted).err().unwrap().to_string(),"host_peer_not_same_native_executable");
        // trusting the lookalike instead reverses the verdict (the comparison is the image, not the name)
        assert_eq!(discover(&t.0,&other).await.unwrap(),b);
        // two peers of the one trusted image are still ambiguous
        let c=t.instance("c_1_2");let _kc=listen_with(&trusted,&c);
        assert_eq!(discover(&t.0,&trusted).await.unwrap_err().to_string(),"hyprland_session_ambiguous");
    }
    #[tokio::test]
    async fn replaced_installed_image_refuses_the_older_running_peer(){
        let t=Tmp::new("replace");let a=t.instance("a_1_2");
        let (trusted,_k)=fake_hyprland(&t.0.join("bin"),&a);
        assert_eq!(discover(&t.0,&trusted).await.unwrap(),a);
        // an upgrade renames a new image over the path; the running instance keeps the old inode
        let new=t.0.join("bin/Hyprland.new");std::fs::copy("/usr/bin/python3",&new).unwrap();
        std::fs::rename(&new,&trusted).unwrap();
        assert_eq!(discover(&t.0,&trusted).await.unwrap_err().to_string(),"desktop_socket_not_owned_by_hyprland");
    }
    #[test]
    fn trust_requires_a_host_owned_unwritable_image(){
        let t=Tmp::new("trust");let f=t.0.join("Hyprland");std::fs::write(&f,b"x").unwrap();
        let me=unsafe{libc::geteuid()};
        std::fs::set_permissions(&f,std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(Trust{path:f.clone(),owner:me,floor:t.0.clone()}.resolve().unwrap(),std::fs::canonicalize(&f).unwrap());
        assert!(Trust{path:f.clone(),owner:me+1,floor:t.0.clone()}.resolve().is_err());
        std::fs::set_permissions(&f,std::fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(Trust{path:f.clone(),owner:me,floor:t.0.clone()}.resolve().unwrap_err().to_string(),"trusted_hyprland_executable_untrusted");
        assert_eq!(Trust{path:t.0.join("missing"),owner:me,floor:t.0.clone()}.resolve().unwrap_err().to_string(),"trusted_hyprland_executable_unavailable");
    }
}
