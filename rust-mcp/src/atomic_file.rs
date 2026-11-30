//! Atomic state replacement with bounded Windows sharing-contention recovery.
//! No destination deletion, truncation, permission changes, or ambiguous-success claims.
use crate::Result;
use std::{fs, io::{self,Write}, path::Path, time::{Duration,Instant}};
const REPLACE_WAIT:Duration=Duration::from_millis(1500);
fn detail(stage:&str,path:&Path,error:&io::Error,attempts:usize)->String {
    format!("atomic_file_{stage}_failed: path={:?}; os_error={:?}; kind={:?}; attempts={attempts}; detail={error}",path,error.raw_os_error(),error.kind())
}
fn transient(error:&io::Error)->bool {
    // ACCESS_DENIED may be a transient scanner handle or a genuine ACL denial.
    // Both remain bounded; retry never grants permissions or reports a failed write as success.
    cfg!(windows) && matches!(error.raw_os_error(),Some(5|32|33|1224))
}
fn retry_replace(mut op:impl FnMut()->io::Result<()>,budget:Duration)->std::result::Result<usize,(io::Error,usize)> {
    let began=Instant::now();let mut attempts=0;let mut pause=Duration::from_millis(2);
    loop {
        attempts+=1;
        match op(){
            Ok(())=>return Ok(attempts),
            Err(error)=>{
                let elapsed=began.elapsed();
                if !transient(&error)||elapsed>=budget{return Err((error,attempts));}
                std::thread::sleep(pause.min(budget-elapsed));
                pause=(pause*2).min(Duration::from_millis(50));
            }
        }
    }
}
fn replace_once(source:&Path,target:&Path)->io::Result<()> {
    #[cfg(windows)] {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW,MOVEFILE_REPLACE_EXISTING,MOVEFILE_WRITE_THROUGH};
        let a:Vec<u16>=source.as_os_str().encode_wide().chain(Some(0)).collect();
        let b:Vec<u16>=target.as_os_str().encode_wide().chain(Some(0)).collect();
        if unsafe{MoveFileExW(a.as_ptr(),b.as_ptr(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)}==0 {
            // Capture immediately, before cleanup overwrites Win32's thread-local last error.
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))] {fs::rename(source,target)}
}
pub fn write_atomic(path:&Path,bytes:&[u8])->Result<()> {write_with_budget(path,bytes,REPLACE_WAIT)}
fn write_with_budget(path:&Path,bytes:&[u8],budget:Duration)->Result<()> {
    write_observed(path,bytes,budget,|_| {})
}
fn write_observed(path:&Path,bytes:&[u8],budget:Duration,observe:impl FnOnce(&Path))->Result<()> {
    let parent=path.parent().ok_or("write_parent_missing")?;
    fs::create_dir_all(parent).map_err(|e|detail("parent",path,&e,1))?;
    let existing=match fs::metadata(path) {
        Ok(metadata) if metadata.is_dir()=>return Err(detail("replace",path,&io::Error::new(io::ErrorKind::InvalidInput,"destination is a directory"),0)),
        Ok(metadata)=>Some(metadata),
        Err(error) if error.kind()==io::ErrorKind::NotFound=>None,
        Err(error)=>return Err(detail("metadata",path,&error,1)),
    };
    let temp=parent.join(format!(".runner-write-{}.tmp",uuid::Uuid::new_v4()));
    let result=(||{
        let mut options=fs::OpenOptions::new();
        options.create_new(true).write(true);
        // A private target must remain private even if this process exits
        // during write_all, before the final permission restoration.
        #[cfg(unix)]
        if let Some(metadata)=&existing {
            use std::os::unix::fs::{OpenOptionsExt,PermissionsExt};
            options.mode(metadata.permissions().mode()&0o7777);
        }
        let mut f=options.open(&temp).map_err(|e|detail("stage",path,&e,1))?;
        observe(&temp);
        f.write_all(bytes).map_err(|e|detail("flush",path,&e,1))?;
        // Replacement publishes a new inode. Keep the target's POSIX mode,
        // including executable bits, after writing and before the atomic rename.
        // New files continue to use the process umask.
        #[cfg(unix)]
        if let Some(metadata)=&existing {
            f.set_permissions(metadata.permissions()).map_err(|e|detail("permissions",path,&e,1))?;
        }
        #[cfg(not(unix))]
        let _=&existing;
        f.sync_all().map_err(|e|detail("flush",path,&e,1))?;
        drop(f);
        retry_replace(||replace_once(&temp,path),budget).map_err(|(e,n)|detail("replace",path,&e,n))?;
        Ok(())
    })();
    if result.is_err(){let _=fs::remove_file(&temp);}result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]fn replaces_complete_file_and_leaves_no_staging(){let d=tempfile::tempdir().unwrap();let p=d.path().join("state.json");write_atomic(&p,b"old").unwrap();write_atomic(&p,b"new-complete").unwrap();assert_eq!(fs::read(&p).unwrap(),b"new-complete");assert_eq!(fs::read_dir(d.path()).unwrap().count(),1);}
    #[cfg(unix)]
    #[test]
    fn replacing_executable_preserves_mode_and_runs_new_contents() {
        use std::os::unix::fs::PermissionsExt;
        let d=tempfile::tempdir().unwrap();
        let p=d.path().join("script");
        fs::write(&p,b"#!/bin/sh\nprintf old").unwrap();
        fs::set_permissions(&p,fs::Permissions::from_mode(0o751)).unwrap();
        write_atomic(&p,b"#!/bin/sh\nprintf repaired").unwrap();
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode()&0o7777,0o751);
        let output=std::process::Command::new(&p).output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout,b"repaired");
        assert_eq!(fs::read_dir(d.path()).unwrap().count(),1);
    }
    #[cfg(unix)]
    #[test]
    fn new_file_keeps_creation_mode_and_replacement_keeps_private_mode() {
        use std::os::unix::fs::PermissionsExt;
        let d=tempfile::tempdir().unwrap();
        let normal=d.path().join("normal");
        let atomic=d.path().join("atomic");
        fs::write(&normal,b"ordinary creation").unwrap();
        write_atomic(&atomic,b"atomic creation").unwrap();
        assert_eq!(fs::metadata(&atomic).unwrap().permissions().mode()&0o7777,
            fs::metadata(&normal).unwrap().permissions().mode()&0o7777);
        fs::set_permissions(&atomic,fs::Permissions::from_mode(0o640)).unwrap();
        write_atomic(&atomic,b"replacement").unwrap();
        assert_eq!(fs::metadata(&atomic).unwrap().permissions().mode()&0o7777,0o640);
        assert_eq!(fs::read(&atomic).unwrap(),b"replacement");
    }
    #[cfg(target_os="linux")]
    #[test]
    fn interrupted_private_replacement_keeps_staging_private() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD:&str="RUNNER_TEST_PRIVATE_STAGE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let result=std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact","atomic_file::tests::interrupted_private_replacement_keeps_staging_private"])
                .env(CHILD,"1").output().unwrap();
            assert!(result.status.success(),"child failed: {} {}",String::from_utf8_lossy(&result.stdout),String::from_utf8_lossy(&result.stderr));
            return;
        }
        unsafe {
            libc::umask(0o022);
            assert_eq!(libc::setrlimit(libc::RLIMIT_CORE,&libc::rlimit{rlim_cur:0,rlim_max:0}),0);
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE,&libc::rlimit{rlim_cur:4096,rlim_max:4096}),0);
            libc::signal(libc::SIGXFSZ,libc::SIG_IGN);
        }
        let d=tempfile::tempdir().unwrap();
        let target=d.path().join("private-state");
        fs::write(&target,b"original private fixture").unwrap();
        fs::set_permissions(&target,fs::Permissions::from_mode(0o600)).unwrap();
        write_observed(&target,&vec![b'x';8192],REPLACE_WAIT,|staged| {
            assert_eq!(fs::metadata(staged).unwrap().permissions().mode()&0o7777,0o600,
                "staging permissions expose private content before the final chmod");
            assert_eq!(fs::read(&target).unwrap(),b"original private fixture");
        }).unwrap_err();
        assert_eq!(fs::read(&target).unwrap(),b"original private fixture");
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode()&0o7777,0o600);
    }
    #[test]fn permanent_error_is_not_retried_or_disguised(){let mut count=0;let error=retry_replace(||{count+=1;Err(io::Error::from_raw_os_error(123))},Duration::from_secs(1)).unwrap_err();assert_eq!(count,1);assert_eq!(error.0.raw_os_error(),Some(123));}
    #[test]fn never_removes_a_destination_directory(){let d=tempfile::tempdir().unwrap();let p=d.path().join("existing");fs::create_dir(&p).unwrap();fs::write(p.join("kept"),b"keep").unwrap();assert!(write_atomic(&p,b"bad").is_err());assert_eq!(fs::read(p.join("kept")).unwrap(),b"keep");}
    #[test]fn invalid_parent_keeps_original_file(){let d=tempfile::tempdir().unwrap();let p=d.path().join("parent-file");fs::write(&p,b"original").unwrap();let e=write_atomic(&p.join("child"),b"bad").unwrap_err();assert!(e.contains("atomic_file_parent_failed"));assert_eq!(fs::read(p).unwrap(),b"original");}
    #[cfg(windows)]
    fn no_delete_reader(p:&Path)->fs::File {use std::os::windows::fs::OpenOptionsExt;fs::OpenOptions::new().read(true).share_mode(1|2).open(p).unwrap()}
    #[cfg(windows)]
    #[test]fn actual_legacy_one_shot_fails_but_repaired_write_survives_temporary_reader(){
        let d=tempfile::tempdir().unwrap();let p=d.path().join("heartbeat.json");fs::write(&p,b"old").unwrap();let held=no_delete_reader(&p);let staged=d.path().join("legacy.tmp");fs::write(&staged,b"legacy").unwrap();
        let legacy=replace_once(&staged,&p).expect_err("the old one-shot API must fail while delete sharing is denied");assert!(matches!(legacy.raw_os_error(),Some(5|32|33)));fs::remove_file(staged).unwrap();
        let worker=std::thread::spawn(move||{std::thread::sleep(Duration::from_millis(120));drop(held);});let start=Instant::now();write_atomic(&p,b"new").unwrap();worker.join().unwrap();assert!(start.elapsed()>=Duration::from_millis(100));assert_eq!(fs::read(&p).unwrap(),b"new");assert_eq!(fs::read_dir(d.path()).unwrap().count(),1);
    }
    #[cfg(windows)]
    #[test]fn persistent_lock_returns_exact_error_and_preserves_old_contents(){
        let d=tempfile::tempdir().unwrap();let p=d.path().join("held.json");fs::write(&p,b"old").unwrap();let held=no_delete_reader(&p);let start=Instant::now();let e=write_with_budget(&p,b"new",Duration::from_millis(150)).unwrap_err();assert!(start.elapsed()<Duration::from_secs(2));assert!(e.contains("held.json")&&e.contains("os_error=Some(")&&e.contains("attempts="));assert_eq!(fs::read(&p).unwrap(),b"old");drop(held);assert_eq!(fs::read_dir(d.path()).unwrap().count(),1);
    }
    #[cfg(windows)]
    #[test]fn access_denial_is_not_fixed_by_changing_permissions(){
        let d=tempfile::tempdir().unwrap();let p=d.path().join("readonly");fs::write(&p,b"old").unwrap();let mut perms=fs::metadata(&p).unwrap().permissions();perms.set_readonly(true);fs::set_permissions(&p,perms).unwrap();let e=write_with_budget(&p,b"new",Duration::from_millis(20)).unwrap_err();assert!(e.contains("os_error=Some(5)"));assert!(fs::metadata(&p).unwrap().permissions().readonly());assert_eq!(fs::read(&p).unwrap(),b"old");let mut perms=fs::metadata(&p).unwrap().permissions();perms.set_readonly(false);fs::set_permissions(&p,perms).unwrap();
    }
    #[test]fn simultaneous_writers_never_publish_partial_bytes(){
        let d=tempfile::tempdir().unwrap();let p=d.path().join("state");let bytes=vec![b'x';65536];fs::write(&p,&bytes).unwrap();let mut threads=Vec::new();for byte in [b'a',b'b',b'c']{let p=p.clone();threads.push(std::thread::spawn(move||for _ in 0..8 {write_atomic(&p,&vec![byte;65536]).unwrap();}));}
        for t in threads{t.join().unwrap();}let final_bytes=fs::read(&p).unwrap();assert_eq!(final_bytes.len(),65536);assert!(final_bytes.iter().all(|c|*c==final_bytes[0]));assert_eq!(fs::read_dir(d.path()).unwrap().count(),1);
    }
}
