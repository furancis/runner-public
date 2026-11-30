//! Independent native Git transport; execution never waits for remote publication.
use crate::{native::{execute_process,write_atomic},Result};
use serde_json::{json,Value};
use std::{path::{Path,PathBuf},sync::{Arc,atomic::{AtomicBool,Ordering}},time::Duration};
fn git(git_executable:Option<&Path>,root:&Path,args:&[&str],cancel:&AtomicBool)->Result<Value>{
    // Network negotiation and publication can exceed the local-command budget.
    // Keep both bounded; cancellation and OwnedProcess job cleanup still apply.
    let timeout=if matches!(args.first(),Some(&"fetch"|&"push"|&"ls-remote")){120}else{30};
    git_bounded(git_executable,root,args,cancel,timeout)
}
fn git_bounded(git_executable:Option<&Path>,root:&Path,args:&[&str],cancel:&AtomicBool,timeout_seconds:u64)->Result<Value>{
    #[cfg(windows)]let default_executable="git.exe";
    #[cfg(not(windows))]let default_executable="git";
    let executable=match git_executable {
        Some(path)=>path.to_str().ok_or("mailbox_git_executable_invalid_unicode")?,
        None=>default_executable,
    };
    // Override only this transport's executable. Preserve the inherited
    // environment, Git configuration and authentication for every invocation.
    let mut argv=vec![executable.to_owned()];
    argv.extend(args.iter().map(|s|s.to_string()));
    execute_process(&argv,root,None,timeout_seconds,cancel)
}
fn checked(git_executable:Option<&Path>,root:&Path,args:&[&str],cancel:&AtomicBool)->Result<String>{let v=git(git_executable,root,args,cancel)?;if v["exit_code"]!=0||!v["error"].is_null(){return Err(format!("mailbox_git_failed:{}:{}",args.join(" "),v["stderr"].as_str().unwrap_or("")));}Ok(v["stdout"].as_str().unwrap_or("").to_owned())}

#[cfg(windows)]
fn no_potential_git_lock_owners(lock_modified:std::time::SystemTime)->bool {
    // Only a Git process created no later than the index lock can have opened
    // that lock. Git operating on unrelated repositories after it was
    // abandoned must not indefinitely obstruct recovery.
    use windows_sys::Win32::{
        Foundation::{CloseHandle,FILETIME},
        System::Threading::{OpenProcess,PROCESS_QUERY_LIMITED_INFORMATION,GetProcessTimes}
    };
    let Ok(snapshot)=crate::process::list("git",1000) else{return false;};
    let Some(rows)=snapshot["processes"].as_array() else{return false;};
    if snapshot["scan_incomplete"]!=false{return false;}
    let Ok(since_unix)=lock_modified.duration_since(std::time::SystemTime::UNIX_EPOCH) else{return false;};
    let cutoff=116444736000000000u128+since_unix.as_nanos()/100;
    for row in rows {
        let Some(pid)=row["pid"].as_u64().and_then(|v|u32::try_from(v).ok()) else{return false;};
        let handle=unsafe{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,pid)};
        if handle.is_null(){return false;}
        let mut created:FILETIME=unsafe{std::mem::zeroed()};
        let mut exited:FILETIME=unsafe{std::mem::zeroed()};
        let mut kernel:FILETIME=unsafe{std::mem::zeroed()};
        let mut user:FILETIME=unsafe{std::mem::zeroed()};
        let success=unsafe{GetProcessTimes(handle,&mut created,&mut exited,&mut kernel,&mut user)};
        unsafe{CloseHandle(handle);}
        if success==0{return false;}
        let ticks=(u128::from(created.dwHighDateTime)<<32)|u128::from(created.dwLowDateTime);
        if ticks<=cutoff{return false;}
    }
    true
}
#[cfg(not(windows))]
fn no_potential_git_lock_owners(_:std::time::SystemTime)->bool{false}

fn quarantine_orphan_index_lock(root:&Path, safe_to_move:impl Fn(std::time::SystemTime)->bool)->Result<Option<String>> {
    use std::fs;
    use std::time::Duration;
    let lock=root.join(".git/index.lock");
    let before=match fs::symlink_metadata(&lock) {
        Ok(meta)=>meta,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
        Err(e)=>return Err(format!("git_lock_stat_failed:{e}")),
    };
    // Git creates transient index.lock files during normal operation. Only an
    // unchanged EMPTY lock older than every bounded local Git operation can
    // be quarantined, and only when no Git process exists on this machine.
    if !before.is_file()||before.file_type().is_symlink()||before.len()!=0{return Ok(None);}
    let modified=before.modified().map_err(|e|format!("git_lock_mtime_failed:{e}"))?;
    if modified.elapsed().unwrap_or_default()<Duration::from_secs(300)||!safe_to_move(modified){return Ok(None);}
    let after=match fs::symlink_metadata(&lock) {
        Ok(meta)=>meta,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
        Err(e)=>return Err(format!("git_lock_restat_failed:{e}")),
    };
    if !after.is_file()||after.file_type().is_symlink()||after.len()!=0||
        after.modified().map_err(|e|format!("git_lock_mtime_failed:{e}"))?!=modified||
        !safe_to_move(modified){return Ok(None);}
    let quarantine=root.join(".git").join(format!("index.lock.stale-runner-{}",uuid::Uuid::new_v4()));
    fs::rename(&lock,&quarantine).map_err(|e|format!("git_lock_quarantine_failed:{e}"))?;
    Ok(quarantine.file_name().map(|n|n.to_string_lossy().into_owned()))
}
/// A power or write loss can leave Git's small state files allocated but full of
/// NUL bytes (seen 2026-10-23: index, the current branch ref, reflog tail and
/// FETCH_HEAD at once, objects intact). Git then fails every command and the
/// transport stalls forever. Only that exact shape is repaired: a file that is
/// empty or entirely NUL. Any other damage is left in place and reported by
/// the next Git command. Originals are kept beside each file.
fn zeroed(path:&Path)->Result<bool> {
    match std::fs::read(path) {
        Ok(bytes)=>Ok(bytes.iter().all(|b|*b==0)),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
        Err(e)=>Err(format!("git_state_read_failed:{}:{e}",path.display())),
    }
}
/// Originals go to .git/runner-corrupt/, outside refs/, so Git never reads a
/// preserved ref as a branch.
fn keep_corrupt(dir:&Path,path:&Path)->Result<String> {
    let store=dir.join("runner-corrupt");
    std::fs::create_dir_all(&store).map_err(|e|format!("git_state_quarantine_dir_failed:{e}"))?;
    let relative=path.strip_prefix(dir).unwrap_or(path).to_string_lossy().replace(['/','\\'],"__");
    let name=format!("{relative}.{}",uuid::Uuid::new_v4());
    std::fs::rename(path,store.join(&name)).map_err(|e|format!("git_state_quarantine_failed:{}:{e}",path.display()))?;
    Ok(name)
}
fn recover_zeroed_git_state(git_executable:Option<&Path>,root:&Path,cancel:&AtomicBool)->Result<Vec<String>> {
    let dir=root.join(".git");
    let mut repaired=Vec::new();
    if !dir.is_dir(){return Ok(repaired);}
    let head=std::fs::read_to_string(dir.join("HEAD")).unwrap_or_default();
    if let Some(branch)=head.trim().strip_prefix("ref: ") {
        let reference=dir.join(branch);
        let log=dir.join("logs").join(branch);
        if let Ok(bytes)=std::fs::read(&log) {
            let end=bytes.iter().rposition(|b|*b!=0).map(|i|i+1).unwrap_or(0);
            if end<bytes.len() {write_atomic(&log,&bytes[..end])?;repaired.push(format!("reflog_nul_tail_trimmed:{branch}"));}
        }
        if zeroed(&reference)? {
            let entries=std::fs::read_to_string(&log).unwrap_or_default();
            let restored=entries.lines().rev().filter_map(|line|line.split_whitespace().nth(1)).find(|sha|{
                (sha.len()==40||sha.len()==64)&&sha.bytes().all(|b|b.is_ascii_hexdigit())&&sha.bytes().any(|b|b!=b'0')&&
                git(git_executable,root,&["cat-file","-e",&format!("{sha}^{{commit}}")],cancel).map(|v|v["exit_code"]==0).unwrap_or(false)
            }).map(str::to_owned).ok_or(format!("git_ref_zeroed_without_recoverable_reflog:{branch}"))?;
            let saved=keep_corrupt(&dir,&reference)?;
            write_atomic(&reference,format!("{restored}
").as_bytes())?;
            repaired.push(format!("ref_restored:{branch}:{restored}:{saved}"));
        }
    }
    // Remote-tracking refs are derived from the remote; an all-NUL one only blocks fetch. Set it aside and the next fetch recreates it.
    let mut pending=vec![dir.join("refs").join("remotes")];
    while let Some(folder)=pending.pop() {
        let Ok(entries)=std::fs::read_dir(&folder) else {continue};
        for entry in entries.flatten() {
            let path=entry.path();
            if path.is_dir(){pending.push(path);}
            else if zeroed(&path)? {let saved=keep_corrupt(&dir,&path)?;repaired.push(format!("remote_ref_quarantined:{saved}"));}
        }
    }

    let fetch_head=dir.join("FETCH_HEAD");
    if fetch_head.exists()&&zeroed(&fetch_head)? {repaired.push(format!("fetch_head_quarantined:{}",keep_corrupt(&dir,&fetch_head)?));}
    let index=dir.join("index");
    if index.exists()&&zeroed(&index)? {
        let saved=keep_corrupt(&dir,&index)?;
        checked(git_executable,root,&["read-tree","HEAD"],cancel)?;
        repaired.push(format!("index_rebuilt_from_head:{saved}"));
    }
    Ok(repaired)
}

fn mailbox(path:&str)->bool{["inbox/","outbox/","archive/","control/","delivery/"].iter().any(|r|path.starts_with(r))}
// Reconciliation may move an identical local copy only inside an idle Git lifecycle.
fn ensure_idle_git_state(git_executable:Option<&Path>,root:&Path,cancel:&AtomicBool)->Result<()> {
    let dir=checked(git_executable,root,&["rev-parse","--absolute-git-dir"],cancel)?;
    for state in ["MERGE_HEAD","CHERRY_PICK_HEAD","REVERT_HEAD","rebase-apply","rebase-merge","sequencer"] {
        if Path::new(dir.trim()).join(state).exists(){return Err(format!("mailbox_existing_git_operation:{state}"));}
    }Ok(())
}
struct PreparedCopy {path:PathBuf,archive:PathBuf,before:String,after:Option<String>}
fn copy_fingerprint(path:&Path)->Result<Option<String>> {
    use sha2::{Digest,Sha256};use std::io::Read;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
        Err(e)=>return Err(e.to_string()),
        Ok(m) if !m.is_file()||m.file_type().is_symlink()=>return Err("mailbox_collision_path_type_changed".into()),
        _=>{}
    }
    let mut input=std::fs::File::open(path).map_err(|e|e.to_string())?;let mut hash=Sha256::new();let mut block=[0u8;65536];
    loop {let n=input.read(&mut block).map_err(|e|e.to_string())?;if n==0{break;}hash.update(&block[..n]);}
    Ok(Some(hex::encode(hash.finalize())))
}
fn restore_prepared(copies:&[PreparedCopy])->Result<()> {
    let mut failures=Vec::new();
    for copy in copies.iter().rev(){
        let result=(||->Result<()>{
            let now=copy_fingerprint(&copy.path)?;
            if now.as_deref()!=Some(copy.before.as_str()) {
                if now!=copy.after {return Err(format!("concurrent_copy_preserved:{}",copy.path.display()));}
                let bytes=std::fs::read(copy.archive.join("content")).map_err(|e|e.to_string())?;write_atomic(&copy.path,&bytes)?;
                if copy_fingerprint(&copy.path)?.as_deref()!=Some(copy.before.as_str()){return Err("mailbox_copy_restore_readback_failed".into());}
            }
            write_atomic(&copy.archive.join("restored.json"),json!({"state":"original_copy_restored","path":copy.path,"sha256":copy.before}).to_string().as_bytes())?;Ok(())
        })();
        if let Err(e)=result {failures.push(format!("{e};archive={}",copy.archive.display()));}
    }
    if failures.is_empty(){Ok(())}else{Err(failures.join(";"))}
}
fn finish_reconciliation(copies:&[PreparedCopy],result:Result<()>)->Result<()> {
    match result {Ok(())=>Ok(()),Err(e)=>match restore_prepared(copies){Ok(())=>Err(e),Err(recovery)=>Err(format!("{e};{recovery}"))}}
}
fn reconcile_identical(git_executable:Option<&Path>,root:&Path,target:&str,cancel:&AtomicBool)->Result<Vec<PreparedCopy>> {
    let mut copies=Vec::new();
    let preparation=(||->Result<()>{
        let changed=checked(git_executable,root,&["diff","--name-only","--no-renames","--diff-filter=AM","-z","HEAD",target,"--"],cancel)?;
        for path in changed.split('\0').filter(|p|!p.is_empty()) {
            let local=root.join(path);
            if !local.is_file()||std::fs::symlink_metadata(&local).map_err(|e|e.to_string())?.file_type().is_symlink(){continue;}
            let hash=checked(git_executable,root,&["hash-object","--",path],cancel)?;
            let remote=checked(git_executable,root,&["rev-parse",&format!("{target}:{path}")],cancel)?;
            if hash.trim()!=remote.trim(){continue;}
            // Do not reset a staged path. Let Git handle it or preserve its existing hold.
            let staged=git(git_executable,root,&["diff","--cached","--quiet","--exit-code","--",path],cancel)?;
            if staged["exit_code"]==1 {continue;}
            if staged["exit_code"]!=0||!staged["error"].is_null(){return Err("mailbox_collision_staged_check_failed".into());}
            let tracked=git(git_executable,root,&["ls-files","--error-unmatch","--",path],cancel)?;
            if tracked["exit_code"]!=0&&tracked["exit_code"]!=1{return Err("mailbox_collision_tracking_check_failed".into());}
            let before=copy_fingerprint(&local)?.ok_or("mailbox_collision_disappeared")?;
            let archive=root.join("native-rejected/mailbox-identical").join(uuid::Uuid::new_v4().to_string());
            std::fs::create_dir_all(&archive).map_err(|e|e.to_string())?;std::fs::copy(&local,archive.join("content")).map_err(|e|e.to_string())?;
            write_atomic(&archive.join("record.json"),json!({"path":path,"target":target,"sha256":before,"state":"original_copy_preserved"}).to_string().as_bytes())?;
            if copy_fingerprint(&local)?.as_deref()!=Some(before.as_str())||copy_fingerprint(&archive.join("content"))?.as_deref()!=Some(before.as_str()){return Err("mailbox_collision_changed_during_reconciliation".into());}
            copies.push(PreparedCopy{path:local.clone(),archive,before:before.clone(),after:Some(before)});
            if tracked["exit_code"]==0 {checked(git_executable,root,&["checkout","HEAD","--",path],cancel)?;}else{std::fs::remove_file(&local).map_err(|e|e.to_string())?;}
            copies.last_mut().unwrap().after=copy_fingerprint(&local)?;
        }Ok(())
    })();
    match preparation {Ok(())=>Ok(copies),Err(e)=>{finish_reconciliation(&copies,Err(e))?;unreachable!()}}
}
const PUBLICATION_BRANCH:&str="jobs";
const MAIN_TRACKING:&str="refs/remotes/origin/main";
const MAILBOX_TRACKING:&str="refs/remotes/origin/jobs";
/// Fetch main and the publication branch in one round trip. Returns false while the
/// publication branch does not exist yet; the next publication push creates it.
fn fetch(git_executable:Option<&Path>,root:&Path,cancel:&AtomicBool)->Result<bool> {
    let main_spec=format!("+refs/heads/main:{MAIN_TRACKING}");
    let mailbox_spec=format!("+refs/heads/{PUBLICATION_BRANCH}:{MAILBOX_TRACKING}");
    let both=git(git_executable,root,&["fetch","--no-tags","--quiet","origin",&main_spec,&mailbox_spec],cancel)?;
    if both["exit_code"]==0&&both["error"].is_null(){return Ok(true);}
    let stderr=both["stderr"].as_str().unwrap_or("");
    if !stderr.contains(&format!("couldn't find remote ref refs/heads/{PUBLICATION_BRANCH}")){return Err(format!("mailbox_git_failed:fetch origin main {PUBLICATION_BRANCH}:{stderr}"));}
    checked(git_executable,root,&["fetch","--no-tags","--quiet","origin",&main_spec],cancel)?;
    Ok(false)
}
// A shared changed path is mergeable only when its committed tree entries agree.
// Compare through Git so content, mode, type and literal path semantics all count.
fn committed_overlap_conflicts(git_executable:Option<&Path>,root:&Path,target:&str,local:&[&str],remote:&[&str],cancel:&AtomicBool)->Result<bool> {
    for left in local {for right in remote {
        if left==right {
            let comparison=git(git_executable,root,&["--literal-pathspecs","diff","--quiet","--exit-code","--no-ext-diff","--no-textconv","--no-renames","HEAD",target,"--",left],cancel)?;
            if !comparison["error"].is_null(){return Err("mailbox_committed_overlap_comparison_failed".into());}
            if comparison["exit_code"]==1{return Ok(true);}
            if comparison["exit_code"]!=0{return Err("mailbox_committed_overlap_comparison_failed".into());}
        } else if left.starts_with(&format!("{right}/"))||right.starts_with(&format!("{left}/")){return Ok(true);}
    }}
    Ok(false)
}
/// Bring one fetched branch into HEAD; differing overlaps or source edits on both sides stay held.
fn integrate(git_executable:Option<&Path>,root:&Path,target:&str,cancel:&AtomicBool)->Result<()> {
    ensure_idle_git_state(git_executable,root,cancel)?;
    let divergence=checked(git_executable,root,&["rev-list","--left-right","--count",&format!("HEAD...{target}")],cancel)?;
    let parts:Vec<usize>=divergence.split_whitespace().filter_map(|s|s.parse().ok()).collect();
    if parts.len()!=2{return Err("mailbox_divergence_invalid".into());}
    if parts[1]>0 {if parts[0]==0 {let copies=reconcile_identical(git_executable,root,target,cancel)?;finish_reconciliation(&copies,checked(git_executable,root,&["merge","--ff-only",target],cancel).map(|_|()))?;}else{
        let base=checked(git_executable,root,&["merge-base","HEAD",target],cancel)?;
        let local=checked(git_executable,root,&["diff","--name-only","--no-renames","-z",base.trim(),"HEAD","--"],cancel)?;
        let remote=checked(git_executable,root,&["diff","--name-only","--no-renames","-z",base.trim(),target,"--"],cancel)?;
        let local_paths:Vec<&str>=local.split('\0').filter(|p|!p.is_empty()).collect();
        let remote_paths:Vec<&str>=remote.split('\0').filter(|p|!p.is_empty()).collect();
        if local_paths.is_empty()||(local_paths.iter().any(|p|!mailbox(p))&&remote_paths.iter().any(|p|!mailbox(p)))||committed_overlap_conflicts(git_executable,root,target,&local_paths,&remote_paths,cancel)?{return Err("mailbox_divergence_requires_manual_source_reconciliation".into());}
        let copies=reconcile_identical(git_executable,root,target,cancel)?;
        finish_reconciliation(&copies,checked(git_executable,root,&["-c","merge.autoStash=false","-c","merge.renames=false","merge","--no-edit","--no-stat",target],cancel).map(|_|()))?;
    }}
    Ok(())
}
fn cycle(git_executable:Option<&Path>,root:&Path,cancel:&AtomicBool)->Result<()> {
    if git(git_executable,root,&["remote","get-url","origin"],cancel)?["exit_code"]!=0{return Ok(());}
    ensure_idle_git_state(git_executable,root,cancel)?;
    // Never incorporate unrelated staged work into a publication commit.
    let staged=checked(git_executable,root,&["diff","--cached","--name-only"],cancel)?;
    if staged.lines().any(|p|!mailbox(p)){return Err("mailbox_publication_blocked_by_unrelated_staged_work".into());}
    // Main carries source and any request a stale caller still writes there. Every
    // publication goes to the jobs branch, so main changes only for source work.
    let published=fetch(git_executable,root,cancel)?;
    integrate(git_executable,root,MAIN_TRACKING,cancel)?;
    if published {integrate(git_executable,root,MAILBOX_TRACKING,cancel)?;}
    for dir in ["inbox","outbox","archive","control"] {if root.join(dir).exists(){checked(git_executable,root,&["add","--",dir],cancel)?;}}
    let dirty=git(git_executable,root,&["diff","--cached","--quiet","--exit-code"],cancel)?;
    if dirty["exit_code"]==1 {checked(git_executable,root,&["commit","-m","runner: native mailbox publication [skip ci]"],cancel)?;}else if dirty["exit_code"]!=0{return Err("mailbox_staged_check_failed".into());}
    let ahead=if published {checked(git_executable,root,&["rev-list","--count",&format!("{MAILBOX_TRACKING}..HEAD")],cancel)?.trim().parse::<usize>().map_err(|_|"mailbox_ahead_invalid")?}else{1};
    if ahead>0 {let commit=checked(git_executable,root,&["rev-parse","HEAD"],cancel)?;
        let destination=format!("HEAD:refs/heads/{PUBLICATION_BRANCH}");
        if let Err(error)=checked(git_executable,root,&["push","origin",&destination],cancel) {
            let remote=checked(git_executable,root,&["ls-remote","origin",&format!("refs/heads/{PUBLICATION_BRANCH}")],cancel)?;
            if remote.split_whitespace().next()!=Some(commit.trim())&&(!fetch(git_executable,root,cancel)?||
                git(git_executable,root,&["merge-base","--is-ancestor",commit.trim(),MAILBOX_TRACKING],cancel)?["exit_code"]!=0){return Err(error);}
        }
    }Ok(())
}
/// Git only collects loose objects through maintenance, and Git for Windows can
/// leave a dead gc.pid that makes every later automatic collection believe one
/// is still running. Observed 2026-10-26: no collection since 2026-09-28, 279k
/// loose objects (30 GB), every Git command slower than its 30 s bound, killed
/// commands leaving index.lock, and publication stalled until ChatGPT could not
/// reach Runner. The transport therefore owns maintenance: it clears a gc.pid
/// that no live Git process can own, then runs a foreground, bounded gc --auto.
fn maintain(git_executable:Option<&Path>,root:&Path,cancel:&AtomicBool)->Result<String> {
    let pid_file=root.join(".git/gc.pid");
    let mut cleared=false;
    if let Ok(meta)=std::fs::symlink_metadata(&pid_file) {
        if let Ok(modified)=meta.modified() {
            if meta.is_file()&&modified.elapsed().unwrap_or_default()>Duration::from_secs(3600)&&no_potential_git_lock_owners(modified) {
                let saved=root.join(".git").join(format!("gc.pid.stale-runner-{}",uuid::Uuid::new_v4()));
                std::fs::rename(&pid_file,&saved).map_err(|e|format!("git_gc_pid_quarantine_failed:{e}"))?;cleared=true;
            }
        }
    }
    let ran=git_bounded(git_executable,root,&["-c","gc.autoDetach=false","gc","--auto","--quiet"],cancel,1800)?;
    if ran["exit_code"]!=0||!ran["error"].is_null(){return Err(format!("mailbox_git_maintenance_failed:{}",ran["stderr"].as_str().unwrap_or("")));}
    Ok(if cleared{"stale_gc_pid_cleared;gc_auto_completed".into()}else{"gc_auto_completed".into()})
}
pub struct Transport {task:Option<tokio::task::JoinHandle<()>>,cancel:Arc<AtomicBool>,wake:Arc<tokio::sync::Notify>}
impl Transport {
    pub fn start(root:PathBuf,git_executable:Option<PathBuf>)->Self {let cancel=Arc::new(AtomicBool::new(false));let token=cancel.clone();
        let wake=Arc::new(tokio::sync::Notify::new());let waiting=wake.clone();let task=tokio::spawn(async move {
        let mut failures=0u32;
        let mut maintained:Option<std::time::Instant>=None;
        loop {if token.load(Ordering::SeqCst){break;}let work=root.clone();let c=token.clone();let executable=git_executable.clone();let result=tokio::task::spawn_blocking(move||{
            let recovered=recover_zeroed_git_state(executable.as_deref(),&work,&c)?;
            let outcome=cycle(executable.as_deref(),&work,&c);
            if !recovered.is_empty(){let note=format!("mailbox_git_zeroed_state_recovered:{};pending_recheck",recovered.join(","));return Err(match outcome{Ok(())=>note,Err(e)=>format!("{e};{note}")});}
            if let Err(error)=&outcome {
                if error.contains("index.lock") {
                    match quarantine_orphan_index_lock(&work,no_potential_git_lock_owners) {
                        Ok(Some(saved))=>return Err(format!("mailbox_git_stale_index_lock_quarantined:{saved};pending_recheck")),
                        Ok(None)=>{},
                        Err(recovery_error)=>return Err(format!("{error};{recovery_error}")),
                    }
                }
            }
            outcome
        }).await;
            let error=match result{Ok(Ok(()))=>{failures=0;None},Ok(Err(e))=>{failures+=1;Some(e)},Err(e)=>{failures+=1;Some(e.to_string())}};
            let state=json!({"implementation":"native-rust","updated_at":chrono::Utc::now().to_rfc3339(),"last_transport_error":error,"publication_backlog_pending":error.is_some(),"transport_failure_count":failures});
            let _=write_atomic(&root.join(".runner_native_transport.json"),state.to_string().as_bytes());
            // Settle and publish the current cycle before leaving. Cancellation
            // must not admit its successor maintenance operation.
            if token.load(Ordering::SeqCst){break;}
            if failures==0&&maintained.is_none_or(|t|t.elapsed()>Duration::from_secs(6*3600)) {
                maintained=Some(std::time::Instant::now());
                let work=root.clone();let c=token.clone();let executable=git_executable.clone();
                let outcome=tokio::task::spawn_blocking(move||{
                    if c.load(Ordering::SeqCst){return Err("mailbox_transport_cancelled".into());}
                    maintain(executable.as_deref(),&work,&c)
                }).await.map_err(|e|e.to_string()).and_then(|r|r);
                let note=match &outcome{Ok(done)=>json!({"result":done}),Err(e)=>json!({"error":e})};
                let _=write_atomic(&root.join(".runner_git_maintenance.json"),json!({"updated_at":chrono::Utc::now().to_rfc3339(),"outcome":note}).to_string().as_bytes());
            }
            tokio::select! {
                _=waiting.notified()=>{},
                _=tokio::time::sleep(Duration::from_secs(if failures==0 {2}else{(2u64.pow(failures.min(6))).min(60)}))=>{},
            }
        }
    });Self{task:Some(task),cancel,wake}}
    /// Fence new cycles before other owner drains. A retained notification also
    /// wakes backoff if cancellation arrives just before its wait is registered.
    pub fn begin_shutdown(&self){self.cancel.store(true,Ordering::SeqCst);self.wake.notify_one();}
    /// The host may acknowledge stopped only after this join. Aborting the async
    /// task alone cannot join an already running blocking Git operation.
    pub async fn shutdown(&mut self){
        self.begin_shutdown();
        // Keep the handle in Self while awaiting it: cancellation of this await
        // must not detach the worker from a later shutdown attempt.
        if let Some(task)=self.task.as_mut(){let _=task.await;}
        self.task.take();
    }
}
impl Drop for Transport {fn drop(&mut self){self.begin_shutdown();if let Some(task)=self.task.as_ref(){task.abort();}}}

#[cfg(all(test,windows))]
mod tests {
 use super::*;
 #[test]fn explicit_mailbox_executable_preserves_parent_environment() {
    let temp=tempfile::tempdir().unwrap();
    let executable=PathBuf::from(std::env::var_os("RUNNER_TEST_PYTHON").expect("RUNNER_TEST_PYTHON must name the qualified fixture executable"));
    let before=std::env::vars_os().collect::<std::collections::BTreeMap<_,_>>();
    let result=git(Some(&executable),temp.path(),&["-c","import os,json; print(json.dumps(dict(os.environ)))"],&AtomicBool::new(false)).unwrap();
    assert_eq!(result["exit_code"],0,"{result}");
    let child:std::collections::BTreeMap<String,String>=serde_json::from_str(result["stdout"].as_str().unwrap()).unwrap();
    for (key,value) in &before {
        let key=key.to_string_lossy();
        let inherited=child.iter().find(|(name,_)|name.eq_ignore_ascii_case(&key)).map(|(_,value)|value.as_str());
        assert_eq!(inherited,Some(value.to_str().unwrap()),"child environment lost {key}");
    }
    assert!(std::env::vars_os().collect::<std::collections::BTreeMap<_,_>>()==before,"mailbox execution must not mutate parent environment");
 }

 fn cmd(root:&Path,args:&[&str])->String {checked(None,root,args,&AtomicBool::new(false)).unwrap()}
 fn save(root:&Path,path:&str,bytes:&str){let p=root.join(path);std::fs::create_dir_all(p.parent().unwrap()).unwrap();std::fs::write(p,bytes).unwrap();}
 fn commit(root:&Path,path:&str){cmd(root,&["add","--",path]);cmd(root,&["commit","-m","fixture"]);}
 fn setup()->(tempfile::TempDir,PathBuf,PathBuf){
  let tmp=tempfile::tempdir().unwrap();let bare=tmp.path().join("origin.git");let a=tmp.path().join("a");let b=tmp.path().join("b");
  cmd(tmp.path(),&["init","--bare",bare.to_str().unwrap()]);cmd(tmp.path(),&["clone",bare.to_str().unwrap(),a.to_str().unwrap()]);
  cmd(&a,&["config","user.name","Fixture"]);cmd(&a,&["config","user.email","fixture@example.invalid"]);cmd(&a,&["checkout","-b","main"]);save(&a,"base.txt","base");commit(&a,"base.txt");cmd(&a,&["push","origin","HEAD:main"]);cmd(&a,&["push","origin","HEAD:jobs"]);
  cmd(tmp.path(),&["clone","-b","jobs",bare.to_str().unwrap(),b.to_str().unwrap()]);cmd(&b,&["config","user.name","Fixture"]);cmd(&b,&["config","user.email","fixture@example.invalid"]);(tmp,a,b)
 }
 #[test]fn zeroed_index_ref_reflog_and_fetch_head_are_recovered(){
  let(_t,a,_b)=setup();save(&a,"outbox/x.json","x");commit(&a,"outbox/x.json");cmd(&a,&["fetch","origin"]);
  let head=cmd(&a,&["rev-parse","HEAD"]).trim().to_owned();let g=a.join(".git");
  let zero=|p:&Path|{let n=std::fs::metadata(p).unwrap().len() as usize;std::fs::write(p,vec![0u8;n.max(41)]).unwrap();};
  zero(&g.join("index"));zero(&g.join("refs/heads/main"));zero(&g.join("FETCH_HEAD"));
  let log=g.join("logs/refs/heads/main");let mut bytes=std::fs::read(&log).unwrap();bytes.extend(vec![0u8;512]);std::fs::write(&log,bytes).unwrap();
  assert_ne!(git(None,&a,&["status","--porcelain"],&AtomicBool::new(false)).unwrap()["exit_code"],0);
  let done=recover_zeroed_git_state(None,&a,&AtomicBool::new(false)).unwrap();
  assert_eq!(done.len(),4,"{done:?}");
  assert_eq!(cmd(&a,&["rev-parse","HEAD"]).trim(),head);
  assert_eq!(cmd(&a,&["status","--porcelain"]).trim(),"");
  assert!(!std::fs::read(&log).unwrap().contains(&0u8));
  assert_eq!(std::fs::read_dir(g.join("runner-corrupt")).unwrap().count(),3);
  cycle(None,&a,&AtomicBool::new(false)).unwrap();
  assert!(recover_zeroed_git_state(None,&a,&AtomicBool::new(false)).unwrap().is_empty());
 }
 #[test]fn zeroed_remote_tracking_ref_is_quarantined_and_fetch_recovers(){
  let(_t,a,_b)=setup();cmd(&a,&["fetch","origin"]);let g=a.join(".git");let r=g.join("refs/remotes/origin/main");
  let before=cmd(&a,&["rev-parse","refs/remotes/origin/main"]).trim().to_owned();
  std::fs::write(&r,vec![0u8;41]).unwrap();
  assert_ne!(git(None,&a,&["fetch","origin"],&AtomicBool::new(false)).unwrap()["exit_code"],0);
  let done=recover_zeroed_git_state(None,&a,&AtomicBool::new(false)).unwrap();
  assert!(done.iter().any(|d|d.starts_with("remote_ref_quarantined:")),"{done:?}");
  cmd(&a,&["fetch","origin"]);
  assert_eq!(cmd(&a,&["rev-parse","refs/remotes/origin/main"]).trim(),before);
  assert!(std::fs::read_dir(g.join("runner-corrupt")).unwrap().count()>=1);
 }

 #[test]fn non_nul_damage_and_healthy_state_are_left_alone(){
  let(_t,a,_b)=setup();let g=a.join(".git");
  assert!(recover_zeroed_git_state(None,&a,&AtomicBool::new(false)).unwrap().is_empty());
  std::fs::write(g.join("index"),b"garbage-not-an-index").unwrap();
  assert!(recover_zeroed_git_state(None,&a,&AtomicBool::new(false)).unwrap().is_empty());
  assert_eq!(std::fs::read(g.join("index")).unwrap(),b"garbage-not-an-index");
 }

 #[test]fn committed_identical_requests_merge_and_preserve_both_histories(){
  let(_t,a,b)=setup();
  save(&a,"outbox/local.json","local receipt");commit(&a,"outbox/local.json");
  save(&a,"inbox/[same].json","same request");commit(&a,"inbox/[same].json");
  save(&b,"inbox/remote.json","remote request");commit(&b,"inbox/remote.json");
  save(&b,"inbox/[same].json","same request");commit(&b,"inbox/[same].json");cmd(&b,&["push","origin","HEAD:jobs"]);
  let local=cmd(&a,&["rev-parse","HEAD"]);let remote=cmd(&b,&["rev-parse","HEAD"]);
  cycle(None,&a,&AtomicBool::new(false)).unwrap();
  assert_eq!(std::fs::read_to_string(a.join("inbox/[same].json")).unwrap(),"same request");
  assert_eq!(std::fs::read_to_string(a.join("inbox/remote.json")).unwrap(),"remote request");
  assert_eq!(std::fs::read_to_string(a.join("outbox/local.json")).unwrap(),"local receipt");
  cmd(&a,&["merge-base","--is-ancestor",local.trim(),"HEAD"]);cmd(&a,&["merge-base","--is-ancestor",remote.trim(),"HEAD"]);
  assert_eq!(cmd(&a,&["ls-remote","origin","refs/heads/jobs"]).split_whitespace().next(),Some(cmd(&a,&["rev-parse","HEAD"]).trim()));
 }
 #[test]fn committed_different_requests_preserve_local_content_and_git_state(){
  let(_t,a,b)=setup();save(&a,"inbox/same.json","local request");commit(&a,"inbox/same.json");
  save(&b,"inbox/same.json","remote request");commit(&b,"inbox/same.json");cmd(&b,&["push","origin","HEAD:jobs"]);
  let head=cmd(&a,&["rev-parse","HEAD"]);let index=std::fs::read(a.join(".git/index")).unwrap();
  assert!(cycle(None,&a,&AtomicBool::new(false)).is_err());
  assert_eq!(std::fs::read_to_string(a.join("inbox/same.json")).unwrap(),"local request");
  assert_eq!(cmd(&a,&["rev-parse","HEAD"]),head);assert_eq!(std::fs::read(a.join(".git/index")).unwrap(),index);assert!(!a.join(".git/MERGE_HEAD").exists());
 }
 #[test]fn committed_identical_bytes_different_modes_remain_held(){
  let(_t,a,b)=setup();save(&a,"inbox/same.json","same request");commit(&a,"inbox/same.json");
  save(&b,"inbox/same.json","same request");cmd(&b,&["add","--","inbox/same.json"]);cmd(&b,&["update-index","--chmod=+x","inbox/same.json"]);cmd(&b,&["commit","-m","executable request"]);cmd(&b,&["push","origin","HEAD:jobs"]);
  let head=cmd(&a,&["rev-parse","HEAD"]);assert!(cycle(None,&a,&AtomicBool::new(false)).is_err());assert_eq!(cmd(&a,&["rev-parse","HEAD"]),head);
  assert!(cmd(&a,&["ls-tree","HEAD","--","inbox/same.json"]).starts_with("100644 "));
 }
 #[test]fn committed_file_directory_collision_remains_held(){
  let(_t,a,b)=setup();save(&a,"inbox/item","local file");commit(&a,"inbox/item");
  save(&b,"inbox/item/request.json","remote request");commit(&b,"inbox/item/request.json");cmd(&b,&["push","origin","HEAD:jobs"]);
  let head=cmd(&a,&["rev-parse","HEAD"]);assert!(cycle(None,&a,&AtomicBool::new(false)).is_err());assert_eq!(cmd(&a,&["rev-parse","HEAD"]),head);assert_eq!(std::fs::read_to_string(a.join("inbox/item")).unwrap(),"local file");assert!(!a.join(".git/MERGE_HEAD").exists());
 }

 #[test]fn disjoint_publication_preserves_both_histories(){let(_t,a,b)=setup();save(&a,"outbox/local.json","local");commit(&a,"outbox/local.json");save(&b,"inbox/remote.json","remote");commit(&b,"inbox/remote.json");cmd(&b,&["push","origin","HEAD:jobs"]);cycle(None,&a,&AtomicBool::new(false)).unwrap();assert_eq!(std::fs::read_to_string(a.join("inbox/remote.json")).unwrap(),"remote");assert!(a.join("outbox/local.json").exists());assert_eq!(cmd(&a,&["rev-list","--parents","-n","1","HEAD"]).split_whitespace().count(),3);}
 #[test]fn identical_collision_is_archived_and_differing_collision_is_preserved(){let(_t,a,b)=setup();save(&b,"inbox/same.json","same");commit(&b,"inbox/same.json");cmd(&b,&["push","origin","HEAD:jobs"]);save(&a,"inbox/same.json","same");cycle(None,&a,&AtomicBool::new(false)).unwrap();assert_eq!(std::fs::read_dir(a.join("native-rejected/mailbox-identical")).unwrap().count(),1);save(&b,"inbox/different.json","remote");commit(&b,"inbox/different.json");cmd(&b,&["push","origin","HEAD:jobs"]);save(&a,"inbox/different.json","local");assert!(cycle(None,&a,&AtomicBool::new(false)).is_err());assert_eq!(std::fs::read_to_string(a.join("inbox/different.json")).unwrap(),"local");}
 #[test]fn publication_targets_mailbox_branch_and_reads_stale_main_requests(){let(_t,a,b)=setup();save(&b,"inbox/stale.json","stale");commit(&b,"inbox/stale.json");cmd(&b,&["push","origin","HEAD:main"]);let main=cmd(&a,&["ls-remote","origin","refs/heads/main"]);save(&a,"outbox/local.json","local");cycle(None,&a,&AtomicBool::new(false)).unwrap();assert_eq!(std::fs::read_to_string(a.join("inbox/stale.json")).unwrap(),"stale");assert_eq!(cmd(&a,&["ls-remote","origin","refs/heads/main"]),main);assert_eq!(cmd(&a,&["ls-remote","origin","refs/heads/jobs"]).split_whitespace().next(),Some(cmd(&a,&["rev-parse","HEAD"]).trim()));}
 #[test]fn first_publication_creates_missing_jobs_branch(){let(_t,a,_b)=setup();cmd(&a,&["push","origin","--delete","jobs"]);save(&a,"outbox/first.json","first");cycle(None,&a,&AtomicBool::new(false)).unwrap();assert_eq!(cmd(&a,&["ls-remote","origin","refs/heads/jobs"]).split_whitespace().next(),Some(cmd(&a,&["rev-parse","HEAD"]).trim()));}

 #[test]fn pending_merge_preserves_identical_incoming_file_and_index(){
  let(_t,a,b)=setup();save(&b,"source-new.txt","incoming");commit(&b,"source-new.txt");cmd(&b,&["push","origin","HEAD:main"]);cmd(&a,&["fetch","origin"]);save(&a,"source-new.txt","incoming");
  let g=a.join(".git");let marker=cmd(&a,&["rev-parse","HEAD"]);std::fs::write(g.join("MERGE_HEAD"),&marker).unwrap();let before=std::fs::read(g.join("index")).unwrap();
  assert!(integrate(None,&a,MAIN_TRACKING,&AtomicBool::new(false)).is_err());
  assert_eq!(std::fs::read_to_string(a.join("source-new.txt")).unwrap(),"incoming");assert_eq!(std::fs::read(g.join("index")).unwrap(),before);assert_eq!(std::fs::read_to_string(g.join("MERGE_HEAD")).unwrap(),marker);assert!(!a.join("native-rejected/mailbox-identical").exists());
 }
 #[test]fn pending_rebase_blocks_publication_without_altering_the_queue(){
  let(_t,a,_b)=setup();save(&a,"outbox/pending.json","receipt");let g=a.join(".git");std::fs::create_dir_all(g.join("rebase-merge")).unwrap();let before=cmd(&a,&["ls-remote","origin","refs/heads/jobs"]);
  assert!(cycle(None,&a,&AtomicBool::new(false)).is_err());assert_eq!(std::fs::read_to_string(a.join("outbox/pending.json")).unwrap(),"receipt");assert!(cmd(&a,&["diff","--cached","--name-only"]).is_empty());assert_eq!(cmd(&a,&["ls-remote","origin","refs/heads/jobs"]),before);
 }

 #[test]fn failed_integration_restores_prepared_copy_and_preserves_other_edits(){
  let(_t,a,b)=setup();save(&b,"base.txt","remote base");commit(&b,"base.txt");save(&b,"source-new.txt","incoming");commit(&b,"source-new.txt");cmd(&b,&["push","origin","HEAD:main"]);cmd(&a,&["fetch","origin"]);save(&a,"base.txt","user base");save(&a,"source-new.txt","incoming");
  let head=cmd(&a,&["rev-parse","HEAD"]);let before=std::fs::read(a.join(".git/index")).unwrap();assert!(integrate(None,&a,MAIN_TRACKING,&AtomicBool::new(false)).is_err());
  assert_eq!(std::fs::read_to_string(a.join("source-new.txt")).unwrap(),"incoming");assert_eq!(std::fs::read_to_string(a.join("base.txt")).unwrap(),"user base");assert_eq!(cmd(&a,&["rev-parse","HEAD"]),head);assert_eq!(std::fs::read(a.join(".git/index")).unwrap(),before);
 }

 #[test]fn rollback_preserves_a_concurrently_replaced_file(){
  let t=tempfile::tempdir().unwrap();let root=t.path();save(root,"copy.txt","original");let before=copy_fingerprint(&root.join("copy.txt")).unwrap().unwrap();let archive=root.join("preserved");std::fs::create_dir_all(&archive).unwrap();std::fs::copy(root.join("copy.txt"),archive.join("content")).unwrap();std::fs::remove_file(root.join("copy.txt")).unwrap();let copies=vec![PreparedCopy{path:root.join("copy.txt"),archive:archive.clone(),before,after:None}];save(root,"copy.txt","concurrent edit");
  assert!(restore_prepared(&copies).unwrap_err().contains("concurrent_copy_preserved"));assert_eq!(std::fs::read_to_string(root.join("copy.txt")).unwrap(),"concurrent edit");assert_eq!(std::fs::read_to_string(archive.join("content")).unwrap(),"original");
 }
 #[test]fn unrelated_staged_work_blocks_only_transport(){let(_t,a,_b)=setup();save(&a,"source.txt","user work");cmd(&a,&["add","source.txt"]);assert!(cycle(None,&a,&AtomicBool::new(false)).unwrap_err().contains("unrelated_staged"));assert_eq!(std::fs::read_to_string(a.join("source.txt")).unwrap(),"user work");}

 #[test]fn orphan_index_lock_is_quarantined_only_after_proven_stale() {
    use std::{fs::{self,File,FileTimes},time::{SystemTime,Duration}};
    let tmp=tempfile::tempdir().unwrap();
    let dir=tmp.path().join(".git");fs::create_dir_all(&dir).unwrap();
    let lock=dir.join("index.lock");fs::write(&lock,b"").unwrap();
    assert!(quarantine_orphan_index_lock(tmp.path(),|_|true).unwrap().is_none());
    File::options().write(true).open(&lock).unwrap().set_times(
        FileTimes::new().set_modified(SystemTime::now()-Duration::from_secs(900))).unwrap();
    assert!(quarantine_orphan_index_lock(tmp.path(),|_|false).unwrap().is_none());
    let saved=quarantine_orphan_index_lock(tmp.path(),|_|true).unwrap().unwrap();
    assert!(!lock.exists());assert_eq!(fs::read(dir.join(saved)).unwrap(),b"");
    fs::write(&lock,b"nonzero").unwrap();
    File::options().write(true).open(&lock).unwrap().set_times(
        FileTimes::new().set_modified(SystemTime::now()-Duration::from_secs(900))).unwrap();
    assert!(quarantine_orphan_index_lock(tmp.path(),|_|true).unwrap().is_none());
    assert_eq!(fs::read(&lock).unwrap(),b"nonzero");
 }
 #[test]fn slow_publication_is_not_cut_off_by_local_git_deadline(){
  let(_t,a,_b)=setup();
  save(&a,"outbox/slow.json","receipt");
  save(&a,".git/hooks/pre-push","#!/bin/sh\nsleep 31\n");
  cycle(None,&a,&AtomicBool::new(false)).unwrap();
  assert_eq!(cmd(&a,&["ls-remote","origin","refs/heads/jobs"]).split_whitespace().next(),Some(cmd(&a,&["rev-parse","HEAD"]).trim()));
 }
 #[test]fn ambiguous_push_observes_already_published_commit(){let(_t,a,_b)=setup();save(&a,"outbox/receipt.json","receipt");save(&a,".git/hooks/pre-push","#!/bin/sh\ngit push --no-verify origin HEAD:jobs >&2\nexit 1\n");cycle(None,&a,&AtomicBool::new(false)).unwrap();assert_eq!(cmd(&a,&["ls-remote","origin","refs/heads/jobs"]).split_whitespace().next(),Some(cmd(&a,&["rev-parse","HEAD"]).trim()));}
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;
    #[test]
    #[ignore = "requires a writable delegated cgroup v2 with memory and pids controllers"]
    fn mailbox_git_runs_in_bounded_native_process() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        let version = checked(None,dir.path(), &["--version"], &cancel).unwrap();
        assert!(version.starts_with("git version "), "{version}");
        checked(None,dir.path(), &["init", "--bare", "--quiet"], &cancel).unwrap();
        assert_eq!(checked(None,dir.path(), &["rev-parse", "--is-bare-repository"], &cancel).unwrap().trim(), "true");
        // No remote: exercise the existing transport path without network or publication.
        cycle(None,dir.path(), &cancel).unwrap();
    }
}

#[cfg(all(test,windows))]
mod maintenance_tests {
    use super::*;
    #[test]fn maintenance_runs_bounded_foreground_gc_and_leaves_the_worktree_alone() {
        let dir=tempfile::tempdir().unwrap();let cancel=AtomicBool::new(false);
        checked(None,dir.path(),&["init","--quiet"],&cancel).unwrap();
        std::fs::write(dir.path().join("outbox.json"),"x").unwrap();
        let done=maintain(None,dir.path(),&cancel).unwrap();
        assert!(done.contains("gc_auto_completed"));
        assert_eq!(std::fs::read_to_string(dir.path().join("outbox.json")).unwrap(),"x");
    }
}

#[cfg(test)]
mod transport_shutdown_tests {
    use super::*;
    use std::{fs,time::Instant};

    async fn wait_for(path:&Path){
        let deadline=Instant::now()+Duration::from_secs(3);
        while !path.exists(){
            assert!(Instant::now()<deadline,"transport fixture did not reach {}",path.display());
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    #[tokio::test(flavor="multi_thread",worker_threads=2)]
    async fn shutdown_wakes_failure_backoff_and_is_idempotent(){
        let root=tempfile::tempdir().unwrap();
        // A real executable-resolution failure reaches the ordinary two-second
        // initial backoff without requiring a process or delegated cgroup.
        let mut transport=Transport::start(root.path().into(),Some(root.path().join("missing-git")));
        let status=root.path().join(".runner_native_transport.json");wait_for(&status).await;
        let value:Value=serde_json::from_slice(&fs::read(&status).unwrap()).unwrap();
        assert_eq!(value["transport_failure_count"],1);
        assert_eq!(value["publication_backlog_pending"],true);
        assert!(value["last_transport_error"].is_string());
        tokio::time::timeout(Duration::from_secs(1),transport.shutdown()).await
            .expect("shutdown waited for the existing backoff interval");
        transport.shutdown().await;
        let final_status:Value=serde_json::from_slice(&fs::read(&status).unwrap()).unwrap();
        assert_eq!(final_status,value,"shutdown must retain the actual cycle result");
        assert!(!root.path().join(".runner_git_maintenance.json").exists());
    }

    #[cfg(target_os="linux")]
    fn process_identity(pid:u32)->Option<(String,String,u32)>{
        let raw=fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let fields:Vec<_>=raw.rsplit_once(") ")?.1.split_whitespace().collect();
        Some((fields.get(19)?.to_string(),fields.first()?.to_string(),fields.get(1)?.parse().ok()?))
    }

    #[cfg(target_os="linux")]
    #[tokio::test(flavor="multi_thread",worker_threads=2)]
    #[ignore="requires delegated cgroup v2 for the real owned Git executable fixture"]
    async fn shutdown_joins_active_git_and_fences_successor_maintenance(){
        use std::os::unix::fs::PermissionsExt;
        let root=tempfile::tempdir().unwrap();let executable=root.path().join("private-git.py");
        fs::write(&executable,r#"#!/usr/bin/python3
import json,os,sys,time
from pathlib import Path
root=Path(__file__).parent
with (root/'calls.jsonl').open('a') as stream:
    stream.write(json.dumps(sys.argv[1:])+'\n')
assert sys.argv[1:]==['remote','get-url','origin'],sys.argv
temporary=root/'active.tmp'
temporary.write_text(str(os.getpid()))
temporary.replace(root/'active.pid')
time.sleep(4)
(root/'late-effect').write_text('finite private command reached its end')
sys.exit(1)
"#).unwrap();
        fs::set_permissions(&executable,fs::Permissions::from_mode(0o700)).unwrap();
        let mut transport=Transport::start(root.path().into(),Some(executable.clone()));
        let ready=root.path().join("active.pid");wait_for(&ready).await;
        let pid:u32=fs::read_to_string(&ready).unwrap().parse().unwrap();
        let before=process_identity(pid).expect("real Git fixture must be active");
        assert_eq!(before.2,std::process::id());
        assert!(!matches!(before.1.as_str(),"Z"|"X"));
        assert_eq!(fs::read_link(format!("/proc/{pid}/exe")).unwrap(),fs::canonicalize("/usr/bin/python3").unwrap());
        transport.begin_shutdown();
        tokio::time::timeout(Duration::from_secs(3),transport.shutdown()).await
            .expect("owned command did not settle during shutdown");
        assert!(!process_identity(pid).is_some_and(|now|now.0==before.0&&!matches!(now.1.as_str(),"Z"|"X")),
            "shutdown acknowledged while the same owned process was active");
        let calls:Vec<Value>=fs::read_to_string(root.path().join("calls.jsonl")).unwrap().lines()
            .map(|line|serde_json::from_str(line).unwrap()).collect();
        assert_eq!(calls,vec![json!(["remote","get-url","origin"])]);
        assert!(!root.path().join(".runner_git_maintenance.json").exists(),"cancelled cycle admitted successor maintenance");
        assert!(!root.path().join("late-effect").exists());
        // A nonzero remote lookup is the existing successful no-origin outcome;
        // its typed report must be published before the join acknowledges stop.
        let status:Value=serde_json::from_slice(&fs::read(root.path().join(".runner_native_transport.json")).unwrap()).unwrap();
        assert_eq!(status["implementation"],"native-rust");
        assert_eq!(status["transport_failure_count"],0);
        assert_eq!(status["publication_backlog_pending"],false);
        assert!(status["last_transport_error"].is_null());
        transport.shutdown().await;
    }
}
