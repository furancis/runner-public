//! Linux process ownership uses a delegated cgroup v2, never a best-effort PID list.
//! RUNNER_CGROUP_ROOT is supplied by the existing service owner; it must be a
//! non-root cgroup containing this Runner. A pipe guardian kills the whole group
//! when its owner handle closes, including an abrupt host exit.
use super::*;
use std::{ffi::CString, fs::{self, OpenOptions}, io, os::fd::{AsRawFd, FromRawFd, IntoRawFd},
    os::unix::{ffi::OsStrExt, process::{CommandExt, ExitStatusExt}}, path::PathBuf,
    process::{Child, Command, Stdio}, sync::Mutex};

fn failure(operation:&str)->String {format!("{operation}:{}",io::Error::last_os_error())}
fn scalar(path:&Path)->Result<Option<u64>> {
    let value=fs::read_to_string(path).map_err(|e|format!("cgroup_read:{}:{e}",path.display()))?;
    let value=value.trim();
    if value=="max"{Ok(None)}else{value.parse().map(Some).map_err(|_|"invalid_cgroup_scalar".into())}
}
fn inherited_group()->Result<PathBuf> {
    let text=fs::read_to_string("/proc/self/cgroup").map_err(|e|e.to_string())?;
    let relative=text.lines().find_map(|line|line.strip_prefix("0::")).ok_or("unified_cgroup_v2_required")?;
    Ok(Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/')))
}
fn delegated_root()->Result<PathBuf> {
    let value=std::env::var_os("RUNNER_CGROUP_ROOT").ok_or("linux_delegated_cgroup_required:RUNNER_CGROUP_ROOT")?;
    let path=PathBuf::from(value).canonicalize().map_err(|_|"linux_delegated_cgroup_unavailable")?;
    let mount=Path::new("/sys/fs/cgroup").canonicalize().map_err(|_|"unified_cgroup_v2_required")?;
    if path==mount||!path.starts_with(&mount)||!inherited_group()?.starts_with(&path){
        return Err("linux_cgroup_must_be_owned_delegation_containing_runner".into());
    }
    let mut info=std::mem::MaybeUninit::<libc::statfs>::uninit();
    let name=CString::new(path.as_os_str().as_bytes()).map_err(|_|"invalid_cgroup_path")?;
    if unsafe{libc::statfs(name.as_ptr(),info.as_mut_ptr())}!=0
        || unsafe{info.assume_init()}.f_type as u64 != 0x63677270 {
        return Err("unified_cgroup_v2_filesystem_required".into());
    }
    let enabled=fs::read_to_string(path.join("cgroup.subtree_control")).map_err(|e|e.to_string())?;
    if !["memory","pids"].iter().all(|key|enabled.split_whitespace().any(|s|s==*key)){
        return Err("linux_delegation_requires_enabled_memory_and_pids_controllers".into());
    }
    Ok(path)
}

struct Guardian { writer:Option<File>, pid:libc::pid_t, group:PathBuf }
impl Guardian {
    fn start(group:&Path)->Result<Self> {
        // close_range is required so the forked guardian cannot keep unrelated
        // task pipes, file locks or other guardian control handles alive.
        if unsafe{libc::syscall(libc::SYS_close_range,u32::MAX,u32::MAX,0)}<0 {
            return Err("linux_close_range_required_for_handle_isolation".into());
        }
        let kill=OpenOptions::new().write(true).open(group.join("cgroup.kill")).map_err(|e|e.to_string())?;
        let path=CString::new(group.as_os_str().as_bytes()).map_err(|_|"invalid_cgroup_path")?;
        let mut pipe=[-1;2];
        if unsafe{libc::pipe2(pipe.as_mut_ptr(),libc::O_CLOEXEC)}!=0{return Err(failure("guardian_pipe"));}
        let reader=unsafe{File::from_raw_fd(pipe[0])};let writer=unsafe{File::from_raw_fd(pipe[1])};
        let read_fd=reader.as_raw_fd();let kill_fd=kill.as_raw_fd();
        let pid=unsafe{libc::fork()};
        if pid<0{return Err(failure("guardian_fork"));}
        if pid==0 {unsafe{
            // After fork in a multithreaded host: fixed syscalls only, no Rust
            // allocation, formatting, locks, unwinding or destructors.
            let lo=read_fd.min(kill_fd) as u32;let hi=read_fd.max(kill_fd) as u32;
            if lo>0 {libc::syscall(libc::SYS_close_range,0u32,lo-1,0);}
            if hi>lo+1 {libc::syscall(libc::SYS_close_range,lo+1,hi-1,0);}
            libc::syscall(libc::SYS_close_range,hi+1,u32::MAX,0);
            let mut byte=0u8;
            loop {
                let n=libc::read(read_fd,(&mut byte as *mut u8).cast(),1);
                if n==0{break;}
                if n<0&&*libc::__errno_location()!=libc::EINTR{break;}
            }
            libc::write(kill_fd,b"1".as_ptr().cast(),1);
            // The kernel can need a moment to reap killed members. Only this
            // task's cgroup is removed; no parent or unrelated group is touched.
            let pause=libc::timespec{tv_sec:0,tv_nsec:10_000_000};
            for _ in 0..200 {
                if libc::rmdir(path.as_ptr())==0{break;}
                libc::syscall(libc::SYS_nanosleep,&pause,std::ptr::null_mut::<libc::timespec>());
            }
            libc::_exit(0);
        }}
        drop(reader);drop(kill);
        Ok(Self{writer:Some(writer),pid,group:group.into()})
    }
    fn close(&mut self) {
        if self.writer.take().is_some(){
            let mut status=0;
            while unsafe{libc::waitpid(self.pid,&mut status,0)}<0
                && io::Error::last_os_error().raw_os_error()==Some(libc::EINTR) {}
            let _=fs::remove_dir(&self.group);
        }
    }
}
impl Drop for Guardian {fn drop(&mut self){self.close();}}

pub struct OwnedProcess {
    child:Mutex<Child>, guardian:Guardian, requested_limits:ProcessLimits,
    inherited_job:Value, group:PathBuf, final_usage:Option<Value>,
    pub pid:u32,pub stdin:Option<File>,pub stdout:Option<File>,pub stderr:Option<File>,
}
impl OwnedProcess {
    pub fn spawn(exe:&Path,args:&[String],env:&BTreeMap<String,String>,cwd:&Path,memory_mib:usize,process_limit:u32)->Result<Self>{
        Self::spawn_with_limits(exe,args,env,cwd,ProcessLimits::configured(memory_mib,process_limit)?)
    }
    pub fn spawn_with_limits(exe:&Path,args:&[String],env:&BTreeMap<String,String>,cwd:&Path,limits:ProcessLimits)->Result<Self>{
        limits.validate()?;
        let root=delegated_root()?;
        let inherited_job=json!({"present":true,"path":root,
            "memory_limit_bytes":scalar(&root.join("memory.max"))?,
            "process_limit":scalar(&root.join("pids.max"))?,"hierarchy_fully_observed":false});
        let group=root.join(format!("runner-job-{}",uuid::Uuid::new_v4()));
        fs::create_dir(&group).map_err(|e|format!("create_owned_cgroup:{e}"))?;
        let prepare=(||->Result<()>{
            fs::write(group.join("memory.max"),limits.memory_bytes()?.map(|n|n.to_string()).unwrap_or("max".into())).map_err(|e|e.to_string())?;
            fs::write(group.join("pids.max"),limits.process_limit.map(|n|n.to_string()).unwrap_or("max".into())).map_err(|e|e.to_string())?;
            fs::write(group.join("memory.oom.group"),"1").map_err(|e|e.to_string())?;
            Ok(())
        })();
        if let Err(error)=prepare {let _=fs::remove_dir(&group);return Err(error);}
        let mut guardian=match Guardian::start(&group){Ok(g)=>g,Err(error)=>{let _=fs::remove_dir(&group);return Err(error);}};
        let member=OpenOptions::new().write(true).open(group.join("cgroup.procs")).map_err(|e|e.to_string())?;
        let member_fd=member.as_raw_fd();let control_fd=guardian.writer.as_ref().unwrap().as_raw_fd();
        let mut command=Command::new(exe);
        command.args(args).current_dir(cwd).env_clear().envs(env)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        unsafe {command.pre_exec(move||{
            // No user code runs before joining its cgroup. Do not retain the
            // guardian writer across the fork/exec window.
            libc::close(control_fd);
            if libc::write(member_fd,b"0".as_ptr().cast(),1)!=1{return Err(io::Error::last_os_error());}
            if libc::setsid()<0{return Err(io::Error::last_os_error());}
            Ok(())
        });}
        let mut child=match command.spawn(){Ok(child)=>child,Err(error)=>{guardian.close();return Err(format!("create_owned_linux_process:{error}"));}};
        let pid=child.id();
        let stdin=child.stdin.take().map(|p|unsafe{File::from_raw_fd(p.into_raw_fd())});
        let stdout=child.stdout.take().map(|p|unsafe{File::from_raw_fd(p.into_raw_fd())});
        let stderr=child.stderr.take().map(|p|unsafe{File::from_raw_fd(p.into_raw_fd())});
        Ok(Self{child:Mutex::new(child),guardian,requested_limits:limits,inherited_job,group,final_usage:None,pid,stdin,stdout,stderr})
    }
    pub fn resource_usage(&self)->Result<Value>{
        if let Some(value)=&self.final_usage{return Ok(value.clone());}
        self.observe_resource_usage()
    }
    fn observe_resource_usage(&self)->Result<Value>{
        let processes=fs::read_to_string(self.group.join("cgroup.procs")).map_err(|e|e.to_string())?;
        Ok(json!({"schema":"runner.process-resources/v1","implementation":"linux-cgroup-v2","requested":self.requested_limits,
            "local_job":{"path":self.group,"memory_limit_bytes":scalar(&self.group.join("memory.max"))?,
                "process_limit":scalar(&self.group.join("pids.max"))?,"pids_include_threads":true,
                "kill_on_close":true,"breakaway_allowed":false},
            "inherited_job":self.inherited_job,
            "usage":{"memory_current_bytes":scalar(&self.group.join("memory.current"))?,
                "peak_memory_bytes":scalar(&self.group.join("memory.peak")).ok().flatten(),
                "active_tasks":scalar(&self.group.join("pids.current"))?,
                "active_processes":processes.lines().filter(|line|!line.is_empty()).count()},
            "measurement_scope":"Linux cgroup charged memory and tasks (including threads); not Windows committed memory or GPU VRAM. Ancestor limits still apply."}))
    }
    pub fn terminate(&mut self){
        if self.guardian.writer.is_none(){return;}
        self.stdin.take();
        let before=self.observe_resource_usage().ok();
        // Keep the cgroup alive until the stopped tree's counters are captured.
        // Closing the guardian first would remove every requested/effective limit.
        let killed=fs::write(self.group.join("cgroup.kill"),"1").map_err(|e|e.to_string());
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
        while killed.is_ok()&&std::time::Instant::now()<deadline {
            // Reap the leader before sampling pids.current: an exited zombie
            // can be absent from cgroup.procs while still charging one task.
            let reaped=self.exited();
            let no_tasks=scalar(&self.group.join("pids.current")).ok().flatten()==Some(0);
            if reaped&&self.tree_exited()&&no_tasks{break;}
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let stopped=self.tree_exited()&&self.exited();
        let observed=self.observe_resource_usage();
        let observation_error=observed.as_ref().err().cloned();
        let observed=observed.ok();
        let phase=if observed.is_none(){"before_termination"}
            else if stopped&&killed.is_ok(){"after_termination"}else{"before_cleanup"};
        if let Some(mut value)=observed.or(before){
            value["observation_phase"]=json!(phase);
            value["termination_complete"]=json!(stopped);
            if let Err(error)=killed{value["termination_error"]=json!(error);}
            if let Some(error)=observation_error{value["final_observation_error"]=json!(error);}
            self.final_usage=Some(value);
        }
        self.guardian.close();
        if let Ok(mut child)=self.child.lock(){let _=child.wait();}
    }
    pub fn exited(&self)->bool{
        self.child.lock().ok().is_some_and(|mut child|child.try_wait().ok().flatten().is_some())
    }
    pub fn tree_exited(&self)->bool{
        fs::read_to_string(self.group.join("cgroup.events")).ok().is_some_and(|s|s.lines().any(|line|line=="populated 0"))
    }
    pub fn exit_code(&self)->Option<u32>{
        let status=self.child.lock().ok()?.try_wait().ok()??;
        status.code().map(|n|n as u32).or_else(||status.signal().map(|n|(128+n)as u32))
    }
}
impl Drop for OwnedProcess {fn drop(&mut self){self.terminate();}}

pub fn lock_file(file:&File)->Result<()> {
    if unsafe{libc::flock(file.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}==0 {Ok(())}
    else{Err(failure("exclusive_file_lock"))}
}

pub fn verify_local_peer(pid:u32,expected_exe:&Path)->Result<()> {
    crate::linux_identity::observe(pid,expected_exe).map(|_|())
}
pub fn verify_peer(pid:u32,expected_exe:&Path,resident_pid:u32)->Result<()> {
    verify_local_peer(pid,expected_exe)?;
    if !crate::linux_identity::parent_local_is(pid,resident_pid)?{return Err("cell_driver_is_not_a_direct_child_of_current_resident".into());}
    Ok(())
}
