//! Owned process trees. Windows binds the child to a non-breakaway, kill-on-close
//! job at CreateProcess time, not after it has already been allowed to run.
use crate::{Result, process_policy::ProcessLimits};
use serde_json::{json,Value};
use std::{collections::BTreeMap,fs::File,path::Path};

pub fn quote_argument(arg:&str)->String {
    if !arg.is_empty()&&!arg.chars().any(|c|c.is_whitespace()||c=='"'){return arg.into();}
    let mut s=String::from("\"");let mut slashes=0;
    for c in arg.chars(){if c=='\\'{slashes+=1;continue;}if c=='"'{s.push_str(&"\\".repeat(slashes*2+1));s.push('"');}else{s.push_str(&"\\".repeat(slashes));s.push(c);}slashes=0;}
    s.push_str(&"\\".repeat(slashes*2));s.push('"');s
}
#[cfg(windows)]mod win {
 use super::*;
 use std::{ffi::OsStr,mem::{size_of,size_of_val,zeroed},os::windows::{ffi::OsStrExt,io::FromRawHandle},ptr::{null,null_mut}};
 use windows_sys::Win32::{Foundation::*,Security::SECURITY_ATTRIBUTES,System::{Threading::*,JobObjects::*,Pipes::CreatePipe,Diagnostics::ToolHelp::*}};
 struct Handle(HANDLE);unsafe impl Send for Handle{} unsafe impl Sync for Handle{}
 impl Drop for Handle{fn drop(&mut self){if !self.0.is_null()&&self.0!=INVALID_HANDLE_VALUE{unsafe{CloseHandle(self.0);}}}}
 fn err(name:&str)->String{format!("{name}:win32:{}",unsafe{GetLastError()})}
 fn wide(s:&OsStr)->Vec<u16>{s.encode_wide().chain(Some(0)).collect()}
 fn pipe(child_reads:bool)->Result<(Handle,File)>{unsafe{
    let mut a:HANDLE=null_mut();let mut b:HANDLE=null_mut();let sa=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>()as u32,lpSecurityDescriptor:null_mut(),bInheritHandle:1};
    if CreatePipe(&mut a,&mut b,&sa,0)==0{return Err(err("create_pipe"));}let (child,parent)=if child_reads{(Handle(a),Handle(b))}else{(Handle(b),Handle(a))};
    if SetHandleInformation(parent.0,HANDLE_FLAG_INHERIT,0)==0{return Err(err("pipe_inheritance"));}
    let f=File::from_raw_handle(parent.0 as _);std::mem::forget(parent);Ok((child,f))
 }}
 struct Attributes{_storage:Vec<usize>,list:LPPROC_THREAD_ATTRIBUTE_LIST}
 impl Drop for Attributes{fn drop(&mut self){unsafe{DeleteProcThreadAttributeList(self.list);}}}
 impl Attributes{fn new()->Result<Self>{unsafe{let mut size=0;InitializeProcThreadAttributeList(null_mut(),2,0,&mut size);
    if size==0{return Err(err("attribute_size"));}let mut storage=vec![0usize;(size+size_of::<usize>()-1)/size_of::<usize>()];let list=storage.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    if InitializeProcThreadAttributeList(list,2,0,&mut size)==0{return Err(err("initialize_attributes"));}Ok(Self{_storage:storage,list})}}}
 pub struct OwnedProcess{job:Handle,process:Handle,requested_limits:ProcessLimits,inherited_job:Value,pub pid:u32,pub stdin:Option<File>,pub stdout:Option<File>,pub stderr:Option<File>}
 unsafe impl Send for OwnedProcess{}
 impl OwnedProcess{
    pub fn spawn(exe:&Path,args:&[String],env:&BTreeMap<String,String>,cwd:&Path,memory_mib:usize,process_limit:u32)->Result<Self>{
        Self::spawn_with_limits(exe,args,env,cwd,ProcessLimits::configured(memory_mib,process_limit)?)
    }
    pub fn spawn_with_limits(exe:&Path,args:&[String],env:&BTreeMap<String,String>,cwd:&Path,requested_limits:ProcessLimits)->Result<Self>{unsafe{
        requested_limits.validate()?;
        // Observe inherited containment; a permissive child cannot lift its parent's limit.
        let mut in_job=0;
        let inherited_job=if IsProcessInJob(GetCurrentProcess(),null_mut(),&mut in_job)==0 {
            json!({"present":null,"query_error":err("query_parent_membership"),"hierarchy_fully_observed":false})
        }else if in_job==0 {
            json!({"present":false,"memory_limit_bytes":null,"process_limit":null,"hierarchy_fully_observed":true})
        }else{
            let mut parent:JOBOBJECT_EXTENDED_LIMIT_INFORMATION=zeroed();
            if QueryInformationJobObject(null_mut(),JobObjectExtendedLimitInformation,&mut parent as *mut _ as _,size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()as u32,null_mut())==0 {
                json!({"present":true,"query_error":err("query_parent_job_limits"),"hierarchy_fully_observed":false})
            }else{
                let flags=parent.BasicLimitInformation.LimitFlags;
                json!({"present":true,"memory_limit_bytes":if flags&JOB_OBJECT_LIMIT_JOB_MEMORY!=0{Some(parent.JobMemoryLimit)}else{None},
                    "process_limit":if flags&JOB_OBJECT_LIMIT_ACTIVE_PROCESS!=0{Some(parent.BasicLimitInformation.ActiveProcessLimit)}else{None},
                    "hierarchy_fully_observed":false})
            }
        };
        let job=Handle(CreateJobObjectW(null(),null()));if job.0.is_null(){return Err(err("create_job"));}
        let mut limits:JOBOBJECT_EXTENDED_LIMIT_INFORMATION=zeroed();
        limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(count)=requested_limits.process_limit {
            limits.BasicLimitInformation.LimitFlags|=JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            limits.BasicLimitInformation.ActiveProcessLimit=count;
        }
        if let Some(bytes)=requested_limits.memory_bytes()? {
            limits.BasicLimitInformation.LimitFlags|=JOB_OBJECT_LIMIT_JOB_MEMORY;
            limits.JobMemoryLimit=bytes;
        }
        if SetInformationJobObject(job.0,JobObjectExtendedLimitInformation,&limits as *const _ as _,size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()as u32)==0{return Err(err("set_job_limits"));}
        let (child_in,stdin)=pipe(true)?;let(child_out,stdout)=pipe(false)?;let(child_err,stderr)=pipe(false)?;
        let attrs=Attributes::new()?;let mut job_list=[job.0];let mut handle_list=[child_in.0,child_out.0,child_err.0];
        // PROC_THREAD_ATTRIBUTE_JOB_LIST, documented for supported Windows 10+.
        if UpdateProcThreadAttribute(attrs.list,0,0x0002000d,job_list.as_mut_ptr() as _,size_of_val(&job_list),null_mut(),null())==0{return Err(err("set_atomic_job_membership"));}
        if UpdateProcThreadAttribute(attrs.list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,handle_list.as_mut_ptr() as _,size_of_val(&handle_list),null_mut(),null())==0{return Err(err("set_child_handle_allowlist"));}
        let mut startup:STARTUPINFOEXW=zeroed();startup.StartupInfo.cb=size_of::<STARTUPINFOEXW>()as u32;startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES|STARTF_USESHOWWINDOW;
        startup.StartupInfo.wShowWindow=0;startup.StartupInfo.hStdInput=child_in.0;startup.StartupInfo.hStdOutput=child_out.0;startup.StartupInfo.hStdError=child_err.0;startup.lpAttributeList=attrs.list;
        let command=std::iter::once(exe.to_string_lossy().into_owned()).chain(args.iter().cloned()).map(|a|quote_argument(&a)).collect::<Vec<_>>().join(" ");
        let mut command=wide(OsStr::new(&command));let application=wide(exe.as_os_str());let directory=wide(cwd.as_os_str());
        let mut environment=BTreeMap::new();for(k,v)in env{if k.is_empty()||k.contains('\0')||k.chars().skip(1).any(|c|c=='=')||v.contains('\0'){return Err("invalid_environment_entry".into());}environment.insert(k.to_uppercase(),v);}
        let mut block:Vec<u16>=vec![];for(k,v)in environment{block.extend(OsStr::new(&format!("{k}={v}")).encode_wide());block.push(0);}block.push(0);if block.len()==1{block.push(0);}
        let mut pi:PROCESS_INFORMATION=zeroed();
        let ok=CreateProcessW(application.as_ptr(),command.as_mut_ptr(),null(),null(),1,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,
            block.as_ptr()as _,directory.as_ptr(),&startup.StartupInfo,&mut pi);
        if ok==0{return Err(err("create_owned_hidden_process"));}CloseHandle(pi.hThread);
        Ok(Self{job,process:Handle(pi.hProcess),requested_limits,inherited_job,pid:pi.dwProcessId,stdin:Some(stdin),stdout:Some(stdout),stderr:Some(stderr)})
    }}
    pub fn resource_usage(&self)->Result<Value>{unsafe{
        let mut limits:JOBOBJECT_EXTENDED_LIMIT_INFORMATION=zeroed();
        if QueryInformationJobObject(self.job.0,JobObjectExtendedLimitInformation,&mut limits as *mut _ as _,size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()as u32,null_mut())==0{return Err(err("query_owned_job_limits"));}
        let mut usage:JOBOBJECT_BASIC_ACCOUNTING_INFORMATION=zeroed();
        if QueryInformationJobObject(self.job.0,JobObjectBasicAccountingInformation,&mut usage as *mut _ as _,size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>()as u32,null_mut())==0{return Err(err("query_owned_job_usage"));}
        let flags=limits.BasicLimitInformation.LimitFlags;
        Ok(json!({"schema":"runner.process-resources/v1","requested":self.requested_limits,
            "local_job":{"memory_limit_bytes":if flags&JOB_OBJECT_LIMIT_JOB_MEMORY!=0{Some(limits.JobMemoryLimit)}else{None},
                "process_limit":if flags&JOB_OBJECT_LIMIT_ACTIVE_PROCESS!=0{Some(limits.BasicLimitInformation.ActiveProcessLimit)}else{None},
                "kill_on_close":flags&JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE!=0,
                "breakaway_allowed":flags&(JOB_OBJECT_LIMIT_BREAKAWAY_OK|JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)!=0},
            "inherited_job":self.inherited_job,
            "usage":{"peak_job_commit_bytes":limits.PeakJobMemoryUsed,"peak_process_commit_bytes":limits.PeakProcessMemoryUsed,
                "active_processes":usage.ActiveProcesses,"total_processes":usage.TotalProcesses,
                "terminated_processes":usage.TotalTerminatedProcesses},
            "measurement_scope":"Windows job committed memory, not working set or GPU VRAM. Ancestor limits may be stricter; no silent breakaway."}))
    }}
    pub fn terminate(&mut self){self.stdin.take();unsafe{TerminateJobObject(self.job.0,0xC000013A);WaitForSingleObject(self.process.0,3000);}}
    pub fn exited(&self)->bool{unsafe{WaitForSingleObject(self.process.0,0)==WAIT_OBJECT_0}}
    pub fn tree_exited(&self)->bool{unsafe{
        let mut accounting:JOBOBJECT_BASIC_ACCOUNTING_INFORMATION=zeroed();
        QueryInformationJobObject(self.job.0,JobObjectBasicAccountingInformation,&mut accounting as *mut _ as _,size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>()as u32,null_mut())!=0&&accounting.ActiveProcesses==0
    }}
    pub fn exit_code(&self)->Option<u32>{unsafe{let mut code=0;if GetExitCodeProcess(self.process.0,&mut code)!=0&&code!=STILL_ACTIVE as u32{Some(code)}else{None}}}
 }
 impl Drop for OwnedProcess{fn drop(&mut self){self.terminate();}}
 pub fn verify_peer(pid:u32,expected_exe:&Path,resident_pid:u32)->Result<()> {unsafe{
    let process=Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,pid));if process.0.is_null(){return Err(err("ipc_peer_process"));}
    let mut name=vec![0u16;32768];let mut len=name.len()as u32;if QueryFullProcessImageNameW(process.0,0,name.as_mut_ptr(),&mut len)==0{return Err(err("ipc_peer_image"));}
    let actual=String::from_utf16_lossy(&name[..len as usize]).replace('\\',"/").to_lowercase();let expected=expected_exe.to_string_lossy().replace('\\',"/").to_lowercase();
    if actual!=expected{return Err("ipc_peer_is_not_this_native_cell_driver".into());}
    let snapshot=Handle(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));if snapshot.0==INVALID_HANDLE_VALUE{return Err(err("ipc_parent_snapshot"));}
    let mut entry:PROCESSENTRY32W=zeroed();entry.dwSize=size_of::<PROCESSENTRY32W>()as u32;let mut more=Process32FirstW(snapshot.0,&mut entry);let mut parent=None;
    while more!=0{if entry.th32ProcessID==pid{parent=Some(entry.th32ParentProcessID);break;}more=Process32NextW(snapshot.0,&mut entry);}
    if parent!=Some(resident_pid){return Err("cell_driver_is_not_a_direct_child_of_current_resident".into());}Ok(())
 }}
 pub fn verify_local_peer(pid:u32,expected_exe:&Path)->Result<()> {unsafe{
    use windows_sys::Win32::Security::{GetTokenInformation,TokenUser,TOKEN_QUERY,TOKEN_USER,EqualSid};
    let process=Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,pid));
    if process.0.is_null(){return Err(err("host_peer_process"));}
    let mut name=vec![0u16;32768];let mut len=name.len() as u32;
    if QueryFullProcessImageNameW(process.0,0,name.as_mut_ptr(),&mut len)==0{return Err(err("host_peer_image"));}
    let actual=std::path::PathBuf::from(String::from_utf16_lossy(&name[..len as usize])).canonicalize().map_err(|_|"host_peer_path_unresolved")?;
    let expected=expected_exe.canonicalize().map_err(|_|"host_self_path_unresolved")?;
    if actual.to_string_lossy().to_lowercase()!=expected.to_string_lossy().to_lowercase(){return Err("host_peer_not_same_native_executable".into());}
    unsafe fn user(process:HANDLE)->Result<Vec<usize>> {unsafe{
        let mut raw=null_mut();if OpenProcessToken(process,TOKEN_QUERY,&mut raw)==0{return Err(err("host_peer_token"));}
        let token=Handle(raw);let mut size=0;
        GetTokenInformation(token.0,TokenUser,null_mut(),0,&mut size);
        if size==0||size>65536{return Err("host_peer_token_size".into());}
        let mut data=vec![0usize;(size as usize+size_of::<usize>()-1)/size_of::<usize>()];
        if GetTokenInformation(token.0,TokenUser,data.as_mut_ptr() as _,size,&mut size)==0{return Err(err("host_peer_identity"));}
        Ok(data)
    }}
    let theirs=user(process.0)?;let ours=user(GetCurrentProcess())?;
    let a=&*(theirs.as_ptr() as *const TOKEN_USER);let b=&*(ours.as_ptr() as *const TOKEN_USER);
    if EqualSid(a.User.Sid,b.User.Sid)==0{return Err("host_peer_not_same_user".into());}Ok(())
 }}
 /// Pipe access list naming only the current user SID. The default pipe DACL grants the creator
 /// token owner; an elevated host then owns it as Administrators, which a same-user non-elevated
 /// tunnel proxy cannot use (deny-only group). The peer is still verified for user and executable.
 pub struct PipeSecurity{_acl:Vec<usize>,_sd:Vec<usize>,sa:SECURITY_ATTRIBUTES}
 unsafe impl Send for PipeSecurity{}
 impl PipeSecurity{
  pub fn current_user()->Result<Self>{unsafe{
   use windows_sys::Win32::Security::{GetTokenInformation,TokenUser,TOKEN_QUERY,TOKEN_USER,GetLengthSid,InitializeAcl,AddAccessAllowedAce,InitializeSecurityDescriptor,SetSecurityDescriptorDacl,ACL,ACCESS_ALLOWED_ACE};
   let mut raw=null_mut();if OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut raw)==0{return Err(err("pipe_security_token"));}
   let token=Handle(raw);let mut size=0;GetTokenInformation(token.0,TokenUser,null_mut(),0,&mut size);
   if size==0||size>65536{return Err("pipe_security_token_size".into());}
   let mut user=vec![0usize;(size as usize+size_of::<usize>()-1)/size_of::<usize>()];
   if GetTokenInformation(token.0,TokenUser,user.as_mut_ptr() as _,size,&mut size)==0{return Err(err("pipe_security_identity"));}
   let sid=(*(user.as_ptr() as *const TOKEN_USER)).User.Sid;
   let acl_len=(size_of::<ACL>()+size_of::<ACCESS_ALLOWED_ACE>()-size_of::<u32>()+GetLengthSid(sid) as usize+3)&!3;
   let mut acl=vec![0usize;acl_len/size_of::<usize>()+1];let acl_ptr=acl.as_mut_ptr() as *mut ACL;
   if InitializeAcl(acl_ptr,acl_len as u32,2)==0{return Err(err("pipe_security_acl"));}
   if AddAccessAllowedAce(acl_ptr,2,0x001F01FF,sid)==0{return Err(err("pipe_security_ace"));}
   let mut sd=vec![0usize;16];let sd_ptr=sd.as_mut_ptr() as *mut core::ffi::c_void;
   if InitializeSecurityDescriptor(sd_ptr,1)==0||SetSecurityDescriptorDacl(sd_ptr,1,acl_ptr,0)==0{return Err(err("pipe_security_descriptor"));}
   let sa=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd_ptr,bInheritHandle:0};
   Ok(Self{_acl:acl,_sd:sd,sa})
  }}
  pub fn raw(&mut self)->*mut core::ffi::c_void{&mut self.sa as *mut SECURITY_ATTRIBUTES as *mut core::ffi::c_void}
 }
 pub fn server_peer_pid(pipe:std::os::windows::io::RawHandle)->Result<u32>{unsafe{let mut pid=0;if windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId(pipe as _,&mut pid)==0{return Err(err("host_pipe_server_identity"));}Ok(pid)}}
 pub fn peer_pid(pipe:std::os::windows::io::RawHandle)->Result<u32>{unsafe{let mut pid=0;if windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId(pipe as _,&mut pid)==0{return Err(err("named_pipe_client_identity"));}Ok(pid)}}
}
#[cfg(windows)]pub use win::*;
#[cfg(target_os = "linux")]
#[path = "platform_linux.rs"]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(not(any(windows, target_os = "linux")))]pub struct OwnedProcess{pub pid:u32,pub stdin:Option<File>,pub stdout:Option<File>,pub stderr:Option<File>}
#[cfg(not(any(windows, target_os = "linux")))]impl OwnedProcess{
 pub fn spawn(_: &Path,_:&[String],_:&BTreeMap<String,String>,_:&Path,_:usize,_:u32)->Result<Self>{Err("canonical_windows_runtime_cannot_be_moved_into_this_host".into())}
 pub fn spawn_with_limits(_: &Path,_:&[String],_:&BTreeMap<String,String>,_:&Path,limits:ProcessLimits)->Result<Self>{limits.validate()?;Err("canonical_windows_runtime_cannot_be_moved_into_this_host".into())}
 pub fn resource_usage(&self)->Result<Value>{Err("windows_job_resource_observation_unavailable".into())}
 pub fn terminate(&mut self){}pub fn exited(&self)->bool{true}pub fn tree_exited(&self)->bool{true}pub fn exit_code(&self)->Option<u32>{None}
}
#[cfg(test)]mod tests{use super::*;
 #[test]fn windows_quoting_handles_paths_quotes_and_empty(){assert_eq!(quote_argument(""),"\"\"");assert_eq!(quote_argument("a b\\"),"\"a b\\\\\"");assert_eq!(quote_argument("a\"b"),"\"a\\\"b\"");assert_eq!(quote_argument("abc"),"abc");}
}
