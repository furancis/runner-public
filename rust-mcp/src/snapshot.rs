//! Read-only native Windows system metrics. No interpreter, shell or child process.
use crate::Result;
use serde_json::{json,Value};
use std::{mem::{size_of,zeroed},path::Path};
use windows_sys::Win32::{Foundation::{CloseHandle,GetLastError,HANDLE,INVALID_HANDLE_VALUE,ERROR_NO_MORE_FILES},
    System::{SystemInformation::{GetComputerNameExW,ComputerNameDnsHostname,GetTickCount64,GlobalMemoryStatusEx,MEMORYSTATUSEX,OSVERSIONINFOW},
    Diagnostics::ToolHelp::{CreateToolhelp32Snapshot,Process32FirstW,Process32NextW,PROCESSENTRY32W,TH32CS_SNAPPROCESS}}};
#[link(name="ntdll")]
unsafe extern "system" {fn RtlGetVersion(version:*mut OSVERSIONINFOW)->i32;}
struct SnapshotHandle(HANDLE);
impl Drop for SnapshotHandle {fn drop(&mut self){if self.0!=INVALID_HANDLE_VALUE&&!self.0.is_null(){unsafe{CloseHandle(self.0);}}}}
fn win_error(operation:&str)->String{format!("{operation}:win32:{}",unsafe{GetLastError()})}
fn process_count()->Result<u64>{
    let snapshot=SnapshotHandle(unsafe{CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0)});
    if snapshot.0==INVALID_HANDLE_VALUE{return Err(win_error("process_snapshot_failed"));}
    let mut entry:PROCESSENTRY32W=unsafe{zeroed()};entry.dwSize=size_of::<PROCESSENTRY32W>() as u32;
    let mut more=unsafe{Process32FirstW(snapshot.0,&mut entry)};let mut count=0;
    while more!=0{count+=1;more=unsafe{Process32NextW(snapshot.0,&mut entry)};}
    if unsafe{GetLastError()}!=ERROR_NO_MORE_FILES{return Err(win_error("process_enumeration_failed"));}
    Ok(count)
}
pub fn observe(runtime_root:&Path)->Result<Value>{
    let mut hostname=vec![0u16;256];let mut length=hostname.len() as u32;
    if unsafe{GetComputerNameExW(ComputerNameDnsHostname,hostname.as_mut_ptr(),&mut length)}==0{return Err(win_error("hostname_read_failed"));}
    let hostname=String::from_utf16(&hostname[..length as usize]).map_err(|_|"hostname_invalid_utf16")?;
    let mut memory:MEMORYSTATUSEX=unsafe{zeroed()};memory.dwLength=size_of::<MEMORYSTATUSEX>() as u32;
    if unsafe{GlobalMemoryStatusEx(&mut memory)}==0{return Err(win_error("memory_status_failed"));}
    let mut version:OSVERSIONINFOW=unsafe{zeroed()};version.dwOSVersionInfoSize=size_of::<OSVERSIONINFOW>() as u32;
    if unsafe{RtlGetVersion(&mut version)}<0{return Err("windows_version_read_failed".into());}
    Ok(json!({"timestamp":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros,true),
        "hostname":hostname,"platform":format!("Windows-{}.{}.{}-{}",version.dwMajorVersion,version.dwMinorVersion,version.dwBuildNumber,std::env::consts::ARCH),
        "os_version":{"major":version.dwMajorVersion,"minor":version.dwMinorVersion,"build":version.dwBuildNumber},
        "python":Value::Null,"repo_dir":runtime_root,"implementation":"native-rust","child_processes_started":0,
        "runtime":{"implementation":"native-rust","version":env!("CARGO_PKG_VERSION")},
        "uptime_seconds":unsafe{GetTickCount64()}/1000,"physical_memory_bytes":memory.ullTotalPhys,
        "free_memory_bytes":memory.ullAvailPhys,"process_count":process_count()?,"scan_backend":"win32-system-information"}))
}
