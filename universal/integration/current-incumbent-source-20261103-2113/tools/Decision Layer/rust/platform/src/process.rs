use std::io;
use serde::{Serialize,Deserialize};
#[derive(Clone,Debug,Serialize,Deserialize)]pub struct Identity{pub pid:u32,pub parent_pid:u32,pub executable:String,#[serde(with="ticks")]pub created_ticks:u64,pub working_set_bytes:Option<u64>,pub private_bytes:Option<u64>}
#[derive(Clone,Debug,Serialize,Deserialize)]pub struct Listener{pub port:u16,pub pid:u32}
#[cfg(windows)]mod native{
 use super::*;use std::{mem,ptr};use windows_sys::Win32::{Foundation::{CloseHandle,HANDLE,INVALID_HANDLE_VALUE,FILETIME,WAIT_OBJECT_0},System::{Threading::{OpenProcess,GetCurrentProcessId,GetProcessTimes,QueryFullProcessImageNameW,TerminateProcess,WaitForSingleObject,PROCESS_QUERY_LIMITED_INFORMATION,PROCESS_TERMINATE,PROCESS_SYNCHRONIZE,PROCESS_VM_READ},Diagnostics::ToolHelp::{CreateToolhelp32Snapshot,Process32FirstW,Process32NextW,PROCESSENTRY32W,TH32CS_SNAPPROCESS},ProcessStatus::{K32GetProcessMemoryInfo,PROCESS_MEMORY_COUNTERS_EX}},NetworkManagement::IpHelper::{GetExtendedTcpTable,TCP_TABLE_OWNER_PID_LISTENER,MIB_TCPROW_OWNER_PID},Networking::WinSock::AF_INET};
 struct Handle(HANDLE);impl Drop for Handle{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
 fn from_handle(h:HANDLE,pid:u32,parent:u32)->io::Result<Identity>{
  let(mut created,mut exit,mut kernel,mut user)=(FILETIME::default(),FILETIME::default(),FILETIME::default(),FILETIME::default());if unsafe{GetProcessTimes(h,&mut created,&mut exit,&mut kernel,&mut user)}==0{return Err(io::Error::last_os_error())}
  let mut name=vec![0u16;32768];let mut len=name.len()as u32;if unsafe{QueryFullProcessImageNameW(h,0,name.as_mut_ptr(),&mut len)}==0{return Err(io::Error::last_os_error())}name.truncate(len as usize);
  let mut counters=PROCESS_MEMORY_COUNTERS_EX{cb:mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>()as u32,..Default::default()};let got=unsafe{K32GetProcessMemoryInfo(h,(&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX).cast(),counters.cb)}!=0;
  Ok(Identity{pid,parent_pid:parent,executable:String::from_utf16_lossy(&name),created_ticks:((created.dwHighDateTime as u64)<<32)|created.dwLowDateTime as u64,working_set_bytes:got.then_some(counters.WorkingSetSize as u64),private_bytes:got.then_some(counters.PrivateUsage as u64)})
 }
 pub fn identity(pid:u32,parent:u32)->io::Result<Identity>{let mut h=unsafe{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|PROCESS_VM_READ,0,pid)};if h.is_null(){h=unsafe{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,pid)}}if h.is_null(){return Err(io::Error::last_os_error())}let h=Handle(h);from_handle(h.0,pid,parent)}
 pub fn snapshot()->io::Result<Vec<Identity>>{
  let h=unsafe{CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0)};if h==INVALID_HANDLE_VALUE{return Err(io::Error::last_os_error())}let h=Handle(h);let mut row=PROCESSENTRY32W{dwSize:mem::size_of::<PROCESSENTRY32W>()as u32,..Default::default()};let mut out=vec![];let mut got=unsafe{Process32FirstW(h.0,&mut row)};
  while got!=0{if let Ok(id)=identity(row.th32ProcessID,row.th32ParentProcessID){out.push(id)}got=unsafe{Process32NextW(h.0,&mut row)};}Ok(out)
 }
 pub fn listeners()->io::Result<Vec<Listener>>{
  let mut size=0u32;unsafe{GetExtendedTcpTable(ptr::null_mut(),&mut size,0,AF_INET as u32,TCP_TABLE_OWNER_PID_LISTENER,0);}
  if size<4||size>16*1024*1024{return Err(io::Error::other("invalid TCP table size"))}let mut buffer=vec![0u32;(size as usize+3)/4];
  let result=unsafe{GetExtendedTcpTable(buffer.as_mut_ptr().cast(),&mut size,0,AF_INET as u32,TCP_TABLE_OWNER_PID_LISTENER,0)};if result!=0{return Err(io::Error::from_raw_os_error(result as i32))}
  let n=buffer[0]as usize;if 4+n*mem::size_of::<MIB_TCPROW_OWNER_PID>()>size as usize{return Err(io::Error::other("invalid TCP table"))}
  let rows=unsafe{std::slice::from_raw_parts(buffer.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(),n)};
  Ok(rows.iter().map(|r|Listener{port:u16::from_be(r.dwLocalPort as u16),pid:r.dwOwningPid}).collect())
 }
 pub fn stop(expected:&Identity)->io::Result<bool>{
  if expected.pid<=4||expected.pid==unsafe{GetCurrentProcessId()}{return Err(io::Error::other("protected process identity"))}
  let h=unsafe{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|PROCESS_TERMINATE|PROCESS_SYNCHRONIZE,0,expected.pid)};if h.is_null(){let code=io::Error::last_os_error();return if code.raw_os_error()==Some(87){Ok(false)}else{Err(code)}}let h=Handle(h);let current=from_handle(h.0,expected.pid,expected.parent_pid)?;
  if current.created_ticks!=expected.created_ticks||!current.executable.eq_ignore_ascii_case(&expected.executable){return Err(io::Error::other("process identity changed"))}
  if unsafe{TerminateProcess(h.0,0)}==0{return Err(io::Error::last_os_error())}if unsafe{WaitForSingleObject(h.0,5000)}!=WAIT_OBJECT_0{return Err(io::Error::other("process termination not observed"))}Ok(true)
 }
}
#[cfg(windows)]pub use native::{snapshot,listeners,identity,stop};
#[cfg(not(windows))]pub fn snapshot()->io::Result<Vec<Identity>>{Err(io::Error::other("Windows host required"))}
#[cfg(not(windows))]pub fn listeners()->io::Result<Vec<Listener>>{Err(io::Error::other("Windows host required"))}
#[cfg(not(windows))]pub fn stop(_: &Identity)->io::Result<bool>{Err(io::Error::other("Windows host required"))}

mod ticks{use serde::{Deserialize,Deserializer,Serializer};pub fn serialize<S:Serializer>(v:&u64,s:S)->Result<S::Ok,S::Error>{s.serialize_str(&v.to_string())}pub fn deserialize<'de,D:Deserializer<'de>>(d:D)->Result<u64,D::Error>{String::deserialize(d)?.parse().map_err(serde::de::Error::custom)}}
