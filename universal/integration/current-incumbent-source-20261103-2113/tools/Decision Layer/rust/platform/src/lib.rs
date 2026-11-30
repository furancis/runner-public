pub mod process;
// Small owned OS seam. No executable launching and no changes to existing objects.
use std::{fs::File,io::{self,Write},path::Path};
#[cfg(windows)]pub fn create_private(path:&Path,data:&[u8])->io::Result<()> {
 use std::{os::{windows::{ffi::OsStrExt,io::FromRawHandle}},ptr};
 use windows_sys::Win32::{Foundation::{CloseHandle,LocalFree,HANDLE,INVALID_HANDLE_VALUE,GENERIC_WRITE},Security::{GetTokenInformation,TokenUser,TOKEN_QUERY,TOKEN_USER,SECURITY_ATTRIBUTES,Authorization::{ConvertSidToStringSidW,ConvertStringSecurityDescriptorToSecurityDescriptorW}},Storage::FileSystem::{CreateFileW,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,FILE_SHARE_READ},System::Threading::{GetCurrentProcess,OpenProcessToken}};
 struct Handle(HANDLE);impl Drop for Handle{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
 struct Local(*mut core::ffi::c_void);impl Drop for Local{fn drop(&mut self){unsafe{LocalFree(self.0);}}}
 // All pointers below remain owned and live until their Windows call returns.
 let mut token=ptr::null_mut();if unsafe{OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut token)}==0{return Err(io::Error::last_os_error())}let token=Handle(token);
 let mut needed=0;unsafe{GetTokenInformation(token.0,TokenUser,ptr::null_mut(),0,&mut needed);}
 if needed==0||needed>65536{return Err(io::Error::other("invalid token information size"))}
 let mut buffer=vec![0usize;(needed as usize+std::mem::size_of::<usize>()-1)/std::mem::size_of::<usize>()];
 if unsafe{GetTokenInformation(token.0,TokenUser,buffer.as_mut_ptr().cast(),needed,&mut needed)}==0{return Err(io::Error::last_os_error())}
 let user=unsafe{&*(buffer.as_ptr().cast::<TOKEN_USER>())};let mut string_sid=ptr::null_mut();if unsafe{ConvertSidToStringSidW(user.User.Sid,&mut string_sid)}==0{return Err(io::Error::last_os_error())}let sid_memory=Local(string_sid.cast());
 let mut length=0;while length<512&&unsafe{*string_sid.add(length)}!=0{length+=1}if length==512{return Err(io::Error::other("invalid SID"))}
 let sid=String::from_utf16(unsafe{std::slice::from_raw_parts(string_sid,length)}).map_err(|_|io::Error::other("invalid SID"))?;drop(sid_memory);
 let sddl:Vec<u16>=format!("D:P(A;;FA;;;{sid})").encode_utf16().chain(Some(0)).collect();let mut descriptor=ptr::null_mut();
 if unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(),1,&mut descriptor,ptr::null_mut())}==0{return Err(io::Error::last_os_error())}let descriptor_memory=Local(descriptor);
 let attributes=SECURITY_ATTRIBUTES{nLength:std::mem::size_of::<SECURITY_ATTRIBUTES>()as u32,lpSecurityDescriptor:descriptor,bInheritHandle:0};
 let name:Vec<u16>=path.as_os_str().encode_wide().chain(Some(0)).collect();if name[..name.len()-1].contains(&0){return Err(io::Error::other("invalid path"))}
 let handle=unsafe{CreateFileW(name.as_ptr(),GENERIC_WRITE,FILE_SHARE_READ,&attributes,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,ptr::null_mut())};drop(descriptor_memory);
 if handle==INVALID_HANDLE_VALUE{return Err(io::Error::last_os_error())}
 let mut file=unsafe{File::from_raw_handle(handle)};file.write_all(data)?;file.sync_all()
}
#[cfg(not(windows))]pub fn create_private(path:&Path,data:&[u8])->io::Result<()>{
 #[cfg(unix)]use std::os::unix::fs::OpenOptionsExt;
 let mut options=std::fs::OpenOptions::new();options.write(true).create_new(true);#[cfg(unix)]options.mode(0o600);
 let mut file=options.open(path)?;file.write_all(data)?;file.sync_all()
}
