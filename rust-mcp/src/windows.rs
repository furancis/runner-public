//! Native read-only Windows top-level window observation.
 //! Read only: never activate, show, focus, send messages, close or resize windows.
use crate::Result;
use serde_json::{json,Value};

#[cfg(windows)]
pub fn list(title_contains:&str,limit:usize)->Result<Value>{
    use std::{collections::HashSet,mem::size_of,time::Instant};
    use windows_sys::Win32::{
        Foundation::{BOOL,HWND,LPARAM,CloseHandle},
        System::Threading::{OpenProcess,PROCESS_QUERY_LIMITED_INFORMATION,QueryFullProcessImageNameW},
        UI::WindowsAndMessaging::{EnumWindows,GetWindow,GetWindowTextLengthW,
            GetWindowTextW,GetWindowThreadProcessId,IsWindowVisible,GW_OWNER}
    };
    struct State {
        limit:usize,
        wanted:String,
        windows:Vec<Value>,
        seen:HashSet<u32>,
        started:Instant,
        incomplete:bool,
    }
    unsafe extern "system" fn visitor(hwnd:HWND,context:LPARAM)->BOOL {
        let state=unsafe{&mut *(context as *mut State)};
        if state.started.elapsed().as_secs_f64()>5.0 {
            state.incomplete=true;
            return 0;
        }
        if unsafe{IsWindowVisible(hwnd)}==0 || !unsafe{GetWindow(hwnd,GW_OWNER)}.is_null(){
            return 1;
        }
        let chars=unsafe{GetWindowTextLengthW(hwnd)};
        if chars<=0{return 1;}
        let capacity=((chars as usize)+1).min(8192);
        let mut buffer=vec![0u16;capacity];
        let used=unsafe{GetWindowTextW(hwnd,buffer.as_mut_ptr(),capacity as i32)};
        if used<=0{return 1;}
        let title=String::from_utf16_lossy(&buffer[..used as usize]);
        if !state.wanted.is_empty() && !title.to_lowercase().contains(&state.wanted) {return 1;}
        let mut pid=0u32;
        unsafe{GetWindowThreadProcessId(hwnd,&mut pid);}
        if pid==0 || state.seen.contains(&pid){return 1;}
        let process=unsafe{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,pid)};
        let name=if process.is_null() {
            String::new()
        }else{
            let mut path=vec![0u16;32768];
            let mut len=path.len() as u32;
            let found=unsafe{QueryFullProcessImageNameW(process,0,path.as_mut_ptr(),&mut len)};
            unsafe{CloseHandle(process);}
            if found!=0 {
                std::path::Path::new(&String::from_utf16_lossy(&path[..len as usize]))
                    .file_stem().map(|v|v.to_string_lossy().into_owned()).unwrap_or_default()
            }else{String::new()}
        };
        state.seen.insert(pid);
        state.windows.push(json!({
            "pid":pid,
            "process_name":name,
            "window_handle":hwnd as usize as u64,
            "title":title
        }));
        if state.windows.len()>=state.limit{return 0;}
        1
    }
    let mut state=State{
        limit:limit.clamp(1,500),
        wanted:title_contains.to_lowercase(),
        windows:Vec::new(),
        seen:HashSet::new(),
        started:Instant::now(),
        incomplete:false,
    };
    let _=size_of::<State>();
    unsafe{EnumWindows(Some(visitor),&mut state as *mut State as LPARAM);}
    Ok(json!({
        "timestamp":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros,true),
        "windows":state.windows,
        "scan_backend":"win32-enumwindows",
        "scan_incomplete":state.incomplete
    }))
}
#[cfg(not(windows))]
pub fn list(_:&str,_:usize)->Result<Value>{Err("native_win32_window_observation_required".into())}
