//! Native existing-Chromium tab observation through read-only loopback CDP.
//! Explicit endpoints or native discovery; never launch a browser, JS or a CDP action.
use crate::{files,Result};
use serde_json::{json,Value};
use std::time::Duration;

const MAX_CDP_BYTES: usize=2*1024*1024;

pub async fn tabs(port:u16)->Result<Value> {
    if port==0 {return Err("explicit_cdp_port_must_be_1_to_65535".into());}
    let mut tabs:Vec<Value>=Vec::new();
    let mut errors:Vec<Value>=Vec::new();
    let client=reqwest::Client::builder()
        .no_proxy().redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_millis(600))
        .timeout(Duration::from_millis(1500))
        .build().map_err(|_|"cdp_read_client_unavailable")?;
    let url=format!("http://127.0.0.1:{port}/json/list");
    let answer=client.get(&url).send().await;
    match answer {
        Err(error)=>{
            errors.push(json!({"port":port,"error":if error.is_timeout(){"TimeoutError"}else{"URLError"}}));
        }
        Ok(mut response)=>{
            if !response.status().is_success(){
                errors.push(json!({"port":port,"error":"HTTPError"}));
            }else{
                let parsed=async {
                    if response.content_length().is_some_and(|n|n>MAX_CDP_BYTES as u64){
                        return Err("cdp_response_limit".to_string());
                    }
                    let mut data=Vec::new();
                    while let Some(chunk)=response.chunk().await.map_err(|_|"cdp_response_read_error".to_string())?{
                        if data.len()+chunk.len()>MAX_CDP_BYTES{return Err("cdp_response_limit".into());}
                        data.extend_from_slice(&chunk);
                    }
                    let list:Value=serde_json::from_slice(&data).map_err(|_|"JSONDecodeError".to_string())?;
                    let items=list.as_array().ok_or("JSONDecodeError")?;
                    if items.len()>10000{return Err("cdp_tab_list_limit".into());}
                    Ok::<_,String>(items.iter().map(|item|json!({
                        "port":port,
                        "id":item.get("id").cloned().unwrap_or(Value::Null),
                        "type":item.get("type").cloned().unwrap_or(Value::Null),
                        "title":item.get("title").cloned().unwrap_or(Value::Null),
                        "url":item["url"].as_str().map(files::redact)
                    })).collect::<Vec<_>>())
                }.await;
                match parsed {
                    Ok(found)=>tabs=found,
                    Err(error)=>errors.push(json!({"port":port,"error":error}))
                }
            }
        }
    }
    Ok(json!({
        "timestamp":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros,true),
        "ports":[port],"tabs":tabs,"errors":errors
    }))
}

#[cfg(windows)]
fn browser_commandline(pid:u32)->Option<String>{
    use std::{ffi::c_void,mem::size_of};
    use windows_sys::Win32::{Foundation::CloseHandle,System::Threading::{OpenProcess,PROCESS_QUERY_LIMITED_INFORMATION}};
    #[repr(C)] struct UnicodeString{length:u16,maximum_length:u16,buffer:*const u16}
    #[link(name="ntdll")] unsafe extern "system" {fn NtQueryInformationProcess(process:*mut c_void,class:u32,buffer:*mut c_void,length:u32,returned:*mut u32)->i32;}
    unsafe{
        let process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,pid);
        if process.is_null(){return None;}
        let mut length=0u32;NtQueryInformationProcess(process,60,std::ptr::null_mut(),0,&mut length);
        if length<size_of::<UnicodeString>() as u32||length>131072{CloseHandle(process);return None;}
        let mut data=vec![0usize;(length as usize+size_of::<usize>()-1)/size_of::<usize>()];
        let status=NtQueryInformationProcess(process,60,data.as_mut_ptr() as _,length,&mut length);CloseHandle(process);
        if status<0{return None;}
        let value=&*(data.as_ptr() as *const UnicodeString);
        let start=data.as_ptr() as usize;let end=start+data.len()*size_of::<usize>();let ptr=value.buffer as usize;
        if value.length%2!=0||ptr<start||ptr.checked_add(value.length as usize).is_none_or(|v|v>end){return None;}
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(value.buffer,value.length as usize/2)))
    }
}
#[cfg(any(not(target_os="linux"), test))]
fn debugging_ports(command: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    let mut remaining = command;
    while let Some(offset) = remaining.find("--remote-debugging-port") {
        let suffix = &remaining[offset + "--remote-debugging-port".len()..];
        let digits = if let Some(rest) = suffix.strip_prefix('=') { rest } else {
            let rest = suffix.trim_start_matches(crate::char_classes::is_space);
            if rest.len() == suffix.len() { remaining = &suffix; continue; }
            rest
        };
        let end = digits.char_indices().take_while(|(_, c)| crate::char_classes::is_decimal(*c)).take(5)
            .map(|(i,c)| i+c.len_utf8()).last().unwrap_or(0);
        if end == 0 { remaining = suffix; continue; }
        if let Ok(port) = digits[..end].parse::<u16>() { if port > 0 { ports.push(port); } }
        remaining = &digits[end..];
    }
    ports
}

#[cfg(test)]
mod debugging_port_tests {
    use super::debugging_ports;
    #[test]
    fn discovers_command_line_port_substrings() {
        assert_eq!(debugging_ports("chrome --remote-debugging-port=9222 --remote-debugging-port  42"), vec![9222,42]);
        assert_eq!(debugging_ports("--remote-debugging-port=0 --remote-debugging-port=65536 --remote-debugging-port=123456"), vec![12345]);
        assert_eq!(debugging_ports("x--remote-debugging-port=12z --remote-debugging-port=abc --remote-debugging-port\t8"), vec![12,8]);
        assert!(debugging_ports("--remote-debugging-port=１２").is_empty());
    }
}

#[cfg(not(target_os="linux"))]
pub async fn discover_tabs()->Result<Value>{
    use futures_util::{FutureExt, StreamExt};
    let started=std::time::Instant::now();
    let census=crate::process::list("",1000)?;
    let mut ports=std::collections::BTreeSet::new();
    for item in census["processes"].as_array().ok_or("process_census_missing")?{
        let name=item["name"].as_str().unwrap_or("").to_ascii_lowercase();
        if !["chrome.exe","msedge.exe","msedgewebview2.exe","brave.exe"].contains(&name.as_str()){continue;}
        #[cfg(windows)] if let Some(command)=item["pid"].as_u64().and_then(|p|browser_commandline(p as u32)){
            ports.extend(debugging_ports(&command));
        }
    }
    // These reads are children of this future, not detached Tokio tasks.
    // Cancelling the observation drops every current socket before it settles.
    let mut jobs=futures_util::stream::FuturesUnordered::new();
    for port in &ports {let p=*port;jobs.push(std::panic::AssertUnwindSafe(tabs(p)).catch_unwind());}
    let mut found=vec![];let mut errors=vec![];
    while let Some(answer)=jobs.next().await{match answer{
        Ok(Ok(value))=>{if let Some(items)=value["tabs"].as_array(){found.extend(items.iter().cloned());}if let Some(items)=value["errors"].as_array(){errors.extend(items.iter().cloned());}},
        _=>errors.push(json!({"error":"native_cdp_probe_failed"}))
    }}
    Ok(json!({"ports":ports,"tabs":found,"errors":errors,"scan_backend":"native-targeted-browser-commandline","server_elapsed_ms":started.elapsed().as_secs_f64()*1000.0}))
}
#[cfg(target_os="linux")]
pub async fn discover_tabs()->Result<Value>{crate::browser_linux::discover_tabs().await}

/// Shared read-only endpoint selection for direct and scheduled observations.
pub async fn observe(args:&Value)->Result<Value>{
    match args["port"].as_u64(){
        Some(port) if (1..=65535).contains(&port)=>{
            #[cfg(target_os="linux")]
            {crate::browser_linux::tabs(port as u16).await}
            #[cfg(not(target_os="linux"))]
            {tabs(port as u16).await}
        },
        Some(_)=>Err("explicit_cdp_port_must_be_1_to_65535".into()),
        None=>discover_tabs().await,
    }
}
