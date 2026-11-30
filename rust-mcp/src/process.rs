//! Native, read-only process observations. Command lines are opt-in and never
//! require a compatibility process, privilege escalation or remote-memory reads.
use crate::Result;
use serde_json::{json, Value};

pub fn list(name_contains: &str, limit: usize) -> Result<Value> {
    observe(&json!({"name_contains":name_contains,"limit":limit}))
}

#[cfg(any(windows, test))]
fn redact_command(text: &str) -> String {
    let text=crate::files::redact(text);
    let mut rest=text.as_str(); let mut out=String::new();
    while !rest.is_empty() {
        let flag_len=|| -> Option<usize> {
            let mut n=if rest.starts_with("--") {2} else if rest.starts_with('-') {1} else {return None};
            n+=crate::files::secret_key_prefix(&rest[n..])?;
            let space=rest[n..].len()-rest[n..].trim_start_matches(crate::char_classes::is_space).len();
            if space==0 {return None;} n+=space;
            let tail=&rest[n..];
            if let Some(q)=tail.chars().next().filter(|c|*c=='\"'||*c=='\'') {
                if let Some(end)=tail[q.len_utf8()..].find(q) { return Some(n+q.len_utf8()+end+q.len_utf8()); }
            }
            let end=tail.char_indices().take_while(|(_,c)|!crate::char_classes::is_space(*c)).map(|(i,c)|i+c.len_utf8()).last()?;
            Some(n+end)
        };
        if let Some(n)=crate::files::process_token_len(rest).or_else(flag_len) {out.push_str("[REDACTED]");rest=&rest[n..];}
        else {let c=rest.chars().next().unwrap();out.push(c);rest=&rest[c.len_utf8()..];}
    }
    out
}
#[cfg(test)]
mod windows_redaction_tests {
    use super::redact_command;
    #[test]
    fn windows_redaction_boundaries() {
        for (input, expected) in [
            ("app --password synthetic --secret 'synthetic words'", "app [REDACTED] [REDACTED]"),
            ("--password=synthetic", "--password=[REDACTED]"),
            ("ghp_1234567890123456 sk-12345678901234567890", "[REDACTED] [REDACTED]"),
            ("ghp_123456789012345 sk-1234567890123456789", "ghp_123456789012345 sk-1234567890123456789"),
            ("--secret \"unclosed words", "[REDACTED] words"),
        ] { assert_eq!(redact_command(input), expected); }
    }
}
#[cfg(windows)]
mod windows {
    use super::*;
    use std::{ffi::c_void, mem::{size_of, zeroed}, ptr::null_mut, time::Instant};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE},
        System::{Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW,
            Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS},
            Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW}},
    };
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(process: HANDLE, class: u32, buffer: *mut c_void,
            length: u32, returned: *mut u32) -> i32;
    }
    #[repr(C)]
    struct UnicodeString { length: u16, maximum_length: u16, buffer: *const u16 }
    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE { unsafe { CloseHandle(self.0); } }
        }
    }
    fn command_line(process: HANDLE) -> std::result::Result<String, String> {
        // ProcessCommandLineInformation (60), available on the supported Windows host.
        // Keep the returned string inside our allocation; never dereference target memory.
        let mut needed = 0;
        unsafe { NtQueryInformationProcess(process, 60, null_mut(), 0, &mut needed); }
        for _ in 0..2 {
            if needed < size_of::<UnicodeString>() as u32 || needed > 131_104 {
                return Err("unavailable".into());
            }
            let mut data = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
            let capacity = data.len() * size_of::<usize>();
            let mut returned = 0;
            let status = unsafe { NtQueryInformationProcess(process, 60,
                data.as_mut_ptr().cast(), capacity as u32, &mut returned) };
            if status < 0 {
                if returned > capacity as u32 { needed = returned; continue; }
                return Err(if status as u32 == 0xc0000022 { "access_denied".into() }
                    else { format!("unavailable_ntstatus_{:08x}", status as u32) });
            }
            let value = unsafe { &*data.as_ptr().cast::<UnicodeString>() };
            let base = data.as_ptr() as usize;
            let address = value.buffer as usize;
            let count = value.length as usize;
            if count == 0 { return Ok(String::new()); }
            let offset = address.checked_sub(base).ok_or("invalid_command_line_buffer")?;
            if count % 2 != 0 || address % 2 != 0 || offset < size_of::<UnicodeString>()
                || offset.checked_add(count).is_none_or(|end| end > capacity)
                || value.length > value.maximum_length {
                return Err("invalid_command_line_buffer".into());
            }
            let text = unsafe { std::slice::from_raw_parts(value.buffer, count / 2) };
            return String::from_utf16(text).map_err(|_| "invalid_command_line_utf16".into());
        }
        Err("command_line_changed_during_read".into())
    }
    pub fn observe(args: &Value) -> Result<Value> {
        let started = Instant::now();
        let wanted = args["name_contains"].as_str().unwrap_or("").to_lowercase();
        let wanted_command = args["command_contains"].as_str().unwrap_or("").to_lowercase();
        let include = args["include_command_line"].as_bool().unwrap_or(false);
        let query_commands = include || !wanted_command.is_empty();
        let pid_filter = args.get("pid").map(|v| v.as_u64().filter(|n| *n > 0 && *n <= u32::MAX as u64)
            .ok_or("pid_must_be_positive_u32")).transpose()?;
        let limit = args["limit"].as_u64().unwrap_or(200).clamp(1, 1000) as usize;
        let snapshot = Handle(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) });
        if snapshot.0 == INVALID_HANDLE_VALUE { return Err("native_process_snapshot_unavailable".into()); }
        let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut rows = Vec::new();
        let mut incomplete = false;
        let mut unavailable = 0usize;
        let mut command_ms = 0.0;
        let mut queried = 0usize;
        let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) };
        while more != 0 {
            if started.elapsed().as_secs_f64() >= 8.0 { incomplete = true; break; }
            let n = entry.szExeFile.iter().position(|c| *c == 0).unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..n]);
            if (wanted.is_empty() || name.to_lowercase().contains(&wanted))
                && pid_filter.is_none_or(|pid| pid == entry.th32ProcessID as u64) {
                let process = Handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID) });
                let open_error = if process.0.is_null() { Some(unsafe { GetLastError() }) } else { None };
                let command = if query_commands {
                    let query_start = Instant::now();
                    queried += 1;
                    let result = if let Some(code) = open_error {
                        Err(if code == 5 { "access_denied".into() } else { format!("process_unavailable_win32_{code}") })
                    } else { command_line(process.0) };
                    command_ms += query_start.elapsed().as_secs_f64() * 1000.0;
                    if result.is_err() { unavailable += 1; }
                    Some(result)
                } else { None };
                let matches = wanted_command.is_empty() || command.as_ref()
                    .is_some_and(|r| r.as_ref().is_ok_and(|s| s.to_lowercase().contains(&wanted_command)));
                if matches {
                    let executable = if process.0.is_null() { None } else {
                        let mut path = vec![0u16; 32768];
                        let mut len = path.len() as u32;
                        if unsafe { QueryFullProcessImageNameW(process.0, 0, path.as_mut_ptr(), &mut len) } != 0 {
                            Some(String::from_utf16_lossy(&path[..len as usize]))
                        } else { None }
                    };
                    let mut item = json!({"pid":entry.th32ProcessID,"parent_pid":entry.th32ParentProcessID,
                        "name":name,"executable":executable});
                    if include {
                        match command.as_ref().unwrap() {
                            Ok(s) => { item["command_line"] = json!(redact_command(s)); item["command_line_status"] = json!("available"); }
                            Err(e) => { item["command_line"] = Value::Null; item["command_line_status"] = json!(e); }
                        }
                    }
                    rows.push(item);
                    if rows.len() >= limit { break; }
                }
            }
            more = unsafe { Process32NextW(snapshot.0, &mut entry) };
        }
        let total_ms = started.elapsed().as_secs_f64() * 1000.0;
        Ok(json!({"timestamp":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros,true),
            "processes":rows,"scan_backend":"win32-toolhelp","implementation":"native-rust",
            "adapter_used":Value::Null,"child_processes_started":0,"scan_incomplete":incomplete,
            "command_line_queries":queried,"command_line_unavailable":unavailable,
            "command_filter_complete":wanted_command.is_empty() || (!incomplete && unavailable == 0),
            "command_line_lookup_ms":command_ms,"enumeration_ms":(total_ms-command_ms).max(0.0),
            "total_ms":total_ms,"scan_elapsed_ms":(total_ms*10.0).round()/10.0}))
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn command_secrets_are_redacted() {
            let text = redact_command("app --password hidden-value --api-key 'secret words' Bearer token123 ghp_12345678901234567890");
            for secret in ["hidden-value", "secret words", "token123", "ghp_12345678901234567890"] {
                assert!(!text.contains(secret), "{text}");
            }
        }
    }
}
#[cfg(windows)]
pub use windows::observe;
#[cfg(target_os="linux")]
#[path="process_linux.rs"]
mod linux;
#[cfg(target_os="linux")]
pub use linux::observe;
#[cfg(not(any(windows,target_os="linux")))]
pub fn observe(_: &Value) -> Result<Value> { Err("native_process_observation_unsupported".into()) }
