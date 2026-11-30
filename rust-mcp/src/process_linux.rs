//! Read-only /proc process observations. No shell or compatibility process.
use super::*;
use std::{fs, path::Path, time::Instant};
fn secret_argument_name(name:&str)->bool {
    matches!(name.trim_start_matches('-').replace('-',"_").to_ascii_lowercase().as_str(),
        "api_key"|"apikey"|"token"|"access_token"|"accesstoken"|"refresh_token"|"refreshtoken"|"password"|"passwd"|
        "secret"|"authorization"|"cookie"|"cookies")
}
fn redact_command(bytes:&[u8])->String {
    let mut secret_value=false;
    let mut arguments=Vec::new();
    // /proc preserves argv boundaries. Redact complete values before display
    // joining, so spaces within one secret argument cannot expose its suffix.
    for raw in bytes.strip_suffix(&[0]).unwrap_or(bytes).split(|b|*b==0) {
        let arg=String::from_utf8_lossy(raw);
        let public=if secret_value {
            secret_value=false;
            "[REDACTED]".into()
        } else if let Some((name,_))=arg.split_once('=').filter(|(name,_)|secret_argument_name(name)) {
            format!("{name}=[REDACTED]")
        } else {
            secret_value=(arg.starts_with('-')&&secret_argument_name(&arg))
                ||arg.eq_ignore_ascii_case("bearer");
            crate::files::redact_process_tokens(&crate::files::redact(&arg))
        };
        arguments.push(public);
    }
    arguments.join(" ")
}
pub fn observe(args:&Value)->Result<Value> {
    let started=Instant::now();
    let wanted=args["name_contains"].as_str().unwrap_or("").to_lowercase();
    let command_filter=args["command_contains"].as_str().unwrap_or("").to_lowercase();
    let include=args["include_command_line"].as_bool().unwrap_or(false);
    let query_commands=include||!command_filter.is_empty();
    let pid=args.get("pid").map(|v|v.as_u64().filter(|n|*n>0&&*n<=u32::MAX as u64)
        .ok_or("pid_must_be_positive_u32")).transpose()?;
    let limit=args["limit"].as_u64().unwrap_or(200).clamp(1,1000) as usize;
    let mut pids:Vec<u32>=fs::read_dir("/proc").map_err(|e|format!("procfs_unavailable:{e}"))?
        .filter_map(|e|e.ok()?.file_name().to_str()?.parse().ok()).collect();
    pids.sort_unstable();
    let mut rows=Vec::new();let mut unavailable=0;let mut queried=0;let mut command_ms=0.0;let mut incomplete=false;
    for current in pids {
        if started.elapsed().as_secs_f64()>=8.0{incomplete=true;break;}
        if pid.is_some_and(|id|id!=current as u64){continue;}
        let base=Path::new("/proc").join(current.to_string());
        let Ok(stat)=fs::read_to_string(base.join("stat")) else{continue;};
        let Some((head,tail))=stat.rsplit_once(") ") else{continue;};
        let Some((_,name))=head.split_once('(') else{continue;};
        if !wanted.is_empty()&&!name.to_lowercase().contains(&wanted){continue;}
        let parent=tail.split_whitespace().nth(1).and_then(|s|s.parse::<u32>().ok());
        let mut row=json!({"pid":current,"parent_pid":parent,"name":name,
            "executable":fs::read_link(base.join("exe")).ok()});
        if query_commands {
            queried+=1;let t=Instant::now();
            let command=fs::read(base.join("cmdline"));
            command_ms+=t.elapsed().as_secs_f64()*1000.0;
            if command.is_err(){unavailable+=1;}
            if !command_filter.is_empty()&&!command.as_ref().is_ok_and(|s|String::from_utf8_lossy(s).replace('\0'," ").to_lowercase().contains(&command_filter)){continue;}
            if include {
                match command {
                    Ok(s)=>{row["command_line"]=json!(redact_command(&s));row["command_line_status"]=json!("available");},
                    Err(e)=>{row["command_line"]=Value::Null;row["command_line_status"]=json!(if e.kind()==std::io::ErrorKind::PermissionDenied{"access_denied"}else{"process_unavailable"});}
                }
            }
        }
        rows.push(row);
        if rows.len()>=limit{break;}
    }
    let total_ms=started.elapsed().as_secs_f64()*1000.0;
    Ok(json!({"timestamp":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros,true),
        "processes":rows,"scan_backend":"linux-procfs","implementation":"native-rust",
        "adapter_used":Value::Null,"child_processes_started":0,"scan_incomplete":incomplete,
        "command_line_queries":queried,"command_line_unavailable":unavailable,
        "command_filter_complete":command_filter.is_empty()||(!incomplete&&unavailable==0),
        "command_line_lookup_ms":command_ms,"enumeration_ms":(total_ms-command_ms).max(0.0),
        "total_ms":total_ms,"scan_elapsed_ms":(total_ms*10.0).round()/10.0}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_boundaries_and_case() {
        let input=b"app\0GHP_1234567890123456\0ghp_123456789012345\0SK-12345678901234567890\0sk-1234567890123456789\0";
        assert_eq!(redact_command(input), "app [REDACTED] ghp_123456789012345 [REDACTED] sk-1234567890123456789");
    }
    #[test]
    fn process_argv_redacts_complete_spaced_values_before_joining() {
        let text=redact_command(b"sync\0--password\0synthetic three word password\0--token\0synthetic spaced token\0--name\0public words\0");
        assert_eq!(text,"sync --password [REDACTED] --token [REDACTED] --name public words");
    }
    #[test]
    fn process_argv_redacts_equals_forms_and_standalone_tokens() {
        let text=redact_command(b"sync\0--api-key=synthetic spaced key\0TOKEN=synthetic spaced value\0--access_token\0synthetic token\0ghp_12345678901234567890\0sk-12345678901234567890\0Bearer\0synthetic authorization\0");
        assert_eq!(text,"sync --api-key=[REDACTED] TOKEN=[REDACTED] --access_token [REDACTED] [REDACTED] [REDACTED] Bearer [REDACTED]");
    }
}

#[cfg(test)]
mod established_flag_parity {
    use super::*;
    #[test]
    fn process_argv_preserves_established_flag_aliases() {
        for name in ["api-key","api_key","apikey","access-token","access_token","accesstoken",
            "refresh-token","refresh_token","refreshtoken","password","secret"] {
            for variant in [name.to_string(),name.to_ascii_uppercase()] {
                for prefix in ["-","--"] {
                    let flag=format!("{prefix}{variant}");
                    let separate=format!("app\0{flag}\0synthetic three word value\0");
                    assert_eq!(redact_command(separate.as_bytes()),format!("app {flag} [REDACTED]"));
                    let equals=format!("app\0{flag}=synthetic three word value\0");
                    assert_eq!(redact_command(equals.as_bytes()),format!("app {flag}=[REDACTED]"));
                }
            }
        }
    }
}
