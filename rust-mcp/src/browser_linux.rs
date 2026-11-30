//! Existing Linux Chromium discovery, bound to native process/socket identities.
//! Original /proc argv boundaries are preserved when available. Chromium's
//! lossy process title has a separate, narrow grammar and explicit provenance.
//! No browser is launched or reconfigured.
use crate::Result;
use serde_json::{json,Value};
use std::{collections::{BTreeSet,HashSet},fs,io::Read,os::unix::fs::MetadataExt,
    path::{Path,PathBuf},time::{Duration,Instant}};

#[derive(Clone,Debug,PartialEq,Eq)]
struct ProcessIdentity{pid:u32,start:u64,device:u64,inode:u64,executable:PathBuf}
#[derive(Clone)]
struct Browser{process:ProcessIdentity,args:Vec<String>,data:Option<PathBuf>,port:Option<u16>,endpoint:Option<String>,
    process_title:Option<String>,command_line_sha256:String}
fn bounded(path:&Path,limit:usize)->Result<Vec<u8>>{
    let mut bytes=Vec::new();fs::File::open(path).map_err(|_|"linux_browser_metadata_unavailable")?
        .take((limit+1)as u64).read_to_end(&mut bytes).map_err(|_|"linux_browser_metadata_unavailable")?;
    if bytes.len()>limit{return Err("linux_browser_metadata_limit".into());}Ok(bytes)
}
fn process_identity(pid:u32)->Result<ProcessIdentity>{
    let base=Path::new("/proc").join(pid.to_string());
    if fs::metadata(&base).map_err(|_|"browser_process_unavailable")?.uid()!=unsafe{libc::geteuid()}{
        return Err("browser_process_not_same_user".into());
    }
    let stat=fs::read_to_string(base.join("stat")).map_err(|_|"browser_process_unavailable")?;
    let start=stat.rsplit_once(") ").and_then(|(_,tail)|tail.split_whitespace().nth(19))
        .and_then(|v|v.parse::<u64>().ok()).ok_or("browser_process_start_identity_unavailable")?;
    let executable=fs::read_link(base.join("exe")).map_err(|_|"browser_executable_unavailable")?;
    let metadata=fs::metadata(base.join("exe")).map_err(|_|"browser_executable_unavailable")?;
    Ok(ProcessIdentity{pid,start,device:metadata.dev(),inode:metadata.ino(),executable})
}
fn browser_name(path:&Path)->bool{
    matches!(path.file_name().and_then(|s|s.to_str()),Some("chrome"|"chromium"|"chromium-browser"|
        "google-chrome"|"google-chrome-stable"|"brave"|"brave-browser"|"msedge"|"microsoft-edge"|
        "headless_shell"|"chrome-headless-shell"))
}
fn option(args:&[String],name:&str)->Option<String>{
    // Chromium's switch map is last-wins; launchers (e.g. wrapper flag files) may prepend
    // an earlier profile or port that the effective command line overrides.
    args.iter().enumerate().rev().find_map(|(i,value)|value.strip_prefix(&format!("{name}=")).map(str::to_owned)
        .or_else(||(value==name).then(||args.get(i+1).cloned()).flatten()))
}
#[cfg(test)]
mod tests{
    use super::option;
    #[test]
    fn effective_switch_is_the_last_one_like_chromium(){
        let args:Vec<String>=["chromium","--user-data-dir=/prepended","--remote-debugging-port=9222",
            "--remote-debugging-port=41000","--user-data-dir=/owned"].map(String::from).to_vec();
        assert_eq!(option(&args,"--user-data-dir").as_deref(),Some("/owned"));
        assert_eq!(option(&args,"--remote-debugging-port").as_deref(),Some("41000"));
    }
}
fn title_args(title:&str,executable:&Path)->Result<Vec<String>>{
    // Chromium SetProcessTitleFromCommandLine joins arguments without quoting.
    // These tokens are discovery hints, never reconstructed original argv.
    // Refuse ambiguous forms instead of interpreting shell quotes or scanning
    // substrings for identity switches. Kernel socket custody remains required.
    let executable=executable.to_str().ok_or("non_utf8_browser_executable")?;
    let tail=title.strip_prefix(executable).and_then(|v|v.strip_prefix(' '))
        .ok_or("browser_process_title_executable_mismatch")?;
    if !title.bytes().all(|b|(b' '..=b'~').contains(&b)&&!matches!(b,b'\''|b'"'|b'\\')){
        return Err("ambiguous_browser_process_title_characters".into());
    }
    let mut args=vec![executable.to_owned()];let mut switches=HashSet::new();let mut positional=false;
    for token in tail.split(' '){
        if token.is_empty(){return Err("ambiguous_browser_process_title_spacing".into());}
        if let Some(switch)=token.strip_prefix("--"){
            if positional{return Err("browser_process_title_switch_after_argument".into());}
            let (name,value)=switch.split_once('=').map_or((switch,None),|(n,v)|(n,Some(v)));
            if name.is_empty()||!name.as_bytes()[0].is_ascii_lowercase()
                ||!name.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')
                ||!switches.insert(name.to_owned())||value==Some(""){
                return Err("ambiguous_browser_process_title_switch".into());
            }
            match name{
                "remote-debugging-port"=>{
                    let raw=value.ok_or("browser_process_title_port_value_required")?;
                    let port=raw.parse::<u16>().map_err(|_|"browser_process_title_port_invalid")?;
                    if port.to_string()!=raw{return Err("browser_process_title_port_invalid".into());}
                },
                "user-data-dir"=>{
                    let path=value.ok_or("browser_process_title_profile_path_required")?;
                    if !Path::new(path).is_absolute()||path.split('/').skip(1).any(|p|p.is_empty()||p=="."||p==".."){
                        return Err("ambiguous_browser_process_title_profile_path".into());
                    }
                },
                "profile-directory"=>{
                    let name=value.ok_or("browser_process_title_profile_name_required")?;
                    if name.contains('/')||matches!(name,"."|".."){
                        return Err("ambiguous_browser_process_title_profile_name".into());
                    }
                },
                "remote-debugging-address"=>{
                    if value!=Some("127.0.0.1"){return Err("browser_process_title_loopback_address_required".into());}
                },
                "type"=>{if value.is_none(){return Err("browser_process_title_child_type_required".into());}},
                _=>{},
            }
        }else{
            positional=true;
            if token!="about:blank"&&!reqwest::Url::parse(token).is_ok_and(|url|
                matches!(url.scheme(),"http"|"https")&&url.host_str().is_some()
                    &&url.username().is_empty()&&url.password().is_none()){
                return Err("unclaimed_browser_process_title_fragment".into());
            }
        }
        args.push(token.to_owned());
    }
    Ok(args)
}
fn command_args(raw:&[u8],executable:&Path)->Result<(Vec<String>,Option<String>)>{
    let args=raw.strip_suffix(&[0]).unwrap_or(raw).split(|b|*b==0)
        .map(|bytes|std::str::from_utf8(bytes).map(str::to_owned).map_err(|_|"non_utf8_browser_argv"))
        .collect::<std::result::Result<Vec<_>,_>>()?;
    let first=args.first().ok_or("browser_command_line_unavailable")?;
    if first!=executable.to_str().ok_or("non_utf8_browser_executable")?&&first.contains(' '){
        // Rewritten titles may leave trailing NUL padding. A second nonempty
        // field is a mixed representation whose boundaries cannot be recovered.
        if args.iter().skip(1).any(|v|!v.is_empty()){
            return Err("mixed_browser_argv_and_process_title".into());
        }
        return Ok((title_args(first,executable)?,Some(first.clone())));
    }
    Ok((args,None))
}
fn browser(pid:u32)->Result<Option<Browser>>{
    let process=process_identity(pid)?;
    if !browser_name(&process.executable){return Ok(None);}
    let command_path=Path::new("/proc").join(pid.to_string()).join("cmdline");
    let raw=bounded(&command_path,131072)?;
    let (args,process_title)=command_args(&raw,&process.executable)?;
    if args.iter().any(|v|v.starts_with("--type=")){return Ok(None);}
    let data=option(&args,"--user-data-dir").map(PathBuf::from).filter(|p|p.is_absolute());
    let mut port=option(&args,"--remote-debugging-port").and_then(|p|p.parse::<u16>().ok()).filter(|p|*p!=0);
    let mut endpoint=None;
    if let Some(folder)=&data{
        let active=folder.join("DevToolsActivePort");
        if fs::metadata(&active).is_ok_and(|m|m.uid()==unsafe{libc::geteuid()}&&m.is_file()){
            if let Ok(bytes)=bounded(&active,4096){
                if let Ok(text)=std::str::from_utf8(&bytes){
                    let lines:Vec<_>=text.lines().collect();
                    if lines.len()==2{
                        if let (Ok(discovered),Some(token))=(lines[0].parse::<u16>(),lines[1].strip_prefix("/devtools/browser/")){
                            if discovered!=0&&!token.is_empty()&&token.bytes().all(|b|b.is_ascii_hexdigit()||b==b'-')
                                &&port.is_none_or(|old|old==discovered){
                                port=Some(discovered);endpoint=Some(format!("ws://127.0.0.1:{discovered}{}",lines[1]));
                            }
                        }
                    }
                }
            }
        }
    }
    if process_identity(pid)?!=process{return Err("browser_process_changed_during_discovery".into());}
    if bounded(&command_path,131072)?!=raw{return Err("browser_command_line_changed_during_discovery".into());}
    Ok(Some(Browser{process,args,data,port,endpoint,process_title,command_line_sha256:crate::files::hash_bytes(&raw)}))
}
fn listening_inodes(port:u16)->Result<HashSet<String>>{
    let mut inodes=HashSet::new();
    // Existing CDP endpoint uses IPv4 loopback. Wildcard/public listeners are
    // refused, and a process-name/command-line claim alone never proves custody.
    let table=fs::read_to_string("/proc/net/tcp").map_err(|_|"linux_tcp_owner_table_unavailable")?;
    for row in table.lines().skip(1){
        let fields:Vec<_>=row.split_whitespace().collect();
        if fields.len()<10||fields[3]!="0A"{continue;}
        let Some((address,p))=fields[1].split_once(':')else{continue;};
        if address!="0100007F"||u16::from_str_radix(p,16).ok()!=Some(port)
            ||fields[7].parse::<u32>().ok()!=Some(unsafe{libc::geteuid()}){continue;}
        inodes.insert(fields[9].to_owned());
    }
    Ok(inodes)
}
fn owns_listener(pid:u32,inodes:&HashSet<String>)->Result<bool>{
    let directory=fs::read_dir(format!("/proc/{pid}/fd")).map_err(|_|"browser_socket_ownership_unavailable")?;
    for entry in directory.filter_map(|v|v.ok()){
        if let Ok(link)=fs::read_link(entry.path()){
            if link.to_str().and_then(|v|v.strip_prefix("socket:[")).and_then(|v|v.strip_suffix(']'))
                .is_some_and(|inode|inodes.contains(inode)){return Ok(true);}
        }
    }
    Ok(false)
}
fn census()->Result<(Vec<Browser>,bool,usize)>{
    let started=Instant::now();let mut browsers=Vec::new();let mut partial=false;let mut unavailable=0;
    let entries=fs::read_dir("/proc").map_err(|_|"linux_procfs_unavailable")?;
    for entry in entries.filter_map(|v|v.ok()){
        if started.elapsed()>Duration::from_secs(3){partial=true;break;}
        let Some(pid)=entry.file_name().to_str().and_then(|s|s.parse::<u32>().ok())else{continue;};
        // Other users are outside this adapter's declared discovery scope.
        if fs::metadata(entry.path()).is_ok_and(|m|m.uid()!=unsafe{libc::geteuid()}){continue;}
        match browser(pid){Ok(Some(value))=>browsers.push(value),Ok(None)=>{},Err(_)=>{unavailable+=1;partial=true;}}
    }
    Ok((browsers,partial,unavailable))
}
fn public(value:&Browser)->Result<Value>{
    let boot=fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_|"linux_boot_identity_unavailable")?;
    Ok(json!({"pid":value.process.pid,"created":format!("{}:{}:{}:{}",boot.trim(),value.process.start,value.process.device,value.process.inode),
        "process_start_ticks":value.process.start,"executable":value.process.executable,"endpoint":value.endpoint,
        "headless":value.process.executable.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.contains("headless"))
            ||value.args.iter().any(|v|v=="--headless"||v.starts_with("--headless=")),
        "user_data_directory":if value.process_title.is_none(){value.data.as_ref()}else{None},
        "profile_directory":if value.process_title.is_none(){option(&value.args,"--profile-directory")}else{None},
        "process_title":value.process_title,"command_line_sha256":value.command_line_sha256,
        "command_line_format":if value.process_title.is_some(){"chromium-space-joined-title"}else{"nul-separated-argv"},
        "argv_boundaries_preserved":value.process_title.is_none(),
        "profile_discovery_hints":if value.process_title.is_some(){json!({"user_data_directory":value.data,
            "profile_directory":option(&value.args,"--profile-directory"),"profile_identity_verified":false})}else{Value::Null},
        "profile_account_identity":"unverified_no_credential_read","custody":"same-user-procfs-and-listener-inode"}))
}
pub fn identity(port:u16)->Result<Value>{
    if port==0{return Err("explicit_cdp_port_must_be_1_to_65535".into());}
    let inodes=listening_inodes(port)?;
    if inodes.is_empty(){return Err("owned_ipv4_loopback_browser_listener_required".into());}
    let (browsers,partial,_)=census()?;let mut found=Vec::new();
    for value in browsers{
        if value.port==Some(port)&&owns_listener(value.process.pid,&inodes)?{
            if process_identity(value.process.pid)?!=value.process{return Err("browser_process_changed_during_discovery".into());}
            found.push(public(&value)?);
        }
    }
    if found.len()!=1{return Err("browser_process_or_listener_identity_ambiguous".into());}
    // A bounded full host census can be incomplete due to unrelated short-lived
    // processes. Exact socket custody and process incarnation remain required.
    found[0]["census_partial"]=json!(partial);Ok(found.remove(0))
}
pub async fn tabs(port:u16)->Result<Value>{
    let before=identity(port)?;
    let mut result=crate::browser::tabs(port).await?;
    let after=identity(port)?;
    if before["pid"]!=after["pid"]||before["created"]!=after["created"]
        ||before["command_line_sha256"]!=after["command_line_sha256"]{
        return Err("browser_changed_during_tab_observation".into());
    }
    result["browser_identity"]=before;
    result["scan_backend"]=json!("native-linux-procfs-loopback-cdp");
    // HTTP/protocol failure is not an empty target catalogue. This explicit
    // endpoint result covers only the independently owned loopback listener.
    result["partial"]=json!(result["errors"].as_array().is_none_or(|v|!v.is_empty()));
    result["scope"]=json!("exact-owned-ipv4-loopback-cdp-endpoint");
    Ok(result)
}
pub async fn discover_tabs()->Result<Value>{
    let (browsers,mut partial,unavailable)=census()?;
    let ports:BTreeSet<u16>=browsers.iter().filter_map(|b|b.port).collect();
    let mut tabs_out=Vec::new();let mut identities=Vec::new();let mut errors=Vec::new();
    for port in &ports{
        match tabs(*port).await{
            Ok(result)=>{
                partial|=result["partial"]==true;
                if let Some(rows)=result["tabs"].as_array(){tabs_out.extend(rows.iter().cloned().map(|mut row|{row["browser_identity"]=result["browser_identity"].clone();row}));}
                identities.push(result["browser_identity"].clone());
                if let Some(failures)=result["errors"].as_array(){errors.extend(failures.iter().cloned());}
            },
            Err(error)=>errors.push(json!({"port":port,"error":error})),
        }
    }
    partial|=!errors.is_empty();
    Ok(json!({"ports":ports,"tabs":tabs_out,"browsers":identities,"errors":errors,
        "scan_backend":"native-linux-procfs-loopback-cdp","partial":partial,"unavailable_process_observations":unavailable,
        "scope":"same-user existing Chromium processes with explicit debug-port/user-data-dir; IPv4 loopback only",
        "browser_launched":false,"account_identity_verified":false}))
}
