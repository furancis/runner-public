//! Linux RPC discovery and read-only Windows-equivalent RPC handlers.
//! Discovery reports what this executable can actually do on this OS; the Windows
//! catalogue is only the contract being compared against. Nothing here writes,
//! focuses, injects input, starts a process or contacts another service.
use crate::Result;
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{io::Read,os::unix::fs::MetadataExt,path::{Path,PathBuf}};

/// How a Windows-catalogued method behaves in this Linux executable.
#[derive(Clone,Copy,PartialEq,Eq,Debug)]
pub enum Support {
    /// Native read handler in this executable.
    Direct,
    /// Accepted only as a scheduler job (effect declarations apply).
    Scheduled,
    /// Handler exists but needs an external host that may be absent.
    RoutedExternal,
    Unsupported,
}
impl Support {
    fn label(self)->&'static str {
        match self {Self::Direct=>"implemented_direct_read",Self::Scheduled=>"implemented_scheduled_only",
            Self::RoutedExternal=>"routed_requires_external_host",Self::Unsupported=>"unsupported"}
    }
}
/// (method, support, route or reason). Every Windows-catalogued method must appear once.
const TABLE:&[(&str,Support,&str)]=&[
    ("runner.ping",Support::Direct,"server.rs rpc"),
    ("runner.paths",Support::Direct,"server.rs rpc"),
    ("runner.capabilities",Support::Direct,"rpc_linux::describe via server.rs"),
    ("runner.job.results",Support::Direct,"scheduler.result"),
    ("machine.fs.read_range",Support::Direct,"files.rs"),
    ("machine.fs.read_many",Support::Direct,"files.rs"),
    ("machine.fs.read_text",Support::Direct,"files.rs"),
    ("machine.fs.stat_many",Support::Direct,"files.rs"),
    ("machine.fs.write_text",Support::Scheduled,"native scheduler write_file"),
    ("machine.process.list",Support::Direct,"process.rs /proc observation"),
    ("machine.snapshot",Support::Direct,"snapshot_linux.rs /proc"),
    ("machine.window.list",Support::Direct,"rpc_linux::window_list over Hyprland native IPC (desktop_linux query, read-only)"),
    ("machine.process.start_hidden",Support::Scheduled,"native scheduler start_hidden_spec"),
    ("machine.process.stop",Support::Unsupported,"no Linux handler: stopping a process needs an ownership-proving owner that does not exist yet"),
    ("machine.screenshot.capture",Support::Unsupported,"no focus-safe qualified Linux capture adapter; desktop_linux reports screenshot_supported:false"),
    ("browser.tabs",Support::Direct,"browser.rs / browser_linux.rs CDP discovery"),
    ("voice.state",Support::Direct,"rpc_linux::voice_state (Yellowbird process and status.json metadata)"),
    ("voice.status",Support::Direct,"rpc_linux::voice_status (Yellowbird status.json plus process ownership)"),
    ("voice.command",Support::Unsupported,"write; no Linux Yellowbird control mapping exists in Runner"),
    ("voice.describe",Support::Unsupported,"catalogued on Windows but no Rust handler exists in the recovered Windows source either"),
    ("voice.feed",Support::Unsupported,"catalogued on Windows but not implemented there in Rust; the Linux event log holds private transcripts and is not read"),
    ("voice.prepare",Support::Unsupported,"catalogued on Windows but no Rust handler exists in the recovered Windows source either"),
    ("codex.task.read",Support::Unsupported,"Windows reads Codex Desktop's privileged app-tools pipe; Runner will not relay it under another caller's identity"),
    ("codex.task.send",Support::Unsupported,"same privileged pipe; also a message send"),
    ("dsh.host.describe",Support::RoutedExternal,"dsh.rs loopback Web API"),
    ("dsh.session.list",Support::RoutedExternal,"dsh.rs"),
    ("dsh.session.history",Support::RoutedExternal,"dsh.rs"),
    ("dsh.subagent.list",Support::RoutedExternal,"dsh.rs"),
    ("dsh.session.send",Support::RoutedExternal,"dsh.rs via scheduler job"),
    ("dsh.session.steer",Support::RoutedExternal,"dsh.rs via scheduler job"),
    ("dsh.session.cancel",Support::RoutedExternal,"dsh.rs via scheduler job"),
    ("dsh.subagent.send",Support::RoutedExternal,"dsh.rs via scheduler job"),
    ("dsh.subagent.interrupt",Support::RoutedExternal,"dsh.rs via scheduler job"),
];
const WINDOWS_CATALOG:&str=include_str!("rpc-capabilities.windows.json");

/// Error text for a method with no executable route: names the genuine Linux reason when known.
pub fn unavailable_message(method:&str)->String{
    match TABLE.iter().find(|r|r.0==method&&r.1==Support::Unsupported){
        Some((_,_,reason))=>format!("Unknown registered Runner method: {method} (unsupported on linux: {reason})"),
        None=>format!("Unknown registered Runner method: {method}"),
    }
}
pub fn support(method:&str)->Option<Support>{TABLE.iter().find(|r|r.0==method).map(|r|r.1)}

fn installed_path()->Option<PathBuf>{
    std::env::var_os("HOME").map(|h|PathBuf::from(h).join(".local/state/runner/bin/runner-mcp"))
}
/// Identity of the running image, taken from the already-open /proc/self/exe
/// handle so a replaced pathname cannot change what is hashed or compared.
struct Image{sha256:Option<String>,id:Option<(u64,u64)>,path:Option<PathBuf>,deleted:bool}
fn image()->&'static Image{
    static IMAGE:std::sync::OnceLock<Image>=std::sync::OnceLock::new();
    IMAGE.get_or_init(||{
        let link=std::fs::read_link("/proc/self/exe").ok();
        let deleted=link.as_ref().and_then(|p|p.to_str()).is_some_and(|s|s.ends_with(" (deleted)"));
        let path=link.map(|p|match p.to_str().and_then(|s|s.strip_suffix(" (deleted)")){Some(t)=>PathBuf::from(t),None=>p});
        let (mut sha256,mut id)=(None,None);
        if let Ok(mut file)=std::fs::File::open("/proc/self/exe"){
            id=file.metadata().ok().map(|m|(m.dev(),m.ino()));
            let (mut hasher,mut buffer)=(Sha256::new(),vec![0u8;1<<16]);
            sha256=loop{
                match file.read(&mut buffer){
                    Ok(0)=>break Some(hex::encode(hasher.finalize())),
                    Ok(n)=>hasher.update(&buffer[..n]),
                    Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
                    Err(_)=>break None,
                }
            };
        }
        Image{sha256,id,path,deleted}
    })
}
/// Same file only when both inodes were actually observed and are equal.
/// An unobservable running image is "unknown"; an unobservable installed path
/// cannot be the running image, so it is "candidate" and reported as absent.
pub(crate) fn classify(running:Option<(u64,u64)>,installed:Option<(u64,u64)>)->&'static str{
    match (running,installed){(None,_)=>"unknown",(Some(a),Some(b)) if a==b=>"installed",_=>"candidate"}
}
fn os_release_field(text:&str,key:&str)->Option<String>{
    text.lines().find_map(|l|{let (k,v)=l.split_once('=')?;(k==key).then(||v.trim().trim_matches('"').to_owned())})
}
/// Windows catalogue method names, used only to prove the table covers the contract.
fn windows_methods()->Result<Vec<String>>{
    let v:Value=serde_json::from_str(WINDOWS_CATALOG).map_err(|_|"native_rpc_capability_catalog_invalid")?;
    Ok(v["methods"].as_array().ok_or("native_rpc_capability_catalog_invalid")?.iter()
        .filter_map(|m|m["name"].as_str().map(str::to_owned)).collect())
}
/// Linux discovery: actual OS, executable identity (installed vs candidate) and
/// the per-method status against the Windows contract.
pub fn describe()->Result<Value>{
    let image=image();
    let installed=installed_path();
    let installed_id=installed.as_ref().and_then(|p|std::fs::metadata(p).ok()).map(|m|(m.dev(),m.ino()));
    let release=std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_owned();
    let os=std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let windows=windows_methods()?;
    let uncovered:Vec<&String>=windows.iter().filter(|m|support(m).is_none()).collect();
    if !uncovered.is_empty(){return Err(format!("linux_rpc_table_missing_windows_methods:{uncovered:?}"));}
    let methods:Vec<Value>=windows.iter().map(|m|{let (_,s,note)=TABLE.iter().find(|r|r.0==m).unwrap();
        json!({"name":m,"windows_catalogued":true,"linux_status":s.label(),"route_or_reason":note})}).collect();
    let count=|s:Support|TABLE.iter().filter(|r|r.1==s).count();
    Ok(json!({"schema":"runner.linux-rpc-discovery/v1","contract":"windows RunnerRPC 3.2.0 compared, not served",
        "os":{"family":"linux","kernel":release,"distribution":os_release_field(&os,"PRETTY_NAME"),"arch":std::env::consts::ARCH},
        "path_syntax":{"form":"absolute POSIX path","rejected":["relative","backslash","leading //","..","NUL"],"note":"syntax only; this is not an authorization root list"},
        "path_authority":{"runner_root_allowlist":false,
            "direct_reads":"any syntactically valid path the service user's OS permissions can read; text content is secret-redacted",
            "writes_and_process_starts":"scheduler jobs only, with declared effects; not available as direct RPC"},
        "executable":{"path":image.path,"sha256":image.sha256,"hash_source":"streamed from the running image via /proc/self/exe",
            "version":env!("CARGO_PKG_VERSION"),"pid":std::process::id(),
            "deployment":classify(image.id,installed_id),"image_replaced_on_disk":image.deleted,
            "installed_path":installed,"installed_present":installed_id.is_some()},
        "counts":{"windows_catalogued":windows.len(),"direct_read":count(Support::Direct),"scheduled_only":count(Support::Scheduled),
            "external_host":count(Support::RoutedExternal),"unsupported":count(Support::Unsupported)},
        "note":"linux_status describes the code route in this executable. It is not a live-health claim; external-host and scheduled routes need their host or grant at call time.",
        "methods":methods}))
}

/// Hyprland clients reshaped into the Windows `machine.window.list` result.
pub fn windows_from_clients(clients:&Value,wanted:&str,limit:usize,comm:impl Fn(u64)->String)->Value{
    let wanted=wanted.to_lowercase();
    let mut seen=std::collections::HashSet::new();
    let mut windows=vec![];
    for c in clients.as_array().map(Vec::as_slice).unwrap_or_default(){
        if c["mapped"]==false||c["hidden"]==true{continue;}
        let title=c["title"].as_str().unwrap_or("");
        if title.is_empty()||(!wanted.is_empty()&&!title.to_lowercase().contains(&wanted)){continue;}
        let Some(pid)=c["pid"].as_u64().filter(|p|*p>0) else {continue};
        if !seen.insert(pid){continue;}
        windows.push(json!({"pid":pid,"process_name":comm(pid),"window_handle":c["address"],"title":title}));
        if windows.len()>=limit{break;}
    }
    json!({"timestamp":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros,true),
        "windows":windows,"scan_backend":"hyprland-native-ipc","scan_incomplete":false})
}
fn process_comm(pid:u64)->String{
    std::fs::read_to_string(format!("/proc/{pid}/comm")).map(|s|s.trim().to_owned()).unwrap_or_default()
}
pub async fn window_list(title_contains:&str,limit:usize)->Result<Value>{
    let observed=crate::desktop_linux::observe().await?;
    Ok(windows_from_clients(&observed["windows"],title_contains,limit.clamp(1,500),process_comm))
}

fn state_dir()->PathBuf{
    let base=std::env::var_os("XDG_STATE_HOME").map(PathBuf::from).filter(|p|p.is_absolute())
        .or_else(||std::env::var_os("HOME").map(|h|PathBuf::from(h).join(".local/state")));
    base.unwrap_or_else(||PathBuf::from("/nonexistent")).join("yellowbird")
}
fn owned_daemon(pid:Option<u64>)->bool{
    let Some(pid)=pid else {return false};
    let exe_ok=std::fs::read_link(format!("/proc/{pid}/exe")).ok()
        .is_some_and(|p|p.file_name().and_then(|n|n.to_str())==Some("yellowbird-linux"));
    let cmd=std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    exe_ok&&cmd.split(|b|*b==0).any(|a|a==b"daemon")
}
/// Keys the producer (yellowbird-linux `signal_state`) documents as status fields.
/// Only these are ever emitted, and only after type checks. `detail` is free text
/// from the producer and is reduced to a presence flag.
pub(crate) const VOICE_STATUS_KEYS:&[&str]=&["state","pid","level","visual_level","raw_rms","bands","capture_id",
    "capture_audio_ns","capture_samples","updated_ms","updated_ns","detail_present","live_confirmed",
    "process_ownership","stale_status","reported_state","implementation"];
const VOICE_STATES:&[&str]=&["idle","starting","recording","transcribing","error","cancelled","failed"];
fn voice_state_name(v:&Value)->&'static str{
    v.as_str().and_then(|s|VOICE_STATES.iter().find(|k|**k==s)).copied().unwrap_or("unrecognized")
}
fn finite(v:&Value)->Value{v.as_f64().filter(|n|n.is_finite()).map(|n|json!(n)).unwrap_or(Value::Null)}
fn unsigned(v:&Value)->Value{v.as_u64().map(|n|json!(n)).unwrap_or(Value::Null)}
pub fn voice_status_at(dir:&Path)->Result<Value>{
    let path=dir.join("status.json");
    let saved:Value=match std::fs::read(&path){
        Ok(b)=>serde_json::from_slice(&b).ok().filter(Value::is_object).ok_or("voice status is unreadable")?,
        Err(_)=>json!({}),
    };
    let pid=saved["pid"].as_u64();
    let owned=owned_daemon(pid);
    let reported=saved["state"].is_string();
    let stale=reported&&!owned;
    let bands:Vec<Value>=saved["bands"].as_array().map(|a|a.iter().take(16).map(finite).collect()).unwrap_or_default();
    let mut out=json!({"state":if !reported{"unknown"}else if stale{"stopped"}else{voice_state_name(&saved["state"])},
        "pid":if owned{unsigned(&saved["pid"])}else{Value::Null},
        "level":finite(&saved["level"]),"visual_level":finite(&saved["visual_level"]),"raw_rms":finite(&saved["raw_rms"]),
        "bands":bands,"capture_id":unsigned(&saved["capture_id"]),"capture_audio_ns":unsigned(&saved["capture_audio_ns"]),
        "capture_samples":unsigned(&saved["capture_samples"]),"updated_ms":unsigned(&saved["updated_ms"]),
        "updated_ns":unsigned(&saved["updated_ns"]),
        "detail_present":saved["detail"].as_str().is_some_and(|d|!d.is_empty()),
        "live_confirmed":reported&&owned,
        "process_ownership":{"pid":owned,"keeper":false},
        "stale_status":stale,
        "reported_state":if stale{json!(voice_state_name(&saved["state"]))}else{Value::Null},
        "implementation":"yellowbird-linux"});
    // Belt and braces: whatever is added above, only documented keys can leave.
    if let Some(map)=out.as_object_mut(){map.retain(|k,_|VOICE_STATUS_KEYS.contains(&k.as_str()));}
    Ok(out)
}
pub fn voice_status()->Result<Value>{voice_status_at(&state_dir())}
pub fn voice_state()->Result<Value>{
    let rows=crate::process::observe(&json!({"include_command_line":true,"limit":1000}))?["processes"]
        .as_array().cloned().unwrap_or_default();
    let components:Vec<Value>=rows.iter().filter_map(|r|{
        let hay=format!("{} {}",r["name"].as_str().unwrap_or(""),r["command_line"].as_str().unwrap_or("")).to_lowercase();
        let matches:Vec<&str>=["yellowbird","vox","voice","realtime"].into_iter().filter(|s|hay.contains(s)).collect();
        (!matches.is_empty()).then(||json!({"pid":r["pid"],"parent_pid":r["parent_pid"],"name":r["name"],"executable":r["executable"],"matches":matches}))
    }).collect();
    Ok(json!({"timestamp":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros,true),
        "components":components,"voice":voice_status()?}))
}
/// Direct read-only dispatch for the voice methods.
pub fn voice_call(method:&str)->Option<Result<Value>>{
    match method {"voice.state"=>Some(voice_state()),"voice.status"=>Some(voice_status()),_=>None}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn table_covers_every_windows_method_once(){
        let windows=windows_methods().unwrap();
        for m in &windows{assert_eq!(TABLE.iter().filter(|r|r.0==m).count(),1,"{m}");}
        for r in TABLE{assert!(windows.iter().any(|m|m==r.0),"table method not in contract: {}",r.0);}
    }
    #[test] fn describe_names_linux_and_never_serves_windows_roots(){
        let v=describe().unwrap();
        assert_eq!(v["os"]["family"],"linux");
        assert!(v.get("allowed_roots").is_none());
        assert_eq!(v["path_authority"]["runner_root_allowlist"],false);
        assert!(["installed","candidate"].contains(&v["executable"]["deployment"].as_str().unwrap()));
        let n=v["methods"].as_array().unwrap().len();
        assert_eq!(n,v["counts"]["windows_catalogued"].as_u64().unwrap() as usize);
        assert!(v["methods"].as_array().unwrap().iter().any(|m|m["name"]=="codex.task.send"&&m["linux_status"]=="unsupported"));
    }
    #[test] fn windows_window_shape_dedupes_pid_and_skips_unmapped(){
        let clients=json!([
            {"address":"0x1","pid":10,"title":"Alpha","mapped":true,"hidden":false},
            {"address":"0x2","pid":10,"title":"Alpha two","mapped":true,"hidden":false},
            {"address":"0x3","pid":11,"title":"","mapped":true,"hidden":false},
            {"address":"0x4","pid":12,"title":"Gone","mapped":false,"hidden":false},
            {"address":"0x5","pid":13,"title":"Beta","mapped":true,"hidden":false}]);
        let v=windows_from_clients(&clients,"",100,|p|format!("p{p}"));
        let w=v["windows"].as_array().unwrap();
        assert_eq!(w.len(),2);
        assert_eq!(w[0],json!({"pid":10,"process_name":"p10","window_handle":"0x1","title":"Alpha"}));
        assert_eq!(windows_from_clients(&clients,"bet",100,|p|format!("p{p}"))["windows"].as_array().unwrap().len(),1);
        assert_eq!(windows_from_clients(&clients,"",1,|p|format!("p{p}"))["windows"].as_array().unwrap().len(),1);
    }
    #[test] fn unsupported_error_names_reason_and_unknown_stays_plain(){
        assert!(unavailable_message("codex.task.read").contains("privileged"));
        assert_eq!(unavailable_message("runner.nothing"),"Unknown registered Runner method: runner.nothing");
    }
    #[test] fn image_hash_streams_the_running_inode(){
        let direct=crate::files::hash_bytes(&std::fs::read("/proc/self/exe").unwrap());
        assert_eq!(image().sha256.as_deref(),Some(direct.as_str()));
        let id=std::fs::File::open("/proc/self/exe").unwrap().metadata().unwrap();
        assert_eq!(image().id,Some((id.dev(),id.ino())));
    }
    #[test] fn deployment_never_equates_unobserved_images(){
        assert_eq!(classify(Some((1,2)),Some((1,2))),"installed");
        assert_eq!(classify(Some((1,2)),Some((1,3))),"candidate");
        assert_eq!(classify(Some((1,2)),None),"candidate");
        assert_eq!(classify(None,None),"unknown");
        assert_eq!(classify(None,Some((1,2))),"unknown");
    }
    #[test] fn voice_status_emits_only_documented_safe_keys(){
        let d=std::env::temp_dir().join(format!("voice-redact-test-{}",std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("status.json"),json!({"state":"recording","pid":std::process::id(),"level":0.5,
            "bands":[0.1,"LEAKED-BAND",0.2],"detail":"LEAKED-DETAIL secret=hunter2","transcript":"LEAKED-TRANSCRIPT",
            "error":"LEAKED-ERROR token=abc","future_field":{"nested":"LEAKED-FUTURE"},"capture_id":"LEAKED-ID",
            "updated_ms":123}).to_string()).unwrap();
        let v=voice_status_at(&d).unwrap();
        std::fs::write(d.join("status.json"),json!({"state":"LEAKED-STATE","pid":999999999}).to_string()).unwrap();
        let w=voice_status_at(&d).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        for x in [&v,&w]{
            let text=x.to_string();
            assert!(!text.contains("LEAKED"),"{text}");
            for k in x.as_object().unwrap().keys(){assert!(VOICE_STATUS_KEYS.contains(&k.as_str()),"undocumented key {k}");}
        }
        assert_eq!(v["detail_present"],true);
        assert_eq!(v["bands"],json!([0.1,null,0.2]));
        assert_eq!(v["capture_id"],Value::Null);
        assert_eq!(w["reported_state"],"unrecognized");
    }
    #[test] fn stale_voice_status_is_reported_stopped(){
        let d=std::env::temp_dir().join(format!("voice-status-test-{}",std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("status.json"),r#"{"state":"idle","pid":999999999}"#).unwrap();
        let v=voice_status_at(&d).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(v["state"],"stopped");assert_eq!(v["reported_state"],"idle");
        assert_eq!(v["stale_status"],true);assert_eq!(v["live_confirmed"],false);
    }
}
