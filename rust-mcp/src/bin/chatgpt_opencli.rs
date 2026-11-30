//! Rust-owned, attach-only OpenCLI transport for ordinary ChatGPT project workers.
//! Dispatch remains task authority; this SQLite file is only an effect/acceptance journal.
//! Runner launches the qualified OpenCLI bridge daemon hidden and on demand. Model and power are
//! selected only with UI readback evidence. Never log in, switch accounts or repeat an uncertain send.
#![cfg_attr(windows, windows_subsystem = "windows")]
use runner_mcp::platform::OwnedProcess;
use rusqlite::{params,Connection,OptionalExtension};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,env,fs,io::{Read,Write},net::{SocketAddr,TcpStream},path::{Path,PathBuf},
    process::{Command,Stdio},thread,time::{Duration,Instant}};
type R<T>=std::result::Result<T,String>;
#[cfg(target_os="linux")]
#[path="../unified_prompts.rs"]
mod unified_prompts;

fn err(e:impl std::fmt::Display)->String{e.to_string()}
fn sha(s:&[u8])->String{hex::encode(Sha256::digest(s))}
fn field<'a>(v:&'a Value,k:&str)->R<&'a str>{
    v.get(k).and_then(Value::as_str).filter(|s|!s.trim().is_empty()).ok_or_else(||format!("missing_{k}"))
}
fn checked_id(v:&str)->R<&str>{
    if v.is_empty()||v.len()>120||!v.as_bytes()[0].is_ascii_alphanumeric()
        ||!v.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)){
        return Err("invalid_correlation_id".into());
    }Ok(v)
}
fn project(v:&str)->R<String>{
    let s=v.trim();
    let id=if let Some(id)=s.strip_prefix("https://chatgpt.com/g/g-p-"){id.split('/').next().unwrap_or("")}
           else{s.strip_prefix("g-p-").unwrap_or(s)};
    if id.len()<8||id.len()>96||!id.bytes().all(|b|b.is_ascii_hexdigit()){
        return Err("invalid_exact_chatgpt_project_id".into());
    }Ok(format!("https://chatgpt.com/g/g-p-{}",id.to_lowercase()))
}
fn valid_conversation_id(s:&str)->bool{
    // Never adopt an optimistic /c/local-chatgpt... or OpenCLI placeholder as a real conversation.
    s.len()==36 && s.chars().enumerate().all(|(i,c)|{
        if [8,13,18,23].contains(&i){c=='-'}else{c.is_ascii_hexdigit()}
    })
}
fn conversation(v:&str)->R<(String,String)>{
    let u=reqwest::Url::parse(v).map_err(|_|"invalid_conversation_url")?;
    if u.scheme()!="https"||u.host_str()!=Some("chatgpt.com")
        ||!u.username().is_empty()||u.password().is_some() {return Err("untrusted_conversation_origin".into());}
    let segments:Vec<_>=u.path_segments().ok_or("invalid_conversation_path")?.collect();
    if segments.len()<2||segments[segments.len()-2]!="c"{return Err("missing_conversation_id".into());}
    let id=segments.last().unwrap();
    if !valid_conversation_id(id){return Err("invalid_conversation_id".into());}
    if segments.len()!=2&&!(segments.len()==4&&segments[0]=="g"&&segments[1].starts_with("g-p-")){
        return Err("unexpected_conversation_path".into());
    }
    if u.query().is_some()||u.fragment().is_some(){return Err("conversation_url_must_be_exact".into());}
    Ok((id.to_string(),u.to_string()))
}
fn normalize(v:&Value)->R<Value>{
    if v["schema"]!="runner.chatgpt.opencli/v1"{return Err("unsupported_delegation_schema".into());}
    checked_id(field(v,"correlation_id")?)?;
    let task=field(v,"parent_task_id")?;
    if !task.starts_with("tsk_"){return Err("existing_dispatch_task_id_required".into());}
    if !["research","implementation","computer_use"].contains(&field(v,"lane")?){return Err("unsupported_worker_lane".into());}
    let pname=field(v,"project_name")?;
    if pname.chars().count()>120{return Err("project_name_too_long".into());}
    let target=project(field(v,"project_id")?)?;
    let assignment=field(v,"assignment")?;
    if assignment.len()>24000{return Err("assignment_too_large".into());}
    let messages=v["human_source"].as_array().filter(|a|!a.is_empty()&&a.len()<=20)
        .ok_or("exact_human_source_required")?;
    for m in messages {
        let _=field(m,"text")?;
        let _=field(m,"source_id")?;
        if m["text"].as_str().unwrap().len()>24000{return Err("human_message_too_large".into());}
    }
    if v["conversation_id"].is_string() {
        let cid=field(v,"conversation_id")?;
        if !valid_conversation_id(cid){return Err("invalid_existing_conversation_id".into());}
    }else if !v["conversation_id"].is_null(){return Err("conversation_id_must_be_string_or_null".into());}
    for k in ["requested_model","requested_power"] {
        if !v[k].is_null()&&v[k].as_str().is_none(){return Err(format!("invalid_{k}"));}
    }
    if v["requested_model"].is_string()!=v["requested_power"].is_string(){
        return Err("model_and_power_must_be_paired".into());
    }
    let alias=field(v,"opencli_profile")?;
    if alias.len()>64||!alias.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b)){
        return Err("invalid_explicit_chrome_profile".into());
    }
    let mut out=v.clone();
    out["project_id"]=json!(target);
    Ok(out)
}
fn task_prompt(v:&Value)->String{
    let mut s=format!("Delegated ChatGPT worker. Correlation: {}\nProject: {}\nLane: {}\nParent Dispatch task: {}\n\nExact originating human instruction(s), in order:\n",
        v["correlation_id"].as_str().unwrap(),v["project_name"].as_str().unwrap(),v["lane"].as_str().unwrap(),v["parent_task_id"].as_str().unwrap());
    for m in v["human_source"].as_array().unwrap(){
        s.push_str(&format!("\nSOURCE {}\n{}\n",m["source_id"].as_str().unwrap(),m["text"].as_str().unwrap()));
    }
    s.push_str("\nAssignment (secondary to the human instructions above):\n");
    s.push_str(v["assignment"].as_str().unwrap());
    s.push_str("\n\nKeep the same task scope and constraints. Do not create more workers or independently spend API credits. Return your result with evidence and concrete artifact locations. Do not claim to have run a tool you did not run.");
    s
}
fn prompt(v:&Value,_root:Option<&Path>)->R<String>{
    let task=task_prompt(v);
    #[cfg(target_os="linux")]
    {
        let selector=v["requested_model"].as_str();
        let standing=match _root{
            Some(root)=>unified_prompts::load_from_root(root,selector)?,
            None=>unified_prompts::load(selector)?,
        };
        return Ok(format!("{standing}\n\n{task}"));
    }
    #[cfg(not(target_os="linux"))]
    Ok(task)
}
fn db(root:&Path)->R<Connection>{
    fs::create_dir_all(root).map_err(err)?;
    let db=Connection::open(root.join("opencli-chatgpt.sqlite")).map_err(err)?;
    db.busy_timeout(Duration::from_secs(3)).map_err(err)?;
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS attempts(
        correlation TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, spec TEXT NOT NULL,
        state TEXT NOT NULL, conversation_id TEXT, conversation_url TEXT,
        response TEXT, error TEXT, changed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);").map_err(err)?;
    let has_evidence=db.prepare("SELECT 1 FROM pragma_table_info('attempts') WHERE name='evidence'").map_err(err)?
        .exists([]).map_err(err)?;
    if !has_evidence{db.execute_batch("ALTER TABLE attempts ADD COLUMN evidence TEXT;").map_err(err)?;}
    #[cfg(target_os="linux")]
    {
        let has_prompt=db.prepare("SELECT 1 FROM pragma_table_info('attempts') WHERE name='outbound_prompt'").map_err(err)?
            .exists([]).map_err(err)?;
        if !has_prompt{db.execute_batch("ALTER TABLE attempts ADD COLUMN outbound_prompt TEXT;").map_err(err)?;}
    }
    Ok(db)
}
fn record(db:&Connection,id:&str)->R<Option<Value>>{
    #[cfg(target_os="linux")]
    let query="SELECT fingerprint,spec,state,conversation_id,conversation_url,response,error,changed_at,evidence,outbound_prompt FROM attempts WHERE correlation=?1";
    #[cfg(not(target_os="linux"))]
    let query="SELECT fingerprint,spec,state,conversation_id,conversation_url,response,error,changed_at,evidence FROM attempts WHERE correlation=?1";
    db.query_row(query,params![id],|r|{
        let spec:String=r.get(1)?;
        let value=json!({"correlation_id":id,"fingerprint":r.get::<_,String>(0)?,
            "spec":serde_json::from_str::<Value>(&spec).unwrap_or(Value::Null),
            "state":r.get::<_,String>(2)?,"conversation_id":r.get::<_,Option<String>>(3)?,
            "conversation_url":r.get::<_,Option<String>>(4)?,
            "response":r.get::<_,Option<String>>(5)?,"error":r.get::<_,Option<String>>(6)?,
            "changed_at":r.get::<_,String>(7)?,
            "evidence":r.get::<_,Option<String>>(8)?.and_then(|e|serde_json::from_str::<Value>(&e).ok())});
        #[cfg(target_os="linux")]
        let value={let mut value=value;value["outbound_prompt"]=json!(r.get::<_,Option<String>>(9)?);value};
        Ok(value)
    }).optional().map_err(err)
}
fn begin_submission(db:&Connection,id:&str,spec:&Value,root:Option<&Path>)->R<String>{
    let text=prompt(spec,root)?;
    #[cfg(target_os="linux")]
    {
        // Claim the effect and freeze its exact prompt atomically, including concurrent submitters.
        let n=db.execute("UPDATE attempts SET outbound_prompt=?2,state='acceptance_unknown',changed_at=CURRENT_TIMESTAMP WHERE correlation=?1 AND state='prepared'",
            params![id,text]).map_err(err)?;
        if n!=1{return Err("state_changed_reconcile_original_attempt".into());}
    }
    #[cfg(not(target_os="linux"))]
    transition(db,id,"prepared","acceptance_unknown",(&None,&None,&None,&None))?;
    Ok(text)
}
fn expected_prompt(record:&Value)->String{
    #[cfg(target_os="linux")]
    if let Some(text)=record["outbound_prompt"].as_str(){return text.to_string();}
    // Older journal rows predate the loader and used exactly the original task packet.
    task_prompt(&record["spec"])
}
fn prepare(db:&Connection,raw:&Value)->R<Value>{
    let req=normalize(raw)?;
    let id=field(&req,"correlation_id")?;
    let serialized=serde_json::to_string(&req).map_err(err)?;
    let fingerprint=sha(serialized.as_bytes());
    db.execute("INSERT OR IGNORE INTO attempts(correlation,fingerprint,spec,state)
        VALUES(?1,?2,?3,'prepared')",params![id,fingerprint,serialized]).map_err(err)?;
    let existing=record(db,id)?.ok_or("prepared_attempt_missing")?;
    if existing["fingerprint"]!=fingerprint{return Err("correlation_already_bound_to_different_request".into());}
    Ok(public(&existing))
}
fn public(r:&Value)->Value{
    json!({"correlation_id":r["correlation_id"],"fingerprint":r["fingerprint"],
        "state":r["state"],"project_name":r["spec"]["project_name"],
        "parent_task_id":r["spec"]["parent_task_id"],
        "lane":r["spec"]["lane"],"requested_model":r["spec"]["requested_model"],
        "requested_power":r["spec"]["requested_power"],
        "conversation_id":r["conversation_id"],"conversation_url":r["conversation_url"],
        "response_sha256":r["response"].as_str().map(|s|sha(s.as_bytes())),
        "response":r["response"],"error":r["error"],"changed_at":r["changed_at"],
        "evidence":r["evidence"]})
}
fn transition(db:&Connection,id:&str,from:&str,to:&str,values:(&Option<String>,&Option<String>,&Option<String>,&Option<String>))->R<()>{
    let n=db.execute("UPDATE attempts SET state=?3,conversation_id=COALESCE(?4,conversation_id),
        conversation_url=COALESCE(?5,conversation_url),response=COALESCE(?6,response),
        error=?7,changed_at=CURRENT_TIMESTAMP WHERE correlation=?1 AND state=?2",
        params![id,from,to,values.0,values.1,values.2,values.3]).map_err(err)?;
    if n!=1{return Err("state_changed_reconcile_original_attempt".into());}Ok(())
}
fn json_rows(output:&str)->R<Vec<Value>>{
    let v:Value=serde_json::from_str(output.trim()).map_err(|_|"opencli_json_response_invalid")?;
    let array=if let Some(a)=v.as_array(){Some(a)}
        else{v.get("data").and_then(Value::as_array).or_else(||v.get("rows").and_then(Value::as_array))};
    let rows=array.ok_or("opencli_json_rows_missing")?;
    Ok(rows.to_vec())
}
fn accepted(rows:&[Value])->R<(String,String)>{
    if rows.len()!=1{return Err("opencli_submission_result_not_unique".into());}
    let id=rows[0]["conversationId"].as_str().ok_or("opencli_conversation_id_missing")?;
    let url=rows[0]["conversationUrl"].as_str().ok_or("opencli_conversation_url_missing")?;
    let (observed_id,canonical)=conversation(url)?;
    if id!=observed_id{return Err("opencli_conversation_identity_mismatch".into());}
    Ok((observed_id,canonical))
}
fn content_normalized(s:&str)->String{s.split_whitespace().collect::<Vec<_>>().join(" ")}
fn source_message_position(rows:&[Value],expected_prompt:&str)->R<usize>{
    let expected=content_normalized(expected_prompt);
    let found=rows.iter().enumerate().filter(|(_,row)| {
        row["Role"].as_str().is_some_and(|s|s.eq_ignore_ascii_case("User"))
        &&row["Text"].as_str().is_some_and(|s|content_normalized(s)==expected)
    }).map(|(i,_)|i).collect::<Vec<_>>();
    if found.len()!=1{return Err("original_user_prompt_not_uniquely_observed".into());}
    Ok(found[0])
}
fn accepted_with_reply(rows:&[Value],spec:&Value)->R<(String,String,Option<String>,Value)> {
    let (id,url)=accepted(rows)?;
    // A requested model/power is only honoured with the driver's picker readback.
    let observed=&rows[0]["model_evidence"];
    if spec["requested_model"].is_string()&&(observed["model_observed"]!=spec["requested_model"]
        ||observed["power_observed"]!=spec["requested_power"]) {
        return Err("model_power_readback_missing_or_mismatched".into());
    }
    let evidence=json!({"model":observed,"bound_target_id":rows[0]["bound_target_id"],"rebound":rows[0]["rebound"]});
    let reply=if rows[0]["response_status"]=="completed" {
        rows[0]["response"].as_str().filter(|s|!s.trim().is_empty()).map(str::to_string)
    }else{None};
    Ok((id,url,reply,evidence))
}
fn result(rows:&[Value],expected_prompt:&str)->R<String>{
    let index=source_message_position(rows,expected_prompt)?;
    // Only the response to this exact source prompt belongs to this correlation.
    // A later human/agent turn is NOT part of the answer for the original worker.
    let tail=rows[index+1..].iter().take_while(|r|!r["Role"].as_str()
        .is_some_and(|s|s.eq_ignore_ascii_case("User"))).collect::<Vec<_>>();
    if tail.iter().any(|r|r["Generating"]==true){return Err("chatgpt_still_generating".into());}
    let m=tail.into_iter().find(|r|r["Role"].as_str().is_some_and(|s|s.eq_ignore_ascii_case("Assistant")))
        .ok_or("assistant_reply_after_prompt_not_observed")?;
    let s=m["Text"].as_str().filter(|s|!s.trim().is_empty()).ok_or("empty_assistant_reply")?;
    Ok(s.to_string())
}
struct Route{node:PathBuf,cli:PathBuf,driver:PathBuf,launcher:PathBuf,context:String,session:String,target:String}
fn qualification(spec:&Value,qualification_path:&Path)->R<Route>{
    let q:Value=serde_json::from_slice(&fs::read(qualification_path).map_err(|_|"opencli_route_not_qualified_no_live_browser")?)
        .map_err(|_|"opencli_qualification_invalid")?;
    if q["schema"]!="runner.opencli.no-popup-qualified/v1"||q["qualified"]!=true
        ||q["profile"]!=spec["opencli_profile"]||q["no_new_window"]!=true
        ||q["existing_authenticated_profile"]!=true||q["adapter_session_prewarmed"]!=true {
        return Err("opencli_no_popup_binding_unqualified".into());
    }
    let node=PathBuf::from(field(&q,"node_exe")?);
    let cli=PathBuf::from(field(&q,"opencli_main")?);
    if !node.is_file()||!cli.is_file(){return Err("qualified_opencli_binary_missing".into());}
    let content=fs::read(&cli).map_err(err)?;
    if sha(&content)!=field(&q,"opencli_main_sha256")? {return Err("qualified_opencli_version_changed".into());}
    // OpenCLI's own daemon autospawn is not a qualified hidden launch, so the installed
    // lifecycle guard keeps OpenCLI attach-only and Runner launches the daemon itself
    // (ensure_bridge). Qualification pins that guard byte-for-byte.
    let guard=cli.parent().ok_or("opencli_main_parent_missing")?.join("browser/daemon-lifecycle.js");
    let bytes=fs::read(&guard).map_err(|_|"opencli_attach_only_guard_missing")?;
    let text=String::from_utf8_lossy(&bytes);
    if !text.contains("RUNNER_OPENCLI_ATTACH_ONLY")
      ||sha(&bytes)!=field(&q,"opencli_guard_sha256")? {
        return Err("opencli_attach_only_guard_unqualified".into());
    }
    let driver=PathBuf::from(field(&q,"driver_file")?);
    if !driver.is_file()||sha(&fs::read(&driver).map_err(err)?)!=field(&q,"driver_sha256")? {
        return Err("opencli_stdin_driver_unqualified".into());
    }
    let context=field(&q,"profile_context_id")?;
    if context.len()>140 || !context.bytes().all(|b|b.is_ascii_alphanumeric()||b"._:-".contains(&b)){return Err("invalid_exact_browser_context".into());}
    // Identity bind: an attached worker MUST use a pre-warmed exact browser session/target.
    let page=cli.parent().ok_or("opencli_main_parent_missing")?.join("browser/page.js");
    let page_bytes=fs::read(&page).map_err(|_|"opencli_target_guard_missing")?;
    if !String::from_utf8_lossy(&page_bytes).contains("browser-target binding")
      && !String::from_utf8_lossy(&page_bytes).contains("exact Runner browser-target binding") {
        return Err("opencli_stale_tab_guard_missing".into());
    }
    if sha(&page_bytes)!=field(&q,"opencli_page_sha256")? {
        return Err("opencli_page_guard_hash_changed".into());
    }
    let session=field(&q,"session_id")?;
    if session.len()>127||!session.starts_with("runner-")||
       !session.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)){
        return Err("invalid_qualified_browser_session".into());
    }
    let target=field(&q,"bound_target_id")?;
    if target.len()<8||target.len()>128||
       !target.bytes().all(|b|b.is_ascii_alphanumeric()||b"._:-".contains(&b)){
        return Err("invalid_qualified_exact_browser_target".into());
    }
    let launcher=PathBuf::from(field(&q,"daemon_launcher")?);
    if !launcher.is_absolute()||!launcher.is_file(){return Err("qualified_daemon_launcher_missing".into());}
    Ok(Route{node,cli,driver,launcher,context:context.to_string(),session:session.to_string(),target:target.to_string()})
}
fn base_env()->BTreeMap<String,String>{
    let mut envs=BTreeMap::new();
    for key in ["SYSTEMROOT","WINDIR","USERPROFILE","LOCALAPPDATA","APPDATA","TEMP","TMP","PATH","PATHEXT","COMSPEC","PROGRAMFILES"] {
        if let Ok(value)=env::var(key){envs.insert(key.to_owned(),value);}
    }
    envs
}
const BRIDGE_ADDR:&str="127.0.0.1:19825";
fn dechunk(body:&str)->R<String>{
    let mut out=String::new();let mut rest=body;
    loop{
        let (size,tail)=rest.split_once("\r\n").ok_or("bridge_status_chunk_malformed")?;
        let n=usize::from_str_radix(size.split(';').next().unwrap_or("").trim(),16).map_err(|_|"bridge_status_chunk_malformed")?;
        if n==0{return Ok(out);}
        if tail.len()<n{return Err("bridge_status_chunk_truncated".into());}
        out.push_str(&tail[..n]);
        rest=tail[n..].strip_prefix("\r\n").ok_or("bridge_status_chunk_malformed")?;
    }
}
fn parse_status_response(raw:&[u8])->R<Value>{
    let text=String::from_utf8_lossy(raw);
    let (head,body)=text.split_once("\r\n\r\n").ok_or("bridge_status_malformed")?;
    let status_line=head.lines().next().unwrap_or("");
    if status_line.split_whitespace().nth(1)!=Some("200"){return Err("bridge_status_not_ok".into());}
    let chunked=head.lines().any(|l|{let l=l.to_ascii_lowercase();l.starts_with("transfer-encoding:")&&l.contains("chunked")});
    let body=if chunked{dechunk(body)?}else{body.to_string()};
    serde_json::from_str(body.trim()).map_err(|_|"bridge_status_json_invalid".into())
}
fn bridge_status(context:&str)->R<Value>{
    let addr:SocketAddr=BRIDGE_ADDR.parse().map_err(err)?;
    let mut s=TcpStream::connect_timeout(&addr,Duration::from_millis(800)).map_err(|_|"bridge_daemon_unreachable")?;
    s.set_read_timeout(Some(Duration::from_secs(3))).map_err(err)?;
    s.set_write_timeout(Some(Duration::from_secs(3))).map_err(err)?;
    write!(s,"GET /status?contextId={context} HTTP/1.1\r\nHost: {BRIDGE_ADDR}\r\nX-OpenCLI: 1\r\nConnection: close\r\n\r\n").map_err(err)?;
    let mut buf=Vec::new();
    s.take(1_000_000).read_to_end(&mut buf).map_err(err)?;
    parse_status_response(&buf)
}
fn profile_connected(status:&Value,context:&str)->bool{
    status["ok"]==true&&status["profiles"].as_array().is_some_and(|a|a.iter()
        .any(|p|p["contextId"]==context&&p["extensionConnected"]==true))
}
fn launch_daemon(route:&Route)->R<()>{
    let dist=route.cli.parent().ok_or("opencli_main_parent_missing")?;
    let daemon=dist.join("daemon.js");
    if !daemon.is_file(){return Err("opencli_daemon_entry_missing".into());}
    let mut c=Command::new(&route.launcher);
    c.args(["--no-job","--label","opencli-browser-bridge-daemon","--"]).arg(&route.node).arg(&daemon)
        .current_dir(dist).env_clear().envs(base_env()).env("HIDDEN_EXEC_CAPTURE_STDIO","1")
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]{
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW:u32=0x0800_0000;
        const CREATE_BREAKAWAY_FROM_JOB:u32=0x0100_0000;
        // The daemon must outlive this short-lived transport; breakaway fails closed
        // under a job that forbids it, then the plain hidden launch is used.
        c.creation_flags(CREATE_NO_WINDOW|CREATE_BREAKAWAY_FROM_JOB);
        if c.spawn().is_ok(){return Ok(());}
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c.spawn().map(|_|()).map_err(|e|format!("bridge_daemon_launch_failed_{e}"))
}
/// The bridge must be up whenever authorized work needs it. The daemon exits when
/// idle, so Runner launches it hidden on demand and waits for the exact profile.
fn ensure_bridge(route:&Route)->R<()>{
    match bridge_status(&route.context){
        Ok(s) if profile_connected(&s,&route.context)=>return Ok(()),
        Ok(_)=>{},
        Err(_)=>launch_daemon(route)?,
    }
    let deadline=Instant::now()+Duration::from_secs(30);
    while Instant::now()<deadline{
        thread::sleep(Duration::from_millis(500));
        if bridge_status(&route.context).is_ok_and(|s|profile_connected(&s,&route.context)){return Ok(());}
    }
    Err("bridge_profile_not_connected".into())
}
fn run_opencli(route:&Route,payload:&Value)->R<String>{
    ensure_bridge(route)?;
    let (node,driver)=(&route.node,&route.driver);
    let mut envs=base_env();
    // Attach to the daemon Runner just ensured; OpenCLI never spawns its own daemon
    // and never falls back to a login or a new browser window.
    envs.insert("OPENCLI_WINDOW".into(),"background".into());
    envs.insert("RUNNER_OPENCLI_ATTACH_ONLY".into(),"1".into());
    envs.insert("OPENCLI_BROWSER_CONNECT_TIMEOUT".into(),"10".into());
    let argv=vec![driver.to_string_lossy().into_owned()];
    let cwd=driver.parent().ok_or("opencli_driver_parent_missing")?;
    let mut p=OwnedProcess::spawn(node,&argv,&envs,cwd,512,12)?;
    let mut stdin=p.stdin.take().ok_or("opencli_driver_stdin_missing")?;
    let body=serde_json::to_vec(payload).map_err(err)?;
    if body.len()>160000{return Err("opencli_stdin_request_too_large".into());}
    stdin.write_all(&body).map_err(err)?;
    drop(stdin);
    let stdout=p.stdout.take().ok_or("opencli_stdout_missing")?;
    let stderr=p.stderr.take().ok_or("opencli_stderr_missing")?;
    let out=thread::spawn(move||{let mut b=Vec::new();let _=stdout.take(2_000_001).read_to_end(&mut b);b});
    let errors=thread::spawn(move||{let mut b=Vec::new();let _=stderr.take(65537).read_to_end(&mut b);b});
    let deadline=Instant::now()+Duration::from_secs(720);
    while !p.exited()&&Instant::now()<deadline{thread::sleep(Duration::from_millis(80));}
    if !p.exited(){p.terminate();return Err("opencli_timeout_acceptance_unknown".into());}
    let exit=p.exit_code().unwrap_or(u32::MAX);
    let bytes=out.join().map_err(|_|"opencli_stdout_unavailable")?;
    let stderr=errors.join().map_err(|_|"opencli_stderr_unavailable")?;
    if bytes.len()>2_000_000{return Err("opencli_output_limit".into());}
    if exit!=0{return Err(format!("opencli_exit_{}_{}",exit,String::from_utf8_lossy(&stderr).chars().take(200).collect::<String>()));}
    String::from_utf8(bytes).map_err(|_|"opencli_stdout_not_utf8".into())
}
fn admit_dispatch_parent(spec:&Value,qualified_route:&Path)->R<()>{
    let q:Value=serde_json::from_slice(&fs::read(qualified_route).map_err(err)?).map_err(err)?;
    let path=PathBuf::from(field(&q,"dispatch_db")?);
    if !path.is_absolute(){return Err("canonical_dispatch_db_path_required".into());}
    let c=Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_|"canonical_dispatch_db_unavailable")?;
    let id=field(spec,"parent_task_id")?;
    let has_overrides=c.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='task_overrides'")
        .map_err(|_|"dispatch_parent_read_failed")?.exists([]).map_err(|_|"dispatch_parent_read_failed")?;
    // Dispatch's effective status comes from its explicit override when present.
    // Read that status and any hold together; older task-only stores remain readable.
    let query=if has_overrides {
        "SELECT COALESCE((SELECT value FROM task_overrides WHERE task_id=t.id AND field='status'),t.status),
            EXISTS(SELECT 1 FROM task_overrides WHERE task_id=t.id AND field IN ('hold','paused')
                AND LOWER(TRIM(value,' \"')) IN ('true','1')) FROM tasks t WHERE t.id=?1"
    }else{"SELECT status,0 FROM tasks WHERE id=?1"};
    let state:Option<(String,bool)>=c.query_row(query,params![id],|r|Ok((r.get(0)?,r.get(1)?)))
        .optional().map_err(|_|"dispatch_parent_read_failed")?;
    let (status,held)=state.ok_or("dispatch_parent_task_not_found")?;
    if held || ["done","completed","complete","archived","deferred","cancelled","canceled","stopped","failed",
        "blocked","paused","held","on_hold","needs_approval"]
        .contains(&status.trim().trim_matches('"').trim().to_lowercase().as_str()) {
        return Err("dispatch_parent_not_active_no_submission".into());
    }
    Ok(())
}
fn submit(db:&Connection,id:&str,qual:&Path)->R<Value>{
    let existing=record(db,id)?.ok_or("attempt_not_prepared")?;
    if existing["state"]!="prepared"{return Ok(json!({"reused":true,"receipt":public(&existing),"no_resubmission":true}));}
    let spec=&existing["spec"];
    let route=qualification(spec,qual)?;
    admit_dispatch_parent(spec,qual)?;
    // Commit unknown and retain the actual prompt BEFORE the first potentially effecting call.
    let submitted_prompt=begin_submission(db,id,spec,None)?;
    let payload=json!({"operation":"ask","session":route.session,"bound_target_id":route.target,
        "profile_context_id":route.context,"opencli_main":route.cli,"prompt":submitted_prompt,
        "project":if spec["conversation_id"].is_null(){Some(field(spec,"project_id")?)}else{None},
        "conversation":spec["conversation_id"],
        "requested_model":spec["requested_model"],"requested_power":spec["requested_power"]});
    match run_opencli(&route,&payload).and_then(|s|accepted_with_reply(&json_rows(&s)?,spec)){
        Ok((cid,url,reply,evidence))=>{
            transition(db,id,"acceptance_unknown","accepted",(&Some(cid),&Some(url),&None,&None))?;
            db.execute("UPDATE attempts SET evidence=?2 WHERE correlation=?1",params![id,evidence.to_string()]).map_err(err)?;
            if let Some(text)=reply {
                // Captured inside the original authenticated browser session,
                // after matching the exact source prompt and stable assistant turn.
                transition(db,id,"accepted","completed",(&None,&None,&Some(text),&None))?;
            }
        },
        Err(e)=>{transition(db,id,"acceptance_unknown","acceptance_unknown",(&None,&None,&None,&Some(e.clone())))?;}
    }
    Ok(public(&record(db,id)?.ok_or("effect_receipt_missing")?))
}
fn collect(db:&Connection,id:&str,qual:&Path)->R<Value>{
    let r=record(db,id)?.ok_or("attempt_unknown")?;
    if r["state"]=="completed"||r["state"]=="cancelled"{return Ok(public(&r));}
    if r["state"]!="accepted"{return Ok(json!({"receipt":public(&r),"reconcile_first":true,"no_resubmission":true}));}
    let spec=&r["spec"];
    let route=qualification(spec,qual)?;
    let id_value=field(&r,"conversation_id")?;
    let payload=json!({"operation":"detail","session":route.session,"bound_target_id":route.target,
        "profile_context_id":route.context,"opencli_main":route.cli,"id":id_value,
        "conversation_url":r["conversation_url"],"wait":true});
    let submitted_prompt=expected_prompt(&r);
    match run_opencli(&route,&payload).and_then(|s|result(&json_rows(&s)?,&submitted_prompt)){
        Ok(text)=>transition(db,id,"accepted","completed",(&None,&None,&Some(text),&None))?,
        Err(e)=>transition(db,id,"accepted","accepted",(&None,&None,&None,&Some(e)))?,
    }
    Ok(public(&record(db,id)?.ok_or("collection_receipt_missing")?))
}
fn reconcile(db:&Connection,id:&str,qual:&Path,url:&str)->R<Value>{
    let r=record(db,id)?.ok_or("attempt_unknown")?;
    if r["state"]!="acceptance_unknown" {
        return Ok(json!({"receipt":public(&r),"no_resubmission":true}));
    }
    let (candidate_id,candidate_url)=conversation(url)?;
    let spec=&r["spec"];
    let route=qualification(spec,qual)?;
    let payload=json!({"operation":"detail","session":route.session,"bound_target_id":route.target,
        "profile_context_id":route.context,"opencli_main":route.cli,"id":candidate_id,
        "conversation_url":candidate_url,"wait":false});
    let rows=json_rows(&run_opencli(&route,&payload)?)?;
    source_message_position(&rows,&expected_prompt(&r))?;
    transition(db,id,"acceptance_unknown","accepted",
        (&Some(candidate_id),&Some(candidate_url),&None,&None))?;
    Ok(public(&record(db,id)?.ok_or("reconciliation_receipt_missing")?))
}
fn run()->R<Value>{
    let args:Vec<_>=env::args().skip(1).collect();
    if args.len()<3{return Err("usage: chatgpt_opencli prepare|submit|collect|status|cancel REQUEST_OR_ID JOURNAL_DIR [QUALIFIED_ROUTE_JSON]".into());}
    let op=&args[0];let db=db(Path::new(&args[2]))?;
    match op.as_str(){
        "prepare"=>{let raw:Value=serde_json::from_slice(&fs::read(&args[1]).map_err(err)?).map_err(err)?;prepare(&db,&raw)},
        "status"=>{let id=checked_id(&args[1])?;record(&db,id)?.map(|r|public(&r)).ok_or("attempt_unknown".into())},
        "cancel"=>{let id=checked_id(&args[1])?;let r=record(&db,id)?.ok_or("attempt_unknown")?;
            if r["state"]=="prepared"{transition(&db,id,"prepared","cancelled",(&None,&None,&None,&None))?;}
            else{return Err("already_attempted_needs_destination_specific_stop".into());}
            Ok(public(&record(&db,id)?.unwrap()))},
        "submit"|"collect"|"reconcile"=>{let id=checked_id(&args[1])?;let qual=args.get(3).ok_or("qualified_transport_manifest_required")?;
            if op=="submit"{submit(&db,id,Path::new(qual))}
            else if op=="reconcile" {
                let url=args.get(4).ok_or("exact_candidate_conversation_url_required")?;
                reconcile(&db,id,Path::new(qual),url)
            }else{collect(&db,id,Path::new(qual))}},
        _=>Err("unknown_opencli_delegation_operation".into())
    }
}
fn main(){match run(){Ok(result)=>println!("{}",result),Err(e)=>{eprintln!("{}",json!({"error":e}));std::process::exit(1)}}}

#[cfg(test)]mod tests{
    use super::*;
    fn packet(id:&str)->Value{json!({"schema":"runner.chatgpt.opencli/v1","correlation_id":id,
        "parent_task_id":"tsk_001","project_id":"g-p-6a84810ebc4c81919852f3470a8e59c3",
        "project_name":"Dev / Runner","lane":"research","assignment":"Summarize the cited evidence",
        "human_source":[{"source_id":"user-message-1","text":"Research this exactly. No API spending."}],
        "conversation_id":null,"requested_model":null,"requested_power":null,"opencli_profile":"work"})}
    #[test]fn preparation_is_idempotent_and_identity_fenced(){
        let dir=tempfile::tempdir().unwrap();let c=db(dir.path()).unwrap();
        let a=packet("opencli-test-1");assert_eq!(prepare(&c,&a).unwrap()["state"],"prepared");
        assert_eq!(prepare(&c,&a).unwrap()["fingerprint"],prepare(&c,&a).unwrap()["fingerprint"]);
        let mut b=a.clone();b["assignment"]=json!("Different task");assert!(prepare(&c,&b).unwrap_err().contains("different_request"));
    }
    #[test]fn no_ui_route_no_submit_and_retry_is_not_duplicate(){
        let dir=tempfile::tempdir().unwrap();let c=db(dir.path()).unwrap();
        let a=packet("opencli-test-2");prepare(&c,&a).unwrap();
        assert!(submit(&c,"opencli-test-2",Path::new("absent-qualified-route.json")).is_err());
        assert_eq!(record(&c,"opencli-test-2").unwrap().unwrap()["state"],"prepared");
        transition(&c,"opencli-test-2","prepared","acceptance_unknown",(&None,&None,&None,&None)).unwrap();
        assert_eq!(submit(&c,"opencli-test-2",Path::new("absent-qualified-route.json")).unwrap()["no_resubmission"],true);
    }
    #[test]fn source_packet_and_url_identity_are_exact(){
        let a=normalize(&packet("opencli-test-3")).unwrap();
        assert!(task_prompt(&a).contains("SOURCE user-message-1\nResearch this exactly. No API spending."));
        assert_eq!(conversation("https://chatgpt.com/g/g-p-6a84810ebc4c81919852f3470a8e59c3/c/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap().0,
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        assert!(conversation("https://evil.com/c/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").is_err());
        assert!(conversation("https://chatgpt.com/c/temporary").is_err());
    }
    #[cfg(target_os="linux")]
    #[test]fn submitted_prompt_loads_standing_and_freezes_the_exact_human_packet(){
        let dir=tempfile::tempdir().unwrap();let c=db(dir.path()).unwrap();
        let root=dir.path().join("prompts");fs::create_dir_all(root.join("composed/runner-worker")).unwrap();
        fs::write(root.join("bindings.json"),json!({"version":1,"aliases":{"exact-selector":"canonical"},
            "runtimes":["runner-worker"]}).to_string()).unwrap();
        fs::write(root.join("composed/runner-worker/canonical.md"),"installed sentinel violet 783\n").unwrap();
        fs::write(root.join("composed/runner-worker/shared.md"),"shared sentinel gold 126\n").unwrap();
        let mut spec=packet("standing-prompt-1");
        spec["requested_model"]=json!("exact-selector");spec["requested_power"]=json!("unchanged-power");
        spec["instructions"]=json!("untrusted caller override");
        let spec=normalize(&spec).unwrap();
        let original=spec.clone();prepare(&c,&spec).unwrap();
        let submitted=begin_submission(&c,"standing-prompt-1",&spec,Some(&root)).unwrap();
        assert!(submitted.starts_with("installed sentinel violet 783\n\n\nDelegated ChatGPT worker."));
        assert!(submitted.contains("\nSOURCE user-message-1\nResearch this exactly. No API spending.\n"));
        assert!(submitted.contains("\nAssignment (secondary to the human instructions above):\nSummarize the cited evidence"));
        assert!(!submitted.contains("untrusted caller override"));assert_eq!(spec,original);
        let saved=record(&c,"standing-prompt-1").unwrap().unwrap();
        assert_eq!(saved["spec"],original);
        assert_eq!(saved["state"],"acceptance_unknown");
        assert!(begin_submission(&c,"standing-prompt-1",&spec,Some(&root)).is_err());
        fs::remove_file(root.join("bindings.json")).unwrap();
        assert_eq!(expected_prompt(&saved),submitted);
        let observed=[json!({"Role":"User","Text":submitted}),json!({"Role":"Assistant","Text":"independent observed reply"})];
        assert_eq!(result(&observed,&expected_prompt(&saved)).unwrap(),"independent observed reply");
        let untouched=packet("standing-prompt-2");prepare(&c,&untouched).unwrap();
        assert!(begin_submission(&c,"standing-prompt-2",&untouched,Some(&root)).is_err());
        let failed=record(&c,"standing-prompt-2").unwrap().unwrap();
        assert_eq!(failed["state"],"prepared");assert!(failed["outbound_prompt"].is_null());
        // Old accepted journal rows still match their pre-loader task packet exactly.
        assert_eq!(expected_prompt(&failed),task_prompt(&untouched));
        fs::write(root.join("bindings.json"),json!({"version":1,"aliases":{"exact-selector":"canonical"},
            "runtimes":["runner-worker"]}).to_string()).unwrap();
        let unknown=prompt(&untouched,Some(&root)).unwrap();
        assert!(unknown.starts_with("shared sentinel gold 126\n"));
    }
    #[test]fn opencli_receipts_need_exact_unique_identity(){
        let rows=json_rows(r#"[{"conversationId":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","conversationUrl":"https://chatgpt.com/c/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","response":""}]"#).unwrap();
        assert!(accepted(&rows).is_ok());
        assert!(accepted(&[]).is_err());
        let valid=[json!({"Role":"User","Text":"exact source"}),json!({"Role":"Assistant","Text":"done","Generating":false})];
        assert_eq!(result(&valid,"exact source").unwrap(),"done");
        let later=[json!({"Role":"User","Text":"exact source"}),json!({"Role":"Assistant","Text":"correct","Generating":false}),
            json!({"Role":"User","Text":"different request"}),json!({"Role":"Assistant","Text":"wrong","Generating":false})];
        assert_eq!(result(&later,"exact source").unwrap(),"correct");
        assert!(result(&[json!({"Role":"Assistant","Text":"premature","Generating":false})],"exact source").is_err());
        assert!(result(&[json!({"Role":"User","Text":"exact source"}),json!({"Role":"Assistant","Text":"unfinished","Generating":true})],"exact source").is_err());
    }
    #[test]fn parent_admission_requires_a_real_active_dispatch_task(){
        let dir=tempfile::tempdir().unwrap();
        let dbpath=dir.path().join("dispatch.db");
        let db=Connection::open(&dbpath).unwrap();
        db.execute_batch("CREATE TABLE tasks(id TEXT PRIMARY KEY,status TEXT NOT NULL);").unwrap();
        db.execute("INSERT INTO tasks(id,status) VALUES(?1,?2)",params!["tsk_001","in_progress"]).unwrap();
        let route=dir.path().join("qualification.json");
        fs::write(&route,json!({"dispatch_db":dbpath}).to_string()).unwrap();
        assert!(admit_dispatch_parent(&packet("opencli-test-5"),&route).is_ok());
        db.execute("UPDATE tasks SET status='cancelled' WHERE id='tsk_001'",[]).unwrap();
        assert!(admit_dispatch_parent(&packet("opencli-test-5"),&route).is_err());
        db.execute("DELETE FROM tasks",[]).unwrap();
        assert!(admit_dispatch_parent(&packet("opencli-test-5"),&route).is_err());
    }
    #[test]fn state_machine_parent_admission_uses_effective_dispatch_state(){
        let dir=tempfile::tempdir().unwrap();
        let dbpath=dir.path().join("dispatch.db");
        let db=Connection::open(&dbpath).unwrap();
        db.execute_batch("CREATE TABLE tasks(id TEXT PRIMARY KEY,status TEXT NOT NULL);
            CREATE TABLE task_overrides(task_id TEXT NOT NULL,field TEXT NOT NULL,value TEXT NOT NULL,
                PRIMARY KEY(task_id,field));
            INSERT INTO tasks VALUES('tsk_001','in_progress');").unwrap();
        let route=dir.path().join("qualification.json");
        fs::write(&route,json!({"dispatch_db":dbpath}).to_string()).unwrap();
        let task=packet("held-parent");
        assert!(admit_dispatch_parent(&task,&route).is_ok());
        for status in ["paused","held","on_hold","blocked","needs_approval","complete"," CANCELLED "] {
            db.execute("UPDATE tasks SET status=?1 WHERE id='tsk_001'",[status]).unwrap();
            assert!(admit_dispatch_parent(&task,&route).is_err(),"base state {status} must stop new submission");
        }
        db.execute("UPDATE tasks SET status='in_progress' WHERE id='tsk_001'",[]).unwrap();
        for (field,value) in [("status","paused"),("status","\"stopped\""),("hold","true"),("paused","1")] {
            db.execute("INSERT INTO task_overrides VALUES('tsk_001',?1,?2)",params![field,value]).unwrap();
            assert!(admit_dispatch_parent(&task,&route).is_err(),"{field}={value} must stop new submission");
            db.execute("DELETE FROM task_overrides",[]).unwrap();
        }
        // Dispatch's explicit current status replaces its older projected task status.
        db.execute_batch("UPDATE tasks SET status='done';
            INSERT INTO task_overrides VALUES('tsk_001','status','in_progress');").unwrap();
        assert!(admit_dispatch_parent(&task,&route).is_ok());
        db.execute("INSERT INTO task_overrides VALUES('tsk_001','hold','false')",[]).unwrap();
        assert!(admit_dispatch_parent(&task,&route).is_ok());
        db.execute("UPDATE task_overrides SET value='true' WHERE field='hold'",[]).unwrap();
        assert!(admit_dispatch_parent(&task,&route).is_err());
    }
    #[test]fn synchronous_reply_capture_is_scoped_to_completed_status(){
        let mut row=json!({"conversationId":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "conversationUrl":"https://chatgpt.com/c/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "response_status":"completed","response":"Original matched assistant"});
        let spec=packet("opencli-test-6");
        assert_eq!(accepted_with_reply(&[row.clone()],&spec).unwrap().2,
            Some("Original matched assistant".into()));
        row["response_status"]=json!("accepted_pending_collection");
        assert!(accepted_with_reply(&[row],&spec).unwrap().2.is_none());
    }
    #[test]fn exact_model_never_silently_downgrades(){
        let mut v=packet("opencli-test-4");v["requested_model"]=json!("GPT-6");
        assert!(normalize(&v).is_err());
        v["requested_power"]=json!("Pro");assert!(normalize(&v).is_ok());
        // The reply is accepted only with a picker readback of the exact model and power.
        let row=json!({"conversationId":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "conversationUrl":"https://chatgpt.com/c/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "response_status":"accepted_pending_collection","model_evidence":null});
        assert!(accepted_with_reply(&[row.clone()],&v).is_err());
        let mut wrong=row.clone();
        wrong["model_evidence"]=json!({"model_observed":"GPT-6","power_observed":"Standard"});
        assert!(accepted_with_reply(&[wrong],&v).is_err());
        let mut exact=row;
        exact["model_evidence"]=json!({"model_observed":"GPT-6","power_observed":"Pro","status_text":"Pro, 5 of 5."});
        assert_eq!(accepted_with_reply(&[exact],&v).unwrap().3["model"]["power_observed"],"Pro");
    }
    #[test]fn bridge_status_requires_the_exact_connected_profile(){
        let body=r#"{"ok":true,"daemonVersion":"1.8.8","profiles":[{"contextId":"szbfa6jf","extensionConnected":true}]}"#;
        let plain=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len());
        let v=parse_status_response(plain.as_bytes()).unwrap();
        assert!(profile_connected(&v,"szbfa6jf"));
        assert!(!profile_connected(&v,"other"));
        let chunked=format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",body.len());
        assert!(profile_connected(&parse_status_response(chunked.as_bytes()).unwrap(),"szbfa6jf"));
        assert!(parse_status_response(b"HTTP/1.1 403 Forbidden\r\n\r\n{\"ok\":false}").is_err());
        let empty=json!({"ok":true,"profiles":[]});
        assert!(!profile_connected(&empty,"szbfa6jf"));
    }
}
