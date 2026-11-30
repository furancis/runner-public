//! Native, atomic ingress to Runner's existing V3 scheduler, not a new executor.
use crate::{files::{hash_bytes, public},Result};
use serde_json::{json,Value};
use std::{io::Write,path::{Path,PathBuf},time::{Duration,Instant}};
#[derive(Clone)]pub struct Scheduler{pub root:PathBuf,native:Option<crate::native::NativeRuntime>}
pub fn checked_id(id:&str)->Result<&str>{
    if id.is_empty()||id.len()>120||!id.as_bytes()[0].is_ascii_alphanumeric()||!id.bytes().all(|c|c.is_ascii_alphanumeric()||b"._-".contains(&c)){
        return Err("invalid_job_id".into());}Ok(id)
}
// Match Python's json.dumps(sort_keys=True, ensure_ascii=False, separators=(',', ':')).
// Floats use Python's repr presentation thresholds and exponent padding. The
// fixture suite compares this against the incumbent's actual digest function.
fn python_float(n:&serde_json::Number)->Result<String>{
    let raw=n.to_string();if !raw.contains(['.','e','E']) {return Ok(raw);}
    let f=raw.parse::<f64>().map_err(|_|"invalid_json_number")?;
    if !f.is_finite(){return Err("non_finite_number".into());}
    let short=serde_json::Number::from_f64(f).ok_or("non_finite_number")?.to_string();
    let (sign,s)=if let Some(t)=short.strip_prefix('-'){("-",t)}else{("",short.as_str())};
    if f==0.0{return Ok(format!("{sign}0.0"));}
    let (mant,exp)=if let Some((a,b))=s.split_once(['e','E']){(a,b.parse::<i32>().map_err(|_|"bad_exponent")?)}else{(s,0)};
    let decimal=mant.find('.').unwrap_or(mant.len()) as i32;
    let mut digits=mant.replace('.',"");let leading=digits.bytes().take_while(|c|*c==b'0').count();
    digits.drain(..leading);let exponent=decimal+exp-leading as i32-1;
    while digits.len()>1&&digits.ends_with('0'){digits.pop();}
    if !(-4..16).contains(&exponent){
        let tail=if digits.len()>1{format!(".{}",&digits[1..])}else{String::new()};
        return Ok(format!("{sign}{}{tail}e{}{:02}",&digits[..1],if exponent<0{"-"}else{"+"},exponent.abs()));
    }
    let point=exponent+1;
    let body=if point<=0{format!("0.{}{}","0".repeat((-point) as usize),digits)}
        else if point as usize>=digits.len(){format!("{}{}.0",digits,"0".repeat(point as usize-digits.len()))}
        else{format!("{}.{}",&digits[..point as usize],&digits[point as usize..])};
    Ok(format!("{sign}{body}"))
}
pub fn canonical(value:&Value)->Result<String>{match value{
    Value::Null=>Ok("null".into()),Value::Bool(b)=>Ok(b.to_string()),Value::Number(n)=>python_float(n),
    Value::String(s)=>serde_json::to_string(s).map_err(|e|e.to_string()),
    Value::Array(a)=>Ok(format!("[{}]",a.iter().map(canonical).collect::<Result<Vec<_>>>()?.join(","))),
    Value::Object(o)=>{let mut keys:Vec<_>=o.keys().collect();keys.sort();let mut fields=Vec::with_capacity(keys.len());
        for k in keys{fields.push(format!("{}:{}",serde_json::to_string(k).map_err(|e|e.to_string())?,canonical(&o[k])?));}
        Ok(format!("{{{}}}",fields.join(",")))}
}}
pub fn digest(value:&Value)->Result<String>{Ok(hash_bytes(canonical(value)?.as_bytes()))}
fn read_json(path:&Path)->Result<Option<Value>>{match std::fs::read(path){
    Ok(bytes)=>serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes)).map(Some).map_err(|_|"partial_or_invalid_json".into()),
    Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Ok(None),Err(e)=>Err(e.to_string())}}
impl Scheduler{
 pub fn qualification(root:PathBuf,workers:usize)->Result<Self>{
    let native=crate::native::NativeRuntime::qualification(root.clone(),workers)?;
    Ok(Self{root,native:Some(native)})
 }
 #[cfg(target_os="linux")]
 pub fn qualification_with_authority(root:PathBuf,workers:usize,authority:crate::LinuxExecutionAuthority)->Result<Self>{
    let native=crate::native::NativeRuntime::qualification_with_authority(root.clone(),workers,authority)?;
    Ok(Self{root,native:Some(native)})
 }
 #[cfg(target_os="linux")]
 #[cfg(test)] pub(crate) fn native_runtime(&self)->Option<&crate::native::NativeRuntime>{self.native.as_ref()}
 #[cfg(target_os="linux")]
 pub(crate) fn requires_execution_authority(&self)->bool{self.native.as_ref().is_some_and(|n|n.requires_execution_authority())}
 pub fn production(root:PathBuf,workers:usize)->Result<Self>{
    let native=crate::native::NativeRuntime::production(root.clone(),workers)?;
    Ok(Self{root,native:Some(native)})
 }
 #[cfg(target_os="linux")]
 pub(crate) fn production_with_authority(root:PathBuf,workers:usize,authority:crate::LinuxExecutionAuthority)->Result<Self>{
    let native=crate::native::NativeRuntime::production_with_authority(root.clone(),workers,authority)?;
    Ok(Self{root,native:Some(native)})
 }
  #[cfg(target_os="linux")]
  pub(crate) fn require_workspace_task(&self,task:&str)->Result<()>{
    if let Some(native)=&self.native{native.require_workspace_task(task)?;}
    Ok(())
  }
 pub fn native_status(&self)->Option<Value>{self.native.as_ref().map(|n|n.status())}
 #[cfg(target_os="linux")]
 pub(crate) fn context_job(&self,id:&str,principal:&str)->Result<Value>{
    self.native.as_ref().ok_or("context_receive_native_journal_required")?.context_job(id,principal)
 }
  #[cfg(target_os="linux")]
  pub(crate) fn context_human_source(&self,id:&str,principal:&str)->Result<Value>{
    self.native.as_ref().ok_or("context_receive_native_journal_required")?.context_human_source(id,principal)
  }
  pub fn executor_health(&self)->Value{self.native.as_ref().map(|n|n.executor_health()).unwrap_or_else(||
      json!({"proven":false,"reason":"native_execution_owner_unavailable","scope":"native-job-admission-owned-exec-committed-receipt"}))}
 pub async fn tick_native(&self)->Result<()>{if let Some(n)=&self.native{n.ingest_inbox()?;n.tick().await?;}Ok(())}
 pub async fn shutdown_native(&self){if let Some(n)=&self.native{n.shutdown().await;}}

 pub fn new(root:PathBuf)->Result<Self>{for kind in ["inbox","outbox","archive"]{if !root.join(kind).is_dir(){return Err(format!("existing_scheduler_directory_missing:{kind}"));}}Ok(Self{root,native:None})}
 pub fn path(&self,kind:&str,id:&str)->Result<PathBuf>{checked_id(id)?;Ok(self.root.join(kind).join(format!("{id}.json")))}
 pub fn validate(job:&Value)->Result<()> {
    if job["version"]!=3{return Err("v3_required".into());}checked_id(job["id"].as_str().ok_or("job_id_required")?)?;
    for k in ["task","lane"]{if job[k].as_str().is_none_or(|s|s.trim().is_empty()){return Err(format!("nonempty_{k}_required"));}}
    if !job["read_only"].is_boolean(){return Err("explicit_read_only_required".into());}
    let touches=job["touches"].as_object().ok_or("explicit_touches_required")?;
    if touches.len()!=2||!touches.contains_key("read")||!touches.contains_key("write"){return Err("touches_requires_exactly_read_and_write".into());}
    for k in ["read","write"] {let paths=touches[k].as_array().ok_or("touches_arrays_required")?;
        if paths.iter().any(|x|x.as_str().is_none_or(|s|s.is_empty())){return Err("touches_paths_must_be_strings".into());}}
    if !job["resources"].as_array().is_some_and(|a|a.iter().all(Value::is_string)){return Err("explicit_resource_array_required".into());}
    let operations=job["operations"].as_array().ok_or("operations_array_required")?;
    if job["read_only"]==true && !touches["write"].as_array().unwrap().is_empty(){return Err("read_only_job_declares_writes".into());}
    if operations.is_empty() && job.get("control_action").is_none(){return Err("non_control_operations_required".into());}
    for operation in operations{if !["exec","read_file","write_file","apply_patch","git_status","git_diff","rpc"].contains(&operation["type"].as_str().unwrap_or("")){return Err("unsupported_operation_type".into());}}
    if job.get("control_action").is_some() && !["snapshot","cancel","pause_lane","resume_lane","cancel_lane","drain","resume_dispatch"].contains(&job["control_action"].as_str().unwrap_or("")){return Err("unsupported_control_action".into());}
    if let Some(action)=job["control_action"].as_str(){
        match action {
            "cancel"=>{checked_id(job["target_job_id"].as_str().ok_or("cancel_target_job_id_required")?)?;},
            "pause_lane"|"resume_lane"|"cancel_lane"=>{
                if job["target_lane"].as_str().is_none_or(|s|s.trim().is_empty()||s.len()>240||s.contains('\0')){return Err("control_target_lane_required".into());}
            },
            _=>{},
        }
    }
    crate::files::host_path(job["cwd"].as_str().ok_or("cwd_required")?)?;
    Ok(())
 }
 fn existing(&self,id:&str,expected:&str)->Result<bool>{let mut found=false;
    for kind in ["outbox","archive","inbox"]{let p=self.path(kind,id)?;let doc=match read_json(&p){
        Err(e)if kind=="outbox"&&e=="partial_or_invalid_json"=>{found=true;continue},v=>v?};
        if let Some(v)=doc{found=true;if v["id"]!=id{return Err("existing_job_identity_mismatch_no_replay".into());}
            let actual=if kind=="outbox"{v["job_sha256"].as_str().unwrap_or("").to_owned()}else{digest(&v)?};
            if actual!=expected{return Err("job_id_already_belongs_to_different_or_unbound_work".into());}}
    }Ok(found)
 }
 #[cfg(target_os="linux")]
 pub(crate) fn submit_resident_effect(&self,job:&Value,principal:&str)->Result<Value>{
    self.native.as_ref().ok_or("resident_repl_dispatch_authority_required")?.submit_resident_effect(job,principal)
 }
 pub fn submit(&self,job:&Value)->Result<Value>{if let Some(n)=&self.native{return n.submit(job);}Self::validate(job)?;
    let id=job["id"].as_str().unwrap();let hash=digest(job)?;let mut reused=self.existing(id,&hash)?;
    if !reused {let target=self.path("inbox",id)?;let temp=self.root.join("inbox").join(format!(".rust-mcp-{}.tmp",uuid::Uuid::new_v4()));
        let result=(||{let mut f=std::fs::OpenOptions::new().write(true).create_new(true).open(&temp).map_err(|e|e.to_string())?;
            f.write_all(&serde_json::to_vec_pretty(job).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;f.sync_all().map_err(|e|e.to_string())?;drop(f);
            match std::fs::hard_link(&temp,target){Ok(())=>Ok(()),Err(e)if e.kind()==std::io::ErrorKind::AlreadyExists=>{
                if !self.existing(id,&hash)?{return Err("concurrent_request_unresolved".into());}reused=true;Ok(())},Err(e)=>Err(e.to_string())}})();
        let _=std::fs::remove_file(temp);result?;
    }
    let mut v=self.result(id,Some(&hash))?;v["reused_request"]=json!(reused);Ok(v)
 }
 pub fn result(&self,id:&str,expected:Option<&str>)->Result<Value>{
    if let Some(n)=&self.native{let v=n.result(id)?;if v["terminal"]==true&&expected.is_some_and(|h|v["receipt"]["job_sha256"]!=h){return Err("receipt_hash_mismatch".into());}return Ok(v);}
    let mut partial=false;let receipt=match read_json(&self.path("outbox",id)?){Err(e)if e=="partial_or_invalid_json"=>{partial=true;None},r=>r?};
    if let Some(v)=receipt {if v["id"]!=id{return Err("receipt_identity_mismatch".into());}
        if expected.is_some_and(|h|v["job_sha256"]!=h){return Err("receipt_hash_mismatch".into());}
        let status=v["status"].as_str().unwrap_or("");
        if ["completed","failed","cancelled","canceled","rejected","interrupted","error"].contains(&status){
            let success=status=="completed"&&v["error"].is_null()&&v["operations"].as_array().is_some_and(|a|a.iter().all(|o|{
                o["error"].is_null()&&o["rpc_error"].is_null()&&(o["exit_code"].is_null()||o["exit_code"]==0)}));
            return Ok(public(json!({"job_id":id,"terminal":true,"success":success,"status":status,"receipt":v})));}
        partial=true;
    }
    let status=if partial{"result_pending"}else if self.path("inbox",id)?.exists(){"submitted"}else if self.path("archive",id)?.exists(){"receipt_unavailable"}else{"not_found"};
    Ok(json!({"job_id":id,"terminal":false,"success":false,"status":status,"note":"Reconcile this exact job ID. No automatic replay."}))
 }
 pub async fn wait(&self,id:&str,seconds:f64)->Result<Value>{if !seconds.is_finite()||!(0.0..=30.0).contains(&seconds){return Err("wait_seconds_must_be_0_to_30".into());}
    let deadline=Instant::now()+Duration::from_secs_f64(seconds);loop{
        let scheduling=self.tick_native().await;
        let mut v=self.result(id,None)?;
        if let Err(error)=scheduling {v["scheduler_error"]=json!(error);return Ok(v);}
        if v["terminal"]==true||Instant::now()>=deadline{return Ok(v);}
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
 }
 pub fn envelope(&self,id:&str)->Result<Option<Value>>{for k in ["inbox","archive"]{if let Some(v)=read_json(&self.path(k,id)?)?{return Ok(Some(v));}}Ok(None)}
 pub fn resident_pid(&self)->Result<u32>{let v=read_json(&self.root.join(".runner_heartbeat.json"))?.ok_or("resident_heartbeat_missing")?;
    v["pid"].as_u64().and_then(|p|u32::try_from(p).ok()).ok_or("resident_pid_missing".into())}
}
#[cfg(test)]mod tests {use super::*;
 #[test]fn unsafe_ids_rejected(){for s in ["","../x","/x","abc/x","_control"]{assert!(checked_id(s).is_err());}assert!(checked_id("runner.test-1").is_ok());}
 #[test]fn python_number_notation(){for (raw,want) in [("1e-6","1e-06"),("0.0001","0.0001"),("1e20","1e+20"),("1e15","1000000000000000.0"),("-0.0","-0.0")]{let v:Value=serde_json::from_str(raw).unwrap();assert_eq!(canonical(&v).unwrap(),want,"{raw}");}}
 #[test]fn dictionaries_sorted_and_unicode_preserved(){assert_eq!(canonical(&json!({"z":"🎵","a":[true,null]})).unwrap(),"{\"a\":[true,null],\"z\":\"🎵\"}");}
 #[test]fn atomic_submission_and_no_replay(){let root=tempfile::tempdir().unwrap();for k in ["inbox","outbox","archive"]{std::fs::create_dir(root.path().join(k)).unwrap();}
    let s=Scheduler::new(root.path().to_path_buf()).unwrap();let mut j=json!({"version":3,"id":"test-1","task":"human instruction","lane":"test","cwd":root.path(),"read_only":false,"touches":{"read":[],"write":[]},"resources":[],"operations":[{"type":"read_file","path":root.path().join("fixture.txt")}]});
    assert_eq!(s.submit(&j).unwrap()["reused_request"],false);assert_eq!(s.submit(&j).unwrap()["reused_request"],true);j["task"]=json!("different");assert!(s.submit(&j).is_err());}
}
