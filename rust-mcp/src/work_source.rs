//! Verbatim human-message admission. Caller text is checked against its actual source.
use crate::{Result, dot_contract::{HumanSource, require_human_source}};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fs, io::{BufRead, BufReader}, os::unix::fs::{MetadataExt, OpenOptionsExt}, path::{Path, PathBuf}};

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag="kind", rename_all="snake_case", deny_unknown_fields)]
pub enum WorkSource {
    Codex { source: HumanSource },
    Claude { source: HumanSource },
    Dot { dot_id: String, source: HumanSource },
}

/// Constructed only after an independent retained-source read. This is
/// attribution for one context note, not an execution grant or caller DTO.
#[derive(Clone)]
pub(crate) struct VerifiedContextSource {
    source_ref: String,
    instruction: String,
    evidence_ref: String,
    record: Value,
}
impl VerifiedContextSource {
    pub(crate) fn matches(&self, source_ref:&str, text:&str)->bool {
        self.source_ref==source_ref && self.instruction==text
            && self.record["text_sha256"]==crate::files::hash_bytes(text.as_bytes())
    }
    pub(crate) fn evidence_ref(&self)->&str { &self.evidence_ref }
    pub(crate) fn record(&self)->&Value { &self.record }
}

pub(crate) fn context_source_job(source_ref:&str)->Result<&str> {
    let id=source_ref.strip_prefix("runner:job:").and_then(|s|s.strip_suffix(":human-source"))
        .ok_or("context_human_source_reference_invalid")?;
    crate::scheduler::checked_id(id)
}

pub(crate) async fn verify_context_source(source_ref:String, retained:Value, text:String)->Result<VerifiedContextSource> {
    let home=std::env::var_os("HOME").map(PathBuf::from).ok_or("human_source_home_unavailable")?;
    verify_context_roots(source_ref,retained,text,&home.join(".codex/sessions"),&home.join(".claude/projects")).await
}

#[cfg(test)]
pub(crate) async fn verify_context_at(source_ref:String, retained:Value, text:String, root:&Path)->Result<VerifiedContextSource> {
    verify_context_roots(source_ref,retained,text,root,root).await
}

async fn verify_context_roots(source_ref:String, retained:Value, text:String, root:&Path, claude_root:&Path)->Result<VerifiedContextSource> {
    context_source_job(&source_ref)?;
    let source:WorkSource=serde_json::from_value(retained).map_err(|_|"human_source_invalid")?;
    let (kind,human)=match &source {
        WorkSource::Codex{source}=>("codex",source),
        WorkSource::Claude{source}=>("claude",source),
        WorkSource::Dot{source,..}=>("dot",source),
    };
    if human.instruction!=text {return Err("human_source_mismatch".into());}
    let evidence=match &source {
        WorkSource::Codex{source}=>{
            let (root,source)=(root.to_owned(),source.clone());
            tokio::task::spawn_blocking(move || codex_evidence(&root,&source)).await
                .map_err(|_|"human_source_read_failed")??
        },
        WorkSource::Claude{source}=>{
            let (root,source)=(claude_root.to_owned(),source.clone());
            tokio::task::spawn_blocking(move || claude_evidence(&root,&source)).await
                .map_err(|_|"human_source_read_failed")??
        },
        WorkSource::Dot{dot_id,source}=>{
            let (actual,evidence)=crate::dot_transport::Client::installed()?.human_source_with_evidence(dot_id,
                &source.conversation_id,source.message_id.as_deref().ok_or("human_source_required")?).await
                .map_err(String::from)?;
            require_human_source(source,&actual).map_err(|_|"human_source_mismatch")?;
            evidence
        },
    };
    let record=serde_json::json!({"schema":"runner-context-human-source-v1","source_ref":source_ref,
        "source_kind":kind,"conversation_id":human.conversation_id,"message_id":human.message_id,
        "instruction":text,"text_sha256":crate::files::hash_bytes(text.as_bytes()),"source_record":evidence});
    let evidence_ref=format!("urn:runner:context-human-source:{}",crate::scheduler::digest(&record)?);
    Ok(VerifiedContextSource{source_ref,instruction:text,evidence_ref,record})
}

fn retain_source_position(evidence:&mut Value, line:usize, record:&Value)->Result<()> {
    let position=serde_json::json!({"line":line,"record_sha256":crate::scheduler::digest(record)?,
        "timestamp":record.get("timestamp").filter(|v|v.is_string() || v.is_number())});
    let count=evidence["matching_records"].as_u64().unwrap_or(0);
    if count==0 {evidence["first"]=position.clone();}
    evidence["last"]=position;
    evidence["matching_records"]=serde_json::json!(count+1);
    Ok(())
}

pub(crate) fn schema()->Value {
    serde_json::json!({"description":"Optional legacy human_source provenance; not required for authenticated native Linux command, file or cancellation admission. Never invent or supply a placeholder; genuine authentication, task ownership and declared effects still govern execution. If used, it identifies an exact retained Dot, Claude or Codex human message, not an authority grant.",
        "oneOf":[
            {"type":"object","properties":{"kind":{"const":"codex"},"source":human_schema()},"required":["kind","source"],"additionalProperties":false},
            {"type":"object","properties":{"kind":{"const":"claude"},"source":human_schema()},"required":["kind","source"],"additionalProperties":false},
            {"type":"object","properties":{"kind":{"const":"dot"},"dot_id":{"type":"string"},"source":human_schema()},"required":["kind","dot_id","source"],"additionalProperties":false}
        ]})
}
fn human_schema()->Value {
    serde_json::json!({"type":"object","properties":{"instruction":{"type":"string"},"conversation_id":{"type":"string"},"message_id":{"type":"string"}},"required":["instruction","conversation_id","message_id"],"additionalProperties":false})
}

tokio::task_local! { static VERIFIED_JOB: String; }

pub(crate) fn require_current(job:&Value)->Result<()> {
    let digest=crate::scheduler::digest(job)?;
    VERIFIED_JOB.try_with(|actual| actual==&digest).unwrap_or(false)
        .then_some(()).ok_or("human_source_not_independently_verified".into())
}

#[cfg_attr(not(test),allow(dead_code))]
pub(crate) async fn verified<F:std::future::Future>(job:&Value, future:F)->Result<F::Output> {
    let home=std::env::var_os("HOME").map(PathBuf::from).ok_or("human_source_home_unavailable")?;
    verified_roots(job, &home.join(".codex/sessions"), &home.join(".claude/projects"), future).await
}

#[cfg(test)]
async fn verified_at<F:std::future::Future>(job:&Value, root:&Path, future:F)->Result<F::Output> {
    verified_roots(job,root,root,future).await
}

async fn verified_roots<F:std::future::Future>(job:&Value, root:&Path, claude_root:&Path, future:F)->Result<F::Output> {
    let source:WorkSource=serde_json::from_value(job.get("human_source").cloned().ok_or("human_source_required")?)
        .map_err(|_|"human_source_invalid")?;
    match source {
        WorkSource::Codex{source}=>{
            let root=root.to_owned();
            tokio::task::spawn_blocking(move || verify_codex(&root,&source)).await
                .map_err(|_|"human_source_read_failed")??;
        },
        WorkSource::Claude{source}=>{
            let root=claude_root.to_owned();
            tokio::task::spawn_blocking(move || verify_claude(&root,&source)).await
                .map_err(|_|"human_source_read_failed")??;
        },
        WorkSource::Dot{dot_id,source}=>{
            // The transport reads existing auth in-process. No browser/login or send.
            let actual=crate::dot_transport::Client::installed()?.human_source(&dot_id,
                &source.conversation_id,source.message_id.as_deref().ok_or("human_source_required")?).await
                .map_err(String::from)?;
            require_human_source(&source,&actual).map_err(|_|"human_source_mismatch")?;
        },
    }
    Ok(VERIFIED_JOB.scope(crate::scheduler::digest(job)?,future).await)
}

fn collect(root:&Path, prefix:&str, suffix:&str, found:&mut Vec<PathBuf>)->Result<()> {
    let metadata=fs::symlink_metadata(root).map_err(|_|"human_source_store_unavailable")?;
    if metadata.is_symlink() || metadata.uid()!=unsafe{libc::geteuid()} || !metadata.is_dir() {
        return Err("human_source_owned_store_required".into());
    }
    for entry in fs::read_dir(root).map_err(|_|"human_source_store_unavailable")? {
        let entry=entry.map_err(|_|"human_source_store_unavailable")?;
        let kind=entry.file_type().map_err(|_|"human_source_store_unavailable")?;
        if kind.is_dir(){collect(&entry.path(),prefix,suffix,found)?;}
        else if kind.is_file() && entry.file_name().to_str().is_some_and(|s|s.starts_with(prefix)&&s.ends_with(suffix)) {
            found.push(entry.path());
        }
    }
    Ok(())
}

// Harness-generated context is distinct from the human instruction.
fn is_codex_injected(text:&str)->bool {
    let text=text.trim_start();
    text.starts_with("# AGENTS.md instructions for ") || text.starts_with("<environment_context>")
        || text.starts_with("<system-reminder>")
}
fn is_claude_nonhuman(record:&Value, text:&str)->bool {
    let text=text.trim_start();
    ["isCompactSummary", "isSidechain", "isMeta", "isVisibleInTranscriptOnly"].iter().any(|key| record[*key]==true)
        || text.starts_with("<system-reminder>")
        || text.starts_with("<local-command-caveat>") || text.starts_with("<local-command-stdout>")
        || text.starts_with("<local-command-stderr>") || text.starts_with("<command-name>")
}

fn verify_codex(root:&Path, source:&HumanSource)->Result<()> {
    codex_evidence(root,source).map(|_|())
}

fn codex_evidence(root:&Path, source:&HumanSource)->Result<Value> {
    let id=uuid::Uuid::parse_str(&source.conversation_id).map_err(|_|"human_source_codex_conversation_invalid")?;
    if id.to_string()!=source.conversation_id {return Err("human_source_codex_conversation_invalid".into());}
    require_human_source(source,source).map_err(|_|"human_source_required")?;
    let mut files=Vec::new();collect(root,"rollout-",&format!("-{}.jsonl",source.conversation_id),&mut files)?;
    if files.len()!=1{return Err("human_source_codex_conversation_missing_or_ambiguous".into());}
    let file=fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK).open(&files[0])
        .map_err(|_|"human_source_codex_unavailable")?;
    let metadata=file.metadata().map_err(|_|"human_source_codex_unavailable")?;
    if !metadata.is_file() || metadata.uid()!=unsafe{libc::geteuid()} {return Err("human_source_codex_unavailable".into());}
    let mut session=false;
    let mut matched:Option<String>=None;
    let mut evidence=serde_json::json!({"store":"codex_sessions","matching_records":0});
    for (index,line) in BufReader::new(file).lines().enumerate(){
        let line=line.map_err(|_|"human_source_codex_unavailable")?;
        // A concurrently appended last partial record is not a different message.
        let Ok(record)=serde_json::from_str::<Value>(&line) else{continue};
        if record["type"]=="session_meta" {
            if record["payload"]["id"]!=source.conversation_id{return Err("human_source_codex_session_mismatch".into());}
            let metadata=&record["payload"];
            if metadata["source"]=="exec" || metadata["originator"]=="codex_exec"
                || metadata["source"]=="subagent" || metadata["source"].get("subagent").is_some() {
                return Err("human_source_codex_automated_session_ineligible".into());
            }
            session=true;
            evidence["session_meta_sha256"]=serde_json::json!(crate::scheduler::digest(metadata)?);
        }
        if !session {continue;}
        let payload=&record["payload"];
        let text=if record["type"]=="event_msg" && payload["type"]=="user_message" {
            payload["message"].as_str().map(str::to_owned)
        } else if record["type"]=="response_item" && payload["type"]=="message" && payload["role"]=="user" {
            payload["content"].as_array().filter(|items|!items.is_empty()).and_then(|items| {
                let mut text=String::new();
                for item in items {
                    if item["type"]!="input_text" {return None;}
                    text.push_str(item["text"].as_str()?);
                }
                Some(text)
            })
        } else {None};
        if let Some(text)=text {
            if is_codex_injected(&text) {continue;}
            let message_id=format!("sha256:{}",crate::files::hash_bytes(text.as_bytes()));
            let response_id=if record["type"]=="response_item" {payload["id"].as_str()} else {None};
            if source.message_id.as_deref()==Some(&message_id) ||
                response_id.is_some_and(|id|source.message_id.as_deref()==Some(id)) {
                if matched.as_ref().is_some_and(|old|old!=&text){return Err("human_source_codex_message_ambiguous".into());}
                matched=Some(text);
                retain_source_position(&mut evidence,index+1,&record)?;
            }
        }
    }
    let text=matched.ok_or("human_source_codex_message_not_found")?;
    let actual=HumanSource{instruction:text,conversation_id:source.conversation_id.clone(),message_id:source.message_id.clone()};
    require_human_source(source,&actual).map_err(|_|"human_source_mismatch")?;
    Ok(evidence)
}

fn verify_claude(root:&Path, source:&HumanSource)->Result<()> {
    claude_evidence(root,source).map(|_|())
}

fn claude_evidence(root:&Path, source:&HumanSource)->Result<Value> {
    let id=uuid::Uuid::parse_str(&source.conversation_id).map_err(|_|"human_source_claude_conversation_invalid")?;
    if id.to_string()!=source.conversation_id{return Err("human_source_claude_conversation_invalid".into());}
    require_human_source(source,source).map_err(|_|"human_source_required")?;
    let message_id=source.message_id.as_deref().ok_or("human_source_required")?;
    let parsed=uuid::Uuid::parse_str(message_id).map_err(|_|"human_source_claude_message_invalid")?;
    if parsed.to_string()!=message_id{return Err("human_source_claude_message_invalid".into());}
    let mut files=Vec::new();collect(root,&format!("{}.jsonl",source.conversation_id),&format!("{}.jsonl",source.conversation_id),&mut files)?;
    if files.len()!=1{return Err("human_source_claude_conversation_missing_or_ambiguous".into());}
    let file=fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK).open(&files[0]).map_err(|_|"human_source_claude_unavailable")?;
    let metadata=file.metadata().map_err(|_|"human_source_claude_unavailable")?;
    if !metadata.is_file() || metadata.uid()!=unsafe{libc::geteuid()} {return Err("human_source_claude_unavailable".into());}
    let mut matched:Option<String>=None;
    let mut evidence=serde_json::json!({"store":"claude_projects","matching_records":0});
    for (index,line) in BufReader::new(file).lines().enumerate(){
        let line=line.map_err(|_|"human_source_claude_unavailable")?;
        let Ok(record)=serde_json::from_str::<Value>(&line) else{continue};
        if record["uuid"]!=message_id {continue;}
        if record["sessionId"]!=source.conversation_id{return Err("human_source_claude_session_mismatch".into());}
        if record["type"]!="user" || record["message"]["role"]!="user" {continue;}
        let content=&record["message"]["content"];
        let text=if let Some(s)=content.as_str(){Some(s.to_owned())}else{
            content.as_array().filter(|a|!a.is_empty()).and_then(|a|{
                let mut text=String::new();
                for item in a {if item["type"]!="text" {return None;}text.push_str(item["text"].as_str()?);}
                Some(text)
            })
        };
        if let Some(text)=text {
            if is_claude_nonhuman(&record, &text) {continue;}
            if matched.as_ref().is_some_and(|old|old!=&text){return Err("human_source_claude_message_ambiguous".into());}
            matched=Some(text);
            retain_source_position(&mut evidence,index+1,&record)?;
        }
    }
    let actual=HumanSource{instruction:matched.ok_or("human_source_claude_message_not_found")?,conversation_id:source.conversation_id.clone(),message_id:source.message_id.clone()};
    require_human_source(source,&actual).map_err(|_|"human_source_mismatch")?;
    Ok(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_reference_is_an_existing_job_locator_not_a_path_or_provider_id() {
        assert_eq!(context_source_job("runner:job:sender-origin-1:human-source").unwrap(),"sender-origin-1");
        for reference in ["/tmp/transcript.jsonl","chatgpt:invented-message","runner:job:../other:human-source",
            "runner:job:sender-origin-1","runner:job:sender-origin-1:human-source:extra"] {
            assert!(context_source_job(reference).is_err());
        }
    }

    #[tokio::test]
    async fn context_relay_requires_the_exact_independent_record_and_retains_its_chronology() {
        let (temp,source)=fixture();
        let path=temp.path().join(format!("rollout-test-{}.jsonl",source.conversation_id));
        let mut rows:Vec<Value>=fs::read_to_string(&path).unwrap().lines().map(|line|serde_json::from_str(line).unwrap()).collect();
        rows[1]["timestamp"]=serde_json::json!("2026-11-09T12:34:56Z");
        fs::write(&path,rows.iter().map(Value::to_string).collect::<Vec<_>>().join("\n")).unwrap();
        let retained=serde_json::to_value(WorkSource::Codex{source:source.clone()}).unwrap();
        let reference="runner:job:separate-sender-job:human-source";
        let verified=verify_context_at(reference.into(),retained.clone(),source.instruction.clone(),temp.path()).await.unwrap();
        assert!(verified.matches(reference,&source.instruction));
        assert!(!verified.matches("runner:job:another-job:human-source",&source.instruction));
        assert!(!verified.matches(reference,"Different words"));
        assert_eq!(verified.record()["source_record"]["first"]["timestamp"],"2026-11-09T12:34:56Z");
        assert_eq!(verified.record()["source_record"]["first"]["record_sha256"],crate::scheduler::digest(&rows[1]).unwrap());
        assert_eq!(verified.record()["source_record"]["first"]["line"],2);
        assert!(verify_context_at(reference.into(),retained.clone(),"Different words".into(),temp.path()).await.is_err());
        // Keeping the caller's source fields unchanged cannot override an
        // independently changed retained record or promote an assistant row.
        rows[1]["payload"]["type"]=serde_json::json!("agent_message");
        fs::write(&path,rows.iter().map(Value::to_string).collect::<Vec<_>>().join("\n")).unwrap();
        assert!(verify_context_at(reference.into(),retained,source.instruction,temp.path()).await.is_err());
    }

    #[tokio::test]
    async fn context_claude_relay_cannot_claim_a_compaction_summary_or_a_chatgpt_source_api() {
        let (temp,source,mut row,path)=claude_fixture();
        let retained=serde_json::to_value(WorkSource::Claude{source:source.clone()}).unwrap();
        let reference="runner:job:sender-origin:human-source";
        let verified=verify_context_at(reference.into(),retained.clone(),source.instruction.clone(),temp.path()).await.unwrap();
        assert_eq!(verified.record()["source_kind"],"claude");
        assert_eq!(verified.record()["source_record"]["matching_records"],1);
        row["isCompactSummary"]=serde_json::json!(true);
        fs::write(path,row.to_string()).unwrap();
        assert!(verify_context_at(reference.into(),retained,source.instruction.clone(),temp.path()).await.is_err());
        let invented=serde_json::json!({"kind":"chatgpt","source":source});
        assert!(verify_context_at(reference.into(),invented,"claimed".into(),temp.path()).await.is_err());
    }
    fn fixture()->(tempfile::TempDir,HumanSource){
        let temp=tempfile::tempdir().unwrap();let conversation_id=uuid::Uuid::new_v4().to_string();
        let instruction="Delegate this exact work through Runner.\nKeep my wording.".to_owned();
        let source=HumanSource{instruction:instruction.clone(),conversation_id:conversation_id.clone(),message_id:Some(format!("sha256:{}",crate::files::hash_bytes(instruction.as_bytes())))};
        let records=[serde_json::json!({"type":"session_meta","payload":{"id":conversation_id,"source":"cli","originator":"codex_cli_rs"}}),serde_json::json!({"type":"event_msg","payload":{"type":"user_message","message":instruction}})];
        fs::write(temp.path().join(format!("rollout-test-{conversation_id}.jsonl")),records.iter().map(Value::to_string).collect::<Vec<_>>().join("\n")).unwrap();
        (temp,source)
    }
    #[test]
    fn actual_user_record_requires_verbatim_words_and_source_reference(){
        let (temp,source)=fixture();assert!(verify_codex(temp.path(),&source).is_ok());
        let mut changed=source.clone();changed.instruction="Do the work".into();assert_eq!(verify_codex(temp.path(),&changed).unwrap_err(),"human_source_mismatch");
        changed=source.clone();changed.message_id=None;assert_eq!(verify_codex(temp.path(),&changed).unwrap_err(),"human_source_required");
        changed=source.clone();changed.message_id=Some("sha256:invented".into());assert_eq!(verify_codex(temp.path(),&changed).unwrap_err(),"human_source_codex_message_not_found");
    }
    fn response_fixture(role:&str, contents:Vec<Value>)->(tempfile::TempDir,HumanSource){
        let temp=tempfile::tempdir().unwrap();let conversation_id=uuid::Uuid::new_v4().to_string();
        let instruction="Run this exact local task.\nKeep my words.".to_owned();
        let source=HumanSource{instruction,conversation_id:conversation_id.clone(),message_id:Some("msg_test_real".into())};
        let records=[serde_json::json!({"type":"session_meta","payload":{"id":conversation_id,"source":"cli","originator":"codex_cli_rs"}}),
            serde_json::json!({"type":"response_item","payload":{"type":"message","id":"msg_test_real","role":role,"content":contents}})];
        fs::write(temp.path().join(format!("rollout-test-{conversation_id}.jsonl")),records.iter().map(Value::to_string).collect::<Vec<_>>().join("\n")).unwrap();
        (temp,source)
    }
    #[test]
    fn retained_codex_response_user_message_requires_exact_source_and_role(){
        let parts=vec![serde_json::json!({"type":"input_text","text":"Run this exact local task.\nKeep my words."})];
        let (temp,source)=response_fixture("user",parts.clone());
        assert!(verify_codex(temp.path(),&source).is_ok());
        let mut altered=source.clone();altered.instruction.push('!');assert_eq!(verify_codex(temp.path(),&altered).unwrap_err(),"human_source_mismatch");
        altered=source.clone();altered.message_id=Some("msg_wrong".into());assert_eq!(verify_codex(temp.path(),&altered).unwrap_err(),"human_source_codex_message_not_found");
        for role in ["assistant","tool","developer"] {let (temp,source)=response_fixture(role,parts.clone());assert_eq!(verify_codex(temp.path(),&source).unwrap_err(),"human_source_codex_message_not_found");}
        let (temp,source)=response_fixture("user",vec![serde_json::json!({"type":"output_text","text":source.instruction})]);
        assert_eq!(verify_codex(temp.path(),&source).unwrap_err(),"human_source_codex_message_not_found");
    }
    #[test]
    fn retained_codex_only_rejects_conflicting_duplicate_identity(){
        use std::io::Write;
        let parts=vec![serde_json::json!({"type":"input_text","text":"Run this exact local task.\nKeep my words."})];
        let (temp,source)=response_fixture("user",parts);let path=temp.path().join(format!("rollout-test-{}.jsonl",source.conversation_id));
        let mut file=std::fs::OpenOptions::new().append(true).open(path).unwrap();
        let repeat=serde_json::json!({"type":"response_item","payload":{"type":"message","id":"msg_other","role":"user","content":[{"type":"input_text","text":source.instruction}]}});
        let mirror=serde_json::json!({"type":"event_msg","payload":{"type":"user_message","message":source.instruction}});
        writeln!(file,"\n{}\n{}",repeat,mirror).unwrap();
        assert!(verify_codex(temp.path(),&source).is_ok());
        let mut legacy=source.clone();legacy.message_id=Some(format!("sha256:{}",crate::files::hash_bytes(source.instruction.as_bytes())));
        assert!(verify_codex(temp.path(),&legacy).is_ok());
        let conflict=serde_json::json!({"type":"response_item","payload":{"type":"message","id":"msg_test_real","role":"user","content":[{"type":"input_text","text":"different exact words"}]}});
        writeln!(file,"{}",conflict).unwrap();
        assert_eq!(verify_codex(temp.path(),&source).unwrap_err(),"human_source_codex_message_ambiguous");
    }
    #[test]
    fn retained_codex_uses_all_input_text_parts_in_order(){
        let (temp,source)=response_fixture("user",vec![serde_json::json!({"type":"input_text","text":"Run this exact local task.\n"}),serde_json::json!({"type":"input_text","text":"Keep my words."})]);
        assert!(verify_codex(temp.path(),&source).is_ok());
    }
    #[test]
    fn assistant_message_is_never_a_human_source(){
        let (temp,source)=fixture();let path=temp.path().join(format!("rollout-test-{}.jsonl",source.conversation_id));
        let text=fs::read_to_string(&path).unwrap().replace("user_message","agent_message");fs::write(path,text).unwrap();
        assert_eq!(verify_codex(temp.path(),&source).unwrap_err(),"human_source_codex_message_not_found");
    }
    fn claude_fixture()->(tempfile::TempDir,HumanSource,Value,PathBuf){
        let temp=tempfile::tempdir().unwrap();let conversation_id=uuid::Uuid::new_v4().to_string();let message_id=uuid::Uuid::new_v4().to_string();
        let source=HumanSource{instruction:"Run my exact request.\nKeep these words.".into(),conversation_id:conversation_id.clone(),message_id:Some(message_id.clone())};
        let record=serde_json::json!({"type":"user","sessionId":conversation_id,"uuid":message_id,"message":{"role":"user","content":source.instruction}});
        let dir=temp.path().join("project");fs::create_dir(&dir).unwrap();let path=dir.join(format!("{}.jsonl",source.conversation_id));fs::write(&path,record.to_string()).unwrap();
        (temp,source,record,path)
    }
    #[test]
    fn claude_requires_real_user_session_message_and_verbatim_content(){
        let (temp,source,record,path)=claude_fixture();assert!(verify_claude(temp.path(),&source).is_ok());
        let mut changed=source.clone();changed.instruction.push('!');assert_eq!(verify_claude(temp.path(),&changed).unwrap_err(),"human_source_mismatch");
        changed=source.clone();changed.message_id=Some(uuid::Uuid::new_v4().to_string());assert_eq!(verify_claude(temp.path(),&changed).unwrap_err(),"human_source_claude_message_not_found");
        let mut mutated=record.clone();mutated["sessionId"]=serde_json::json!(uuid::Uuid::new_v4().to_string());fs::write(&path,mutated.to_string()).unwrap();assert_eq!(verify_claude(temp.path(),&source).unwrap_err(),"human_source_claude_session_mismatch");
        for (field,value) in [("type","assistant"),("role","assistant")] {let mut mutated=record.clone();if field=="type"{mutated["type"]=serde_json::json!(value)}else{mutated["message"]["role"]=serde_json::json!(value)};fs::write(&path,mutated.to_string()).unwrap();assert_eq!(verify_claude(temp.path(),&source).unwrap_err(),"human_source_claude_message_not_found");}
        let mut mutated=record.clone();mutated["message"]["content"]=serde_json::json!([{"type":"tool_result","content":source.instruction}]);fs::write(&path,mutated.to_string()).unwrap();assert_eq!(verify_claude(temp.path(),&source).unwrap_err(),"human_source_claude_message_not_found");
    }
    #[test]
    #[ignore = "reads one existing local Claude session record; does not print its content"]
    fn actual_claude_user_record_verifies_in_process(){
        let home=PathBuf::from(std::env::var_os("HOME").unwrap());let root=home.join(".claude/projects");
        let conversation_id="da75efea-ab09-4757-9a39-2095ca451da1";let message_id="ed25ec88-37db-4d71-a4bc-5879f582bbf1";
        let file=root.join("-home-issa-arch-Documents-Dev").join(format!("{conversation_id}.jsonl"));
        let line=BufReader::new(fs::File::open(file).unwrap()).lines().map(|l|l.unwrap()).filter_map(|l|serde_json::from_str::<Value>(&l).ok()).find(|r|r["uuid"]==message_id).unwrap();
        let instruction=line["message"]["content"].as_str().unwrap().to_owned();
        let source=HumanSource{instruction,conversation_id:conversation_id.into(),message_id:Some(message_id.into())};
        assert_eq!(verify_claude(&root,&source).unwrap_err(),"human_source_claude_message_not_found");
        eprintln!("actual_claude_compaction_rejected sha256={}",crate::files::hash_bytes(source.instruction.as_bytes()));
    }
    #[test]
    #[ignore = "reads metadata from one existing automated Codex session"]
    fn actual_codex_exec_handoff_is_ineligible(){
        let home=PathBuf::from(std::env::var_os("HOME").unwrap());
        let source=HumanSource{instruction:"synthetic".into(),conversation_id:"01a1b50a-e2dd-7c12-bb41-dac562e8f935".into(),message_id:Some("msg_01a1b50a-ee60-70f2-a67d-23fb063afe2e".into())};
        assert_eq!(verify_codex(&home.join(".codex/sessions"),&source).unwrap_err(),"human_source_codex_automated_session_ineligible");
    }
    #[test]
    fn codex_automated_sessions_are_ineligible_independently_of_exact_message(){
        for (field,value) in [("source",serde_json::json!("exec")),("originator",serde_json::json!("codex_exec")),
            ("source",serde_json::json!("subagent")),("source",serde_json::json!({"subagent":{"thread_spawn":{}}}))] {
            let (temp,source)=fixture();let path=temp.path().join(format!("rollout-test-{}.jsonl",source.conversation_id));
            let mut records:Vec<Value>=fs::read_to_string(&path).unwrap().lines().map(|line|serde_json::from_str(line).unwrap()).collect();
            records[0]["payload"][field]=value;fs::write(path,records.iter().map(Value::to_string).collect::<Vec<_>>().join("\n")).unwrap();
            assert_eq!(verify_codex(temp.path(),&source).unwrap_err(),"human_source_codex_automated_session_ineligible");
        }
    }
    #[test]
    fn codex_rejects_injected_context_and_session_mismatch(){
        for text in ["# AGENTS.md instructions for /tmp\nsynthetic", "<environment_context>synthetic</environment_context>", "  \n<system-reminder>synthetic</system-reminder>", " \n<environment_context>synthetic"] {
            let (temp,mut source)=response_fixture("user",vec![serde_json::json!({"type":"input_text","text":text})]);
            source.instruction=text.into();assert_eq!(verify_codex(temp.path(),&source).unwrap_err(),"human_source_codex_message_not_found");
        }
        let (temp,source)=fixture();let path=temp.path().join(format!("rollout-test-{}.jsonl",source.conversation_id));
        let data=fs::read_to_string(&path).unwrap().replacen(&source.conversation_id,&uuid::Uuid::new_v4().to_string(),1);fs::write(path,data).unwrap();
        assert_eq!(verify_codex(temp.path(),&source).unwrap_err(),"human_source_codex_session_mismatch");
    }
    #[test]
    fn claude_rejects_nonhuman_metadata_and_command_output(){
        let (temp,mut source,record,path)=claude_fixture();
        for flag in ["isCompactSummary","isSidechain","isMeta","isVisibleInTranscriptOnly"] {
            let mut changed=record.clone();changed[flag]=true.into();fs::write(&path,changed.to_string()).unwrap();
            assert_eq!(verify_claude(temp.path(),&source).unwrap_err(),"human_source_claude_message_not_found");
        }
        for text in ["<local-command-caveat>synthetic", "<local-command-stdout>synthetic", "<local-command-stderr>synthetic", "<command-name>synthetic", " \n<local-command-stdout>synthetic", " \n<system-reminder>synthetic</system-reminder>"] {
            let mut changed=record.clone();changed["message"]["content"]=text.into();source.instruction=text.into();fs::write(&path,changed.to_string()).unwrap();
            assert_eq!(verify_claude(temp.path(),&source).unwrap_err(),"human_source_claude_message_not_found");
        }
    }
    #[tokio::test]
    async fn caller_source_fields_cannot_forge_the_admission_scope(){
        let job=serde_json::json!({"human_source":{"kind":"codex","source":{"instruction":"claimed","conversation_id":"claimed","message_id":"claimed"}}});
        assert_eq!(require_current(&job).unwrap_err(),"human_source_not_independently_verified");
        VERIFIED_JOB.scope(crate::scheduler::digest(&job).unwrap(),async{
            assert!(require_current(&job).is_ok());let mut changed=job.clone();changed["task"]=serde_json::json!("other");assert!(require_current(&changed).is_err());
        }).await;
    }

    #[tokio::test]
    async fn native_authority_gate_requires_the_verified_exact_job() {
        let (temp,source)=fixture();
        let authority=crate::LinuxExecutionAuthority::from_host(temp.path().join("unused.db"),
            "/unused/python".into(),temp.path().join("unused.py"),"task".into(),None,
            || Err("owner_reached".into())).unwrap().with_human_source_admission();
        let runtime_root=temp.path().join("runtime");fs::create_dir(&runtime_root).unwrap();
        let runtime=crate::native::NativeRuntime::qualification_with_authority(runtime_root,0,authority).unwrap();
        let mut job=serde_json::json!({"version":3,"id":"job","task":"work","lane":"test",
            "cwd":temp.path(),"read_only":false,"touches":{"read":[],"write":[temp.path().join("effect")]},"resources":[],
            "operations":[{"type":"write_file","path":temp.path().join("effect"),"content":"x"}]});
        assert_eq!(runtime.submit(&job).unwrap_err(),"human_source_not_independently_verified");
        assert_eq!(verified_at(&job,temp.path(),async {}).await.unwrap_err(),"human_source_required");
        job["human_source"]=serde_json::to_value(WorkSource::Codex{source:source.clone()}).unwrap();
        let error=verified_at(&job,temp.path(),async { runtime.submit(&job).unwrap_err() }).await.unwrap();
        assert_eq!(error,"owner_reached");
        let mut altered=job.clone();altered["human_source"]["source"]["instruction"]=serde_json::json!("paraphrase");
        assert_eq!(verified_at(&altered,temp.path(),async {}).await.unwrap_err(),"human_source_mismatch");
        assert!(!temp.path().join("effect").exists());
    }
}
