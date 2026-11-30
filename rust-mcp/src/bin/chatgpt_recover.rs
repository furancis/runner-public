//! Native offline recovery of an accepted ChatGPT worker from ORIGINAL Runner V3
//! observation receipts. No browser, login, credential, API, retry or secondary task authority.
//! Preserves a durable original response when the OpenCLI browser tab lease later expires.
#![cfg_attr(windows, windows_subsystem = "windows")]
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{env, fs, path::Path, time::Duration};

type R<T> = Result<T, String>;
fn err(e:impl std::fmt::Display)->String {e.to_string()}
fn str_field<'a>(v:&'a Value, key:&str)->R<&'a str> {
    v[key].as_str().filter(|s|!s.is_empty()).ok_or_else(||format!("missing_{key}"))
}
fn digest(s:&str)->String {hex::encode(Sha256::digest(s.as_bytes()))}
fn checked_id(id:&str)->R<&str> {
    if id.is_empty()||id.len()>120||!id.as_bytes()[0].is_ascii_alphanumeric()
        ||!id.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)) {
            return Err("invalid_original_receipt_id".into());
    }
    Ok(id)
}
fn load_receipt(outbox:&Path,id:&str)->R<Value> {
    checked_id(id)?;
    let p=outbox.join(format!("{id}.json"));
    let v:Value=serde_json::from_slice(&fs::read(&p).map_err(|_|format!("original_receipt_unavailable:{id}"))?)
        .map_err(|_|format!("original_receipt_corrupt:{id}"))?;
    if v["id"]!=id || v["status"]!="completed" || !v["error"].is_null() {
        return Err(format!("original_receipt_not_successful:{id}"));
    }
    let ops=v["operations"].as_array().filter(|a|a.len()==1).ok_or("original_receipt_operation_count")?;
    if ops[0]["exit_code"]!=0 || !ops[0]["error"].is_null() {
        return Err(format!("original_receipt_effect_failed:{id}"));
    }
    Ok(v)
}
fn stdout_json(v:&Value)->R<Value> {
    let text=str_field(&v["operations"][0],"stdout")?;
    serde_json::from_str(text.trim()).map_err(|_|"original_receipt_stdout_invalid".into())
}
fn normalize(text:&str)->String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}
fn reconstructed_prompt(v:&Value)->R<String> {
    let mut p=format!(
        "Delegated ChatGPT worker. Correlation: {}\nProject: {}\nLane: {}\nParent Dispatch task: {}\n\nExact originating human instruction(s), in order:\n",
        str_field(v,"correlation_id")?,str_field(v,"project_name")?,
        str_field(v,"lane")?,str_field(v,"parent_task_id")?
    );
    let messages=v["human_source"].as_array().filter(|a|!a.is_empty()).ok_or("source_messages_missing")?;
    for m in messages {
        p.push_str(&format!("\nSOURCE {}\n{}\n",str_field(m,"source_id")?,str_field(m,"text")?));
    }
    p.push_str("\nAssignment (secondary to the human instructions above):\n");
    p.push_str(str_field(v,"assignment")?);
    p.push_str("\n\nKeep the same task scope and constraints. Do not create more workers or independently spend API credits. Return your result with evidence and concrete artifact locations. Do not claim to have run a tool you did not run.");
    Ok(p)
}
fn valid_original_url(url:&str,id:&str)->bool {
    let prefix="https://chatgpt.com/";
    if !url.starts_with(prefix) || url.contains(['?','#','@','\\']) {return false;}
    let suffix=format!("/c/{id}");
    url.ends_with(&suffix) && !url[prefix.len()..].contains("//")
}
fn observed_assistant(text:&str)->R<String> {
    let marker="ChatGPT said:\n";
    let original=text.rsplit_once(marker).ok_or("original_assistant_header_missing")?.1;
    let answer=original.split("ChatGPT can make mistakes.").next().unwrap_or("").trim();
    if answer.len()<120 {return Err("original_assistant_response_short_or_missing".into());}
    Ok(answer.to_string())
}
fn assert_resource(receipt:&Value,resource:&str)->R<()> {
    if !receipt["resources"].as_array().is_some_and(|list|list.iter().any(|x|x==resource)) {
        return Err("original_receipt_resource_identity_mismatch".into());
    }
    Ok(())
}
fn run(args:&[String])->R<Value> {
    if args.len()!=6 {
        return Err("usage: chatgpt_recover JOURNAL_DIR CORRELATION_ID RUNNER_OUTBOX ORIGINAL_SUBMIT_ID UI_OBSERVATION_ID PROMPT_MATCH_ID".into());
    }
    let journal=Path::new(&args[0]);
    let id=checked_id(&args[1])?;
    let outbox=Path::new(&args[2]);
    let mut db=Connection::open_with_flags(journal.join("opencli-chatgpt.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(|_|"original_chatgpt_journal_missing")?;
    db.busy_timeout(Duration::from_secs(3)).map_err(err)?;
    let has_prompt=db.prepare("SELECT 1 FROM pragma_table_info('attempts') WHERE name='outbound_prompt'")
        .map_err(err)?.exists([]).map_err(err)?;
    let query=if has_prompt {
        "SELECT state,spec,conversation_id,conversation_url,fingerprint,outbound_prompt FROM attempts WHERE correlation=?1"
    }else{"SELECT state,spec,conversation_id,conversation_url,fingerprint,NULL FROM attempts WHERE correlation=?1"};
    let row:Option<(String,String,String,String,String,Option<String>)>=db.query_row(query,
        params![id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))
    ).optional().map_err(err)?;
    let (state,spec_json,conv_id,conv_url,fingerprint,outbound_prompt)=row.ok_or("original_attempt_unknown")?;
    if state=="completed" {
        let result:String=db.query_row("SELECT response FROM attempts WHERE correlation=?1",params![id],|r|r.get(0)).map_err(err)?;
        return Ok(json!({"correlation_id":id,"status":"completed","reused":true,
            "response_sha256":digest(&result),"conversation_url":conv_url}));
    }
    if state!="accepted"{return Err("original_attempt_not_accepted_no_adoption".into());}
    let spec:Value=serde_json::from_str(&spec_json).map_err(|_|"original_spec_corrupted")?;
    if spec["correlation_id"]!=id || !valid_original_url(&conv_url,&conv_id) {
        return Err("original_journal_conversation_identity_invalid".into());
    }
    let submission=load_receipt(outbox,&args[3])?;
    let observed=load_receipt(outbox,&args[4])?;
    let matched=load_receipt(outbox,&args[5])?;
    let submit_out=stdout_json(&submission)?;
    let observation=stdout_json(&observed)?;
    let match_out=stdout_json(&matched)?;
    if submit_out["correlation_id"]!=id || submit_out["state"]!="accepted"
        || submit_out["conversation_id"]!=conv_id || submit_out["conversation_url"]!=conv_url
        || submit_out["fingerprint"]!=fingerprint {
        return Err("original_submitted_attempt_evidence_mismatch".into());
    }
    let shown_url=str_field(&observation,"url")?;
    if shown_url!=conv_url{return Err("observed_chatgpt_conversation_does_not_match_accepted_job".into());}
    if !match_out["match"].as_bool().unwrap_or(false) || match_out["domLen"]!=match_out["expectedLen"]
        ||match_out["firstMismatchIndex"]!=match_out["expectedLen"] {
        return Err("exact_original_human_prompt_not_observed".into());
    }
    // Match what this attempt actually sent, even if installed standing text changed.
    // Only legacy rows without a frozen prompt use the original task-only format.
    let prompt=match outbound_prompt {
        Some(text) if !text.trim().is_empty()=>text,
        Some(_)=>return Err("original_outbound_prompt_invalid".into()),
        None=>reconstructed_prompt(&spec)?,
    };
    let norm_len=normalize(&prompt).encode_utf16().count() as u64;
    if match_out["expectedLen"].as_u64()!=Some(norm_len) {
        return Err("human_instruction_source_length_mismatch".into());
    }
    let browser_claims=submission["resources"].as_array().ok_or("submit_resources_missing")?
        .iter().filter_map(Value::as_str).filter(|s|s.starts_with("browser:opencli-")).collect::<Vec<_>>();
    if browser_claims.len()!=1{return Err("original_browser_resource_not_unique".into());}
    let browser_resource=browser_claims[0];
    assert_resource(&observed,browser_resource)?;
    assert_resource(&matched,browser_resource)?;
    let submitted=str_field(&submission,"finished_at")?;
    if str_field(&observed,"started_at")? < submitted ||
       str_field(&matched,"started_at")? < submitted {
        return Err("observations_predate_original_submission".into());
    }
    let main=str_field(&observation,"lastMain")?;
    let response=observed_assistant(main)?;
    if !response.contains(id) {
        return Err("original_response_missing_correlation_marker".into());
    }
    let transaction=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(err)?;
    let changed=transaction.execute(
        "UPDATE attempts SET state='completed',response=?1,error=NULL,changed_at=CURRENT_TIMESTAMP \
         WHERE correlation=?2 AND state='accepted' AND conversation_id=?3 AND fingerprint=?4",
        params![response,id,conv_id,fingerprint]
    ).map_err(err)?;
    if changed!=1{return Err("concurrent_attempt_changed_recheck_original".into());}
    transaction.commit().map_err(err)?;
    Ok(json!({
      "correlation_id":id,"status":"completed","recovered_from_original_runner_receipts":true,
      "conversation_url":conv_url,"response_sha256":digest(&response),
      "response":response,
      "submit_job_id":args[3],"observation_job_id":args[4],"source_match_job_id":args[5],
      "observation_job_sha256":observed["job_sha256"],
      "source_match_job_sha256":matched["job_sha256"],
      "note":"Original authenticated ChatGPT DOM observation, not a newly submitted prompt"
    }))
}
fn main(){
    let args=env::args().skip(1).collect::<Vec<_>>();
    match run(&args) {
        Ok(v)=>println!("{}",v),
        Err(e)=>{eprintln!("{}",json!({"error":e}));std::process::exit(1)}
    }
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn parse_original_assistant_without_tail(){
        let s="You said:\nexact\nChatGPT said:\nVerified direct Runner round trip with machine_read_text and complete result.\nThis worker used native-rust-mcp with original receipt proof.\nChatGPT can make mistakes. Check important info.";
        assert!(observed_assistant(s).unwrap().contains("native-rust-mcp"));
        assert!(observed_assistant("Unrelated page").is_err());
    }
    #[test]fn reject_bad_receipt_paths_and_urls(){
        assert!(checked_id("../unsafe").is_err());
        assert!(checked_id("valid-job-id").is_ok());
        let uuid="6ad0802d-e26c-8331-92b7-f59fc64d58a8";
        assert!(valid_original_url(&format!("https://chatgpt.com/g/g-p-example/c/{uuid}"),uuid));
        assert!(!valid_original_url("https://evil.com/c/6ad0802d-e26c-8331-92b7-f59fc64d58a8",uuid));
        assert!(!valid_original_url("https://chatgpt.com/c/6ad0802d-e26c-8331-92b7-f59fc64d58a8?x=1",uuid));
    }
    #[test]fn expected_prompt_is_exact_and_ordered(){
        let v=json!({"correlation_id":"test-1","project_name":"Dev / Runner",
            "lane":"research","parent_task_id":"tsk_123","assignment":"Inspect",
            "human_source":[{"source_id":"source-a","text":"Original first"},
                            {"source_id":"source-b","text":"Original correction"}]});
        let p=reconstructed_prompt(&v).unwrap();
        assert!(p.find("Original first").unwrap()<p.find("Original correction").unwrap());
        assert!(p.contains("Parent Dispatch task: tsk_123"));
    }
    #[test]fn state_machine_recovery_uses_frozen_prompt_and_preserves_legacy_attempts(){
        let legacy_prompt="Delegated ChatGPT worker. Correlation: frozen-prompt-test\nProject: Dev / Runner\nLane: research\nParent Dispatch task: tsk_123\n\nExact originating human instruction(s), in order:\n\nSOURCE source-a\nPreserve this exact request.\n\nAssignment (secondary to the human instructions above):\nInspect the original result\n\nKeep the same task scope and constraints. Do not create more workers or independently spend API credits. Return your result with evidence and concrete artifact locations. Do not claim to have run a tool you did not run.";
        for mode in ["frozen","legacy-schema","legacy-null"] {
            let dir=tempfile::tempdir().unwrap();
            let outbox=dir.path().join("outbox");fs::create_dir(&outbox).unwrap();
            let db=Connection::open(dir.path().join("opencli-chatgpt.sqlite")).unwrap();
            db.execute_batch("CREATE TABLE attempts(correlation TEXT PRIMARY KEY,state TEXT NOT NULL,
                spec TEXT NOT NULL,conversation_id TEXT,conversation_url TEXT,fingerprint TEXT NOT NULL,
                response TEXT,error TEXT,changed_at TEXT);").unwrap();
            if mode!="legacy-schema" {db.execute_batch("ALTER TABLE attempts ADD COLUMN outbound_prompt TEXT;").unwrap();}
            let id="frozen-prompt-test";let cid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
            let url=format!("https://chatgpt.com/c/{cid}");
            let spec=json!({"correlation_id":id,"project_name":"Dev / Runner","lane":"research",
                "parent_task_id":"tsk_123","assignment":"Inspect the original result",
                "human_source":[{"source_id":"source-a","text":"Preserve this exact request."}]});
            db.execute("INSERT INTO attempts(correlation,state,spec,conversation_id,conversation_url,fingerprint)
                VALUES(?1,'accepted',?2,?3,?4,'original-fingerprint')",params![id,spec.to_string(),cid,url]).unwrap();
            let prompt=if mode=="frozen" {format!("The installed standing instructions at submission time.\n\n{legacy_prompt}")}
                else {legacy_prompt.to_string()};
            if mode=="frozen" {db.execute("UPDATE attempts SET outbound_prompt=?1",[&prompt]).unwrap();}
            let response=format!("Original observed assistant response for {id}. This answer belongs to the accepted conversation and preserves the exact original request. It was captured after submission without launching a new worker.");
            let receipt=|job:&str,output:Value| json!({"id":job,"status":"completed","error":null,
                "started_at":"2026-11-09T12:01:00Z","finished_at":"2026-11-09T12:02:00Z",
                "resources":["browser:opencli-original"],"job_sha256":"original-job-hash",
                "operations":[{"exit_code":0,"error":null,"stdout":output.to_string()}]});
            let mut submitted=receipt("submit-original",json!({"correlation_id":id,"state":"accepted",
                "conversation_id":cid,"conversation_url":url,"fingerprint":"original-fingerprint"}));
            submitted["finished_at"]=json!("2026-11-09T12:00:00Z");
            let observed=receipt("observe-original",json!({"url":url,
                "lastMain":format!("You said:\n{prompt}\nChatGPT said:\n{response}\nChatGPT can make mistakes. Check important info.")}));
            let prompt_len=normalize(&prompt).encode_utf16().count();
            let matched=receipt("match-original",json!({"match":true,"domLen":prompt_len,
                "expectedLen":prompt_len,"firstMismatchIndex":prompt_len}));
            for (job,value) in [("submit-original",submitted),("observe-original",observed),("match-original",matched)] {
                fs::write(outbox.join(format!("{job}.json")),value.to_string()).unwrap();
            }
            let args=vec![dir.path().to_string_lossy().into_owned(),id.into(),outbox.to_string_lossy().into_owned(),
                "submit-original".into(),"observe-original".into(),"match-original".into()];
            if mode=="frozen" {
                let old_len=normalize(legacy_prompt).encode_utf16().count();
                let stale=receipt("match-original",json!({"match":true,"domLen":old_len,
                    "expectedLen":old_len,"firstMismatchIndex":old_len}));
                fs::write(outbox.join("match-original.json"),stale.to_string()).unwrap();
                assert_eq!(run(&args).unwrap_err(),"human_instruction_source_length_mismatch");
                let state:String=db.query_row("SELECT state FROM attempts WHERE correlation=?1",[id],|r|r.get(0)).unwrap();
                assert_eq!(state,"accepted");
                let matched=receipt("match-original",json!({"match":true,"domLen":prompt_len,
                    "expectedLen":prompt_len,"firstMismatchIndex":prompt_len}));
                fs::write(outbox.join("match-original.json"),matched.to_string()).unwrap();
            }
            let result=run(&args).unwrap_or_else(|e|panic!("{mode}: {e}"));
            assert_eq!(result["response"],response);
            let saved:(String,String)=db.query_row("SELECT state,response FROM attempts WHERE correlation=?1",[id],
                |r|Ok((r.get(0)?,r.get(1)?))).unwrap();
            assert_eq!(saved,("completed".to_string(),response));
            assert_eq!(run(&args).unwrap()["reused"],true);
        }
    }
}
