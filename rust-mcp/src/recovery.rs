//! Canonical-REPL managed data recovery. Never reruns a previous user cell.
use crate::{files::hash_bytes, journal::{Journal,Checkpoint}, sessions::Cell, upstream::Kernel, Result};

use serde_json::{json,Value};
use std::{path::{Path,PathBuf}, sync::atomic::AtomicBool};

pub fn journal(state:&Path)->Result<Journal>{Journal::open(&state.join("durable-state.sqlite"))}

/// Different sessions have disjoint physical SQLite writes, not merely different
/// logical lock names over a shared file. Legacy checkpoints remain available.
pub fn session_journal_path(state:&Path,session:&str)->Result<PathBuf>{
    crate::scheduler::checked_id(session)?;
    Ok(state.join("session-state").join(format!("{session}.sqlite")))
}
pub fn session_journal(state:&Path,session:&str)->Result<Journal>{Journal::open(&session_journal_path(state,session)?)}
pub fn prepare_session_journal(state:&Path,session:&str,task:&str,journal:&Journal,import_legacy:bool)->Result<()> {
    if journal.checkpoint_store_ready(session,task)?{return Ok(());}
    if !import_legacy{return Err("managed_checkpoint_store_requires_describe".into());}
    let legacy_path=state.join("durable-state.sqlite");
    let legacy=if legacy_path.exists(){Some(Journal::open(&legacy_path)?)}else{None};
    journal.initialize_checkpoint_store(session,task,legacy.as_ref())?;
    Ok(())
}
fn module_code()->Result<String> {
    // Transform only this compiled, trusted adapter source, never user JavaScript.
    // The canonical evaluator runs the adapter through its discovered js interface.
    // No script file, filesystem permission change or private-state directory access.
    let mut source=include_str!("../client/durable-state.mjs").replace("\r\n","\n");
    for (old,new) in [
        ("import { serialize, deserialize } from 'node:v8';","const { serialize, deserialize } = await import('node:v8');"),
        ("import { Buffer } from 'node:buffer';","const { Buffer } = await import('node:buffer');"),
        ("import { types } from 'node:util';","const { types } = await import('node:util');"),
        ("export function encodeState", "function encodeState"),
        ("export function decodeState", "function decodeState"),
        ("export function install", "function install"),
    ] {
        if source.matches(old).count()!=1{return Err("compiled_checkpoint_adapter_shape_changed".into());}
        source=source.replacen(old,new,1);
    }
    Ok(format!("await (async()=>{{{source}\nreturn Object.freeze({{encodeState,decodeState,install}});}})()"))
}
fn text_output(value:&Value)->Result<String>{
    if value["isError"]==true{let detail=value["content"].as_array().into_iter().flatten().filter_map(|v|v["text"].as_str()).collect::<Vec<_>>().join("\n"); return Err(format!("canonical_managed_state_operation_rejected:{}",crate::files::redact(&detail.chars().take(1200).collect::<String>())));}
    Ok(value["content"].as_array().ok_or("canonical_managed_state_output_missing")?.iter().filter_map(|c|c["text"].as_str()).collect::<Vec<_>>().join("\n"))
}
fn invoke(kernel:&mut Kernel,code:String,cell:&Cell,cancel:&AtomicBool)->Result<Value>{
    let mut metadata=cell.upstream_metadata()?;
    metadata["runner"]=json!({"task_id":cell.task_id,"session_id":cell.session_id,"job_id":cell.job_id,"purpose":"managed-data-recovery-not-user-effect-replay"});
    kernel.call("js",json!({"code":code,"title":"Runner managed state checkpoint","timeout_ms":15000}),
        metadata,20,cancel)
}

pub fn restore(_state:&Path,kernel:&mut Kernel,checkpoint:Option<&Checkpoint>,cell:&Cell,cancel:&AtomicBool)->Result<Value>{
    let payload=checkpoint.map(|c|String::from_utf8(c.payload.clone()).map_err(|_|"checkpoint_payload_not_utf8")).transpose()?;
    let code=format!("globalThis.__runnerDurableModule = {}; nodeRepl.write(JSON.stringify(globalThis.__runnerDurableModule.install({})));",module_code()?,json!(payload));
    let result=invoke(kernel,code,cell,cancel)?;
    let text=text_output(&result)?;
    Ok(json!({"managed_state_installed":true,"restored":checkpoint.is_some(),"sequence":checkpoint.map(|c|c.sequence).unwrap_or(0),
        "source_generation":checkpoint.map(|c|&c.generation),"current_generation":kernel.canonical.generation,"codec_sha256":hash_bytes(include_bytes!("../client/durable-state.mjs")),
        "report":text,"previous_cells_replayed":false,"scope":"globalThis.runnerState; other lexical globals and resource handles are not serialized"}))
}

pub fn checkpoint(kernel:&mut Kernel,journal:&Journal,cell:&Cell,cancel:&AtomicBool)->Result<Value>{
    // Only the data namespace is serialized. Getter invocation and code replay are forbidden by the codec.
    let output=invoke(kernel,"nodeRepl.write(JSON.stringify({runnerCheckpointPayload:globalThis.__runnerDurableModule.encodeState(globalThis.runnerState)}));".into(),cell,cancel)?;
    let text=text_output(&output)?;
    let value:Value=serde_json::from_str(text.trim()).map_err(|_|"canonical_checkpoint_output_not_exact_json")?;
    let payload=value["runnerCheckpointPayload"].as_str().ok_or("canonical_checkpoint_payload_missing")?;
    let (sequence,committed)=journal.checkpoint_if_changed(&cell.session_id,&cell.task_id,&kernel.canonical.generation,&cell.job_id,payload.as_bytes())?;
    Ok(json!({"committed":committed,"unchanged":!committed,"sequence":sequence,"verified_after_job":cell.job_id,
        "payload_bytes":payload.len(),"codec":"node-v8-serialization-v1","scope":"globalThis.runnerState"}))
}

#[cfg(test)]
mod session_store_tests {
    use super::*;

    #[test]
    fn independent_sessions_have_independent_physical_checkpoint_files() {
        let state=tempfile::tempdir().unwrap();
        let first=session_journal_path(state.path(),"session-a").unwrap();
        let second=session_journal_path(state.path(),"session-b").unwrap();
        assert_ne!(first,second);assert_eq!(first.parent(),second.parent());
        for invalid in ["../escape","session/a","", "_hidden"]{assert!(session_journal_path(state.path(),invalid).is_err());}
        let legacy=journal(state.path()).unwrap();legacy.checkpoint("session-a","task-a","generation","old-cell",b"retained").unwrap();
        let private=session_journal(state.path(),"session-a").unwrap();
        assert!(prepare_session_journal(state.path(),"session-a","task-a",&private,false).is_err(),"migration needs an admitted legacy file claim");
        prepare_session_journal(state.path(),"session-a","task-a",&private,true).unwrap();
        assert_eq!(private.restore("session-a","task-a").unwrap().unwrap().payload,b"retained");
        // Reopening a migrated store requires no legacy access, even if the old
        // source is subsequently changed or unavailable.
        drop(private);drop(legacy);
        let private=session_journal(state.path(),"session-a").unwrap();
        prepare_session_journal(state.path(),"session-a","task-a",&private,false).unwrap();
        assert_eq!(private.restore("session-a","task-a").unwrap().unwrap().payload,b"retained");
    }
}
