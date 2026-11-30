//! Durable task state and external effects. A missing acknowledgment never means safe replay.
use crate::{files::hash_bytes, scheduler::{checked_id, digest, Scheduler}, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::{json, Value};
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::{Arc, Mutex}, time::{Duration, SystemTime, UNIX_EPOCH}};

#[derive(Clone)]
pub struct Journal { connection: Arc<Mutex<Connection>>, observation: Arc<Mutex<Connection>> }
#[derive(Debug, Clone, PartialEq)]
pub enum EffectState { New, Completed(Value), Ambiguous }

/// A completed effect refers to the immutable job receipt in this same database.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobReceiptReference {
    schema: String, job_id: String, job_sha256: String, receipt_sha256: String,
}

#[derive(Debug, Clone)]
pub struct Checkpoint {
    pub generation: String, pub after_job: String, pub sequence: u64, pub payload: Vec<u8>,
}

fn db_error(e: rusqlite::Error) -> String { format!("journal_database_error:{e}") }
fn millis() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis().min(i64::MAX as u128) as i64 }
/// Linux only. Fresh host-issued correlation for a newly inserted row, in the inserting transaction.
/// Never derived from caller input; rows that predate it keep NULL.
#[cfg(target_os="linux")]
fn issue_correlation(tx:&Transaction<'_>,id:&str)->Result<()> {
    tx.execute("UPDATE jobs SET correlation=?2 WHERE id=?1 AND correlation IS NULL",params![id,format!("corr_{}",uuid::Uuid::new_v4().simple())]).map_err(db_error)?;Ok(())
}
/// Linux only. Adds the stored link to a job status; a row without one is returned exactly as before.
#[cfg(target_os="linux")]
fn attach_correlation(db:&Connection,id:&str,out:&mut Value)->Result<()> {
    let row:Option<(String,Option<String>,Option<String>)>=db.query_row("SELECT input_hash,receipt,correlation FROM jobs WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(db_error)?;
    if let Some((job_sha256,receipt,Some(corr)))=row{out["correlation"]=json!({"id":corr,"job_sha256":job_sha256,"receipt_sha256":receipt.map(|s|hash_bytes(s.as_bytes())),"authorizes":false});}
    Ok(())
}
fn identity(id: &str) -> Result<()> { if id.is_empty() || id.len()>240 || id.contains('\0') { Err("journal_identity_invalid".into()) } else { Ok(()) } }

impl Journal {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() { std::fs::create_dir_all(parent).map_err(|e|e.to_string())?; }
        let connection=Connection::open(path).map_err(db_error)?;
        connection.busy_timeout(Duration::from_secs(5)).map_err(db_error)?;
        let version: i64=connection.pragma_query_value(None,"user_version",|row|row.get(0)).map_err(db_error)?;
        if version > 1 { return Err("journal_schema_is_newer_than_this_runtime".into()); }
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
          CREATE TABLE IF NOT EXISTS effects(task TEXT NOT NULL,id TEXT NOT NULL,input_hash TEXT NOT NULL,state TEXT NOT NULL,result TEXT,PRIMARY KEY(task,id));
          CREATE TABLE IF NOT EXISTS checkpoints(session TEXT PRIMARY KEY,task TEXT NOT NULL,generation TEXT NOT NULL,after_job TEXT NOT NULL,sequence INTEGER NOT NULL,payload BLOB,checksum TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,input_hash TEXT NOT NULL,envelope TEXT NOT NULL,state TEXT NOT NULL,owner TEXT,created INTEGER NOT NULL,receipt TEXT);
          CREATE INDEX IF NOT EXISTS jobs_state_created ON jobs(state,created,id);
          CREATE TABLE IF NOT EXISTS controls(key TEXT PRIMARY KEY,value TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS invocation_budget(task TEXT NOT NULL,grant_scope TEXT NOT NULL,job_id TEXT NOT NULL,input_hash TEXT NOT NULL,PRIMARY KEY(task,job_id));
          CREATE TABLE IF NOT EXISTS effect_settlements(task TEXT NOT NULL,id TEXT NOT NULL,receipt_sha256 TEXT NOT NULL,PRIMARY KEY(task,id));
          PRAGMA user_version=1;").map_err(db_error)?;
        // Host-issued, non-authorizing admission correlation. Additive and nullable: rows admitted before it
        // existed keep NULL (never back-filled), and an older runtime ignores the column.
        #[cfg(target_os="linux")]
        let has:bool=connection.prepare("PRAGMA table_info(jobs)").map_err(db_error)?.query_map([],|r|r.get::<_,String>(1)).map_err(db_error)?.filter_map(|n|n.ok()).any(|n|n=="correlation");
        #[cfg(target_os="linux")]
        if !has {if let Err(e)=connection.execute("ALTER TABLE jobs ADD COLUMN correlation TEXT",[]){if !e.to_string().contains("duplicate column"){return Err(db_error(e));}}}
        // Retain a separate WAL reader, rather than reopening the pathname on every
        // observation or waiting behind the mutation connection's mutex.
        let observation=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(db_error)?;
        observation.busy_timeout(Duration::from_secs(5)).map_err(db_error)?;
        observation.query_row("SELECT COUNT(*) FROM sqlite_schema",[],|row|row.get::<_,i64>(0)).map_err(db_error)?;
        Ok(Self { connection:Arc::new(Mutex::new(connection)), observation:Arc::new(Mutex::new(observation)) })
    }

    /// Reserve a bounded task invocation atomically. Retrieving an existing job consumes no new slot.
    pub fn reserve_invocation(&self,task:&str,grant:&str,id:&str,input_hash:&str,limit:u64)->Result<()> {
        identity(task)?;identity(grant)?;checked_id(id)?;identity(input_hash)?;
        if limit==0||limit>1000{return Err("invocation_budget_invalid".into());}
        let mut db=self.connection.lock().map_err(|_|"journal_lock_poisoned")?;
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
        let old:Option<(String,String)>=tx.query_row("SELECT grant_scope,input_hash FROM invocation_budget WHERE task=?1 AND job_id=?2",params![task,id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(db_error)?;
        if let Some((scope,hash))=old {
            if scope!=grant||hash!=input_hash{return Err("invocation_reservation_cannot_be_rebound".into());}
        } else {
            let count:i64=tx.query_row("SELECT COUNT(*) FROM invocation_budget WHERE task=?1 AND grant_scope=?2",params![task,grant],|r|r.get(0)).map_err(db_error)?;
            if count>=limit as i64{return Err("authorized_task_invocation_budget_exhausted".into());}
            tx.execute("INSERT INTO invocation_budget(task,grant_scope,job_id,input_hash) VALUES(?1,?2,?3,?4)",params![task,grant,id,input_hash]).map_err(db_error)?;
        }
        tx.commit().map_err(db_error)
    }

    /// Observe a retained effect without creating or changing execution state.
    pub fn effect(&self,task:&str,id:&str,input_hash:&str)->Result<Option<EffectState>> {
        identity(task)?;checked_id(id)?;identity(input_hash)?;
        let db=self.observation.lock().map_err(|_|"journal_lock_poisoned")?;
        let row:Option<(String,String,Option<String>)>=db.query_row("SELECT input_hash,state,result FROM effects WHERE task=?1 AND id=?2",params![task,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(db_error)?;
        match row {None=>Ok(None),Some((hash,state,result))=>{
            if hash!=input_hash{return Err("effect_id_has_different_input_no_replay".into());}
            if state=="completed"{Ok(Some(EffectState::Completed(serde_json::from_str(&result.ok_or("completed_effect_missing_result")?).map_err(|_|"effect_result_invalid")?)))}else{Ok(Some(EffectState::Ambiguous))}
        }}
    }

    /// The canonical owner confirmed settlement of exactly this receipt. Additive:
    /// an older runtime ignores the table and merely re-settles idempotently.
    pub fn effect_settled(&self,task:&str,id:&str,receipt_sha256:&str)->Result<bool> {
        identity(task)?;checked_id(id)?;identity(receipt_sha256)?;
        let db=self.observation.lock().map_err(|_|"journal_lock_poisoned")?;
        let row:Option<String>=db.query_row("SELECT receipt_sha256 FROM effect_settlements WHERE task=?1 AND id=?2",params![task,id],|r|r.get(0)).optional().map_err(db_error)?;
        match row {None=>Ok(false),Some(hash) if hash==receipt_sha256=>Ok(true),Some(_)=>Err("effect_settlement_receipt_mismatch".into())}
    }

    pub fn mark_effect_settled(&self,task:&str,id:&str,receipt_sha256:&str)->Result<()> {
        identity(task)?;checked_id(id)?;identity(receipt_sha256)?;
        let db=self.connection.lock().map_err(|_|"journal_lock_poisoned")?;
        db.execute("INSERT INTO effect_settlements(task,id,receipt_sha256) VALUES(?1,?2,?3) ON CONFLICT(task,id) DO NOTHING",params![task,id,receipt_sha256]).map_err(db_error)?;
        Ok(())
    }

    pub fn begin_effect(&self, task: &str, id: &str, input_hash: &str) -> Result<EffectState> {
        identity(task)?; checked_id(id)?; identity(input_hash)?;
        let mut db=self.connection.lock().map_err(|_|"journal_lock_poisoned")?;
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
        let found:Option<(String,String,Option<String>)>=tx.query_row("SELECT input_hash,state,result FROM effects WHERE task=?1 AND id=?2",params![task,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(db_error)?;
        let result=match found {
            Some((hash,state,result))=>{
                if hash != input_hash { return Err("effect_id_has_different_input_no_replay".into()); }
                if state=="completed" { EffectState::Completed(serde_json::from_str(&result.ok_or("completed_effect_missing_result")?).map_err(|_|"effect_result_invalid")?) }
                else { EffectState::Ambiguous }
            },
            None=>{tx.execute("INSERT INTO effects(task,id,input_hash,state) VALUES(?1,?2,?3,'started')",params![task,id,input_hash]).map_err(db_error)?;EffectState::New}
        };
        tx.commit().map_err(db_error)?;Ok(result)
    }

    pub fn complete_effect(&self,task:&str,id:&str,input_hash:&str,result:&Value)->Result<()> {
        let encoded=serde_json::to_string(result).map_err(|e|e.to_string())?;
        let mut db=self.connection.lock().map_err(|_|"journal_lock_poisoned")?;
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
        complete_effect_in(&tx,task,id,input_hash,&encoded)?;
        tx.commit().map_err(db_error)
    }

    /// Commit the native receipt and its effect reference together. The receipt
    /// stays in jobs; the bounded effect journal never duplicates large output.
    pub fn complete_job_effect(&self,task:&str,effect_id:&str,input_hash:&str,job_id:&str,receipt:&Value)->Result<()> {
        identity(task)?;checked_id(effect_id)?;identity(input_hash)?;checked_id(job_id)?;
        let reference=JobReceiptReference {schema:"runner.job-receipt/v1".into(),job_id:job_id.into(),
            job_sha256:receipt["job_sha256"].as_str().ok_or("receipt_request_hash_missing")?.into(),receipt_sha256:digest(receipt)?};
        let encoded=serde_json::to_string(&reference).map_err(|e|e.to_string())?;
        let mut db=self.connection.lock().map_err(|_|"journal_lock_poisoned")?;
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
        finish_job_in(&tx,job_id,receipt)?;
        complete_effect_in(&tx,task,effect_id,input_hash,&encoded)?;
        tx.commit().map_err(db_error)
    }

    pub fn job_effect(&self,task:&str,effect_id:&str,input_hash:&str,job_id:&str,job_hash:&str)->Result<Option<EffectState>> {
        match self.effect(task,effect_id,input_hash)? {
            Some(EffectState::Completed(value))=>{
                let reference:JobReceiptReference=serde_json::from_value(value).map_err(|_|"effect_job_reference_invalid")?;
                if reference.schema!="runner.job-receipt/v1"||reference.job_id!=job_id||reference.job_sha256!=job_hash {
                    return Err("effect_job_reference_binding_mismatch".into());
                }
                let job=self.job(job_id)?;let receipt=&job["receipt"];
                if job["terminal"]!=true||receipt["id"]!=job_id||receipt["job_sha256"]!=job_hash||digest(receipt)?!=reference.receipt_sha256 {
                    return Err("effect_job_reference_receipt_mismatch".into());
                }
                Ok(Some(EffectState::Completed(receipt.clone())))
            },
            state=>Ok(state),
        }
    }

    pub fn checkpoint(&self,session:&str,task:&str,generation:&str,after_job:&str,payload:&[u8])->Result<u64> {
        self.write_checkpoint(session,task,generation,after_job,payload,false).map(|(sequence,_)|sequence)
    }

    /// Preserve automatic recovery without rewriting an identical checkpoint.
    /// Compare bytes and generation inside the same transaction as the update.
    pub fn checkpoint_if_changed(&self,session:&str,task:&str,generation:&str,after_job:&str,payload:&[u8])->Result<(u64,bool)> {
        self.write_checkpoint(session,task,generation,after_job,payload,true)
    }

    fn write_checkpoint(&self,session:&str,task:&str,generation:&str,after_job:&str,payload:&[u8],skip_unchanged:bool)->Result<(u64,bool)> {
        identity(session)?;identity(task)?;identity(generation)?;checked_id(after_job)?;
        // The codec allows 4 MiB serialized data; the journal stores its base64 representation.
        const ENCODED_LIMIT:usize=(4*1024*1024+2)/3*4;
        if payload.len()>ENCODED_LIMIT { return Err("checkpoint_payload_exceeds_encoded_4_mib".into()); }
        let mut db=self.connection.lock().map_err(|_|"journal_lock_poisoned")?;
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
        let old:Option<(String,i64,String,Option<Vec<u8>>,String)>=tx.query_row("SELECT task,sequence,generation,payload,checksum FROM checkpoints WHERE session=?1",[session],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(db_error)?;
        if old.as_ref().is_some_and(|(owner,_,_,_,_)|owner!=task) { return Err("checkpoint_task_owner_mismatch".into()); }
        if let Some((_,sequence,old_generation,Some(old_payload),checksum))=&old {
            if hash_bytes(old_payload)!=*checksum{return Err("checkpoint_integrity_failed".into());}
            if skip_unchanged&&old_generation==generation&&old_payload.as_slice()==payload {
                return Ok((*sequence as u64,false));
            }
        }
        let sequence=old.map(|(_,n,_,_,_)|n+1).unwrap_or(1);
        tx.execute("INSERT INTO checkpoints(session,task,generation,after_job,sequence,payload,checksum) VALUES(?1,?2,?3,?4,?5,?6,?7)
          ON CONFLICT(session) DO UPDATE SET generation=excluded.generation,after_job=excluded.after_job,sequence=excluded.sequence,payload=excluded.payload,checksum=excluded.checksum",
          params![session,task,generation,after_job,sequence,payload,hash_bytes(payload)]).map_err(db_error)?;
        tx.commit().map_err(db_error)?;Ok((sequence as u64,true))
    }

    /// A session store imports at most once. The marker and any checkpoint,
    /// including a cleared tombstone, commit atomically. The source is retained.
    pub fn checkpoint_store_ready(&self,session:&str,task:&str)->Result<bool> {
        identity(session)?;identity(task)?;
        let marker=self.control("checkpoint_store_owner",None)?;
        if marker.is_null(){return Ok(false);}
        if marker!=json!({"version":1,"session":session,"task":task}){
            return Err("checkpoint_store_owner_mismatch".into());
        }
        Ok(true)
    }

    pub fn initialize_checkpoint_store(&self,session:&str,task:&str,legacy:Option<&Journal>)->Result<bool> {
        if self.checkpoint_store_ready(session,task)?{return Ok(false);}
        type Row=(String,String,String,i64,Option<Vec<u8>>,String);
        let row:Option<Row>=if let Some(source)=legacy {
            let db=source.observation.lock().map_err(|_|"journal_lock_poisoned")?;
            db.query_row("SELECT task,generation,after_job,sequence,payload,checksum FROM checkpoints WHERE session=?1",[session],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional().map_err(db_error)?
        }else{None};
        if let Some((owner,_,_,sequence,payload,checksum))=&row {
            if owner!=task{return Err("checkpoint_task_owner_mismatch".into());}
            if *sequence<1{return Err("checkpoint_sequence_invalid".into());}
            if payload.as_ref().is_some_and(|bytes|hash_bytes(bytes)!=*checksum){return Err("checkpoint_integrity_failed".into());}
        }
        let mut db=self.connection.lock().map_err(|_|"journal_lock_poisoned")?;
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
        let owner:Option<String>=tx.query_row("SELECT value FROM controls WHERE key='checkpoint_store_owner'",[],|r|r.get(0)).optional().map_err(db_error)?;
        let marker=json!({"version":1,"session":session,"task":task});
        if let Some(owner)=owner {
            if serde_json::from_str::<Value>(&owner).map_err(|_|"checkpoint_store_marker_invalid")?!=marker{return Err("checkpoint_store_owner_mismatch".into());}
            return Ok(false);
        }
        let existing:i64=tx.query_row("SELECT COUNT(*) FROM checkpoints",[],|r|r.get(0)).map_err(db_error)?;
        if existing!=0{return Err("uninitialized_checkpoint_store_has_existing_data_no_overwrite".into());}
        if let Some((owner,generation,after_job,sequence,payload,checksum))=row {
            tx.execute("INSERT INTO checkpoints(session,task,generation,after_job,sequence,payload,checksum) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![session,owner,generation,after_job,sequence,payload,checksum]).map_err(db_error)?;
        }
        tx.execute("INSERT INTO controls(key,value) VALUES('checkpoint_store_owner',?1)",[marker.to_string()]).map_err(db_error)?;
        tx.commit().map_err(db_error)?;Ok(true)
    }

    pub fn restore(&self,session:&str,task:&str)->Result<Option<Checkpoint>> {
        identity(session)?;identity(task)?;
        let db=self.observation.lock().map_err(|_|"journal_lock_poisoned")?;
        let row:Option<(String,String,String,i64,Option<Vec<u8>>,String)>=db.query_row("SELECT task,generation,after_job,sequence,payload,checksum FROM checkpoints WHERE session=?1",[session],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional().map_err(db_error)?;
        match row {
            None=>Ok(None),Some((owner,generation,after_job,sequence,payload,checksum))=>{
                if owner!=task { return Err("checkpoint_task_owner_mismatch".into()); }
                let Some(payload)=payload else {return Ok(None)};
                if hash_bytes(&payload)!=checksum {return Err("checkpoint_integrity_failed".into());}
                Ok(Some(Checkpoint{generation,after_job,sequence:sequence as u64,payload}))
            }
        }
    }

    pub fn clear_checkpoint(&self,session:&str,task:&str)->Result<()> {
        identity(session)?;identity(task)?;
        let mut db=self.connection.lock().map_err(|_|"journal_lock_poisoned")?;
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
        let owner:Option<String>=tx.query_row("SELECT task FROM checkpoints WHERE session=?1",[session],|r|r.get(0)).optional().map_err(db_error)?;
        if owner.as_deref().is_some_and(|s|s!=task) {return Err("checkpoint_task_owner_mismatch".into());}
        // Retain the task-bound tombstone; never resurrect an older checkpoint on reopen.
        tx.execute("INSERT INTO checkpoints(session,task,generation,after_job,sequence,payload,checksum) VALUES(?1,?2,'cleared','clear',1,NULL,'')
          ON CONFLICT(session) DO UPDATE SET generation='cleared',after_job='clear',sequence=sequence+1,payload=NULL,checksum=''",params![session,task]).map_err(db_error)?;
        tx.commit().map_err(db_error)
    }

    pub fn enqueue(&self,job:&Value)->Result<Value> {
        Scheduler::validate(job)?;
        let id=job["id"].as_str().unwrap();let hash=digest(crate::native::original(job))?;
        let encoded=job.to_string();
        if encoded.len()>8*1024*1024 {return Err("native_job_too_large".into());}
        let mut db=self.connection.lock().map_err(|_|"journal_lock_poisoned")?;
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
        let old:Option<String>=tx.query_row("SELECT input_hash FROM jobs WHERE id=?1",[id],|r|r.get(0)).optional().map_err(db_error)?;
        if old.as_deref().is_some_and(|h|h!=hash) {return Err("job_id_has_different_input_no_replay".into());}
        let reused=old.is_some();
        if !reused {tx.execute("INSERT INTO jobs(id,input_hash,envelope,state,created) VALUES(?1,?2,?3,'queued',?4)",params![id,hash,encoded,millis()]).map_err(db_error)?;
            #[cfg(target_os="linux")]
            issue_correlation(&tx,id)?;}
        tx.commit().map_err(db_error)?;drop(db);
        let mut status=self.job(id)?;status["reused_request"]=json!(reused);Ok(status)
    }

    /// One transaction: the stop job and its own provenance, plus cancellation
    /// controls unless the target is already terminal. Per-request provenance
    /// lets concurrent stops settle without replacing one another's authority.
    /// Terminal state is read here, so admission cannot record half a stop.
    pub fn admit_stop(&self,job:&Value,target:&str,record:&Value)->Result<Value> {
        Scheduler::validate(job)?;checked_id(target)?;
        let id=job["id"].as_str().unwrap();
        let mut job=job.clone();
        let flagless=|v:&Value|->Result<String>{let mut v=crate::native::original(v).clone();if let Some(g)=v.get_mut("stop_guard").and_then(|g|g.get_mut("target")).and_then(Value::as_object_mut){g.remove("terminal_at_request");}digest(&v)};
        let offered=flagless(&job)?;
        let mut db=self.connection.lock().map_err(|_|"journal_lock_poisoned")?;
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
        let old:Option<String>=tx.query_row("SELECT envelope FROM jobs WHERE id=?1",[id],|r|r.get(0)).optional().map_err(db_error)?;
        if let Some(old)=&old {let stored:Value=serde_json::from_str(old).map_err(|_|"native_job_invalid")?;if flagless(&stored)?!=offered {return Err("job_id_has_different_input_no_replay".into());}}
        let receipt:Option<Option<String>>=tx.query_row("SELECT receipt FROM jobs WHERE id=?1",[target],|r|r.get(0)).optional().map_err(db_error)?;
        let terminal=match receipt {None=>return Err("dispatch_stop_denied".into()),Some(r)=>r.is_some()};
        job["stop_guard"]["target"]["terminal_at_request"]=json!(terminal);
        let hash=digest(crate::native::original(&job))?;
        let reused=old.is_some();
        if !reused {tx.execute("INSERT INTO jobs(id,input_hash,envelope,state,created) VALUES(?1,?2,?3,'queued',?4)",params![id,hash,job.to_string(),millis()]).map_err(db_error)?;
            #[cfg(target_os="linux")]
            issue_correlation(&tx,id)?;}
        let mut record=record.clone();
        let record_fields=record.as_object_mut().ok_or("stop_record_invalid")?;
        record_fields.insert("request".into(),json!(id));
        record_fields.insert("target".into(),json!(target));
        record_fields.insert("request_sha256".into(),json!(hash));
        let key=format!("stop-request:{id}");
        let previous:Option<String>=tx.query_row("SELECT value FROM controls WHERE key=?1",[&key],|r|r.get(0)).optional().map_err(db_error)?;
        if let Some(previous)=previous {
            if serde_json::from_str::<Value>(&previous).map_err(|_|"stop_record_invalid")?!=record {
                return Err("stop_record_changed_no_replay".into());
            }
        } else {
            tx.execute("INSERT INTO controls(key,value) VALUES(?1,?2)",params![key,record.to_string()]).map_err(db_error)?;
        }
        if !terminal {
            for (key,value) in [(format!("cancel:{target}"),json!(true)),(format!("stop:{target}"),record.clone())] {
                tx.execute("INSERT INTO controls(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",params![key,value.to_string()]).map_err(db_error)?;
            }
        }
        tx.commit().map_err(db_error)?;drop(db);
        let mut status=self.job(id)?;status["reused_request"]=json!(reused);Ok(status)
    }

    pub fn job(&self,id:&str)->Result<Value> {
        checked_id(id)?;let mut reader=self.observation.lock().map_err(|_|"journal_lock_poisoned")?;
        let db=reader.transaction().map_err(db_error)?;
        let found:Option<(String,Option<String>)>=db.query_row("SELECT state,receipt FROM jobs WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(db_error)?;
        match found {None=>Ok(json!({"job_id":id,"terminal":false,"success":false,"status":"not_found"})),
            Some((state,receipt))=>{let terminal=receipt.is_some();let receipt:Option<Value>=receipt.map(|s|serde_json::from_str(&s).map_err(|_|"native_receipt_invalid")).transpose()?;
                #[allow(unused_mut)]
                let mut out=json!({"job_id":id,"terminal":terminal,"success":terminal&&state=="completed","status":state,"receipt":receipt});
                #[cfg(target_os="linux")]
                attach_correlation(&db,id,&mut out)?;
                Ok(out)}}
    }

    pub fn job_envelope(&self,id:&str)->Result<Option<Value>> {
        checked_id(id)?;
        let db=self.observation.lock().map_err(|_|"journal_lock_poisoned")?;
        let encoded:Option<String>=db.query_row("SELECT envelope FROM jobs WHERE id=?1",[id],|r|r.get(0)).optional().map_err(db_error)?;
        encoded.map(|text|serde_json::from_str(&text).map_err(|_|"native_job_invalid".into())).transpose()
    }

    pub fn pending(&self)->Result<Vec<Value>> {
        let db=self.observation.lock().map_err(|_|"journal_lock_poisoned")?;
        let mut statement=db.prepare("SELECT envelope FROM jobs WHERE state='queued' ORDER BY created,id").map_err(db_error)?;
        let rows=statement.query_map([],|r|r.get::<_,String>(0)).map_err(db_error)?;
        rows.map(|r|r.map_err(db_error).and_then(|s|serde_json::from_str(&s).map_err(|_|"native_job_invalid".into()))).collect()
    }

    /// Bounded observational queue detail; never scans/parses every envelope.
    pub fn pending_snapshot(&self,limit:usize)->Result<(usize,Vec<Value>)> {
        if limit>256{return Err("queue_snapshot_limit_exceeded".into());}
        let mut reader=self.observation.lock().map_err(|_|"journal_lock_poisoned")?;
        let db=reader.transaction().map_err(db_error)?;
        let count:i64=db.query_row("SELECT COUNT(*) FROM jobs WHERE state='queued'",[],|r|r.get(0)).map_err(db_error)?;
        let mut statement=db.prepare("SELECT envelope FROM jobs WHERE state='queued' ORDER BY created,id LIMIT ?1").map_err(db_error)?;
        let rows=statement.query_map([limit as i64],|r|r.get::<_,String>(0)).map_err(db_error)?;
        let jobs=rows.map(|r|r.map_err(db_error).and_then(|s|serde_json::from_str(&s).map_err(|_|"native_job_invalid".into()))).collect::<Result<Vec<_>>>()?;
        Ok((count as usize,jobs))
    }

    pub fn claim(&self,id:&str,owner:&str)->Result<bool> {
        checked_id(id)?;identity(owner)?;
        let db=self.connection.lock().map_err(|_|"journal_lock_poisoned")?;
        let n=db.execute("UPDATE jobs SET state='running',owner=?2 WHERE id=?1 AND state='queued'",params![id,owner]).map_err(db_error)?;Ok(n==1)
    }

    pub fn finish(&self,id:&str,receipt:&Value)->Result<()> {
        let mut db=self.connection.lock().map_err(|_|"journal_lock_poisoned")?;
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
        finish_job_in(&tx,id,receipt)?;
        tx.commit().map_err(db_error)
    }

    /// Called only after acquiring exclusive execution ownership. Never by a reader.
    pub fn interrupted(&self)->Result<Vec<Value>> {
        let db=self.observation.lock().map_err(|_|"journal_lock_poisoned")?;
        let mut q=db.prepare("SELECT envelope FROM jobs WHERE state='running' AND receipt IS NULL").map_err(db_error)?;
        let rows=q.query_map([],|r|r.get::<_,String>(0)).map_err(db_error)?;
        rows.map(|r|r.map_err(db_error).and_then(|s|serde_json::from_str(&s).map_err(|_|"native_job_invalid".into()))).collect()
    }

    pub(crate) fn committed_after(&self,after:&str)->Result<Vec<(String,Value,Value)>> {
        let db=self.observation.lock().map_err(|_|"journal_lock_poisoned")?;
        let mut q=db.prepare("SELECT id,envelope,receipt FROM jobs WHERE receipt IS NOT NULL AND id>?1 ORDER BY id LIMIT 64").map_err(db_error)?;
        let rows=q.query_map([after],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).map_err(db_error)?;
        rows.map(|r|r.map_err(db_error).and_then(|(id,job,receipt)|{
            let job:Value=serde_json::from_str(&job).map_err(|_|"native_job_invalid")?;
            let receipt:Value=serde_json::from_str(&receipt).map_err(|_|"native_receipt_invalid")?;
            if job["id"]!=id||receipt["id"]!=id||receipt["job_sha256"]!=digest(crate::native::original(&job))? {return Err("committed_projection_identity_mismatch".into());}
            Ok((id,job,receipt))
        })).collect()
    }

    pub fn controls(&self)->Result<Vec<(String,Value)>> {
        let db=self.observation.lock().map_err(|_|"journal_lock_poisoned")?;
        let mut statement=db.prepare("SELECT key,value FROM controls ORDER BY key").map_err(db_error)?;
        let rows=statement.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).map_err(db_error)?;
        rows.map(|r|r.map_err(db_error).and_then(|(key,value)|serde_json::from_str(&value).map(|v|(key,v)).map_err(|_|"control_state_invalid".into()))).collect()
    }

    /// Legacy projections initialise missing keys; retained false values are authoritative too.
    pub(crate) fn import_controls(&self,draining:bool,paused_lanes:&[&str])->Result<()> {
        let mut db=self.connection.lock().map_err(|_|"journal_lock_poisoned")?;
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
        tx.execute("INSERT INTO controls(key,value) VALUES('draining',?1) ON CONFLICT(key) DO NOTHING",
            [draining.to_string()]).map_err(db_error)?;
        for lane in paused_lanes {
            tx.execute("INSERT INTO controls(key,value) VALUES(?1,'true') ON CONFLICT(key) DO NOTHING",
                [format!("pause:{lane}")]).map_err(db_error)?;
        }
        tx.commit().map_err(db_error)
    }

    pub fn control(&self,key:&str,value:Option<&Value>)->Result<Value> {
        let connection=if value.is_some(){&self.connection}else{&self.observation};
        let db=connection.lock().map_err(|_|"journal_lock_poisoned")?;
        if let Some(v)=value {db.execute("INSERT INTO controls(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",params![key,v.to_string()]).map_err(db_error)?;}
        let value:Option<String>=db.query_row("SELECT value FROM controls WHERE key=?1",[key],|r|r.get(0)).optional().map_err(db_error)?;
        value.map(|s|serde_json::from_str(&s).map_err(|_|"control_state_invalid".into())).unwrap_or(Ok(Value::Null))
    }
}
fn complete_effect_in(tx:&Transaction<'_>,task:&str,id:&str,input_hash:&str,encoded:&str)->Result<()> {
    if encoded.len()>8*1024*1024 {return Err("effect_result_too_large".into());}
        let previous:Option<(String,String,Option<String>)>=tx.query_row("SELECT input_hash,state,result FROM effects WHERE task=?1 AND id=?2",params![task,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(db_error)?;
        let (hash,state,old)=previous.ok_or("effect_was_not_started")?;
        if hash!=input_hash { return Err("effect_input_changed".into()); }
        if state=="completed" {
            if old.as_deref()!=Some(encoded) { return Err("effect_result_is_immutable".into()); }
        } else {
            tx.execute("UPDATE effects SET state='completed',result=?3 WHERE task=?1 AND id=?2",params![task,id,encoded]).map_err(db_error)?;
        }
    Ok(())
}

fn finish_job_in(tx:&Transaction<'_>,id:&str,receipt:&Value)->Result<()> {
    checked_id(id)?;let state=text_state(receipt)?;
    if receipt["id"]!=id {return Err("receipt_job_identity_mismatch".into());}
    let encoded=receipt.to_string();
        let (hash,old):(String,Option<String>)=tx.query_row("SELECT input_hash,receipt FROM jobs WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?))).map_err(db_error)?;
        if receipt["job_sha256"]!=hash {return Err("receipt_request_hash_mismatch".into());}
        if let Some(old)=old {if old!=encoded {return Err("native_receipt_is_immutable".into());}}
        else {tx.execute("UPDATE jobs SET state=?2,receipt=?3 WHERE id=?1",params![id,state,encoded]).map_err(db_error)?;}
    Ok(())
}

fn text_state(receipt:&Value)->Result<&str> {
    match receipt["status"].as_str() {Some(s) if ["completed","failed","cancelled","interrupted","rejected"].contains(&s)=>Ok(s),_=>Err("terminal_receipt_required".into())}
}

#[cfg(test)]
mod index_tests {
    use super::Journal;

    #[test]
    fn effect_settlement_marker_survives_reopen_and_binds_the_receipt() {
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("journal.sqlite");
        let journal=Journal::open(&path).unwrap();
        assert!(!journal.effect_settled("dispatch-mutation","op-1","aa").unwrap());
        journal.mark_effect_settled("dispatch-mutation","op-1","aa").unwrap();
        journal.mark_effect_settled("dispatch-mutation","op-1","aa").unwrap();
        drop(journal);
        let journal=Journal::open(&path).unwrap();
        assert!(journal.effect_settled("dispatch-mutation","op-1","aa").unwrap());
        assert!(!journal.effect_settled("dispatch-mutation","op-2","aa").unwrap());
        assert!(journal.effect_settled("dispatch-mutation","op-1","bb").is_err(),"a different receipt must not pass as settled");
    }

    #[test]
    fn observations_read_committed_state_while_writer_is_busy() {
        let dir=tempfile::tempdir().unwrap();
        let journal=Journal::open(&dir.path().join("journal.sqlite")).unwrap();
        journal.control("draining",Some(&serde_json::json!(false))).unwrap();
        let mut writer=journal.connection.lock().unwrap();
        let tx=writer.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).unwrap();
        tx.execute("UPDATE controls SET value='true' WHERE key='draining'",[]).unwrap();
        let (sent,received)=std::sync::mpsc::channel();
        let reader=journal.clone();
        let worker=std::thread::spawn(move|| {
            let result=(|| -> crate::Result<()> {
                assert_eq!(reader.job("missing")?["status"],"not_found");
                assert_eq!(reader.pending_snapshot(10)?,(0,vec![]));
                assert_eq!(reader.control("draining",None)?,serde_json::json!(false));
                assert_eq!(reader.controls()?,vec![("draining".into(),serde_json::json!(false))]);
                Ok(())
            })();
            let _=sent.send(result);
        });
        let observed=received.recv_timeout(std::time::Duration::from_secs(2));
        tx.commit().unwrap();
        drop(writer);
        let joined=worker.join();
        observed.expect("observations waited for the mutation writer").unwrap();
        joined.unwrap();
        assert_eq!(journal.control("draining",None).unwrap(),serde_json::json!(true));
    }

    #[cfg(unix)]
    #[test]
    fn retained_reader_does_not_adopt_replacement_path() {
        let dir=tempfile::tempdir().unwrap();
        let current=dir.path().join("current");
        let journal=Journal::open(&current.join("journal.sqlite")).unwrap();
        journal.control("owner",Some(&serde_json::json!("original"))).unwrap();
        std::fs::rename(&current,dir.path().join("retained")).unwrap();
        let replacement=Journal::open(&current.join("journal.sqlite")).unwrap();
        replacement.control("owner",Some(&serde_json::json!("replacement"))).unwrap();
        assert_eq!(journal.control("owner",None).unwrap(),serde_json::json!("original"));
        assert_eq!(replacement.control("owner",None).unwrap(),serde_json::json!("replacement"));
        drop(replacement);
        drop(journal);
    }

    /// Dispatch polls these queries every 100 ms; a table scan rereads every stored receipt.
    #[test]
    fn dispatch_queries_use_state_index_instead_of_scanning_receipts() {
        let dir=tempfile::tempdir().unwrap();
        let journal=Journal::open(&dir.path().join("journal.sqlite")).unwrap();
        let db=journal.connection.lock().unwrap();
        for q in ["SELECT envelope FROM jobs WHERE state='queued' ORDER BY created,id","SELECT envelope FROM jobs WHERE state='running' AND receipt IS NULL"] {
            let plan:Vec<String>=db.prepare(&format!("EXPLAIN QUERY PLAN {q}")).unwrap().query_map([],|r|r.get::<_,String>(3)).unwrap().map(|r|r.unwrap()).collect();
            assert!(plan.iter().any(|p|p.contains("jobs_state_created")),"{q}: {plan:?}");
            assert!(!plan.iter().any(|p|p.starts_with("SCAN jobs")||p.contains("TEMP B-TREE")),"{q}: {plan:?}");
        }
    }
}

#[cfg(test)]
mod checkpoint_store_tests {
    use super::*;

    #[test]
    fn unchanged_bytes_keep_sequence_but_nested_change_is_committed() {
        let temp=tempfile::tempdir().unwrap();
        let db=Journal::open(&temp.path().join("state.sqlite")).unwrap();
        let first=br#"{"nested":{"count":1}}"#;
        let changed=br#"{"nested":{"count":2}}"#;
        assert_eq!(db.checkpoint_if_changed("session-a","task-a","generation-a","cell-1",first).unwrap(),(1,true));
        assert_eq!(db.checkpoint_if_changed("session-a","task-a","generation-a","cell-2",first).unwrap(),(1,false));
        assert_eq!(db.restore("session-a","task-a").unwrap().unwrap().after_job,"cell-1");
        assert_eq!(db.checkpoint_if_changed("session-a","task-a","generation-a","cell-3",changed).unwrap(),(2,true));
        assert_eq!(db.checkpoint_if_changed("session-a","task-a","generation-b","cell-4",changed).unwrap(),(3,true));
        assert!(db.checkpoint_if_changed("session-a","wrong-owner","generation-b","cell-5",changed).is_err());
    }

    #[test]
    fn migration_preserves_state_and_never_reimports_stale_legacy_data() {
        let temp=tempfile::tempdir().unwrap();
        let legacy=Journal::open(&temp.path().join("legacy.sqlite")).unwrap();
        legacy.checkpoint("session-a","task-a","generation-a","cell-old",b"old").unwrap();
        legacy.checkpoint("session-a","task-a","generation-a","cell-new",b"new").unwrap();
        let path=temp.path().join("session-a.sqlite");
        {
            let target=Journal::open(&path).unwrap();
            assert!(target.initialize_checkpoint_store("session-a","task-a",Some(&legacy)).unwrap());
            let restored=target.restore("session-a","task-a").unwrap().unwrap();
            assert_eq!((restored.sequence,restored.after_job,restored.payload),(2,"cell-new".into(),b"new".to_vec()));
            target.checkpoint("session-a","task-a","generation-a","cell-private",b"private").unwrap();
        }
        let reopened=Journal::open(&path).unwrap();
        assert!(!reopened.initialize_checkpoint_store("session-a","task-a",Some(&legacy)).unwrap());
        assert_eq!(reopened.restore("session-a","task-a").unwrap().unwrap().payload,b"private");
        assert_eq!(legacy.restore("session-a","task-a").unwrap().unwrap().payload,b"new");
        assert!(reopened.checkpoint_store_ready("session-a","other-task").is_err());
    }

    #[test]
    fn migration_and_explicit_reset_preserve_cleared_state() {
        let temp=tempfile::tempdir().unwrap();
        let legacy=Journal::open(&temp.path().join("legacy.sqlite")).unwrap();
        legacy.checkpoint("session-a","task-a","generation-a","cell-old",b"old").unwrap();
        legacy.clear_checkpoint("session-a","task-a").unwrap();
        let target=Journal::open(&temp.path().join("session-a.sqlite")).unwrap();
        target.initialize_checkpoint_store("session-a","task-a",Some(&legacy)).unwrap();
        assert!(target.restore("session-a","task-a").unwrap().is_none());
        // A later old-runtime write cannot resurrect data after migration.
        legacy.checkpoint("session-a","task-a","generation-a","cell-late",b"stale").unwrap();
        assert!(!target.initialize_checkpoint_store("session-a","task-a",Some(&legacy)).unwrap());
        assert!(target.restore("session-a","task-a").unwrap().is_none());

        let reset=Journal::open(&temp.path().join("session-b.sqlite")).unwrap();
        reset.initialize_checkpoint_store("session-b","task-b",None).unwrap();
        reset.clear_checkpoint("session-b","task-b").unwrap();
        assert!(reset.checkpoint_store_ready("session-b","task-b").unwrap());
    }

    #[test]
    fn corrupted_or_wrong_owner_legacy_state_never_publishes_migration_marker() {
        let temp=tempfile::tempdir().unwrap();
        let legacy=Journal::open(&temp.path().join("legacy.sqlite")).unwrap();
        legacy.checkpoint("session-a","task-a","generation-a","cell-old",b"data").unwrap();
        let wrong=Journal::open(&temp.path().join("wrong.sqlite")).unwrap();
        assert!(wrong.initialize_checkpoint_store("session-a","other-task",Some(&legacy)).is_err());
        assert!(!wrong.checkpoint_store_ready("session-a","other-task").unwrap());
        legacy.connection.lock().unwrap().execute("UPDATE checkpoints SET checksum='invalid'",[]).unwrap();
        let target=Journal::open(&temp.path().join("target.sqlite")).unwrap();
        assert!(target.initialize_checkpoint_store("session-a","task-a",Some(&legacy)).is_err());
        assert!(!target.checkpoint_store_ready("session-a","task-a").unwrap());
    }
}

#[cfg(test)]
mod job_effect_tests {
    use super::*;

    #[test]
    fn receipt_and_effect_commit_together_and_references_cannot_be_rebound() {
        let root=tempfile::tempdir().unwrap();let journal=Journal::open(&root.path().join("journal.sqlite")).unwrap();
        journal.connection.lock().unwrap().execute("INSERT INTO jobs(id,input_hash,envelope,state,created) VALUES('job-a','input-a','{}','running',0)",[]).unwrap();
        let receipt=json!({"id":"job-a","job_sha256":"input-a","status":"completed","operations":[]});
        assert!(journal.complete_job_effect("task","effect","effect-input","job-a",&receipt).is_err());
        assert_eq!(journal.job("job-a").unwrap()["terminal"],false);
        assert_eq!(journal.effect("task","effect","effect-input").unwrap(),None);
        assert_eq!(journal.begin_effect("task","effect","effect-input").unwrap(),EffectState::New);
        journal.complete_job_effect("task","effect","effect-input","job-a",&receipt).unwrap();
        journal.complete_job_effect("task","effect","effect-input","job-a",&receipt).unwrap();
        assert_eq!(journal.job_effect("task","effect","effect-input","job-a","input-a").unwrap(),Some(EffectState::Completed(receipt.clone())));
        assert!(journal.job_effect("task","effect","effect-input","job-b","input-a").is_err());
        assert!(journal.job_effect("task","effect","effect-input","job-a","other-input").is_err());
        let mut changed=receipt.clone();changed["operations"]=json!(["rewritten"]);
        assert!(journal.complete_job_effect("task","effect","effect-input","job-a",&changed).is_err());
        assert_eq!(journal.job("job-a").unwrap()["receipt"],receipt);
        assert_eq!(journal.begin_effect("task","bounded-effect","bounded-input").unwrap(),EffectState::New);
        assert_eq!(journal.complete_effect("task","bounded-effect","bounded-input",&json!("x".repeat(8*1024*1024))).unwrap_err(),"effect_result_too_large");
        assert_eq!(journal.effect("task","bounded-effect","bounded-input").unwrap(),Some(EffectState::Ambiguous));
    }
}

#[cfg(all(test,target_os="linux"))]
mod correlation_tests {
    use super::*;
    fn read_job(root:&Path,id:&str)->Value {
        let path=root.join("input.txt");std::fs::write(&path,b"fixture").unwrap();
        json!({"version":3,"id":id,"task":"correlation","lane":"audit","cwd":root,"read_only":true,"capture_git_state":false,
            "touches":{"read":[path],"write":[]},"resources":[],"operations":[{"type":"read_file","path":path}]})
    }
    #[test]
    fn host_issues_one_stable_non_authorizing_correlation_per_admitted_job() {
        let root=tempfile::tempdir().unwrap();let db=root.path().join("j.sqlite");
        let journal=Journal::open(&db).unwrap();
        let mut job=read_job(root.path(),"corr-a");job["correlation"]=json!({"id":"corr_chosen_by_caller"});
        let first=journal.enqueue(&job).unwrap();let id=first["correlation"]["id"].as_str().unwrap().to_owned();
        assert!(id.starts_with("corr_")&&id!="corr_chosen_by_caller");
        assert_eq!((first["correlation"]["authorizes"].clone(),first["correlation"]["job_sha256"].clone(),first["correlation"]["receipt_sha256"].clone()),(json!(false),json!(digest(crate::native::original(&job)).unwrap()),Value::Null));
        // Identical retry reuses the row and the same correlation; a different body never rebinds it.
        assert_eq!(journal.enqueue(&job).unwrap()["correlation"]["id"],json!(id));
        let mut changed=job.clone();changed["task"]=json!("different");
        assert_eq!(journal.enqueue(&changed).unwrap_err(),"job_id_has_different_input_no_replay");
        assert_eq!(journal.job("corr-a").unwrap()["correlation"]["id"],json!(id));
        // Terminal readback links the same id to the exact immutable receipt bytes; restart recovers it.
        let hash=journal.job("corr-a").unwrap()["correlation"]["job_sha256"].as_str().unwrap().to_owned();
        let receipt=json!({"id":"corr-a","job_sha256":hash,"status":"completed","operations":[]});
        journal.finish("corr-a",&receipt).unwrap();drop(journal);
        let reopened=Journal::open(&db).unwrap();let done=reopened.job("corr-a").unwrap();
        assert_eq!(done["correlation"]["id"],json!(id));
        assert_eq!(done["correlation"]["receipt_sha256"],json!(hash_bytes(receipt.to_string().as_bytes())));
        // A second admission gets a different id.
        assert_ne!(reopened.enqueue(&read_job(root.path(),"corr-b")).unwrap()["correlation"]["id"],json!(id));
    }
    #[test]
    fn pre_existing_rows_are_never_back_filled_and_unknown_jobs_have_none() {
        let root=tempfile::tempdir().unwrap();let db=root.path().join("old.sqlite");
        { let c=Connection::open(&db).unwrap();c.execute_batch("CREATE TABLE jobs(id TEXT PRIMARY KEY,input_hash TEXT NOT NULL,envelope TEXT NOT NULL,state TEXT NOT NULL,owner TEXT,created INTEGER NOT NULL,receipt TEXT);
            INSERT INTO jobs(id,input_hash,envelope,state,created) VALUES('legacy','h','{}','queued',0); PRAGMA user_version=1;").unwrap(); }
        let journal=Journal::open(&db).unwrap();
        assert!(journal.job("legacy").unwrap().get("correlation").is_none());
        assert!(journal.job("never-admitted").unwrap().get("correlation").is_none());
        assert_eq!(Journal::open(&db).unwrap().job("legacy").unwrap()["status"],"queued"); // reopen after migration
    }
}
