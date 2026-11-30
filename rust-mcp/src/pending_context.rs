//! A receiver is one already-pending Runner response, never a future agent turn.
//! The durable record proves a frozen response, not transport flush or consumption.
use crate::{agent_context::{BindingPhase, ContextHost, ContextHostFuture, ContextOrigin, ContextQuery, PROTOCOL}, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, future::Future, path::PathBuf, pin::Pin, sync::{Arc, Mutex}, time::Duration};
use tokio::sync::Notify;

/// Constructed only by the host from its existing job journal and request owner.
/// No Deserialize: tool arguments and conversational labels cannot supply authority.
pub(crate) struct PendingIdentity {
    pub lane_id: String,
    pub task_id: String,
    pub owner_id: String,
    pub owner_generation: String,
    pub execution_id: String,
    pub runtime_kind: String,
    pub connection_id: String,
    pub identity_evidence_ref: String,
    pub commission_ref: String,
    pub qualification_ref: String,
    /// An existing transport allowance, not a new arbitrary text limit.
    pub max_payload_bytes: usize,
    pub max_result_bytes: usize,
    /// Taken from this exact authenticated RequestContext, never tool arguments.
    pub response_protocol_version: Option<rmcp::model::ProtocolVersion>,
    pub current: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Optional attribution reader. It cannot grant task or execution authority.
    pub human_source: Option<HumanSourceResolver>,
}

pub(crate) type HumanSourceFuture = Pin<Box<dyn Future<Output=Result<VerifiedHumanRelay>> + Send>>;
pub(crate) type HumanSourceResolver = Arc<dyn Fn(String,String)->HumanSourceFuture + Send + Sync>;

#[derive(Clone)]
pub(crate) struct VerifiedHumanRelay {
    pub source: crate::work_source::VerifiedContextSource,
    pub origin_job_fence_sha256: String,
    pub current: Arc<dyn Fn()->bool + Send + Sync>,
}

#[derive(Clone)]
struct HumanAttribution { proof: VerifiedHumanRelay, evidence_ref: String }

struct Invocation {
    origin: ContextOrigin,
    identity: PendingIdentity,
    binding: Value,
    admissions: BTreeMap<String, Admission>,
    note: Option<ReservedNote>,
    wake: Arc<Notify>,
}

struct ReservedNote {
    origin: ContextOrigin,
    request_sha256: String,
    offer: Value,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    human_source: Option<HumanAttribution>,
}

struct Admission { origin: ContextOrigin, request_sha256: String, human_source: Option<HumanAttribution> }

enum ResponseInput { Dedicated(Value), Existing(Value) }

pub(crate) struct PendingContextHost {
    evidence_dir: PathBuf,
    // ponytail: one lock linearises response sealing and offers; split only if
    // measured contention warrants it. This is a live-call registry, not an inbox.
    pending: Mutex<BTreeMap<String, Invocation>>,
}

/// Dropping the actual handler future retires this invocation. Never clone it.
pub(crate) struct PendingReceive {
    host: Arc<PendingContextHost>,
    binding_id: String,
    binding: Value,
    wake: Arc<Notify>,
}

fn hash(value: &str) -> String { hex::encode(Sha256::digest(value.as_bytes())) }
fn nonempty(value: &str) -> bool { !value.is_empty() && !value.chars().any(char::is_control) }
fn reference(binding: &Value) -> String {
    format!("urn:runner:pending-response:{}", binding["recipient"]["request_id"].as_str().unwrap())
}

fn visible_human_source(source:&Value,offer:&Value)->Value {
    let mut source=source.clone();
    // The exact quote is already in the note; retain its digest and original
    // chronology alongside it without duplicating the full words again.
    if let Some(fields)=source.as_object_mut() {fields.remove("instruction");}
    json!({"message_id":offer["message_id"],"human_source_evidence_ref":offer["payload"]["sender"]["human_source_evidence_ref"],
        "source":source})
}

fn normalise_response(result: rmcp::model::CallToolResult, version: Option<&rmcp::model::ProtocolVersion>)
    -> rmcp::model::CallToolResult {
    let mut result=rmcp::model::ServerResult::CallToolResult(result);
    // Use the same public, idempotent SDK operations as Service::handle_request.
    if version.is_some_and(|v|v.as_str()>=rmcp::model::ProtocolVersion::V_2026_07_28.as_str()) {
        result.fill_missing_cache_hints();
    } else {
        result.strip_result_type_for_legacy_peer();
    }
    let rmcp::model::ServerResult::CallToolResult(result)=result else { unreachable!("normalisation changed result variant"); };
    result
}

impl PendingContextHost {
    pub(crate) fn new(evidence_dir: PathBuf) -> Result<Arc<Self>> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        if !evidence_dir.is_absolute() || evidence_dir.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
            return Err("pending_context_owned_absolute_directory_required".into());
        }
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&evidence_dir).map_err(|e| e.to_string())?;
        let metadata = fs::symlink_metadata(&evidence_dir).map_err(|e| e.to_string())?;
        if !metadata.is_dir() || metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err("pending_context_private_directory_required".into());
        }
        Ok(Arc::new(Self { evidence_dir, pending: Mutex::new(BTreeMap::new()) }))
    }

    pub(crate) fn begin(self: &Arc<Self>, origin: ContextOrigin, identity: PendingIdentity) -> Result<PendingReceive> {
        if !origin.is_current() || origin.route().is_none() || origin.revision().is_none() || !(identity.current)() {
            return Err("pending_context_live_request_required".into());
        }
        if [&identity.lane_id, &identity.task_id, &identity.owner_id, &identity.owner_generation,
            &identity.execution_id, &identity.runtime_kind, &identity.connection_id, &identity.identity_evidence_ref,
            &identity.commission_ref, &identity.qualification_ref].iter().any(|s| !nonempty(s))
            || identity.max_payload_bytes == 0 || identity.max_result_bytes == 0 {
            return Err("pending_context_host_identity_invalid".into());
        }
        let mut pending = self.pending.lock().map_err(|_| "pending_context_lock_poisoned")?;
        if pending.values().any(|entry| entry.origin.principal() == origin.principal()
            && entry.identity.owner_id == identity.owner_id && entry.identity.owner_generation == identity.owner_generation
            && entry.identity.execution_id == identity.execution_id) {
            return Err("pending_context_receive_already_open".into());
        }
        let request_id = format!("runner-request-{}", uuid::Uuid::new_v4());
        let binding_id = format!("runner-response-{}", uuid::Uuid::new_v4());
        let binding = json!({"target":{"binding_id":binding_id,"binding_revision":1,
                "expected_owner_generation":identity.owner_generation,"expected_execution_id":identity.execution_id,
                "fence_kind":"runner_request","expected_request_id":request_id},
            "recipient":{"lane_id":identity.lane_id,"task_id":identity.task_id,"owner_id":identity.owner_id,
                "owner_generation":identity.owner_generation,"execution_id":identity.execution_id,"runtime_kind":identity.runtime_kind,
                "connection_id":identity.connection_id,"request_id":request_id,"identity_evidence_ref":identity.identity_evidence_ref},
            "adapter_id":"runner-pending-response-v1","mechanism":"next_runner_result",
            "capability_ref":"urn:runner:context-capability:pending-response:v1","capability_revision":1,
            "qualification_ref":identity.qualification_ref,"max_payload_bytes":identity.max_payload_bytes,
            "commit_fence":true,"no_new_turn":true});
        let wake = Arc::new(Notify::new());
        pending.insert(binding_id.clone(), Invocation { origin, identity, binding: binding.clone(), admissions: BTreeMap::new(), note: None, wake: wake.clone() });
        Ok(PendingReceive { host: self.clone(), binding_id, binding, wake })
    }

    fn record_path(&self, binding_id: &str) -> PathBuf { self.evidence_dir.join(format!("{}.json", hash(binding_id))) }

    fn read_record(&self, binding_id: &str) -> Result<Option<Value>> {
        match fs::read(self.record_path(binding_id)) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).map_err(|_| "pending_context_record_invalid")?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    fn write_record(&self, binding_id: &str, record: &Value) -> Result<()> {
        crate::atomic_file::write_atomic(&self.record_path(binding_id), &serde_json::to_vec(record).map_err(|e| e.to_string())?)?;
        // The shared helper syncs file data; sync the containing directory too.
        fs::File::open(&self.evidence_dir).and_then(|file| file.sync_all()).map_err(|e| e.to_string())
    }

    fn sender(origin: &ContextOrigin, entry: &Invocation, request: &Value) -> Result<Value> {
        if origin.principal() != entry.origin.principal() || request["origin"]["commission_ref"] != entry.identity.commission_ref {
            return Err("pending_context_sender_scope_denied".into());
        }
        let mut sender = json!({"sender_id":origin.principal(),"kind":"agent",
            "identity_evidence_ref":format!("{}:authenticated-principal", reference(&entry.binding)),
            "commission_ref":entry.identity.commission_ref});
        if let Some(source) = request["message_id"].as_str().and_then(|id| entry.admissions.get(id))
            .and_then(|admission|admission.human_source.as_ref()) {
            if request["content"]["kind"]=="relayed_user_instruction"
                && source.proof.source.matches(request["content"]["human_source_ref"].as_str().unwrap_or(""),
                                         request["content"]["text"].as_str().unwrap_or(""))
                && (source.proof.current)() {
                sender["human_source_evidence_ref"] = json!(source.evidence_ref);
            }
        }
        Ok(sender)
    }

    async fn verify_human_admission(&self, origin:&ContextOrigin, request:&Value)->Result<Option<HumanAttribution>> {
        let resolver={
            let pending=self.pending.lock().map_err(|_|"pending_context_lock_poisoned")?;
            if !origin.is_current() || origin.route().is_none() || origin.revision().is_none() {
                return Err("pending_context_transport_admission_required".into());
            }
            let id=request["target"]["binding_id"].as_str().ok_or("pending_context_target_invalid")?;
            let Some(entry)=pending.get(id) else {return Ok(None);};
            if !entry.origin.is_current() || !(entry.identity.current)() || request["target"]!=entry.binding["target"] {
                return Ok(None);
            }
            Self::sender(origin,entry,request)?; // Scope is checked before any source lookup.
            if let Some(admission)=request["message_id"].as_str().and_then(|id|entry.admissions.get(id)) {
                if admission.request_sha256!=crate::scheduler::digest(request)? {
                    return Err("pending_context_admission_request_changed".into());
                }
                return Ok(admission.human_source.clone());
            }
            entry.identity.human_source.clone()
        };
        let Some(resolver)=resolver else {return Ok(None);};
        let (Some(source_ref),Some(text))=(request["content"]["human_source_ref"].as_str(),request["content"]["text"].as_str())
            else {return Ok(None);};
        // No registry lock crosses the independent filesystem/network read.
        let Ok(verified)=resolver(source_ref.to_owned(),text.to_owned()).await else {return Ok(None);};
        if !origin.is_current() || !(verified.current)() || !verified.source.matches(source_ref,text) {
            return Ok(None);
        }
        // The existing owned evidence directory retains the exact source proof,
        // even if the response closes before a later queued offer reaches it.
        let evidence=json!({"schema":"runner-context-relay-attribution-v1","source":verified.source.record(),
            "source_evidence_ref":verified.source.evidence_ref(),"origin_job_fence_sha256":verified.origin_job_fence_sha256,
            "sender_id":origin.principal(),"request_sha256":crate::scheduler::digest(request)?});
        let evidence_ref=format!("urn:runner:context-relay-attribution:{}",crate::scheduler::digest(&evidence)?);
        self.write_record(&evidence_ref,&evidence)?;
        Ok(Some(HumanAttribution{proof:verified,evidence_ref}))
    }

    fn offer_matches(binding: &Value, principal: &str, request: &Value, offer: &Value) -> bool {
        request["target"] == binding["target"] && offer["target"] == binding["target"]
            && offer["recipient"] == binding["recipient"] && offer["payload"]["target"] == binding["target"]
            && offer["payload"]["recipient"] == binding["recipient"] && offer["payload"]["content"] == request["content"]
            && offer["payload"]["origin"] == request["origin"] && offer["payload"]["message_id"] == request["message_id"]
            && offer["payload"]["sender"]["sender_id"] == principal && offer["attempt_id"].as_str().is_some_and(nonempty)
            && crate::scheduler::digest(&offer["payload"]).is_ok_and(|digest| offer["payload_sha256"] == digest)
    }

    fn acceptance(binding: &Value, offer: &Value) -> Value {
        json!({"outcome":"accepted","receipt_ref":format!("{}:offer:{}",reference(binding),hash(offer["attempt_id"].as_str().unwrap())),
            "evidence_ref":reference(binding)})
    }

    fn close(&self, binding_id: &str, original: Option<ResponseInput>) -> Result<Option<rmcp::model::CallToolResponse>> {
        let mut pending = self.pending.lock().map_err(|_| "pending_context_lock_poisoned")?;
        let Some(entry) = pending.remove(binding_id) else { return Err("pending_context_request_closed".into()); };
        // Removal while holding this lock retires every offer to this invocation.
        // A failed record write leaves uncertainty; it never reopens the response.
        if entry.admissions.is_empty() && entry.note.is_none() {
            if let Some(ResponseInput::Existing(value))=&original {
                // No message could have been admitted through this invocation.
                // Ordinary result waits do not copy their receipts to new files.
                let result:rmcp::model::CallToolResult=serde_json::from_value(value.clone()).map_err(|_|"pending_context_original_result_invalid")?;
                return Ok(Some(result.into()));
            }
        }
        let receiver_authorised = entry.origin.is_current();
        let current = receiver_authorised && (entry.identity.current)();
        let sender_authorised = entry.note.as_ref().is_none_or(|note| note.origin.is_current());
        let source_authorised = entry.note.as_ref().and_then(|note|note.human_source.as_ref())
            .is_none_or(|source|(source.proof.current)());
        let expired = entry.note.as_ref().and_then(|note| note.expires_at.as_ref()).is_some_and(|deadline| deadline <= &chrono::Utc::now());
        let note_current = sender_authorised && source_authorised && !expired;
        let mut reason = if !receiver_authorised || !sender_authorised || !source_authorised { "revoked" } else if expired { "expired" } else { "target_ended" };
        let record_id = format!("runner-response-record-{}", uuid::Uuid::new_v4());
        let observed_at = chrono::Utc::now().to_rfc3339();
        let dedicated = matches!(&original,Some(ResponseInput::Dedicated(_)));
        let ordinary = match &original {Some(ResponseInput::Existing(value))=>Some(value.clone()),_=>None};
        let updates: Vec<Value> = entry.note.iter().filter(|_| current && note_current).map(|note| note.offer["payload"].clone()).collect();
        let source_evidence:Vec<Value>=entry.note.iter().filter(|_|current && note_current)
            .filter_map(|note|note.human_source.as_ref().map(|source|visible_human_source(source.proof.source.record(),&note.offer))).collect();
        let mut response = match original {
            Some(ResponseInput::Dedicated(job_result)) if current => {
                let mut structured = json!({"protocol":PROTOCOL,"target":entry.binding["target"],"recipient":entry.binding["recipient"],
                    "commission_ref":entry.identity.commission_ref,"job_result":job_result,"context_updates":updates,
                    "response_record_ref":reference(&entry.binding)});
                if !source_evidence.is_empty() {structured["context_source_evidence"]=json!(source_evidence);}
                Some(json!({"resultType":"complete","content":[{"type":"text","text":structured.to_string()}],
                    "structuredContent":structured,"isError":false}))
            },
            Some(ResponseInput::Existing(mut response)) => {
                if !updates.is_empty() {
                    let mut metadata=json!({"runner_context_updates":updates,"runner_context_response_record":reference(&entry.binding)});
                    if !source_evidence.is_empty() {metadata["runner_context_source_evidence"]=json!(source_evidence);}
                    let structured=response["structuredContent"].as_object_mut().ok_or("pending_context_original_result_not_decoratable")?;
                    if structured.contains_key("runner_context_updates") || structured.contains_key("runner_context_response_record")
                        || structured.contains_key("runner_context_source_evidence") {
                        return Err("pending_context_original_result_key_conflict".into());
                    }
                    structured.insert("runner_context_updates".into(),metadata["runner_context_updates"].clone());
                    structured.insert("runner_context_response_record".into(),metadata["runner_context_response_record"].clone());
                    if !source_evidence.is_empty() {structured.insert("runner_context_source_evidence".into(),json!(source_evidence));}
                    response["content"].as_array_mut().ok_or("pending_context_original_content_not_decoratable")?
                        .push(json!({"type":"text","text":metadata.to_string()}));
                }
                Some(response)
            },
            _ => None,
        };
        // Validate the exact response before committing its record.
        // RMCP serializes the Complete variant's CallToolResult on the wire;
        // CallToolResponse itself also carries nonfinal outcomes, not JSON.
        let mut typed:Option<rmcp::model::CallToolResult> = response.clone().map(serde_json::from_value).transpose()
            .map_err(|_| "pending_context_response_invalid")?;
        typed=typed.map(|result|normalise_response(result,entry.identity.response_protocol_version.as_ref()));
        let encoded=typed.as_ref().map(serde_json::to_vec).transpose().map_err(|_|"pending_context_response_encoding_failed")?;
        let too_large=encoded.as_ref().is_some_and(|bytes|bytes.len()>entry.identity.max_result_bytes);
        if too_large {
            if !updates.is_empty() || entry.note.is_none() {reason="runtime_rejected";}
            // Retire the note, not the caller's existing job read. A legacy
            // result keeps its own original limits and is never truncated here.
            typed=ordinary.map(serde_json::from_value::<rmcp::model::CallToolResult>).transpose()
                .map_err(|_|"pending_context_original_result_invalid")?;
            response=None;
        } else if let Some(encoded)=encoded {
            response=Some(serde_json::from_slice(&encoded).map_err(|_|"pending_context_response_encoding_failed")?);
        }
        let record = json!({"version":1,"record_id":record_id,"observed_at":observed_at,
            "principal":entry.origin.principal(),"commission_ref":entry.identity.commission_ref,"binding":entry.binding,
            "state":if response.is_some(){"response_committed"}else{"cancelled"},"reason":reason,
            "response_protocol_version":entry.identity.response_protocol_version,
            "response_format":if dedicated{"context_receive"}else{"tool_response"},
            "note_included":response.is_some() && !updates.is_empty(),
            "note_request_sha256":entry.note.as_ref().map(|note| &note.request_sha256),
            "human_source_evidence":entry.note.as_ref().and_then(|note|note.human_source.as_ref()).map(|source|source.proof.source.record()),
            "origin_job_fence_sha256":entry.note.as_ref().and_then(|note|note.human_source.as_ref()).map(|source|&source.proof.origin_job_fence_sha256),
            "note":entry.note.as_ref().map(|note| &note.offer),"response":response});
        self.write_record(binding_id, &record)?;
        if too_large && dedicated {return Err("context_receive_response_too_large".into());}
        if !current && dedicated { return Err("pending_context_request_no_longer_current".into()); }
        Ok(typed.map(Into::into))
    }

    fn reconcile_record(&self, origin: &ContextOrigin, request: &Value, offer: &Value) -> Result<Value> {
        let binding_id = request["target"]["binding_id"].as_str().ok_or("pending_context_target_invalid")?;
        let Some(record) = self.read_record(binding_id)? else { return Ok(json!({"outcome":"unknown"})); };
        if record["principal"] != origin.principal() || record["commission_ref"] != request["origin"]["commission_ref"]
            || !Self::offer_matches(&record["binding"], origin.principal(), request, offer) {
            return Err("pending_context_record_scope_denied".into());
        }
        if !matches!(record["state"].as_str(), Some("response_committed"|"cancelled")) {
            return Err("pending_context_record_not_closed".into());
        }
        if record["note"] == *offer && record["note_request_sha256"] != crate::scheduler::digest(request)? {
            return Err("pending_context_record_request_changed".into());
        }
        let included = record["state"] == "response_committed" && record["note_included"] == true && record["note"] == *offer;
        if included {
            let source_evidence=if record["human_source_evidence"].is_null() {None} else {
                let proof_ref=offer["payload"]["sender"]["human_source_evidence_ref"].as_str().ok_or("pending_context_human_attribution_missing")?;
                let proof=self.read_record(proof_ref)?.ok_or("pending_context_human_attribution_missing")?;
                if proof["source"]!=record["human_source_evidence"] || proof["request_sha256"]!=crate::scheduler::digest(request)?
                    || proof["origin_job_fence_sha256"]!=record["origin_job_fence_sha256"]
                    || proof["sender_id"]!=origin.principal()
                    || format!("urn:runner:context-relay-attribution:{}",crate::scheduler::digest(&proof)?)!=proof_ref {
                    return Err("pending_context_human_attribution_changed".into());
                }
                Some(json!([visible_human_source(&record["human_source_evidence"],offer)]))
            };
            let response=&record["response"];
            let visible = if record["response_format"] == "context_receive" {
                response["structuredContent"]["context_updates"] == json!([offer["payload"]])
                    && response["content"][0]["text"] == response["structuredContent"].to_string()
                    && response["structuredContent"].get("context_source_evidence")==source_evidence.as_ref()
            } else if record["response_format"] == "tool_response" {
                let mut metadata=json!({"runner_context_updates":[offer["payload"]],"runner_context_response_record":reference(&record["binding"])});
                if let Some(source)=&source_evidence {metadata["runner_context_source_evidence"]=source.clone();}
                response["structuredContent"]["runner_context_updates"] == metadata["runner_context_updates"]
                    && response["structuredContent"]["runner_context_response_record"] == metadata["runner_context_response_record"]
                    && response["structuredContent"].get("runner_context_source_evidence")==source_evidence.as_ref()
                    && response["content"].as_array().is_some_and(|blocks|blocks.iter().any(|block|block["type"]=="text" && block["text"]==metadata.to_string()))
            } else { false };
            if !visible { return Err("pending_context_frozen_response_mismatch".into()); }
        }
        let identity = &record["binding"]["recipient"];
        let mut evidence = json!({"kind":if included{"runner_response_record"}else{"runtime_no_effect"},
            "record_id":record["record_id"],"authority_ref":reference(&record["binding"]),"observed_at":record["observed_at"],
            "payload_sha256":offer["payload_sha256"],"attempt_id":offer["attempt_id"],
            "connection_id":identity["connection_id"],"request_id":identity["request_id"],
            "execution_id":identity["execution_id"],"owner_generation":identity["owner_generation"]});
        if !included {
            evidence["attempt_retired"] = json!(true);
            evidence["retirement_ref"] = record["record_id"].clone();
            evidence["reason"] = if record["note"] == *offer { record["reason"].clone() } else { json!("target_ended") };
        }
        Ok(json!({"outcome":if included{"response_committed"}else{"no_effect"},"evidence":evidence,"still_current":false}))
    }
}

impl PendingReceive {
    pub(crate) fn binding(&self) -> &Value { &self.binding }

    pub(crate) async fn wait_and_seal(self, wait: Duration, job_result: Value) -> Result<rmcp::model::CallToolResponse> {
        if wait > Duration::from_secs(60) { return Err("pending_context_wait_exceeds_request_limit".into()); }
        let notified = self.wake.notified();
        let ready = self.host.pending.lock().map_err(|_| "pending_context_lock_poisoned")?
            .get(&self.binding_id).is_some_and(|entry| entry.note.is_some());
        if !ready { let _ = tokio::time::timeout(wait, notified).await; }
        self.host.close(&self.binding_id, Some(ResponseInput::Dedicated(job_result)))?.ok_or_else(|| "pending_context_request_cancelled".into())
    }

    /// Optional notification cannot change a normal job read into an error.
    /// Freeze after the original Handler has performed all result transformations.
    pub(crate) fn seal_tool_response(self, original: rmcp::model::CallToolResponse) -> rmcp::model::CallToolResponse {
        // Intermediate input/task responses keep their exact variant and data.
        // Dropping this guard retires the original receiving request.
        let rmcp::model::CallToolResponse::Complete(result)=&original else { return original; };
        let Ok(value)=serde_json::to_value(result) else { return original; };
        match self.host.close(&self.binding_id,Some(ResponseInput::Existing(value))) {
            Ok(Some(response))=>response,
            _=>original,
        }
    }
}

impl Drop for PendingReceive {
    fn drop(&mut self) { let _ = self.host.close(&self.binding_id, None); }
}

impl ContextHost for PendingContextHost {
    fn query<'a>(&'a self, origin: &'a ContextOrigin, query: ContextQuery) -> ContextHostFuture<'a> {
        Box::pin(async move {
            let verified_source=match &query {
                ContextQuery::InspectBinding{request,phase:BindingPhase::Admission}
                    if request["content"]["kind"]=="relayed_user_instruction"=>self.verify_human_admission(origin,request).await?,
                _=>None,
            };
            let mut pending = self.pending.lock().map_err(|_| "pending_context_lock_poisoned")?;
            if !origin.is_current() { return Err("pending_context_origin_revoked".into()); }
            match query {
                ContextQuery::ResolveTargets { query } => {
                    let targets: Vec<Value> = pending.values().filter(|entry| entry.origin.principal() == origin.principal()
                        && entry.origin.is_current() && (entry.identity.current)()
                        && query.get("task_ref").is_none_or(|v| *v == entry.binding["recipient"]["task_id"])
                        && query.get("binding_id").is_none_or(|v| *v == entry.binding["target"]["binding_id"])
                        && query.get("project_ref").is_none())
                        .map(|entry| entry.binding.clone()).collect();
                    Ok(json!({"targets":targets,"coverage":{"scope":"registered_qualified_bindings","complete":false,
                        "reason":"only_pending_runner_requests"}}))
                },
                ContextQuery::InspectBinding { request, phase } => {
                    let id = request["target"]["binding_id"].as_str().ok_or("pending_context_target_invalid")?;
                    let Some(entry) = pending.get_mut(id) else { return Ok(json!({"current":false,"reason":"target_ended"})); };
                    if !entry.origin.is_current() || !(entry.identity.current)() || request["target"] != entry.binding["target"] {
                        return Ok(json!({"current":false,"reason":"target_ended"}));
                    }
                    Self::sender(origin,entry,&request)?;
                    let message_id = request["message_id"].as_str().filter(|id| nonempty(id)).ok_or("pending_context_message_id_required")?;
                    let request_sha256 = crate::scheduler::digest(&request)?;
                    if phase == BindingPhase::Admission {
                        if origin.route().is_none() || origin.revision().is_none() { return Err("pending_context_transport_admission_required".into()); }
                        if request["content"]["kind"]=="relayed_user_instruction" && verified_source.is_none() {
                            // The core reports human_source_unverified without
                            // admitting an event or creating an offer here.
                            return Ok(json!({"current":true,"binding":entry.binding,"sender":Self::sender(origin,entry,&request)?}));
                        }
                        entry.admissions.entry(message_id.to_owned()).or_insert_with(|| Admission {
                            origin: origin.clone(), request_sha256: request_sha256.clone(), human_source:verified_source });
                    }
                    let admission = entry.admissions.get(message_id).ok_or("pending_context_admission_missing")?;
                    if admission.request_sha256 != request_sha256 { return Err("pending_context_admission_request_changed".into()); }
                    if !admission.origin.is_current() || admission.human_source.as_ref().is_some_and(|source|!(source.proof.current)()) {
                        return Ok(json!({"current":false,"reason":"revoked"}));
                    }
                    let sender=Self::sender(origin,entry,&request)?;
                    Ok(json!({"current":true,"binding":entry.binding,"sender":sender}))
                },
                ContextQuery::Offer { request, offer } => {
                    let id = request["target"]["binding_id"].as_str().ok_or("pending_context_target_invalid")?;
                    let Some(entry) = pending.get_mut(id) else {
                        let result = self.reconcile_record(origin,&request,&offer)?;
                        return if result["outcome"] == "response_committed" { Ok(Self::acceptance(&json!({"recipient":offer["recipient"]}),&offer)) }
                            else { Ok(json!({"outcome":"unknown"})) };
                    };
                    let sender = Self::sender(origin,entry,&request)?;
                    let admission = entry.admissions.get(request["message_id"].as_str().ok_or("pending_context_message_id_required")?)
                        .ok_or("pending_context_admission_missing")?;
                    if admission.request_sha256 != crate::scheduler::digest(&request)? || !admission.origin.is_current() {
                        return Err("pending_context_admission_not_current".into());
                    }
                    if !entry.origin.is_current() || !(entry.identity.current)() || !Self::offer_matches(&entry.binding,origin.principal(),&request,&offer)
                        || offer["payload"]["sender"] != sender
                        || (request["content"]["kind"] == "relayed_user_instruction" && sender.get("human_source_evidence_ref").is_none())
                        || serde_json::to_vec(&offer["payload"]).map_err(|e|e.to_string())?.len() > entry.identity.max_payload_bytes {
                        return Err("pending_context_offer_scope_denied".into());
                    }
                    if let Some(previous) = &entry.note {
                        if previous.offer != offer { return Err("pending_context_response_already_reserved".into()); }
                    } else {
                        let expires_at = request["delivery"].get("expires_at").map(|value| {
                            let value = value.as_str().ok_or("pending_context_expiry_invalid")?;
                            chrono::DateTime::parse_from_rfc3339(value).map(|time| time.with_timezone(&chrono::Utc))
                                .map_err(|_| "pending_context_expiry_invalid")
                        }).transpose()?;
                        entry.note = Some(ReservedNote { origin: admission.origin.clone(), request_sha256: admission.request_sha256.clone(),
                            offer: offer.clone(), expires_at, human_source:admission.human_source.clone() });
                        entry.wake.notify_one();
                    }
                    Ok(Self::acceptance(&entry.binding,&offer))
                },
                ContextQuery::Reconcile { request, offer, .. } => {
                    let id = request["target"]["binding_id"].as_str().ok_or("pending_context_target_invalid")?;
                    if let Some(entry) = pending.get(id) {
                        Self::sender(origin,entry,&request)?;
                        if !Self::offer_matches(&entry.binding,origin.principal(),&request,&offer) {
                            return Err("pending_context_offer_scope_denied".into());
                        }
                        return Ok(json!({"outcome":"unknown"}));
                    }
                    self.reconcile_record(origin,&request,&offer)
                },
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{linux_events::HostEventAuthority, linux_oauth_grants::LinuxOAuthGrantOwner};
    use std::os::unix::fs::PermissionsExt;

    fn complete_value(response: rmcp::model::CallToolResponse) -> Value {
        let rmcp::model::CallToolResponse::Complete(result)=response else { panic!("expected complete tool result"); };
        serde_json::to_value(result).unwrap()
    }

    struct Fixture { root: tempfile::TempDir, owner: Arc<LinuxOAuthGrantOwner>, state: Value }
    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
            let state = json!({"owner_key":"pending-test-owner","clients":{
                "pending-test-client":{"redirects":["https://claude.ai/api/mcp/auth_callback"],"secret_hash":null,"auth_method":"none"}},
                "tokens":{(hash("pending-test-access")):{"client":"pending-test-client","kind":"access",
                    "family":"pending-test-family","expires":chrono::Utc::now().timestamp()+3600},
                    (hash("pending-test-sender")):{"client":"pending-test-client","kind":"access",
                    "family":"pending-test-sender-family","expires":chrono::Utc::now().timestamp()+3600}},"passkeys":[]});
            let path = root.path().join("oauth-state.json");
            fs::write(&path,state.to_string()).unwrap();
            fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
            let owner = Arc::new(LinuxOAuthGrantOwner::from_host(path,"https://pending-test.example".into(),unsafe{libc::geteuid()}).unwrap());
            Self { root, owner, state }
        }
        async fn origin(&self) -> ContextOrigin {
            self.origin_with("pending-test-access").await
        }
        async fn origin_with(&self, token:&str) -> ContextOrigin {
            let authority = self.owner.with_bearer(token,async{self.owner.current_request()}).await.unwrap();
            ContextOrigin::from_oauth(authority,"context/receive")
        }
        fn identity(&self) -> PendingIdentity {
            PendingIdentity { lane_id:"test-lane".into(),task_id:"test-job".into(),owner_id:"test-owner".into(),
                owner_generation:"test-generation".into(),execution_id:"test-job".into(),runtime_kind:"runner_request".into(),
                connection_id:"test-actual-connection".into(),identity_evidence_ref:"runner:job:test-job".into(),
                commission_ref:"runner:job:test-job".into(),qualification_ref:"urn:test:pending-response".into(),
                max_payload_bytes:65536,max_result_bytes:crate::native_events::AdapterLimits::default().max_result_bytes,
                response_protocol_version:Some(rmcp::model::ProtocolVersion::V_2026_07_28),
                current:Arc::new(||true),human_source:None }
        }
        fn host(&self) -> Arc<PendingContextHost> { PendingContextHost::new(self.root.path().join("responses")).unwrap() }
        fn revoke(&mut self) {
            self.state["tokens"] = json!({});
            crate::atomic_file::write_atomic(&self.root.path().join("oauth-state.json"),self.state.to_string().as_bytes()).unwrap();
        }
    }
    async fn message(host:&PendingContextHost,origin:&ContextOrigin,binding:&Value,id:&str) -> (Value,Value) {
        let request = json!({"protocol":PROTOCOL,"message_id":id,"target":binding["target"],
            "content":{"kind":"agent_information","text":"Preserve empty input as an empty list.","references":[]},
            "origin":{"commission_ref":"runner:job:test-job"},
            "delivery":{"requirement":"same_active_turn","mechanism":"next_runner_result","on_target_end":"fail"}});
        let offer=offer_for_request(host,origin,binding,&request).await;
        (request,offer)
    }
    async fn offer_for_request(host:&PendingContextHost,origin:&ContextOrigin,binding:&Value,request:&Value) -> Value {
        let id=request["message_id"].as_str().unwrap();
        let inspected = host.query(origin,ContextQuery::InspectBinding{request:request.clone(),phase:BindingPhase::Admission}).await.unwrap();
        let payload = json!({"protocol":PROTOCOL,"message_id":id,"target":binding["target"],"recipient":binding["recipient"],
            "sender":inspected["sender"],"content":request["content"],"origin":request["origin"]});
        json!({"message_id":id,"event_id":format!("event-{id}"),"attempt_id":format!("attempt-{id}"),
            "sender_id":origin.principal(),"target":binding["target"],"recipient":binding["recipient"],
            "payload_sha256":crate::scheduler::digest(&payload).unwrap(),"payload":payload,
            "delivery":request["delivery"],"idempotency_key":format!("event-{id}")})
    }
    async fn reconcile(host:&PendingContextHost,origin:&ContextOrigin,request:&Value,offer:&Value) -> Value {
        host.query(origin,ContextQuery::Reconcile{request:request.clone(),offer:offer.clone(),receipt_ref:None}).await.unwrap()
    }

    fn human_resolver(fixture:&Fixture, gate:Option<(Arc<Notify>,Arc<Notify>)>)
        ->(HumanSourceResolver,String,String,Arc<std::sync::atomic::AtomicBool>) {
        use std::sync::atomic::{AtomicBool,Ordering};
        let root=fixture.root.path().join("retained-human-source");
        fs::create_dir(&root).unwrap();
        let conversation=uuid::Uuid::new_v4().to_string();
        let text="Retain the original ordering.\nDo not discard duplicate values.".to_owned();
        let record=json!({"type":"response_item","timestamp":"2026-11-09T14:15:16Z",
            "payload":{"type":"message","id":"source-message","role":"user","content":[{"type":"input_text","text":text}]}});
        fs::write(root.join(format!("rollout-fixture-{conversation}.jsonl")),format!("{}\n{}\n",
            json!({"type":"session_meta","payload":{"id":conversation,"source":"cli","originator":"codex_cli_rs"}}),record)).unwrap();
        let retained=json!({"kind":"codex","source":{"instruction":text,"conversation_id":conversation,"message_id":"source-message"}});
        let current=Arc::new(AtomicBool::new(true));
        let retained_current=current.clone();
        let resolver:HumanSourceResolver=Arc::new(move |source_ref:String,text:String|->HumanSourceFuture {
            let (root,retained,current,gate)=(root.clone(),retained.clone(),retained_current.clone(),gate.clone());
            Box::pin(async move {
                if crate::work_source::context_source_job(&source_ref)?!="sender-origin-job" || !current.load(Ordering::SeqCst) {
                    return Err("fixture_origin_job_not_authorised".into());
                }
                if let Some((entered,release))=gate {entered.notify_one();release.notified().await;}
                let source=crate::work_source::verify_context_at(source_ref,retained,text,&root).await?;
                if !current.load(Ordering::SeqCst) {return Err("fixture_origin_job_changed".into());}
                Ok(VerifiedHumanRelay{source,origin_job_fence_sha256:"f".repeat(64),
                    current:Arc::new(move ||current.load(Ordering::SeqCst))})
            })
        });
        (resolver,"runner:job:sender-origin-job:human-source".into(),text,current)
    }

    fn relay_request(binding:&Value,source_ref:&str,text:&str,id:&str)->Value {
        json!({"protocol":PROTOCOL,"message_id":id,"target":binding["target"],
            "content":{"kind":"relayed_user_instruction","text":text,"references":[],"human_source_ref":source_ref},
            "origin":{"commission_ref":"runner:job:test-job"},
            "delivery":{"requirement":"same_active_turn","mechanism":"next_runner_result","on_target_end":"fail"}})
    }

    #[tokio::test]
    async fn verified_human_relay_binds_separate_origin_job_words_and_durable_message_evidence() {
        let fixture=Fixture::new();let origin=fixture.origin().await;let host=fixture.host();
        let (resolver,source_ref,text,_)=human_resolver(&fixture,None);
        let mut identity=fixture.identity();identity.human_source=Some(resolver);
        let receive=host.begin(origin.clone(),identity).unwrap();let binding=receive.binding().clone();
        let request=relay_request(&binding,&source_ref,&text,"human-relay");
        let offer=offer_for_request(&host,&origin,&binding,&request).await;
        let reference=offer["payload"]["sender"]["human_source_evidence_ref"].as_str().unwrap();
        let evidence=host.read_record(reference).unwrap().unwrap();
        assert_eq!(evidence["request_sha256"],crate::scheduler::digest(&request).unwrap());
        assert_eq!(evidence["source"]["source_ref"],source_ref);
        assert_eq!(evidence["source"]["instruction"],text);
        assert_eq!(evidence["source"]["source_record"]["first"]["timestamp"],"2026-11-09T14:15:16Z");
        assert_eq!(evidence["origin_job_fence_sha256"],"f".repeat(64));
        assert_eq!(host.query(&origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap()["outcome"],"accepted");
        let response=complete_value(receive.wait_and_seal(Duration::ZERO,json!({"job_id":"test-job","state":"running"})).await.unwrap());
        assert_eq!(response["structuredContent"]["job_result"],json!({"job_id":"test-job","state":"running"}));
        assert_eq!(response["structuredContent"]["context_updates"][0]["content"]["text"],text);
        assert_eq!(response["structuredContent"]["context_source_evidence"][0]["source"]["source_record"]["first"]["timestamp"],
            "2026-11-09T14:15:16Z");
        assert!(response["structuredContent"]["context_source_evidence"][0]["source"].get("instruction").is_none());
        let saved=host.read_record(binding["target"]["binding_id"].as_str().unwrap()).unwrap().unwrap();
        assert_eq!(saved["note_included"],true);
        assert_eq!(saved["human_source_evidence"],evidence["source"]);
        assert_eq!(reconcile(&host,&origin,&request,&offer).await["outcome"],"response_committed");
    }

    #[tokio::test]
    async fn ordinary_result_preserves_receipt_and_human_chronology_with_digest_bound_reconciliation() {
        let fixture=Fixture::new();let origin=fixture.origin().await;let host=fixture.host();
        let (resolver,source_ref,text,_)=human_resolver(&fixture,None);
        let mut identity=fixture.identity();identity.human_source=Some(resolver);
        let receive=host.begin(origin.clone(),identity).unwrap();let binding=receive.binding().clone();
        let request=relay_request(&binding,&source_ref,&text,"ordinary-human-relay");
        let offer=offer_for_request(&host,&origin,&binding,&request).await;
        host.query(&origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap();
        let original=json!({"resultType":"complete","content":[{"type":"text","text":"Original retained job receipt"}],
            "structuredContent":{"job_id":"test-job","state":"running"},"isError":false});
        let typed:rmcp::model::CallToolResult=serde_json::from_value(original.clone()).unwrap();
        let response=complete_value(receive.seal_tool_response(typed.into()));
        assert_eq!(response["content"][0],original["content"][0]);
        assert_eq!(response["structuredContent"]["job_id"],"test-job");
        assert_eq!(response["structuredContent"]["state"],"running");
        let appended:Value=serde_json::from_str(response["content"][1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(appended["runner_context_updates"][0]["content"]["text"],text);
        assert_eq!(appended["runner_context_source_evidence"],response["structuredContent"]["runner_context_source_evidence"]);
        assert_eq!(appended["runner_context_source_evidence"][0]["source"]["source_record"]["first"]["timestamp"],"2026-11-09T14:15:16Z");
        assert_eq!(reconcile(&host,&origin,&request,&offer).await["outcome"],"response_committed");
        let reference=offer["payload"]["sender"]["human_source_evidence_ref"].as_str().unwrap();
        let mut proof=host.read_record(reference).unwrap().unwrap();
        proof["source"]["source_record"]["first"]["timestamp"]=json!("changed after commit");
        host.write_record(reference,&proof).unwrap();
        assert!(host.query(&origin,ContextQuery::Reconcile{request,offer,receipt_ref:None}).await.is_err());
        let frozen=host.read_record(binding["target"]["binding_id"].as_str().unwrap()).unwrap().unwrap();
        assert_eq!(frozen["response"],response); // Uncertain proof never rewrites the actual committed result.
    }

    #[tokio::test]
    async fn valid_source_reference_cannot_lend_human_attribution_to_changed_words() {
        let fixture=Fixture::new();let origin=fixture.origin().await;let host=fixture.host();
        let (resolver,source_ref,_,_)=human_resolver(&fixture,None);
        let mut identity=fixture.identity();identity.human_source=Some(resolver);
        let receive=host.begin(origin.clone(),identity).unwrap();let binding=receive.binding().clone();
        let request=relay_request(&binding,&source_ref,"An agent's substituted instruction","substitution");
        let offer=offer_for_request(&host,&origin,&binding,&request).await;
        assert!(offer["payload"]["sender"].get("human_source_evidence_ref").is_none());
        assert!(host.query(&origin,ContextQuery::Offer{request,offer}).await.is_err());
        let response=complete_value(receive.wait_and_seal(Duration::ZERO,json!({"state":"running"})).await.unwrap());
        assert_eq!(response["structuredContent"]["context_updates"],json!([]));
        let saved=host.read_record(binding["target"]["binding_id"].as_str().unwrap()).unwrap().unwrap();
        assert_eq!(saved["note_included"],false);
        assert!(saved["note"].is_null());
    }

    #[tokio::test]
    async fn human_source_io_releases_registry_and_rechecks_original_request_and_real_sender_grant() {
        for ending in ["target_ended","sender_revoked","origin_changed"] {
            let mut fixture=Fixture::new();let receiver=fixture.origin().await;
            let sender=fixture.origin_with("pending-test-sender").await;let host=fixture.host();
            let (entered,release)=(Arc::new(Notify::new()),Arc::new(Notify::new()));
            let (resolver,source_ref,text,source_current)=human_resolver(&fixture,Some((entered.clone(),release.clone())));
            let mut identity=fixture.identity();identity.human_source=Some(resolver);
            let receive=host.begin(receiver.clone(),identity).unwrap();let binding=receive.binding().clone();
            let request=relay_request(&binding,&source_ref,&text,"late-human-source");
            let (query_host,query_origin)=(host.clone(),sender.clone());
            let verification=tokio::spawn(async move {query_host.query(&query_origin,
                ContextQuery::InspectBinding{request,phase:BindingPhase::Admission}).await});
            tokio::time::timeout(Duration::from_secs(2),entered.notified()).await.unwrap();
            let targets=tokio::time::timeout(Duration::from_secs(2),host.query(&receiver,
                ContextQuery::ResolveTargets{query:json!({})})).await.unwrap().unwrap();
            assert_eq!(targets["targets"].as_array().unwrap().len(),1);
            if ending=="sender_revoked" {
                fixture.state["tokens"].as_object_mut().unwrap().remove(&hash("pending-test-sender"));
                crate::atomic_file::write_atomic(&fixture.root.path().join("oauth-state.json"),fixture.state.to_string().as_bytes()).unwrap();
                assert!(receiver.is_current());assert!(!sender.is_current());
                release.notify_one();
                assert!(verification.await.unwrap().is_err());
                let response=complete_value(receive.wait_and_seal(Duration::ZERO,json!({"state":"running"})).await.unwrap());
                assert_eq!(response["structuredContent"]["context_updates"],json!([]));
            } else if ending=="origin_changed" {
                source_current.store(false,std::sync::atomic::Ordering::SeqCst);
                release.notify_one();
                let reply=verification.await.unwrap().unwrap();
                assert!(reply["sender"].get("human_source_evidence_ref").is_none());
                let response=complete_value(receive.wait_and_seal(Duration::ZERO,json!({"state":"running"})).await.unwrap());
                assert_eq!(response["structuredContent"]["context_updates"],json!([]));
            } else {
                drop(receive);
                release.notify_one();
                assert_eq!(verification.await.unwrap().unwrap()["reason"],"target_ended");
            }
            let saved=host.read_record(binding["target"]["binding_id"].as_str().unwrap()).unwrap().unwrap();
            assert_eq!(saved["note_included"],false);assert!(saved["note"].is_null());
        }
    }

    #[tokio::test]
    async fn origin_scope_change_before_freeze_omits_human_note_and_agent_information_skips_source_io() {
        use std::sync::atomic::Ordering;
        let fixture=Fixture::new();let origin=fixture.origin().await;let host=fixture.host();
        let (resolver,source_ref,text,current)=human_resolver(&fixture,None);
        let mut identity=fixture.identity();identity.human_source=Some(resolver);
        let receive=host.begin(origin.clone(),identity).unwrap();let binding=receive.binding().clone();
        let request=relay_request(&binding,&source_ref,&text,"source-scope-revoked");
        let offer=offer_for_request(&host,&origin,&binding,&request).await;
        host.query(&origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap();
        current.store(false,Ordering::SeqCst);
        let response=complete_value(receive.wait_and_seal(Duration::ZERO,json!({"state":"running"})).await.unwrap());
        assert_eq!(response["structuredContent"]["context_updates"],json!([]));
        assert_eq!(reconcile(&host,&origin,&request,&offer).await["outcome"],"no_effect");
        let mut identity=fixture.identity();
        identity.human_source=Some(Arc::new(|_:String,_:String|->HumanSourceFuture {
            panic!("agent information must not resolve a human source")
        }));
        let receive=host.begin(origin.clone(),identity).unwrap();let binding=receive.binding().clone();
        let (request,offer)=message(&host,&origin,&binding,"ordinary-information").await;
        host.query(&origin,ContextQuery::Offer{request,offer}).await.unwrap();
        let response=complete_value(receive.wait_and_seal(Duration::ZERO,json!({"state":"running"})).await.unwrap());
        assert_eq!(response["structuredContent"]["context_updates"].as_array().unwrap().len(),1);
    }

    #[tokio::test]
    async fn frozen_response_preserves_job_result_and_survives_reopen_without_reoffering() {
        let fixture=Fixture::new(); let origin=fixture.origin().await; let host=fixture.host();
        let receive=host.begin(origin.clone(),fixture.identity()).unwrap(); let binding=receive.binding().clone();
        assert!(host.begin(origin.clone(),fixture.identity()).is_err());
        let (request,offer)=message(&host,&origin,&binding,"first").await;
        let (late_request,late_offer)=message(&host,&origin,&binding,"late").await;
        let waiting=tokio::spawn(receive.wait_and_seal(Duration::from_secs(60),json!({"state":"running","job_id":"test-job"})));
        assert_eq!(host.query(&origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap()["outcome"],"accepted");
        let response=complete_value(waiting.await.unwrap().unwrap());
        let path=host.record_path(binding["target"]["binding_id"].as_str().unwrap());
        let bytes=fs::read(&path).unwrap(); let saved:Value=serde_json::from_slice(&bytes).unwrap();
        assert_eq!(saved["response"],response);
        assert_eq!(response["structuredContent"]["job_result"],json!({"state":"running","job_id":"test-job"}));
        let visible:Value=serde_json::from_str(response["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(visible["context_updates"],json!([offer["payload"]]));
        let reopened=fixture.host();
        assert_eq!(reconcile(&reopened,&origin,&request,&offer).await["outcome"],"response_committed");
        assert_eq!(reopened.query(&origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap()["outcome"],"accepted");
        let retired=reconcile(&reopened,&origin,&late_request,&late_offer).await;
        assert_eq!(retired["outcome"],"no_effect"); assert_eq!(retired["evidence"]["attempt_retired"],true);
        assert_eq!(fs::read(&path).unwrap(),bytes,"replay must not rewrite the frozen response");
    }

    #[tokio::test]
    async fn frozen_complete_response_equals_sdk_wire_result_for_both_protocol_versions() {
        use rmcp::model::{CallToolRequestParams,CallToolResponse,CallToolResult,InitializeRequestParams,ProtocolVersion};
        use tokio::io::{AsyncBufReadExt,AsyncWriteExt,BufReader};
        #[derive(Clone)]
        struct Frozen { result:CallToolResult, version:ProtocolVersion }
        impl rmcp::ServerHandler for Frozen {
            async fn call_tool(&self,_:CallToolRequestParams,context:rmcp::service::RequestContext<rmcp::RoleServer>)
                -> std::result::Result<CallToolResponse,rmcp::ErrorData> {
                assert_eq!(context.protocol_version().as_ref(),Some(&self.version));
                Ok(self.result.clone().into())
            }
        }
        for version in [ProtocolVersion::V_2025_11_25,ProtocolVersion::V_2026_07_28] {
            for ordinary in [false,true] {
                let fixture=Fixture::new(); let origin=fixture.origin().await; let host=fixture.host();
                let mut identity=fixture.identity(); identity.response_protocol_version=Some(version.clone());
                let receive=host.begin(origin.clone(),identity).unwrap(); let binding=receive.binding().clone();
                let (request,offer)=message(&host,&origin,&binding,"wire-note").await;
                host.query(&origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap();
                let response=if ordinary {receive.seal_tool_response(original_response())}
                    else {receive.wait_and_seal(Duration::ZERO,json!({"job_id":"test-job"})).await.unwrap()};
                let CallToolResponse::Complete(result)=response else {panic!("expected complete result");};
                let saved=host.read_record(binding["target"]["binding_id"].as_str().unwrap()).unwrap().unwrap();
                let peer:InitializeRequestParams=serde_json::from_value(json!({"protocolVersion":version,
                    "capabilities":{},"clientInfo":{"name":"frozen-wire-fixture","version":"1"}})).unwrap();
                let (server_io,client_io)=tokio::io::duplex(4096);
                let (read,write)=tokio::io::split(server_io);
                let mut server=rmcp::service::serve_directly(Frozen{result,version:version.clone()},
                    crate::context_ingress::server_transport(read,write),Some(peer));
                let (read,mut write)=tokio::io::split(client_io); let mut lines=BufReader::new(read).lines();
                let call=json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"frozen",
                    "arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":version,
                        "io.modelcontextprotocol/clientCapabilities":{}}}});
                write.write_all(format!("{call}\n").as_bytes()).await.unwrap();
                let line=tokio::time::timeout(Duration::from_secs(5),lines.next_line()).await.unwrap().unwrap().unwrap();
                let wire:Value=serde_json::from_str(&line).unwrap();
                tokio::time::timeout(Duration::from_secs(5),server.close()).await.unwrap().unwrap();
                assert!(wire.get("error").is_none(),"unexpected SDK error: {wire}");
                assert_eq!(saved["response"],wire["result"],"entire frozen result must survive actual SDK egress");
                assert_eq!(saved["response_protocol_version"],json!(version));
                assert_eq!(wire["result"].get("resultType").is_some(),version==ProtocolVersion::V_2026_07_28);
                assert_eq!(reconcile(&host,&origin,&request,&offer).await["outcome"],"response_committed");
            }
        }
    }

    #[tokio::test]
    async fn dropping_original_request_retires_accepted_note_and_never_rolls_to_next_call() {
        let fixture=Fixture::new(); let origin=fixture.origin().await; let host=fixture.host();
        let receive=host.begin(origin.clone(),fixture.identity()).unwrap(); let binding=receive.binding().clone();
        let (request,offer)=message(&host,&origin,&binding,"cancelled").await;
        host.query(&origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap();
        drop(receive);
        let outcome=reconcile(&host,&origin,&request,&offer).await;
        assert_eq!(outcome["outcome"],"no_effect"); assert_eq!(outcome["evidence"]["attempt_retired"],true);
        let next=host.begin(origin.clone(),fixture.identity()).unwrap();
        assert_ne!(next.binding()["recipient"]["request_id"],binding["recipient"]["request_id"]);
        assert_eq!(host.query(&origin,ContextQuery::InspectBinding{request:request.clone(),phase:BindingPhase::BeforeOffer}).await.unwrap()["current"],false);
        host.query(&origin,ContextQuery::Offer{request,offer}).await.unwrap();
        let result=complete_value(next.wait_and_seal(Duration::ZERO,json!({"kept":true})).await.unwrap());
        assert_eq!(result["structuredContent"]["context_updates"],json!([]));
    }

    #[tokio::test]
    async fn real_authority_revocation_and_unverified_human_source_cannot_commit_notes() {
        let mut fixture=Fixture::new(); let origin=fixture.origin().await; let host=fixture.host();
        let receive=host.begin(origin.clone(),fixture.identity()).unwrap(); let binding=receive.binding().clone();
        let (mut request,_)=message(&host,&origin,&binding,"revoked").await;
        request["message_id"]=json!("unverified-human");
        request["content"]=json!({"kind":"relayed_user_instruction","text":"An asserted instruction","references":[],"human_source_ref":"unverified:source"});
        let offer=offer_for_request(&host,&origin,&binding,&request).await;
        assert!(host.query(&origin,ContextQuery::Offer{request,offer}).await.is_err());
        fixture.revoke();
        assert!(receive.wait_and_seal(Duration::ZERO,json!({"job_id":"test-job"})).await.is_err());
        let saved:Value=serde_json::from_slice(&fs::read(host.record_path(binding["target"]["binding_id"].as_str().unwrap())).unwrap()).unwrap();
        assert_eq!(saved["state"],"cancelled"); assert!(saved["response"].is_null());
    }

    #[tokio::test]
    async fn sealing_rechecks_sender_revocation_and_expiry_while_preserving_receiver_result() {
        for expires in [false,true] {
            let mut fixture=Fixture::new(); let receiver=fixture.origin().await;
            let sender=fixture.origin_with("pending-test-sender").await; let host=fixture.host();
            assert_eq!(receiver.principal(),sender.principal());
            let receive=host.begin(receiver.clone(),fixture.identity()).unwrap(); let binding=receive.binding().clone();
            let (mut request,mut offer)=message(&host,&sender,&binding,"late-authority-check").await;
            if expires {
                // The core may have checked before this deadline; the response
                // owner must still refuse an offer delayed past it.
                request["message_id"]=json!("expired-at-seal");
                request["delivery"]["expires_at"]=json!((chrono::Utc::now()-chrono::Duration::seconds(1)).to_rfc3339());
                offer=offer_for_request(&host,&sender,&binding,&request).await;
            }
            host.query(&sender,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap();
            if !expires {
                fixture.state["tokens"].as_object_mut().unwrap().remove(&hash("pending-test-sender"));
                crate::atomic_file::write_atomic(&fixture.root.path().join("oauth-state.json"),fixture.state.to_string().as_bytes()).unwrap();
                assert!(receiver.is_current()); assert!(!sender.is_current());
            }
            let response=complete_value(receive.wait_and_seal(Duration::ZERO,json!({"preserved":true})).await.unwrap());
            assert_eq!(response["structuredContent"]["context_updates"],json!([]));
            assert_eq!(response["structuredContent"]["job_result"],json!({"preserved":true}));
            let record=reconcile(&host,&receiver,&request,&offer).await;
            assert_eq!(record["outcome"],"no_effect");
            assert_eq!(record["evidence"]["reason"],if expires{"expired"}else{"revoked"});
        }
    }

    #[tokio::test]
    async fn host_drain_cannot_replace_original_sender_grant_or_admission_digest() {
        for revoke_before_offer in [false,true] {
            let mut fixture=Fixture::new(); let receiver=fixture.origin().await;
            let sender=fixture.origin_with("pending-test-sender").await; let host=fixture.host();
            let host_origin=ContextOrigin::from_host(HostEventAuthority::from_current_owner("test-host-owner".into(),Arc::new(||true)).unwrap())
                .with_stored_subject(sender.principal()).unwrap();
            let receive=host.begin(receiver.clone(),fixture.identity()).unwrap(); let binding=receive.binding().clone();
            let (request,offer)=message(&host,&sender,&binding,"host-drain").await;
            assert!(host.query(&host_origin,ContextQuery::InspectBinding{request:request.clone(),phase:BindingPhase::Admission}).await.is_err());
            let mut changed=request.clone(); changed["delivery"]["expires_at"]=json!("2099-01-01T00:00:00Z");
            assert!(host.query(&host_origin,ContextQuery::InspectBinding{request:changed,phase:BindingPhase::BeforeOffer}).await.is_err());
            if !revoke_before_offer {
                assert_eq!(host.query(&host_origin,ContextQuery::InspectBinding{request:request.clone(),phase:BindingPhase::BeforeOffer}).await.unwrap()["current"],true);
                host.query(&host_origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap();
            }
            fixture.state["tokens"].as_object_mut().unwrap().remove(&hash("pending-test-sender"));
            crate::atomic_file::write_atomic(&fixture.root.path().join("oauth-state.json"),fixture.state.to_string().as_bytes()).unwrap();
            assert!(receiver.is_current()); assert!(host_origin.is_current()); assert!(!sender.is_current());
            assert_eq!(host.query(&host_origin,ContextQuery::InspectBinding{request:request.clone(),phase:BindingPhase::BeforeOffer}).await.unwrap()["reason"],"revoked");
            if revoke_before_offer {
                assert!(host.query(&host_origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.is_err());
            }
            let response=complete_value(receive.wait_and_seal(Duration::ZERO,json!({"preserved":true})).await.unwrap());
            assert_eq!(response["structuredContent"]["context_updates"],json!([]));
            assert_eq!(reconcile(&host,&host_origin,&request,&offer).await["outcome"],"no_effect");
        }
    }

    fn original_response() -> rmcp::model::CallToolResponse {
        let result:rmcp::model::CallToolResult=serde_json::from_value(json!({"resultType":"complete",
            "content":[{"type":"text","text":"Original result text"}],
            "structuredContent":{"job_id":"test-job","status":"failed","receipt":{"kept":"exact"}},"isError":true})).unwrap();
        result.into()
    }

    #[tokio::test]
    async fn nonfinal_response_preserves_variant_and_retires_pending_note() {
        use rmcp::model::{CallToolResponse,CreateTaskResult,InputRequiredResult,Task,TaskStatus};
        let originals=[
            CallToolResponse::InputRequired(InputRequiredResult::from_request_state("opaque-original-request-state")),
            CallToolResponse::Task(CreateTaskResult::new(Task::new("original-task",TaskStatus::Working,
                "2026-11-10T00:00:00Z","2026-11-10T00:00:00Z"))),
        ];
        for (index,original) in originals.into_iter().enumerate() {
            let fixture=Fixture::new(); let origin=fixture.origin().await; let host=fixture.host();
            let receive=host.begin(origin.clone(),fixture.identity()).unwrap(); let binding=receive.binding().clone();
            let (request,offer)=message(&host,&origin,&binding,&format!("nonfinal-{index}")).await;
            host.query(&origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap();
            let expected=original.clone();
            match (expected,receive.seal_tool_response(original)) {
                (CallToolResponse::InputRequired(before),CallToolResponse::InputRequired(after)) =>
                    assert_eq!(serde_json::to_vec(&before).unwrap(),serde_json::to_vec(&after).unwrap()),
                (CallToolResponse::Task(before),CallToolResponse::Task(after)) =>
                    assert_eq!(serde_json::to_vec(&before).unwrap(),serde_json::to_vec(&after).unwrap()),
                _ => panic!("nonfinal response variant changed"),
            }
            let outcome=reconcile(&host,&origin,&request,&offer).await;
            assert_eq!(outcome["outcome"],"no_effect");
            assert_eq!(outcome["evidence"]["attempt_retired"],true);
            let record=host.read_record(binding["target"]["binding_id"].as_str().unwrap()).unwrap().unwrap();
            assert!(record["response"].is_null()); assert_eq!(record["note_included"],false);
        }
    }

    #[tokio::test]
    async fn ordinary_result_stays_exact_without_note_and_is_additive_with_note() {
        let fixture=Fixture::new(); let origin=fixture.origin().await; let host=fixture.host();
        let expected=complete_value(original_response());
        let receive=host.begin(origin.clone(),fixture.identity()).unwrap();
        assert_eq!(complete_value(receive.seal_tool_response(original_response())),expected);
        let receive=host.begin(origin.clone(),fixture.identity()).unwrap(); let binding=receive.binding().clone();
        let (request,offer)=message(&host,&origin,&binding,"automatic").await;
        host.query(&origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap();
        let result=complete_value(receive.seal_tool_response(original_response()));
        assert_eq!(result["content"][0],expected["content"][0]); assert_eq!(result["isError"],expected["isError"]);
        for key in ["job_id","status","receipt"] {assert_eq!(result["structuredContent"][key],expected["structuredContent"][key]);}
        assert_eq!(result["structuredContent"]["runner_context_updates"],json!([offer["payload"]]));
        let visible:Value=serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(visible["runner_context_updates"],json!([offer["payload"]]));
        assert_eq!(reconcile(&host,&origin,&request,&offer).await["outcome"],"response_committed");
    }

    #[tokio::test]
    async fn failed_evidence_storage_cannot_break_or_decorate_original_job_result() {
        let fixture=Fixture::new(); let origin=fixture.origin().await; let host=fixture.host();
        let receive=host.begin(origin.clone(),fixture.identity()).unwrap(); let binding=receive.binding().clone();
        let (request,offer)=message(&host,&origin,&binding,"storage-failure").await;
        host.query(&origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap();
        fs::remove_dir(&host.evidence_dir).unwrap(); fs::write(&host.evidence_dir,b"occupied by another file").unwrap();
        let expected=complete_value(original_response());
        assert_eq!(complete_value(receive.seal_tool_response(original_response())),expected);
        assert!(host.query(&origin,ContextQuery::Reconcile{request,offer,receipt_ref:None}).await.is_err(),
            "the core must retain unknown when the independent record cannot be read");
    }

    #[tokio::test]
    async fn encoded_response_budget_retires_escaped_note_without_breaking_large_original() {
        let fixture=Fixture::new(); let origin=fixture.origin().await; let host=fixture.host();
        let limit=crate::native_events::AdapterLimits::default().max_result_bytes;
        let receive=host.begin(origin.clone(),fixture.identity()).unwrap(); let binding=receive.binding().clone();
        let (mut request,_)=message(&host,&origin,&binding,"small-initial").await;
        request["message_id"]=json!("escaped-late-note"); request["content"]["text"]=json!("\\".repeat(limit/16));
        let offer=offer_for_request(&host,&origin,&binding,&request).await;
        assert!(serde_json::to_vec(&offer["payload"]).unwrap().len()<=binding["max_payload_bytes"].as_u64().unwrap() as usize);
        host.query(&origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap();
        let original=json!({"resultType":"complete","content":[{"type":"text","text":"Original result remains exact"}],
            "structuredContent":{"job_id":"test-job","large":"x".repeat(limit*3/4)},"isError":false});
        assert!(serde_json::to_vec(&original).unwrap().len()<limit);
        let metadata=json!({"runner_context_updates":[offer["payload"]],"runner_context_response_record":reference(&binding)});
        let mut overflowing=original.clone();
        overflowing["structuredContent"]["runner_context_updates"]=metadata["runner_context_updates"].clone();
        overflowing["structuredContent"]["runner_context_response_record"]=metadata["runner_context_response_record"].clone();
        overflowing["content"].as_array_mut().unwrap().push(json!({"type":"text","text":metadata.to_string()}));
        assert!(serde_json::to_vec(&overflowing).unwrap().len()>limit,"escaping must exercise the final encoded budget");
        let typed:rmcp::model::CallToolResult=serde_json::from_value(original.clone()).unwrap();
        assert_eq!(complete_value(receive.seal_tool_response(typed.into())),original);
        let outcome=reconcile(&host,&origin,&request,&offer).await;
        assert_eq!(outcome["outcome"],"no_effect"); assert_eq!(outcome["evidence"]["reason"],"runtime_rejected");
        assert_eq!(outcome["evidence"]["attempt_retired"],true);

        let receive=host.begin(origin.clone(),fixture.identity()).unwrap(); let binding=receive.binding().clone();
        let (request,offer)=message(&host,&origin,&binding,"oversized-dedicated").await;
        host.query(&origin,ContextQuery::Offer{request:request.clone(),offer:offer.clone()}).await.unwrap();
        let result=receive.wait_and_seal(Duration::ZERO,json!({"oversized":"z".repeat(limit)})).await;
        assert!(matches!(result,Err(ref error) if error=="context_receive_response_too_large"));
        assert_eq!(reconcile(&host,&origin,&request,&offer).await["outcome"],"no_effect");
    }
}
