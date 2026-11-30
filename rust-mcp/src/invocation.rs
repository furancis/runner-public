//! Job-backed plan invocation. Warden owns authority; adapters own wire protocol.
//! No automatic retries, model fallback, account switching, or implicit agent tools.
use crate::{files::{atomic_json,hash_bytes}, journal::{Journal,EffectState}, scheduler::{Scheduler,checked_id,digest},
    warden::{Warden,Admitted}, config::Config, Result};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use std::{collections::BTreeMap,path::{Path,PathBuf},time::{Duration,SystemTime,UNIX_EPOCH}};
#[cfg(target_os="linux")]
#[path="unified_prompts.rs"]
mod unified_prompts;

#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adapter {
    pub endpoint:String,
    pub upstream:String,
    pub billing_pool:String,
    pub account_ref:String,
    /// Only a reference is persisted. Secret bytes never enter a job/receipt.
    pub token_file:Option<PathBuf>,
    pub protocol:String,
}

#[cfg(all(test,target_os="linux"))]
mod standing_tests {
    use super::*;

    fn fixture()->tempfile::TempDir{
        let dir=tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("composed/runner-worker")).unwrap();
        std::fs::write(dir.path().join("bindings.json"),json!({"version":1,
            "aliases":{"explicit":"canonical"},"runtimes":["runner-worker"]}).to_string()).unwrap();
        std::fs::write(dir.path().join("composed/runner-worker/canonical.md"),"arbitrary installed rule: amber 429\n").unwrap();
        std::fs::write(dir.path().join("composed/runner-worker/shared.md"),"unknown identity standing rule: teal 615\n").unwrap();
        dir
    }
    fn registration(model:&str)->Registered{
        Registered{job_id:"job-independent".into(),request_hash:"untouched-request-hash".into(),
            request:json!({"model":model,"input":"Exact human task.\nKeep this spacing.","max_output_tokens":123,
                "instructions":"caller supplied override must not win"}),
            decision:Admitted{task_id:"tsk_1".into(),requested:json!({"preserve":"decision"}),
                route:json!({"model":"wire-model","effectiveModel":"explicit"}),effective_effort:Some("high".into()),
                service_tier:Some("standard".into()),policy_fingerprint:"untouched-policy".into(),fast_granted:false},
            adapter_id:"adapter".into(),adapter_hash:"adapter-hash".into(),grant_hash:"grant-hash".into(),source:"human-source".into(),grant:None}
    }
    #[test]
    fn real_responses_body_loads_standing_and_preserves_unrelated_wire_fields(){
        let root=fixture();let record=registration("explicit");
        let before=serde_json::to_value(&record).unwrap();
        for protocol in ["responses-text-v1","responses-sse-v1"]{
            let adapter=Adapter{endpoint:"http://127.0.0.1:1".into(),upstream:"unchanged-route".into(),
                billing_pool:"unchanged-pool".into(),account_ref:"unchanged-account".into(),token_file:None,protocol:protocol.into()};
            let body=Invocations::response_body(&record,&adapter,Some(root.path())).unwrap();
            let sse=protocol=="responses-sse-v1";
            let expected_input=if sse{json!([{"role":"user","content":[{"type":"input_text","text":"Exact human task.\nKeep this spacing."}]}])}
                else{json!("Exact human task.\nKeep this spacing.")};
            assert_eq!(body,json!({"model":"wire-model","input":expected_input,"max_output_tokens":123,
                "stream":sse,"store":false,"tools":[],"reasoning":{"effort":"high"},"service_tier":"standard",
                "instructions":"arbitrary installed rule: amber 429\n"}));
            assert_eq!(serde_json::to_value(&record).unwrap(),before);
            let unknown=Invocations::response_body(&registration("unlisted"),&adapter,Some(root.path())).unwrap();
            assert_eq!(unknown["instructions"],"unknown identity standing rule: teal 615\n");
            std::fs::remove_file(root.path().join("composed/runner-worker/canonical.md")).unwrap();
            assert!(Invocations::response_body(&record,&adapter,Some(root.path())).is_err());
            std::fs::write(root.path().join("composed/runner-worker/canonical.md"),"arbitrary installed rule: amber 429\n").unwrap();
        }
    }
}
#[derive(Clone,Default,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvocationConfig { pub adapters:BTreeMap<String,Adapter> }

#[derive(Clone)]
pub struct Invocations { config:Config,config_path:PathBuf,scheduler:Scheduler }
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Registered {
    job_id:String,request_hash:String,request:Value,decision:Admitted,
    adapter_id:String,adapter_hash:String,grant_hash:String,source:String,
    /// Grant derived from the owner request (no recorded Warden row). Stored so
    /// recovery and execution re-check the exact admitted authority.
    #[serde(default,skip_serializing_if="Option::is_none")]
    grant:Option<Value>,
}
/// Issa, 22 Oct 2026: "IF A TASK IS ATTWEMPTING RUNNER ACCESS HGOW DO YOU THINK IT EVEN THINSK TO USE IT".
/// An authenticated Runner owner task reaching for a model is itself the authorization.
const OWNER_REQUEST_SOURCE:&str="owner-request: authenticated Runner owner task (Issa 2026-10-22: a task using Runner is authorized by that use)";
const OWNER_REQUEST_MAX_INVOCATIONS:u64=200;
const OWNER_REQUEST_TTL_SECONDS:u64=86400;
fn epoch()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()}
fn read_bounded(path:&Path,limit:usize)->Result<Vec<u8>> {
    use std::io::Read;
    let mut f=std::fs::File::open(path).map_err(|_|"invocation_state_unavailable")?;
    let mut bytes=vec![];f.by_ref().take(limit as u64+1).read_to_end(&mut bytes).map_err(|_|"invocation_state_unavailable")?;
    if bytes.len()>limit{return Err("invocation_state_exceeds_limit".into());}Ok(bytes)
}
impl Adapter {
    fn validate(&self)->Result<()> {
        let url=reqwest::Url::parse(&self.endpoint).map_err(|_|"invocation_endpoint_invalid")?;
        if url.scheme()!="http"||!matches!(url.host_str(),Some("127.0.0.1")|Some("[::1]"))||!url.username().is_empty()||url.password().is_some()||url.query().is_some()||url.fragment().is_some(){return Err("invocation_adapter_requires_credential_free_loopback_endpoint".into());}
        if !matches!(self.protocol.as_str(),"responses-text-v1"|"responses-sse-v1"){return Err("invocation_protocol_not_qualified".into());}
        if self.billing_pool.is_empty()||self.account_ref.is_empty()||self.upstream.is_empty(){return Err("invocation_adapter_attribution_required".into());}
        Ok(())
    }
}

impl Invocations {
    pub fn new(config:Config,config_path:PathBuf,scheduler:Scheduler)->Self{Self{config,config_path,scheduler}}
    fn warden(&self)->Result<Warden>{Warden::load(self.config.warden.as_ref().ok_or("native_warden_not_configured")?)}
    fn registration(&self,id:&str)->Result<PathBuf>{checked_id(id)?;Ok(self.config.state_dir.join("invocations").join(format!("{id}.json")))}
    fn adapter(&self,id:&str)->Result<&Adapter>{let a=self.config.invocation.as_ref().and_then(|c|c.adapters.get(id)).ok_or("plan_adapter_not_configured")?;a.validate()?;Ok(a)}
    /// First qualified adapter (stable id order) serving a Warden-resolved upstream.
    fn adapter_for(&self,upstream:&str)->Option<(&String,&Adapter)>{
        self.config.invocation.as_ref()?.adapters.iter().find(|(_,a)|a.upstream==upstream&&a.validate().is_ok())
    }
    /// True when a resolved route has a qualified adapter, so runner_invoke can run it.
    pub fn route_eligible(&self,route:&Value)->Option<String>{
        route["upstream"].as_str().and_then(|u|self.adapter_for(u)).map(|(id,_)|id.clone())
    }
    /// Replace the Warden catalogue's static ineligibility with actual adapter coverage.
    pub fn annotate_discovery(&self,mut discovery:Value)->Value{
        for row in discovery["models"].as_array_mut().into_iter().flatten(){
            let adapter=self.route_eligible(&row["resolved"]);
            row["invocation_eligible"]=json!(adapter.is_some());
            if let Some(id)=adapter{row["invocation_adapter"]=json!(id);row["evidence"]=json!("qualified_adapter_owner_request_grant");}
        }
        discovery
    }
    /// Bounded grant derived from the owner request when no Warden row is recorded:
    /// exact requested model/effort on its Warden-resolved route, the adapter for that
    /// route, included quota, generation only, per-task budget and expiry.
    fn owner_request_grant(&self,warden:&Warden,task:&str,source:&str,model:&str,effort:&str,now:u64)->Result<Value>{
        let route=warden.resolve(model)?;
        let upstream=route["upstream"].as_str().ok_or("model_route_upstream_missing")?;
        let (adapter_id,adapter)=self.adapter_for(upstream).ok_or_else(||format!("no_qualified_adapter_for_route:{upstream}"))?;
        let effort=route["effort"].as_str().unwrap_or(effort);
        Ok(json!({"parentTaskId":task,"requestScope":"runner-invocation","enabled":true,"callerPrincipal":"runner-owner",
            "authorizationSource":OWNER_REQUEST_SOURCE,"human_task_sha256":hash_bytes(source.as_bytes()),
            "model":model,"effort":effort,"route":upstream,"upstreamModel":route["model"],"quotaMode":"included",
            "adapter":adapter_id,"billingPool":adapter.billing_pool,"accountRef":adapter.account_ref,
            "fast":false,"lockModel":true,"mode":"generate","maxOutputTokens":32768,"timeoutSeconds":600,
            "maxInvocations":OWNER_REQUEST_MAX_INVOCATIONS,"issuedAtEpoch":now,"expiresAtEpoch":now+OWNER_REQUEST_TTL_SECONDS,
            "derivedFrom":"owner-request"}))
    }
    /// Authority for an existing registration: its stored derived grant, else the recorded Warden row.
    fn registered_grant(&self,warden:&Warden,record:&Registered,task:&str)->Result<Value>{
        match &record.grant{
            Some(g)=>{if g["expiresAtEpoch"].as_u64().is_none_or(|e|epoch()>=e){return Err("task_invocation_grant_expired".into());}Ok(g.clone())}
            None=>warden.invocation_grant(task,epoch()),
        }
    }

    /// One admitted invocation envelope for initial submission and safe pre-effect recovery.
    fn envelope(&self, record:&Registered, adapter:&Adapter)->Result<Value> {
        let id=checked_id(&record.job_id)?;
        let request=&record.request;
        if request["job_id"]!=id || digest(request)?!=record.request_hash {
            return Err("invocation_registration_hash_mismatch".into());
        }
        let task=request["task_id"].as_str().ok_or("invocation_task_missing")?;
        let source=request["task"].as_str().ok_or("invocation_human_source_missing")?;
        let exe=std::env::current_exe().map_err(|e|e.to_string())?;
        let warden=self.config.warden.as_ref().ok_or("native_warden_not_configured")?;
        let journal=self.config.state_dir.join("durable-state.sqlite");
        let registration=self.registration(id)?;
        let mut reads=vec![json!(exe),json!(self.config_path),json!(registration),
            json!(warden.spec),json!(warden.catalog),json!(warden.gateway_state)];
        #[cfg(target_os="linux")]
        reads.push(json!(unified_prompts::installed_root()?));
        if let Some(token)=&adapter.token_file { reads.push(json!(token)); }
        let job=json!({"version":3,"id":id,"task":source,"lane":"runner-plan-invocation",
            "cwd":self.config.default_cwd,"read_only":false,"capture_git_state":false,
            "touches":{"read":reads,"write":[journal,self.config.state_dir.join("durable-state.sqlite-wal"),
                self.config.state_dir.join("durable-state.sqlite-shm")]},
            "resources":[format!("provider:{}",adapter.upstream),
                format!("billing-pool:{}",adapter.billing_pool),
                format!("plan-account:{}",adapter.account_ref)],
            "execution_intent":{"task_id":task,"invocation_request_sha256":record.request_hash,
                "adapter_id":record.adapter_id,"scope":"text-generation-only"},
            "operations":[{"type":"exec","argv":[exe,"invoke","--config",self.config_path,
                "--job-id",id],"timeout_seconds":request["timeout_seconds"].as_u64().ok_or("invocation_deadline_missing")?+30}]});
        Scheduler::validate(&job)?;
        Ok(job)
    }

    /// A registration is not proof that the queue accepted the job. If the caller
    /// returns after a crash before enqueue, revalidate the original authority and
    /// restore only the unstarted envelope. Never re-execute an ambiguous effect.
    fn reconcile_registration(&self, saved:&Registered)->Result<Value> {
        let id=checked_id(&saved.job_id)?;
        if saved.request["job_id"]!=id || digest(&saved.request)?!=saved.request_hash {
            return Err("invocation_registration_request_mismatch".into());
        }
        let task=saved.request["task_id"].as_str().ok_or("invocation_task_missing")?;
        let result=self.scheduler.result(id,None)?;
        let envelope=self.scheduler.envelope(id)?;
        if let Some(ref existing)=envelope {
            if existing["execution_intent"]["task_id"]!=task ||
                existing["execution_intent"]["invocation_request_sha256"]!=saved.request_hash ||
                existing["execution_intent"]["adapter_id"]!=saved.adapter_id {
                return Err("invocation_registration_does_not_match_existing_queue_job".into());
            }
        }
        if result["status"]!="not_found" {
            // Terminal results remain retrievable after revocation, but a queued or
            // interrupted operation is never resubmitted merely because a client reconnects.
            let mut reused=result;reused["reused_request"]=json!(true);return Ok(reused);
        }
        if envelope.is_some() {return Err("invocation_queue_state_inconsistent_no_replay".into());}
        let journal=Journal::open(&self.config.state_dir.join("durable-state.sqlite"))?;
        if journal.effect(task,id,&saved.request_hash)?.is_some(){
            return Err("invocation_effect_evidence_exists_reconciliation_required".into());
        }
        let warden=self.warden()?;
        let grant=self.registered_grant(&warden,saved,task)?;
        if digest(&grant)?!=saved.grant_hash ||
            grant["human_task_sha256"]!=hash_bytes(saved.request["task"].as_str().ok_or("invocation_task_missing")?.as_bytes()) {
            return Err("invocation_authority_changed_before_recovery".into());
        }
        let adapter=self.adapter(&saved.adapter_id)?;
        if digest(&serde_json::to_value(adapter).map_err(|e|e.to_string())?)?!=saved.adapter_hash {
            return Err("invocation_adapter_changed_before_recovery".into());
        }
        let admitted=warden.admit(task,&saved.decision.requested,&grant)?;
        if digest(&serde_json::to_value(admitted).map_err(|e|e.to_string())?)? !=
            digest(&serde_json::to_value(&saved.decision).map_err(|e|e.to_string())?)? {
            return Err("invocation_resolved_route_changed_before_recovery".into());
        }
        let grant_scope=digest(&json!({"task":task,"source":grant["authorizationSource"]}))?;
        journal.reserve_invocation(task,&grant_scope,id,&saved.request_hash,
            grant["maxInvocations"].as_u64().ok_or("invocation_budget_required")?)?;
        let job=self.envelope(saved,adapter)?;
        let mut result=self.scheduler.submit(&job)?;
        result["reused_request"]=json!(true);
        result["recovered_unstarted_registration"]=json!(true);
        Ok(result)
    }

    /// A calling client names an existing task; it cannot supply its own grant.
    pub fn submit(&self,args:&Value)->Result<Value> {
        let id=checked_id(args["job_id"].as_str().ok_or("stable_job_id_required")?)?;
        let task=args["task_id"].as_str().filter(|s|!s.is_empty()&&s.len()<=200).ok_or("authoritative_task_id_required")?;
        let source=args["task"].as_str().filter(|s|!s.trim().is_empty()&&s.len()<=16384).ok_or("exact_human_task_required")?;
        let input=args["input"].as_str().filter(|s|!s.is_empty()&&s.len()<=65536).ok_or("bounded_text_input_required")?;
        let model=args["model"].as_str().filter(|s|!s.is_empty()).ok_or("model_required")?;
        let effort=args["effort"].as_str().filter(|s|!s.is_empty()).ok_or("exact_effort_required")?;
        let max=args["max_output_tokens"].as_u64().filter(|n|(1..=32768).contains(n)).ok_or("bounded_max_output_tokens_required")?;
        let timeout=args["timeout_seconds"].as_u64().unwrap_or(120);if !(1..=600).contains(&timeout){return Err("invocation_deadline_invalid".into());}
        if args["mode"].as_str().unwrap_or("generate")!="generate"||args.get("tools").is_some(){return Err("generation_does_not_grant_agent_or_tool_access".into());}
        let request=json!({"job_id":id,"task_id":task,"task":source,"model":model,"effort":effort,"input":input,
            "max_output_tokens":max,"timeout_seconds":timeout,"mode":"generate"});
        let request_hash=digest(&request)?;
        let registration=self.registration(id)?;
        if registration.exists(){
            let saved:Registered=serde_json::from_slice(&read_bounded(&registration,128*1024)?)
                .map_err(|_|"invocation_registration_invalid_no_replay")?;
            if saved.request_hash!=request_hash{return Err("invocation_id_already_bound_to_other_work".into());}
            return self.reconcile_registration(&saved);
        }
        let warden=self.warden()?;
        let now=epoch();
        let grant=if warden.has_recorded_invocation_grant(task){warden.invocation_grant(task,now)?}
            else{self.owner_request_grant(&warden,task,source,model,effort,now)?};
        let derived=grant["derivedFrom"]=="owner-request";
        if grant["human_task_sha256"]!=hash_bytes(source.as_bytes()){return Err("human_task_does_not_match_recorded_invocation_grant".into());}
        let adapter_id=grant["adapter"].as_str().ok_or("invocation_grant_adapter_required")?;
        let adapter=self.adapter(adapter_id)?;
        let body=json!({"model":model,"reasoning":{"effort":effort},"service_tier":grant["serviceTier"]});
        let decision=warden.admit(task,&body,&grant)?;
        if grant["mode"]!="generate"||grant["billingPool"]!=adapter.billing_pool||grant["accountRef"]!=adapter.account_ref||grant["route"]!=adapter.upstream
            || grant["maxOutputTokens"].as_u64().is_none_or(|n|max>n)||grant["timeoutSeconds"].as_u64().is_none_or(|n|timeout>n){return Err("invocation_exceeds_existing_task_grant".into());}
        let record=Registered{job_id:id.into(),request_hash:request_hash.clone(),request,decision,adapter_id:adapter_id.into(),adapter_hash:digest(&serde_json::to_value(adapter).map_err(|e|e.to_string())?)?,grant_hash:digest(&grant)?,source:grant["authorizationSource"].as_str().unwrap_or("").into(),grant:derived.then(||grant.clone())};
        let job=self.envelope(&record,adapter)?;
        // Pre-existing jobs from another capability are never overwritten.
        if self.scheduler.envelope(id)?.is_some()||self.scheduler.result(id,None)?["status"]!="not_found"{return Err("invocation_job_id_already_in_use".into());}
        let grant_scope=digest(&json!({"task":task,"source":grant["authorizationSource"]}))?;
        Journal::open(&self.config.state_dir.join("durable-state.sqlite"))?.reserve_invocation(task,&grant_scope,id,&request_hash,grant["maxInvocations"].as_u64().ok_or("invocation_budget_required")?)?;
        atomic_json(&registration,&serde_json::to_value(&record).map_err(|e|e.to_string())?)?;
        let result=self.scheduler.submit(&job)?;
        Ok(result)
    }

    /// Runs once inside the scheduler-owned native driver. No model worker or new scheduler.
    pub async fn execute(&self,id:&str)->Result<Value> {
        #[cfg(windows)] crate::platform::verify_peer(std::process::id(),&std::env::current_exe().map_err(|e|e.to_string())?,self.scheduler.resident_pid()?)?;
        let record:Registered=serde_json::from_slice(&read_bounded(&self.registration(id)?,128*1024)?).map_err(|_|"invocation_registration_invalid")?;
        let task=record.request["task_id"].as_str().ok_or("invocation_task_missing")?;
        if record.job_id!=id||digest(&record.request)?!=record.request_hash{return Err("invocation_registration_hash_mismatch".into());}
        let envelope=self.scheduler.envelope(id)?.ok_or("scheduled_invocation_envelope_missing")?;
        if envelope["execution_intent"]["invocation_request_sha256"]!=record.request_hash||envelope["execution_intent"]["task_id"]!=task{return Err("invocation_not_bound_to_admitted_job".into());}
        let journal=Journal::open(&self.config.state_dir.join("durable-state.sqlite"))?;
        if let Some(existing)=journal.effect(task,id,&record.request_hash)? {
            return match existing {EffectState::Completed(v)=>Ok(v),_=>Err("invocation_outcome_ambiguous_no_automatic_retry".into())};
        }
        let warden=self.warden()?;let grant=self.registered_grant(&warden,&record,task)?;
        if digest(&grant)?!=record.grant_hash{return Err("invocation_grant_changed_before_send".into());}
        let adapter=self.adapter(&record.adapter_id)?;
        if digest(&serde_json::to_value(adapter).map_err(|e|e.to_string())?)?!=record.adapter_hash{return Err("invocation_adapter_or_billing_changed_before_send".into());}
        let body=Self::response_body(&record,adapter,None)?;
        warden.validate_outbound(&record.decision,&body,&adapter.upstream,false)?;
        let timeout=record.request["timeout_seconds"].as_u64().ok_or("invocation_deadline_missing")?;
        let client=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(timeout)).build().map_err(|_|"invocation_http_client_unavailable")?;
        let mut call=client.post(&adapter.endpoint).header("session-id",task).header("x-runner-job-id",id).json(&body);
        if let Some(path)=&adapter.token_file {
            let token=read_bounded(path,8192)?;let token=std::str::from_utf8(&token).map_err(|_|"adapter_credential_invalid")?.trim();
            // Loopback router labels such as the Selective Router local token are short; reject only empty/garbage values.
            if token.len()<8{return Err("adapter_credential_invalid".into());}
            let mut value=reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_|"adapter_credential_invalid")?;value.set_sensitive(true);call=call.header(reqwest::header::AUTHORIZATION,value);
        }
        // Record uncertain started state before crossing the external-effect seam.
        match journal.begin_effect(task,id,&record.request_hash)? {
            EffectState::New=>{},EffectState::Completed(v)=>return Ok(v),EffectState::Ambiguous=>return Err("invocation_outcome_ambiguous_no_automatic_retry".into())
        }
        let result=match call.send().await {
            Ok(response)=>Self::response(response,&record,adapter).await,
            Err(_)=>return Err("provider_outcome_unknown_no_retry_or_paid_fallback".into()),
        };
        let retained=match result {Ok(v)=>v,Err(e)=>json!({"ok":false,"error":e,"job_id":id,"task_id":task,"billing_unknown":true,"automatic_retry":false})};
        journal.complete_effect(task,id,&record.request_hash,&retained)?;
        Ok(retained)
    }

    fn response_body(record:&Registered,adapter:&Adapter,_prompt_root:Option<&Path>)->Result<Value>{
        // responses-sse-v1: Codex-plan and gateway routes stream and take message-list input.
        let sse=adapter.protocol=="responses-sse-v1";
        let input=if sse{json!([{"role":"user","content":[{"type":"input_text","text":record.request["input"]}]}])}else{record.request["input"].clone()};
        let mut body=json!({"model":record.decision.route["model"],"input":input,"max_output_tokens":record.request["max_output_tokens"],"stream":sse,"store":false,"tools":[]});
        if let Some(e)=&record.decision.effective_effort{body["reasoning"]=json!({"effort":e});}
        if let Some(t)=&record.decision.service_tier{body["service_tier"]=json!(t);}
        #[cfg(target_os="linux")]
        {
            let selector=record.request["model"].as_str();
            let standing=match _prompt_root{
                Some(root)=>unified_prompts::load_from_root(root,selector)?,
                None=>unified_prompts::load(selector)?,
            };
            body["instructions"]=json!(standing);
        }
        Ok(body)
    }

    async fn response(mut response:reqwest::Response,record:&Registered,adapter:&Adapter)->Result<Value> {
        let status=response.status().as_u16();
        if status!=200{return Ok(json!({"ok":false,"job_id":record.job_id,"task_id":record.request["task_id"],"http_status":status,
            "error":match status{401|403=>"provider_authorization_rejected",429=>"provider_rate_limited",_=>"provider_request_failed"},"billing_unknown":true,"automatic_retry":false}));}
        let sse=adapter.protocol=="responses-sse-v1";
        let limit=if sse{8*1024*1024}else{2*1024*1024};
        let mut bytes=vec![];
        while let Some(chunk)=response.chunk().await.map_err(|_|"provider_response_interrupted_outcome_unknown")? {
            if bytes.len()+chunk.len()>limit{return Err("provider_response_exceeds_limit_no_retry".into());}bytes.extend_from_slice(&chunk);
        }
        let value:Value=if sse{Self::completed_event(&bytes)?}else{serde_json::from_slice(&bytes).map_err(|_|"provider_response_invalid_no_retry")?};
        // A Responses text adapter cannot turn queued, in-progress, cancelled or
        // status-less HTTP 200 payloads into completed, billable work.
        if value["status"]!="completed" {return Err("provider_result_not_complete".into());}
        let mut output=String::new();let mut refusal=false;
        if let Some(s)=value["output_text"].as_str(){output.push_str(s);}
        else {for item in value["output"].as_array().into_iter().flatten(){for part in item["content"].as_array().into_iter().flatten(){
            if part["type"]=="output_text"{if let Some(text)=part["text"].as_str(){output.push_str(text);}}
            if part["type"]=="refusal"{refusal=true;}
        }}}
        let reported=value["model"].as_str().filter(|s|!s.is_empty())
            .ok_or("provider_model_identity_missing_no_retry")?;
        let effective=record.decision.route["effectiveModel"].as_str();
        let matches=Some(reported)==effective||Some(reported)==record.decision.route["model"].as_str();
        if !matches{return Err("provider_reported_different_model_no_retry".into());}
        if output.is_empty()&&!refusal{return Err("provider_returned_no_text_or_refusal".into());}
        Ok(json!({"ok":true,"job_id":record.job_id,"task_id":record.request["task_id"],"output_text":output,"refusal":refusal,
            "requested_model":record.request["model"],"resolved_model":record.decision.route["effectiveModel"],"sent_model":record.decision.route["model"],"reported_model":reported,
            "effort":record.decision.effective_effort,"service_tier":record.decision.service_tier,"adapter":record.adapter_id,
            "billing_pool":adapter.billing_pool,"account_ref":adapter.account_ref,"billing_attribution":"configured_adapter_not_independent_provider_billing_proof",
            "usage":value.get("usage"),"billing_unknown":value.get("usage").is_none(),"automatic_retry":false,"fallback_used":false,
            "provider_request_id":value["id"],"agent_tools_granted":false}))
    }

    /// The final response object of a Responses SSE stream. Failed or incomplete
    /// streams never become completed work.
    fn completed_event(bytes:&[u8])->Result<Value>{
        let text=std::str::from_utf8(bytes).map_err(|_|"provider_response_invalid_no_retry")?;
        let mut completed=None;
        for line in text.lines(){
            let Some(data)=line.strip_prefix("data:") else {continue};
            let Ok(event)=serde_json::from_str::<Value>(data.trim()) else {continue};
            match event["type"].as_str(){
                Some("response.completed")=>completed=Some(event["response"].clone()),
                Some("response.failed"|"response.incomplete"|"error")=>return Err("provider_result_not_complete".into()),
                _=>{}
            }
        }
        completed.ok_or_else(||"provider_result_not_complete".into())
    }

    pub fn result(&self,id:&str)->Result<Option<Value>> {
        let path=self.registration(id)?;if !path.exists(){return Ok(None);}
        let record:Registered=serde_json::from_slice(&read_bounded(&path,128*1024)?).map_err(|_|"invocation_registration_invalid")?;
        let journal=Journal::open(&self.config.state_dir.join("durable-state.sqlite"))?;
        let task=record.request["task_id"].as_str().ok_or("invocation_task_missing")?;
        match journal.effect(task,id,&record.request_hash)? {
            Some(EffectState::Completed(v))=>Ok(Some(v)),Some(_)=>Ok(Some(json!({"ok":false,"outcome":"ambiguous","automatic_retry":false}))),None=>Ok(None)
        }
    }
}
