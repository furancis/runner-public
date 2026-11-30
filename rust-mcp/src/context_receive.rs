//! Request-bound receiving through the existing native job and OAuth owners.
//! A job is a Runner execution association, not a provider agent/turn identity.
use crate::{agent_context::{ContextOrigin, PROTOCOL}, linux_oauth_grants::OAuthRequestAuthority,
    pending_context::{HumanSourceFuture, HumanSourceResolver, PendingContextHost, PendingIdentity, PendingReceive, VerifiedHumanRelay},
    scheduler::{checked_id, digest}, server::App, Result};
use rmcp::{model::CallToolResponse, service::RequestContext, RoleServer};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};

fn human_source_resolver(app:&App,authority:OAuthRequestAuthority)->HumanSourceResolver {
    let scheduler=app.scheduler.clone();
    Arc::new(move |source_ref:String,text:String|->HumanSourceFuture {
        let scheduler=scheduler.clone();
        let authority=authority.clone();
        Box::pin(async move {
            let job_id=crate::work_source::context_source_job(&source_ref)?.to_owned();
            if !authority.is_current(){return Err("context_human_source_authority_revoked".into());}
            // The source may be the sender's separate job. The same existing
            // owner must authorise its principal, canonical task and lane.
            let source=scheduler.context_human_source(&job_id,authority.principal())?;
            let expected=source["identity_fence"].clone();
            let verified=crate::work_source::verify_context_source(source_ref,source["human_source"].clone(),text).await?;
            if !authority.is_current() || !scheduler.context_job(&job_id,authority.principal())
                .is_ok_and(|observed|observed["identity_fence"]==expected) {
                return Err("context_human_source_origin_changed".into());
            }
            let origin_job_fence_sha256=digest(&expected)?;
            Ok(VerifiedHumanRelay { source:verified,origin_job_fence_sha256,
                current:Arc::new(move ||authority.is_current() && scheduler.context_job(&job_id,authority.principal())
                    .is_ok_and(|observed|observed["identity_fence"]==expected)) })
        })
    })
}

fn arguments(params:&Value)->Result<(&str,Duration)> {
    let object=params.as_object().ok_or("context_receive_arguments_required")?;
    if object.len()!=3 || !["protocol","job_id","wait_seconds"].iter().all(|key|object.contains_key(*key))
        || params["protocol"]!=PROTOCOL {return Err("context_receive_arguments_invalid".into());}
    let job_id=checked_id(params["job_id"].as_str().ok_or("context_receive_job_id_required")?)?;
    let wait=params["wait_seconds"].as_f64().filter(|value|value.is_finite() && (0.0..=60.0).contains(value))
        .ok_or("context_receive_wait_must_be_0_to_60")?;
    Ok((job_id,Duration::from_secs_f64(wait)))
}

fn prepare(app:&App,host:&Arc<PendingContextHost>,authority:OAuthRequestAuthority,job_id:&str,
    context:&RequestContext<RoleServer>)->Result<(PendingReceive,Value)> {
    if !authority.is_current(){return Err("context_receive_current_request_required".into());}
    let snapshot=app.scheduler.context_job(job_id,authority.principal())?;
    let field=|name:&str|snapshot[name].as_str().filter(|value|!value.is_empty()).map(str::to_owned)
        .ok_or_else(||format!("context_receive_identity_missing:{name}"));
    let scheduler=app.scheduler.clone();
    let retained_job=job_id.to_owned();
    let expected=snapshot["identity_fence"].clone();
    let current_authority=authority.clone();
    let connection_id=format!("runner-request-connection-{}",digest(&json!([authority.principal(),authority.route(),authority.revision(),uuid::Uuid::new_v4().to_string()]))?);
    let identity=PendingIdentity {
        lane_id:field("lane_id")?,task_id:field("task_id")?,owner_id:field("owner_id")?,
        owner_generation:field("owner_generation")?,execution_id:field("job_id")?,runtime_kind:"runner_mcp_request".into(),
        connection_id,identity_evidence_ref:field("identity_evidence_ref")?,commission_ref:format!("runner:job:{job_id}"),
        qualification_ref:"urn:runner:context-capability:pending-response:v1".into(),
        max_payload_bytes:crate::native_events::AdapterLimits::default().max_request_bytes,
        max_result_bytes:crate::native_events::AdapterLimits::default().max_result_bytes,
        response_protocol_version:context.protocol_version(),
        current:Arc::new(move || current_authority.is_current() && scheduler.context_job(&retained_job,current_authority.principal())
            .is_ok_and(|observed|observed["identity_fence"]==expected)),
        human_source:Some(human_source_resolver(app,authority.clone())),
    };
    let receive=host.begin(ContextOrigin::from_oauth(authority,"context/receive"),identity)?;
    Ok((receive,snapshot["job_result"].clone()))
}

/// Optional wrapping of an existing job-result wait. The caller falls through
/// to its normal Handler if this registration fails or another wait owns it.
pub(crate) fn begin_for_job(app:&App,host:&Arc<PendingContextHost>,authority:OAuthRequestAuthority,job_id:&str,
    context:&RequestContext<RoleServer>)->Result<PendingReceive> {
    prepare(app,host,authority,job_id,context).map(|(receive,_)|receive)
}

pub(crate) async fn receive(app:&App,host:&Arc<PendingContextHost>,authority:OAuthRequestAuthority,
    params:Value,context:&RequestContext<RoleServer>)->Result<CallToolResponse> {
    let (job_id,wait)=arguments(&params)?;
    if context.ct.is_cancelled(){return Err("context_receive_cancelled".into());}
    let (pending,job_result)=prepare(app,host,authority,job_id,context)?;
    tokio::select! {
        biased;
        _=context.ct.cancelled()=>Err("context_receive_cancelled".into()),
        result=pending.wait_and_seal(wait,job_result)=>result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receiving_cannot_supply_task_authority_or_a_path_through_arguments() {
        let good=json!({"protocol":PROTOCOL,"job_id":"retained-job","wait_seconds":60});
        assert_eq!(arguments(&good).unwrap(),("retained-job",Duration::from_secs(60)));
        for field in ["task_id","lane_id","owner_id","connection_id","callback_url","evidence_path"] {
            let mut forged=good.clone(); forged[field]=json!("caller-controlled");
            assert!(arguments(&forged).is_err());
        }
        for wait in [json!(-1),json!(60.1),json!("30"),json!(true),Value::Null] {
            let mut invalid=good.clone(); invalid["wait_seconds"]=wait;
            assert!(arguments(&invalid).is_err());
        }
        let mut invalid=good; invalid["job_id"]=json!("../different-owner");
        assert!(arguments(&invalid).is_err());
    }
}
