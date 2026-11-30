//! Invocation authority remains in the existing Warden policy, not caller arguments.
use super::*;
impl Warden {
    /// Whether the Warden spec records any runner-invocation row for this task.
    pub fn has_recorded_invocation_grant(&self, task_id:&str)->bool {
        self.spec["workerRoutingPolicy"]["taskOverrides"].as_array().into_iter().flatten()
            .any(|r|r["parentTaskId"]==task_id && r["requestScope"]=="runner-invocation")
    }
    pub fn invocation_grant(&self, task_id:&str, now:u64)->Result<Value> {
        let rows:Vec<&Value>=self.spec["workerRoutingPolicy"]["taskOverrides"].as_array().into_iter().flatten()
            .filter(|r|r["parentTaskId"]==task_id && r["requestScope"]=="runner-invocation").collect();
        if rows.len()!=1{return Err("one_recorded_task_invocation_grant_required".into());}
        let grant=rows[0];
        if grant["enabled"]!=true||grant["revoked"]==true||grant["callerPrincipal"]!="runner-owner" {
            return Err("task_invocation_grant_not_active".into());
        }
        for key in ["authorizationSource","human_task_sha256","model","effort","route","upstreamModel","serviceTier","quotaMode","adapter","billingPool","accountRef"] {
            if text(&grant[key]).is_none(){return Err(format!("recorded_invocation_grant_missing:{key}"));}
        }
        if !grant["fast"].is_boolean()||grant["lockModel"]!=true{return Err("invocation_requires_exact_recorded_model_grant".into());}
        if grant["expiresAtEpoch"].as_u64().is_none_or(|expiry|now>=expiry){return Err("task_invocation_grant_expired".into());}
        if grant["maxInvocations"].as_u64().is_none_or(|n|n==0||n>1000){return Err("bounded_task_invocation_budget_required".into());}
        let evidence=&grant["allowance"];
        if evidence["eligible"]!=true||text(&evidence["source"]).is_none()
            ||evidence["observedAtEpoch"].as_u64().is_none_or(|at|at>now)
            ||evidence["validUntilEpoch"].as_u64().is_none_or(|until|now>=until){return Err("fresh_plan_eligibility_evidence_required".into());}
        // A raw Codex rate-limit observation overrides a stale eligible:true projection.
        // Absence of this optional observation does NOT prove the plan is live or billable;
        // actual provider/plan entitlement is qualified by its owning adapter separately.
        if grant["quotaMode"]=="included" {
            if let Some(raw)=evidence.get("codexQuota") {
                let observed=Self::require_included_allowance(raw)?;
                if let Some(declared)=evidence.get("usedPercent") {
                    let stated=declared.as_f64().ok_or("declared_quota_percent_invalid")?;
                    let measured=observed["usedPercent"].as_f64().ok_or("measured_quota_percent_invalid")?;
                    if stated!=measured {return Err("included_quota_raw_and_declared_disagree".into());}
                }
            }
        }
        Ok(grant.clone())
    }
}
