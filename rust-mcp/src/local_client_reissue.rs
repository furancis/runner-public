//! Explicit recovery through the existing issuer, reachable only from native IPC.
use super::{OAuth, Token, hash, now, secret};
use crate::{Result, local_credentials::{self as store, CredentialStore, Credentials, PreparedPair, ReissueOutcome, ReissuePhase, ReissueRecord}};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{path::{Path, PathBuf}, sync::Arc, time::Duration};
use tokio::{sync::Mutex, time::{Instant, timeout_at}};

pub(crate) const CONTROL: &str = "local-client-reissue/v1";
pub(crate) const BUDGET: Duration = Duration::from_secs(45);

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Predecessor {
    pub operation_id: String,
    pub outcome_sha256: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub operation_id: String,
    pub snapshot_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<Predecessor>,
}
fn sha(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl Request {
    pub(crate) fn validate(&self) -> Result<()> {
        crate::scheduler::checked_id(&self.operation_id)?;
        if !sha(&self.snapshot_sha256) { return Err("local_reissue_snapshot_invalid".into()); }
        if let Some(prior) = &self.supersedes {
            crate::scheduler::checked_id(&prior.operation_id)?;
            if prior.operation_id == self.operation_id || !sha(&prior.outcome_sha256) {
                return Err("local_reissue_predecessor_invalid".into());
            }
        }
        Ok(())
    }
}

/// Constructed by the installed service from the same OAuth object used by HTTP.
/// The native peer guard is supplied by the already-authenticated host connection.
#[derive(Clone)]
pub(crate) struct LocalClientReissuer {
    oauth: Arc<Mutex<OAuth>>,
    store: CredentialStore,
    authority: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    #[cfg(test)]
    hook: Option<Arc<dyn Fn(&str) + Send + Sync>>,
}
impl LocalClientReissuer {
    pub(super) fn new(oauth: Arc<Mutex<OAuth>>, path: PathBuf,
        authority: Arc<dyn Fn() -> Result<()> + Send + Sync>) -> Result<Self> {
        let store=CredentialStore::private(&path)?;
        Ok(Self {oauth,store,authority,#[cfg(test)] hook:None})
    }
    fn checkpoint(&self, _phase: &str) {
        #[cfg(test)] if let Some(hook) = &self.hook { hook(_phase); }
    }
    pub(crate) async fn run(&self, request: Request,
        admitted: impl Fn() -> Result<()> + Send + Sync) -> Result<Value> {
        request.validate()?;
        let deadline = Instant::now() + BUDGET;
        admitted()?;
        (self.authority)().map_err(|_| "local_reissue_authority_not_current")?;
        self.store.check_current()?;
        // Same order as ordinary refresh: credential flock, then issuer mutex.
        let _credentials=self.store.lock_until(deadline).await?;
        let mut oauth = timeout_at(deadline, self.oauth.lock()).await.map_err(|_| "local_reissue_deadline")?;
        self.store.check_current()?;
        let mut credentials = self.store.read()?;
        oauth.refresh()?;
        let (owner, client) = binding(&oauth, &credentials)?;
        // Everything after this final gate is synchronous and held by this same
        // connection task. Host stop joins it; disconnect cannot detach a write.
        admitted()?;
        (self.authority)().map_err(|_| "local_reissue_authority_not_current")?;
        self.store.check_current()?;
        if Instant::now() >= deadline { return Err("local_reissue_deadline".into()); }
        let result=self.settle(&mut oauth, &mut credentials, &request, owner, client)?;
        self.store.check_current()?;
        let saved=self.store.read()?;
        if serde_json::to_value(&saved).map_err(|_|"local_reissue_readback_failed")?
            !=serde_json::to_value(&credentials).map_err(|_|"local_reissue_readback_failed")? {
            return Err("local_reissue_readback_failed".into());
        }
        self.store.check_current()?;
        Ok(result)
    }

    fn settle(&self, oauth: &mut OAuth, credentials: &mut Credentials, request: &Request,
        owner: String, client: String) -> Result<Value> {
        if let Some(record) = credentials.reissue.as_ref() {
            validate_record(record, &owner, &client)?;
            if let Some(index) = record.history.iter().position(|outcome| outcome.operation_id == request.operation_id) {
                let previous = &record.history[index];
                let predecessor = index.checked_sub(1).map(|at| &record.history[at]);
                if request.snapshot_sha256 != previous.snapshot_sha256 || !same_predecessor(&request.supersedes, predecessor)? {
                    return Err("local_reissue_operation_conflict".into());
                }
                return reply(previous, credentials);
            }
            if record.operation_id == request.operation_id {
                if record.snapshot_sha256 != request.snapshot_sha256 || !same_predecessor(&request.supersedes, record.history.last())? {
                    return Err("local_reissue_operation_conflict".into());
                }
                if let Some(outcome) = &record.outcome { return reply(outcome, credentials); }
                if !credentials.refresh_pending || store::snapshot(credentials)? != record.snapshot_sha256 {
                    return Err("local_reissue_credentials_changed".into());
                }
                return self.resume(oauth, credentials);
            }
            if matches!(record.phase, ReissuePhase::Prepared | ReissuePhase::Attempted) {
                return Err("local_reissue_pending_operation_must_be_reconciled".into());
            }
        }
        if !credentials.refresh_pending { return Err("local_reissue_refresh_uncertainty_required".into()); }
        if store::snapshot(credentials)? != request.snapshot_sha256 { return Err("local_reissue_credentials_changed".into()); }
        let history = match credentials.reissue.as_ref() {
            None => {
                if request.supersedes.is_some() { return Err("local_reissue_predecessor_missing".into()); }
                Vec::new()
            }
            Some(prior) => {
                let outcome = prior.outcome.as_ref().ok_or("local_reissue_predecessor_not_terminal")?;
                let expected = request.supersedes.as_ref().ok_or("local_reissue_terminal_predecessor_required")?;
                if expected.operation_id != outcome.operation_id || expected.outcome_sha256 != outcome_digest(outcome)? {
                    return Err("local_reissue_predecessor_changed".into());
                }
                // An observation of absence/expiry never permits resurrecting
                // the old pair. A successor rechecks that exact observation.
                match prior.phase {
                    ReissuePhase::Absent if observation(oauth, &credentials.client_id, &prior.pair)? != Observation::Absent =>
                        return Err("local_reissue_predecessor_outcome_changed".into()),
                    ReissuePhase::Expired if observation(oauth, &credentials.client_id, &prior.pair)? != Observation::Expired =>
                        return Err("local_reissue_predecessor_outcome_changed".into()),
                    ReissuePhase::Complete | ReissuePhase::Absent | ReissuePhase::Expired => {},
                    _ => return Err("local_reissue_predecessor_not_terminal".into()),
                }
                let mut history = prior.history.clone();
                history.push(outcome.clone());
                history
            }
        };
        let at = now();
        credentials.reissue = Some(ReissueRecord {
            schema: 1, operation_id: request.operation_id.clone(), snapshot_sha256: request.snapshot_sha256.clone(),
            owner_sha256: owner, client_sha256: client, phase: ReissuePhase::Prepared,
            pair: PreparedPair { access_token: secret(), refresh_token: secret(), family: secret(),
                access_expires: at.checked_add(3600).ok_or("clock_invalid")?,
                refresh_expires: at.checked_add(2592000).ok_or("clock_invalid")? },
            outcome: None, history,
        });
        self.store.persist(credentials)?;
        self.checkpoint("prepared");
        self.resume(oauth, credentials)
    }

    fn resume(&self, oauth: &mut OAuth, credentials: &mut Credentials) -> Result<Value> {
        let record = credentials.reissue.as_ref().ok_or("local_reissue_record_missing")?.clone();
        match record.phase {
            ReissuePhase::Prepared => {
                // Prepared is a provably unattempted write. Never replace a
                // colliding pair or publish a pair whose refresh has expired.
                match observation(oauth, &credentials.client_id, &record.pair)? {
                    Observation::Absent => {},
                    Observation::Expired => return self.terminal(oauth, credentials, ReissuePhase::Expired),
                    Observation::Current => return Err("local_reissue_prepared_pair_already_present".into()),
                }
                credentials.reissue.as_mut().unwrap().phase = ReissuePhase::Attempted;
                self.store.persist(credentials)?;
                self.checkpoint("attempted");
                let id = credentials.client_id.clone();
                let pair = record.pair.clone();
                let committed = oauth.transaction(|data| {
                    // Preserve every existing client and token family. Recovery
                    // issues a new family for this one installed client.
                    data.tokens.insert(hash(&pair.access_token), Token { client: id.clone(), kind: "access".into(),
                        family: pair.family.clone(), expires: pair.access_expires });
                    data.tokens.insert(hash(&pair.refresh_token), Token { client: id, kind: "refresh".into(),
                        family: pair.family, expires: pair.refresh_expires });
                });
                if committed.is_err() {
                    // This issuer's persist returns Err only before its rename
                    // commit. If restoring Prepared fails, Attempted remains
                    // conservative and can only be reconciled later.
                    credentials.reissue.as_mut().unwrap().phase = ReissuePhase::Prepared;
                    let _ = self.store.persist(credentials);
                    return Err("local_reissue_issuer_write_failed".into());
                }
                self.checkpoint("issuer_committed");
                self.promote(oauth, credentials)
            }
            ReissuePhase::Attempted => match observation(oauth, &credentials.client_id, &record.pair)? {
                Observation::Current => self.promote(oauth, credentials),
                Observation::Absent => self.terminal(oauth, credentials, ReissuePhase::Absent),
                Observation::Expired => self.terminal(oauth, credentials, ReissuePhase::Expired),
            },
            _ => Err("local_reissue_phase_invalid".into()),
        }
    }
    fn promote(&self, oauth: &OAuth, credentials: &mut Credentials) -> Result<Value> {
        self.store.check_current()?;
        let pair = credentials.reissue.as_ref().ok_or("local_reissue_record_missing")?.pair.clone();
        if observation(oauth, &credentials.client_id, &pair)? != Observation::Current {
            return Err("local_reissue_pair_not_current".into());
        }
        credentials.access_token = pair.access_token;
        credentials.refresh_token = pair.refresh_token;
        credentials.expires_at = pair.access_expires;
        credentials.refresh_pending = false;
        self.terminal(oauth, credentials, ReissuePhase::Complete)
    }
    fn terminal(&self, oauth: &OAuth, credentials: &mut Credentials, phase: ReissuePhase) -> Result<Value> {
        let record = credentials.reissue.as_mut().ok_or("local_reissue_record_missing")?;
        let outcome = ReissueOutcome {
            operation_id: record.operation_id.clone(), snapshot_sha256: record.snapshot_sha256.clone(),
            owner_sha256: record.owner_sha256.clone(), client_sha256: record.client_sha256.clone(),
            access_sha256: hash(&record.pair.access_token), refresh_sha256: hash(&record.pair.refresh_token),
            family_sha256: hash(&record.pair.family), access_expires: record.pair.access_expires,
            refresh_expires: record.pair.refresh_expires, phase, issuer_revision: hex::encode(&oauth.revision),
            observed_at: now(),
        };
        record.phase = phase;
        record.outcome = Some(outcome.clone());
        self.store.persist(credentials)?;
        self.checkpoint("settled");
        reply(&outcome, credentials)
    }
}

fn binding(oauth: &OAuth, credentials: &Credentials) -> Result<(String, String)> {
    let client = oauth.data.clients.get(&credentials.client_id).ok_or("local_reissue_installed_client_missing")?;
    if client.auth_method != "none" || client.secret_hash.is_some()
        || client.redirects != ["http://127.0.0.1:51743/runner/callback"]
        || credentials.client_id.is_empty() || credentials.client_id.len() > 512
        || [&credentials.access_token, &credentials.refresh_token].into_iter().any(|token|
            token.is_empty() || token.len() > 4096 || !token.bytes().all(|byte| byte.is_ascii_graphic())) {
        return Err("local_reissue_installed_client_changed".into());
    }
    Ok((hash(&oauth.data.owner_key), crate::scheduler::digest(&json!({
        "client_id": credentials.client_id,
        "metadata": serde_json::to_value(client).map_err(|_| "local_reissue_client_invalid")?,
    }))?))
}
fn validate_record(record: &ReissueRecord, owner: &str, client: &str) -> Result<()> {
    if record.schema != 1 || record.owner_sha256 != owner || record.client_sha256 != client
        || !sha(&record.snapshot_sha256) || crate::scheduler::checked_id(&record.operation_id).is_err()
        || record.pair.access_token == record.pair.refresh_token
        || [&record.pair.access_token, &record.pair.refresh_token, &record.pair.family].into_iter().any(|v|
            v.len() != 43 || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        || record.pair.access_expires > record.pair.refresh_expires
        || matches!(record.phase, ReissuePhase::Prepared | ReissuePhase::Attempted) != record.outcome.is_none() {
        return Err("local_reissue_record_invalid_or_owner_changed".into());
    }
    if let Some(outcome) = &record.outcome {
        if outcome.phase != record.phase || outcome.operation_id != record.operation_id
            || outcome.snapshot_sha256 != record.snapshot_sha256 || outcome.owner_sha256 != owner
            || outcome.client_sha256 != client || outcome.access_sha256 != hash(&record.pair.access_token)
            || outcome.refresh_sha256 != hash(&record.pair.refresh_token)
            || outcome.family_sha256 != hash(&record.pair.family)
            || outcome.access_expires != record.pair.access_expires || outcome.refresh_expires != record.pair.refresh_expires {
            return Err("local_reissue_terminal_record_invalid".into());
        }
    }
    let mut ids = std::collections::HashSet::new();
    ids.insert(record.operation_id.as_str());
    for outcome in &record.history {
        if !ids.insert(&outcome.operation_id) || !matches!(outcome.phase, ReissuePhase::Complete | ReissuePhase::Absent | ReissuePhase::Expired)
            || outcome.owner_sha256 != owner || outcome.client_sha256 != client {
            return Err("local_reissue_history_invalid".into());
        }
    }
    Ok(())
}
#[derive(PartialEq, Eq)]
enum Observation { Current, Absent, Expired }
fn observation(oauth: &OAuth, client: &str, pair: &PreparedPair) -> Result<Observation> {
    let access = oauth.data.tokens.get(&hash(&pair.access_token));
    let refresh = oauth.data.tokens.get(&hash(&pair.refresh_token));
    let exact = |token: &Token, kind: &str, expires: u64|
        token.client == client && token.kind == kind && token.family == pair.family && token.expires == expires;
    if access.is_some_and(|token| !exact(token, "access", pair.access_expires))
        || refresh.is_some_and(|token| !exact(token, "refresh", pair.refresh_expires)) {
        return Err("local_reissue_token_binding_conflict".into());
    }
    let at = now();
    if pair.refresh_expires <= at { return Ok(Observation::Expired); }
    if access.is_none() && refresh.is_none() { return Ok(Observation::Absent); }
    // Ordinary issuer pruning may have removed an expired access token. The
    // exact still-valid refresh is sufficient to recover this stored pair.
    if refresh.is_some() && (access.is_some() || pair.access_expires <= at) { return Ok(Observation::Current); }
    Err("local_reissue_partial_pair_conflict".into())
}
fn outcome_digest(outcome: &ReissueOutcome) -> Result<String> {
    crate::scheduler::digest(&serde_json::to_value(outcome).map_err(|_| "local_reissue_outcome_invalid")?)
}
fn same_predecessor(requested: &Option<Predecessor>, prior: Option<&ReissueOutcome>) -> Result<bool> {
    match (requested, prior) {
        (None, None) => Ok(true),
        (Some(requested), Some(prior)) => Ok(requested.operation_id == prior.operation_id
            && requested.outcome_sha256 == outcome_digest(prior)?),
        _ => Ok(false),
    }
}
fn reply(outcome: &ReissueOutcome, credentials: &Credentials) -> Result<Value> {
    Ok(json!({ "operation_id": outcome.operation_id, "phase": outcome.phase,
        "outcome_sha256": outcome_digest(outcome)?, "refresh_pending": credentials.refresh_pending,
        "credentials_snapshot_sha256": store::snapshot(credentials)?,
        "access_refresh_needed": credentials.expires_at <= now(),
        "credentials_returned": false }))
}

/// Read-only preparation for the explicit CLI. It never constructs an issuer.
pub(crate) async fn request_for(path: &Path, operation_id: String, mut supersedes: Option<Predecessor>) -> Result<Request> {
    let store=CredentialStore::private(path)?;
    let _lock=store.lock_until(Instant::now()+BUDGET).await?;
    let credentials=store.read()?;
    let mut snapshot_sha256 = store::snapshot(&credentials)?;
    if let Some(record) = &credentials.reissue {
        let existing = if record.operation_id == operation_id {
            Some((&record.snapshot_sha256, record.history.last()))
        } else {
            record.history.iter().position(|outcome| outcome.operation_id == operation_id).map(|index|
                (&record.history[index].snapshot_sha256, index.checked_sub(1).map(|at| &record.history[at])))
        };
        if let Some((snapshot, prior)) = existing {
            snapshot_sha256 = snapshot.clone();
            // Reconstruct only an already-bound operation's own predecessor.
            // A fresh successor still requires the caller's explicit digest.
            if supersedes.is_none() {
                supersedes = prior.map(|outcome| outcome_digest(outcome).map(|digest|
                    Predecessor {operation_id:outcome.operation_id.clone(),outcome_sha256:digest})).transpose()?;
            }
        }
    }
    let request = Request { operation_id, snapshot_sha256, supersedes };
    request.validate()?;
    Ok(request)
}

#[cfg(test)]
#[path = "local_client_reissue_tests.rs"]
mod tests;
