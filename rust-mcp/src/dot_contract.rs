//! Typed Dot request boundary. Authentication, scheduling and effects stay with Runner.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const WORKER_SLOTS: u8 = 6;
type Result<T> = std::result::Result<T, ContractError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractError {
    MalformedMessage,
    InvalidIdentity,
    InvalidBinding,
    InvalidDigest,
    TaskMismatch,
    BindingMismatch,
    SenderMismatch,
    RoleViolation,
    HumanSourceRequired,
    HumanSourceMismatch,
    AssignmentMismatch,
    UnassignedEffect,
    UnverifiedThrottle,
    InvalidRetryAfter,
}
impl std::fmt::Display for ContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let code = serde_json::to_value(self).map_err(|_| std::fmt::Error)?;
        f.write_str(code.as_str().ok_or(std::fmt::Error)?)
    }
}
impl std::error::Error for ContractError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskIdentity {
    pub task_id: String,
    pub source_item_id: String,
    pub action_id: String,
    pub parent_conversation_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerBinding {
    pub dot_id: String,
    pub worker_id: String,
    pub slot: Option<u8>,
    pub destination: Destination,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case", deny_unknown_fields)]
pub enum Destination {
    CodexAppTools {
        thread_id: String,
        host_id: String,
        title: String,
        profile_url: String,
    },
    DotMessaging {
        room_id: String,
        root_thread_id: String,
        sender_account_user_id: String,
        dot_account_user_id: String,
        title: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanSource {
    pub instruction: String,
    pub conversation_id: String,
    pub message_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedJob {
    pub job_id: String,
    pub request_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub locator: String,
    pub sha256: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Endpoint {
    Runner,
    Dot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Version {
    #[serde(rename = "runner.dot/v1")]
    V1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Payload {
    Assignment {
        text: String,
        text_sha256: String,
        human_source: HumanSource,
    },
    Result {
        summary: String,
        artifacts: Vec<Artifact>,
    },
    Blocked {
        reason: String,
    },
    RunPreparedJob {
        job: PreparedJob,
        human_source: HumanSource,
    },
    RequestWork {
        request: Value,
        human_source: HumanSource,
    },
    RateLimited {
        provider_request_id: String,
        not_before: Option<u64>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub schema: Version,
    pub sender: Endpoint,
    pub recipient: Endpoint,
    pub task: TaskIdentity,
    pub worker: WorkerBinding,
    pub payload: Payload,
}

/// Supplied by the authenticated transport, never decoded from message JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthenticatedSender<'a> {
    Runner,
    Dot(&'a WorkerBinding),
}

/// Construct from the existing canonical task and an independently observed
/// destination. A caller-provided copy of this object would establish no authority.
pub struct Authority {
    task: TaskIdentity,
    worker: WorkerBinding,
    human_source: HumanSource,
    assignment_sha256: String,
    jobs: Vec<PreparedJob>,
}

pub struct ValidatedMessage {
    message: Message,
}
impl ValidatedMessage {
    pub fn message(&self) -> &Message {
        &self.message
    }
    /// The existing scheduler resolves this exact prepared job; no new effect
    /// envelope or task authority is created by a worker message.
    pub fn requested_job(&self) -> Option<&PreparedJob> {
        if let Payload::RunPreparedJob { job, .. } = &self.message.payload {
            Some(job)
        } else {
            None
        }
    }
    pub fn requested_work(&self) -> Option<&Value> {
        if let Payload::RequestWork { request, .. } = &self.message.payload {
            Some(request)
        } else {
            None
        }
    }
}

fn text(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}
fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}
fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
}
fn task_valid(task: &TaskIdentity) -> bool {
    [
        &task.task_id,
        &task.source_item_id,
        &task.action_id,
        &task.parent_conversation_id,
    ]
    .into_iter()
    .all(|v| text(v))
}
fn binding_valid(worker: &WorkerBinding) -> bool {
    if worker.slot.is_some_and(|slot| slot >= WORKER_SLOTS)
        || [&worker.dot_id, &worker.worker_id]
            .into_iter()
            .any(|v| !text(v))
    {
        return false;
    }
    match &worker.destination {
        Destination::CodexAppTools {
            thread_id,
            host_id,
            title,
            profile_url,
        } => {
            worker.dot_id == *thread_id
                && text(host_id)
                && text(title)
                && worker
                    .dot_id
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_' | b'~'))
                && *profile_url == format!("https://chatgpt.com/dots/{}", worker.dot_id)
        }
        Destination::DotMessaging {
            room_id,
            root_thread_id,
            sender_account_user_id,
            dot_account_user_id,
            title,
        } => [
            room_id,
            root_thread_id,
            sender_account_user_id,
            dot_account_user_id,
            title,
        ]
        .into_iter()
        .all(|v| text(v)),
    }
}

/// Reuse at every execution admission, including requests initiated by Codex.
/// Canonical source comes from the actual retained message, never request JSON.
pub fn require_human_source(request: &HumanSource, canonical: &HumanSource) -> Result<()> {
    if request.instruction.trim().is_empty()
        || !text(&request.conversation_id)
        || request.message_id.as_deref().is_none_or(|id| !text(id))
        || canonical.message_id.as_deref().is_none_or(|id| !text(id))
    {
        return Err(ContractError::HumanSourceRequired);
    }
    if request != canonical {
        return Err(ContractError::HumanSourceMismatch);
    }
    Ok(())
}

impl Authority {
    pub fn new(
        task: TaskIdentity,
        worker: WorkerBinding,
        human_source: HumanSource,
        approved_assignment: &str,
        jobs: Vec<PreparedJob>,
    ) -> Result<Self> {
        if !task_valid(&task)
            || human_source.instruction.trim().is_empty()
            || !text(&human_source.conversation_id)
            || human_source.message_id.as_deref().is_some_and(|v| !text(v))
            || approved_assignment.trim().is_empty()
        {
            return Err(ContractError::InvalidIdentity);
        }
        if !binding_valid(&worker) {
            return Err(ContractError::InvalidBinding);
        }
        if jobs
            .iter()
            .any(|job| !text(&job.job_id) || !is_digest(&job.request_sha256))
        {
            return Err(ContractError::InvalidDigest);
        }
        if jobs.iter().enumerate().any(|(i, job)| {
            jobs[..i]
                .iter()
                .any(|previous| previous.job_id == job.job_id && previous != job)
        }) {
            return Err(ContractError::UnassignedEffect);
        }
        Ok(Self {
            task,
            worker,
            human_source,
            assignment_sha256: digest(approved_assignment),
            jobs,
        })
    }

    pub fn validate(
        &self,
        raw: Value,
        authenticated_sender: AuthenticatedSender<'_>,
        throttle: Option<&ProviderThrottle>,
    ) -> Result<ValidatedMessage> {
        let message: Message =
            serde_json::from_value(raw).map_err(|_| ContractError::MalformedMessage)?;
        if message.task != self.task {
            return Err(ContractError::TaskMismatch);
        }
        if message.worker != self.worker {
            return Err(ContractError::BindingMismatch);
        }
        if message.sender
            != match authenticated_sender {
                AuthenticatedSender::Runner => Endpoint::Runner,
                AuthenticatedSender::Dot(observed) if observed == &self.worker => Endpoint::Dot,
                AuthenticatedSender::Dot(_) => return Err(ContractError::SenderMismatch),
            }
        {
            return Err(ContractError::SenderMismatch);
        }
        match (&message.sender, &message.recipient, &message.payload) {
            (
                Endpoint::Runner,
                Endpoint::Dot,
                Payload::Assignment {
                    text,
                    text_sha256,
                    human_source,
                },
            ) => {
                if !is_digest(text_sha256)
                    || digest(text) != *text_sha256
                    || *text_sha256 != self.assignment_sha256
                    || human_source != &self.human_source
                {
                    return Err(ContractError::AssignmentMismatch);
                }
            }
            (Endpoint::Dot, Endpoint::Runner, Payload::RunPreparedJob { job, human_source }) => {
                require_human_source(human_source, &self.human_source)?;
                if !self.jobs.contains(job) {
                    return Err(ContractError::UnassignedEffect);
                }
            }
            (
                Endpoint::Dot,
                Endpoint::Runner,
                Payload::RequestWork {
                    request,
                    human_source,
                },
            ) => {
                require_human_source(human_source, &self.human_source)?;
                if !request.as_object().is_some_and(|object| !object.is_empty()) {
                    return Err(ContractError::MalformedMessage);
                }
            }
            (Endpoint::Dot, Endpoint::Runner, Payload::Result { summary, artifacts }) => {
                if summary.trim().is_empty()
                    || artifacts
                        .iter()
                        .any(|a| !text(&a.locator) || !is_digest(&a.sha256))
                {
                    return Err(ContractError::MalformedMessage);
                }
            }
            (Endpoint::Dot, Endpoint::Runner, Payload::Blocked { reason }) => {
                if reason.trim().is_empty() {
                    return Err(ContractError::MalformedMessage);
                }
            }
            (
                Endpoint::Dot,
                Endpoint::Runner,
                Payload::RateLimited {
                    provider_request_id,
                    not_before,
                },
            ) => {
                if !throttle.is_some_and(|e| {
                    e.task == self.task
                        && e.worker == self.worker
                        && e.provider_request_id == *provider_request_id
                        && e.not_before == *not_before
                }) {
                    return Err(ContractError::UnverifiedThrottle);
                }
            }
            _ => return Err(ContractError::RoleViolation),
        }
        Ok(ValidatedMessage { message })
    }
}

/// Actual transport observation; no Deserialize implementation admits a Dot's
/// asserted retry delay as provider evidence.
pub struct ProviderThrottle {
    task: TaskIdentity,
    worker: WorkerBinding,
    provider_request_id: String,
    not_before: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RetryDecision {
    Ready,
    NotBefore { unix_seconds: u64 },
    AwaitProviderSignal,
    ReconcileOriginal,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acceptance {
    NotAccepted,
    Accepted,
    Unknown,
}

impl ProviderThrottle {
    /// Use the actual 429 response's request ID, observation time and Retry-After.
    /// Missing timing remains unknown; it never becomes an invented delay.
    pub fn from_http_response(
        authority: &Authority,
        provider_request_id: String,
        status: u16,
        observed_at: u64,
        retry_after: Option<&str>,
    ) -> Result<Self> {
        if status != 429 || !text(&provider_request_id) {
            return Err(ContractError::UnverifiedThrottle);
        }
        let not_before = match retry_after {
            None => None,
            Some(raw) => {
                let raw = raw.trim();
                let timestamp = if !raw.is_empty() && raw.bytes().all(|v| v.is_ascii_digit()) {
                    observed_at
                        .checked_add(
                            raw.parse::<u64>()
                                .map_err(|_| ContractError::InvalidRetryAfter)?,
                        )
                        .ok_or(ContractError::InvalidRetryAfter)?
                } else {
                    chrono::DateTime::parse_from_rfc2822(raw)
                        .map_err(|_| ContractError::InvalidRetryAfter)?
                        .timestamp()
                        .try_into()
                        .map_err(|_| ContractError::InvalidRetryAfter)?
                };
                Some(timestamp)
            }
        };
        Ok(Self {
            task: authority.task.clone(),
            worker: authority.worker.clone(),
            provider_request_id,
            not_before,
        })
    }

    pub fn retry_decision(&self, acceptance: Acceptance, now: u64) -> RetryDecision {
        if acceptance != Acceptance::NotAccepted {
            return RetryDecision::ReconcileOriginal;
        }
        match self.not_before {
            Some(unix_seconds) if now < unix_seconds => RetryDecision::NotBefore { unix_seconds },
            Some(_) => RetryDecision::Ready,
            None => RetryDecision::AwaitProviderSignal,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn fixture() -> (Authority, Value) {
        let task = TaskIdentity {
            task_id: "task-actual".into(),
            source_item_id: "human-item".into(),
            action_id: "same-original-action".into(),
            parent_conversation_id: "parent-actual".into(),
        };
        let worker = WorkerBinding {
            dot_id: "01a0f30a-7cdc-7273-9040-ff73082750ec".into(),
            worker_id: "existing-worker".into(),
            slot: Some(0),
            destination: Destination::CodexAppTools {
                thread_id: "01a0f30a-7cdc-7273-9040-ff73082750ec".into(),
                host_id: "durable".into(),
                title: "Furancis".into(),
                profile_url: "https://chatgpt.com/dots/01a0f30a-7cdc-7273-9040-ff73082750ec".into(),
            },
        };
        let human_source = HumanSource {
            instruction: "Use Dot as an assigned worker.".into(),
            conversation_id: "human-source".into(),
            message_id: Some("actual-source-message".into()),
        };
        let job = PreparedJob {
            job_id: "existing-prepared-job".into(),
            request_sha256: "a".repeat(64),
        };
        let authority = Authority::new(
            task.clone(),
            worker.clone(),
            human_source.clone(),
            "Exact assigned work",
            vec![job],
        )
        .unwrap();
        let message = Message {
            schema: Version::V1,
            sender: Endpoint::Runner,
            recipient: Endpoint::Dot,
            task,
            worker,
            payload: Payload::Assignment {
                text: "Exact assigned work".into(),
                text_sha256: digest("Exact assigned work"),
                human_source,
            },
        };
        (authority, serde_json::to_value(message).unwrap())
    }
    fn report(mut message: Value, payload: Value) -> Value {
        message["sender"] = json!("dot");
        message["recipient"] = json!("runner");
        message["payload"] = payload;
        message
    }
    fn rejected(
        authority: &Authority,
        message: Value,
        sender: AuthenticatedSender<'_>,
        expected: ContractError,
    ) {
        assert_eq!(
            authority.validate(message, sender, None).err(),
            Some(expected)
        );
    }
    #[test]
    fn approved_assignment_preserves_exact_human_source_task_destination_and_sender() {
        let (authority, message) = fixture();
        assert!(
            authority
                .validate(message.clone(), AuthenticatedSender::Runner, None)
                .is_ok()
        );
        rejected(
            &authority,
            message.clone(),
            AuthenticatedSender::Dot(&authority.worker),
            ContractError::SenderMismatch,
        );
        for field in [
            "task_id",
            "source_item_id",
            "action_id",
            "parent_conversation_id",
        ] {
            let mut changed = message.clone();
            changed["task"][field] = json!("different");
            rejected(
                &authority,
                changed,
                AuthenticatedSender::Runner,
                ContractError::TaskMismatch,
            );
        }
        for field in ["dot_id", "worker_id", "slot"] {
            let mut changed = message.clone();
            changed["worker"][field] = if field == "slot" {
                json!(1)
            } else {
                json!("different")
            };
            rejected(
                &authority,
                changed,
                AuthenticatedSender::Runner,
                ContractError::BindingMismatch,
            );
        }
        for field in ["thread_id", "host_id", "title", "profile_url"] {
            let mut changed = message.clone();
            changed["worker"]["destination"][field] = json!("different");
            rejected(
                &authority,
                changed,
                AuthenticatedSender::Runner,
                ContractError::BindingMismatch,
            );
        }
        let mut changed = message.clone();
        changed["payload"]["human_source"]["instruction"] = json!("Paraphrased authorization");
        rejected(
            &authority,
            changed,
            AuthenticatedSender::Runner,
            ContractError::AssignmentMismatch,
        );
        let mut changed = message;
        changed["payload"]["text"] = json!("Changed effect");
        changed["payload"]["text_sha256"] = json!(digest("Changed effect"));
        rejected(
            &authority,
            changed,
            AuthenticatedSender::Runner,
            ContractError::AssignmentMismatch,
        );
    }
    #[test]
    fn new_work_uses_typed_request_and_preserves_the_verbatim_human_source() {
        let (authority, message) = fixture();
        let mut assignment = message.clone();
        assignment["sender"] = json!("dot");
        assignment["recipient"] = json!("runner");
        rejected(
            &authority,
            assignment,
            AuthenticatedSender::Dot(&authority.worker),
            ContractError::RoleViolation,
        );
        for payload in [
            json!({"kind":"spawn_worker","text":"start another"}),
            json!({"kind":"coordinate","workers":[]}),
            json!({"kind":"result","summary":"done","artifacts":[],"delegate":true}),
        ] {
            rejected(
                &authority,
                report(message.clone(), payload),
                AuthenticatedSender::Dot(&authority.worker),
                ContractError::MalformedMessage,
            );
        }
        let source = message["payload"]["human_source"].clone();
        let mut delegation = report(
            message,
            json!({"kind":"request_work", "human_source":source,
            "request":{"version":3,"id":"new-authorized-work","operations":[{"type":"exec","argv":["systemctl","--user","status","runner-linux.service"]}]}}),
        );
        assert!(
            authority
                .validate(
                    delegation.clone(),
                    AuthenticatedSender::Dot(&authority.worker),
                    None
                )
                .unwrap()
                .requested_work()
                .is_some()
        );
        delegation["payload"]["human_source"]["instruction"] = json!("Paraphrased words");
        rejected(
            &authority,
            delegation.clone(),
            AuthenticatedSender::Dot(&authority.worker),
            ContractError::HumanSourceMismatch,
        );
        delegation["payload"]["human_source"] =
            serde_json::to_value(&authority.human_source).unwrap();
        delegation["payload"]["human_source"]["message_id"] = Value::Null;
        rejected(
            &authority,
            delegation,
            AuthenticatedSender::Dot(&authority.worker),
            ContractError::HumanSourceRequired,
        );
    }

    #[test]
    fn common_dot_and_codex_admission_rejects_missing_words_paraphrases_and_source_refs() {
        let (authority, _) = fixture();
        let canonical = &authority.human_source;
        assert!(require_human_source(canonical, canonical).is_ok());
        let mut request = canonical.clone();
        request.instruction.push(' ');
        assert_eq!(
            require_human_source(&request, canonical),
            Err(ContractError::HumanSourceMismatch)
        );
        request = canonical.clone();
        request.message_id = Some("different-source-message".into());
        assert_eq!(
            require_human_source(&request, canonical),
            Err(ContractError::HumanSourceMismatch)
        );
        request.message_id = None;
        assert_eq!(
            require_human_source(&request, canonical),
            Err(ContractError::HumanSourceRequired)
        );
        request = canonical.clone();
        request.instruction.clear();
        assert_eq!(
            require_human_source(&request, canonical),
            Err(ContractError::HumanSourceRequired)
        );
    }

    #[test]
    fn another_authenticated_worker_cannot_impersonate_the_assigned_sender() {
        let (authority, message) = fixture();
        let mut other = authority.worker.clone();
        other.worker_id = "other-actual-worker".into();
        let message = report(
            message,
            json!({"kind":"blocked","reason":"Needs an existing source"}),
        );
        rejected(
            &authority,
            message,
            AuthenticatedSender::Dot(&other),
            ContractError::SenderMismatch,
        );
    }
    #[test]
    fn prepared_effect_requests_preserve_exact_job_and_human_source() {
        let (authority, message) = fixture();
        let human_source = message["payload"]["human_source"].clone();
        let mut request = report(
            message,
            json!({"kind":"run_prepared_job","human_source":human_source,"job":{"job_id":"existing-prepared-job","request_sha256":"a".repeat(64)}}),
        );
        let valid = authority
            .validate(
                request.clone(),
                AuthenticatedSender::Dot(&authority.worker),
                None,
            )
            .unwrap();
        assert_eq!(
            valid.requested_job().unwrap().job_id,
            "existing-prepared-job"
        );
        request["payload"]["job"]["request_sha256"] = json!("b".repeat(64));
        rejected(
            &authority,
            request.clone(),
            AuthenticatedSender::Dot(&authority.worker),
            ContractError::UnassignedEffect,
        );
        request["payload"]["job"]["argv"] = json!(["spawn", "worker"]);
        rejected(
            &authority,
            request,
            AuthenticatedSender::Dot(&authority.worker),
            ContractError::MalformedMessage,
        );
    }
    #[test]
    fn only_observed_provider_throttling_produces_a_retry_directive() {
        let (authority, message) = fixture();
        let message = report(
            message,
            json!({"kind":"rate_limited","provider_request_id":"real-request","not_before":1700000123u64}),
        );
        rejected(
            &authority,
            message.clone(),
            AuthenticatedSender::Dot(&authority.worker),
            ContractError::UnverifiedThrottle,
        );
        let evidence = ProviderThrottle::from_http_response(
            &authority,
            "real-request".into(),
            429,
            1700000000,
            Some("123"),
        )
        .unwrap();
        assert!(
            authority
                .validate(
                    message.clone(),
                    AuthenticatedSender::Dot(&authority.worker),
                    Some(&evidence)
                )
                .is_ok()
        );
        assert_eq!(
            evidence.retry_decision(Acceptance::NotAccepted, 1700000000),
            RetryDecision::NotBefore {
                unix_seconds: 1700000123
            }
        );
        assert_eq!(
            evidence.retry_decision(Acceptance::NotAccepted, 1700000123),
            RetryDecision::Ready
        );
        for acceptance in [Acceptance::Accepted, Acceptance::Unknown] {
            assert_eq!(
                evidence.retry_decision(acceptance, u64::MAX),
                RetryDecision::ReconcileOriginal
            );
        }
        let other = ProviderThrottle::from_http_response(
            &authority,
            "other-request".into(),
            429,
            1700000000,
            Some("123"),
        )
        .unwrap();
        assert_eq!(
            authority
                .validate(
                    message,
                    AuthenticatedSender::Dot(&authority.worker),
                    Some(&other)
                )
                .err(),
            Some(ContractError::UnverifiedThrottle)
        );
    }
    #[test]
    fn missing_retry_timing_stays_unknown_and_http_dates_keep_actual_deadline() {
        let (authority, _) = fixture();
        let evidence = ProviderThrottle::from_http_response(
            &authority,
            "request".into(),
            429,
            1700000000,
            None,
        )
        .unwrap();
        assert_eq!(
            evidence.retry_decision(Acceptance::NotAccepted, u64::MAX),
            RetryDecision::AwaitProviderSignal
        );
        let dated = ProviderThrottle::from_http_response(
            &authority,
            "request".into(),
            429,
            0,
            Some("Sun, 06 Nov 1994 08:49:37 GMT"),
        )
        .unwrap();
        assert_eq!(
            dated.retry_decision(Acceptance::NotAccepted, 0),
            RetryDecision::NotBefore {
                unix_seconds: 784111777
            }
        );
        for raw in ["", "-1", "tomorrow", "18446744073709551615"] {
            assert!(
                ProviderThrottle::from_http_response(
                    &authority,
                    "request".into(),
                    429,
                    1,
                    Some(raw)
                )
                .is_err()
            );
        }
        assert!(
            ProviderThrottle::from_http_response(&authority, "request".into(), 503, 0, Some("1"))
                .is_err()
        );
    }

    #[test]
    fn provider_throttle_evidence_cannot_cross_an_original_action() {
        let (authority, message) = fixture();
        let evidence =
            ProviderThrottle::from_http_response(&authority, "request".into(), 429, 1, Some("2"))
                .unwrap();
        let (mut successor, _) = fixture();
        successor.task.action_id = "different-original-action".into();
        let mut message = report(
            message,
            json!({"kind":"rate_limited","provider_request_id":"request","not_before":3}),
        );
        message["task"]["action_id"] = json!(successor.task.action_id);
        assert_eq!(
            successor
                .validate(
                    message,
                    AuthenticatedSender::Dot(&successor.worker),
                    Some(&evidence)
                )
                .err(),
            Some(ContractError::UnverifiedThrottle)
        );
    }
    #[test]
    fn six_assigned_slots_and_exact_incumbent_dot_urls_are_supported() {
        let (authority, _) = fixture();
        for slot in 0..WORKER_SLOTS {
            let mut worker = authority.worker.clone();
            worker.slot = Some(slot);
            assert!(binding_valid(&worker));
        }
        let mut worker = authority.worker.clone();
        worker.slot = Some(WORKER_SLOTS);
        assert!(!binding_valid(&worker));
        worker.slot = None;
        worker.dot_id.push_str("~0123456789abcdef0123456789abcdef");
        if let Destination::CodexAppTools {
            thread_id,
            profile_url,
            ..
        } = &mut worker.destination
        {
            *thread_id = worker.dot_id.clone();
            *profile_url = format!("https://chatgpt.com/dots/{}", worker.dot_id);
        }
        assert!(binding_valid(&worker));
        for url in [
            "https://chatgpt.com/dots/other",
            "https://user@chatgpt.com/dots/id",
            "https://chatgpt.com.evil/dots/id",
        ] {
            if let Destination::CodexAppTools { profile_url, .. } = &mut worker.destination {
                *profile_url = url.into();
            }
            assert!(!binding_valid(&worker));
        }
    }

    #[test]
    fn resident_messaging_keeps_profile_room_root_account_and_worker_identities_separate() {
        let (mut authority, mut message) = fixture();
        authority.worker.destination = Destination::DotMessaging {
            room_id: "actual-room-id".into(),
            root_thread_id: "actual-root-thread".into(),
            sender_account_user_id: "actual-human-account-user".into(),
            dot_account_user_id: "actual-dot-account-user".into(),
            title: "Furancis".into(),
        };
        assert!(binding_valid(&authority.worker));
        message["worker"] = serde_json::to_value(&authority.worker).unwrap();
        let message = report(
            message,
            json!({"kind":"result", "summary":"Artifact result claim", "artifacts":[]}),
        );
        assert!(
            authority
                .validate(
                    message.clone(),
                    AuthenticatedSender::Dot(&authority.worker),
                    None
                )
                .is_ok()
        );
        for field in [
            "room_id",
            "root_thread_id",
            "sender_account_user_id",
            "dot_account_user_id",
            "title",
        ] {
            let mut changed = message.clone();
            changed["worker"]["destination"][field] = json!("different");
            rejected(
                &authority,
                changed,
                AuthenticatedSender::Dot(&authority.worker),
                ContractError::BindingMismatch,
            );
        }
    }
}
