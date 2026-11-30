//! Targeted context calls use the existing connection and Events owner.
//! Public data never constructs a sender, receiver binding, grant or evidence.
use crate::Result;
use serde_json::{json, Value};

pub const PROTOCOL: &str = "runner.context-notify/v1";
pub const EVENT_NAME: &str = "runner.context.message.v1";
pub const REQUEST_EVENT_NAME: &str = "runner.context.request.message.v1";

/// Resolve tools and RPC aliases before the stateless RPC/job dispatcher.
pub(crate) fn tool_request(name: &str, args: &Value) -> Option<(&'static str, Value)> {
    let method = match name {
        "runner_context_targets" => "context/targets",
        "runner_context_notify" => "context/notify",
        "runner_context_status" => "context/status",
        "runner_rpc_call" => match args["method"].as_str()? {
            "runner.context.targets" => "context/targets",
            "runner.context.notify" => "context/notify",
            "runner.context.status" => "context/status",
            _ => return None,
        },
        _ => return None,
    };
    Some((method, if name == "runner_rpc_call" {
        args.get("params").cloned().unwrap_or_else(|| json!({}))
    } else { args.clone() }))
}

/// The ordinary App has no authenticated recipient host. No database, process,
/// message, subscription or provider turn is created by this fallback.
pub(crate) fn unavailable(method: &str) -> Result<Value> {
    match method {
        "context/targets" => Ok(json!({"protocol":PROTOCOL,"targets":[],
            "coverage":{"scope":"registered_qualified_bindings","complete":false,
                "reason":"context_receiver_unbound"}})),
        "context/notify" | "context/status" => Err("context_receiver_unbound".into()),
        _ => Err("context_method_unknown".into()),
    }
}

pub(crate) fn tool_response(result: Result<Value>) -> std::result::Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
    let failed = result.is_err();
    let value = match result {
        Ok(value) => crate::files::public(value),
        Err(error) => json!({"error":crate::files::redact(&error)}),
    };
    let response: rmcp::model::CallToolResult = serde_json::from_value(json!({
        "resultType":"complete", "content":[{"type":"text","text":value.to_string()}],
        "structuredContent":value,"isError":failed
    })).map_err(|_| rmcp::ErrorData::internal_error("context_response_invalid", None))?;
    Ok(response.into())
}

#[cfg(target_os = "linux")]
mod host {
    use super::*;
    use crate::linux_oauth_grants::OAuthRequestAuthority;
    use crate::linux_events::HostEventAuthority;
    use crate::native_events::EventCallAuthority;
    use std::{future::Future, pin::Pin};

    /// An opaque current connection origin, constructed only by the verified
    /// Events backend. No Deserialize, public constructor or metadata fallback.
    #[derive(Clone)]
    pub struct ContextOrigin { authority: OriginAuthority, method: String }
    #[derive(Clone)]
    enum OriginAuthority {
        Connection(EventCallAuthority), OAuth(OAuthRequestAuthority),
        Host { authority: HostEventAuthority, subject: String },
    }
    impl ContextOrigin {
        pub(crate) fn from_connection(authority: EventCallAuthority, method: &str) -> Self {
            Self { authority: OriginAuthority::Connection(authority), method: method.to_owned() }
        }
        pub(crate) fn from_oauth(authority: OAuthRequestAuthority, method: &str) -> Self {
            Self { authority: OriginAuthority::OAuth(authority), method: method.to_owned() }
        }
        pub(crate) fn from_host(authority: HostEventAuthority) -> Self {
            let subject=authority.principal().to_owned();
            Self { authority: OriginAuthority::Host { authority, subject }, method: "host/context-drain".into() }
        }
        /// Only after the native parent matched this subject to the immutable
        /// EventService source/request/attempt. It is not a user credential.
        pub(crate) fn with_stored_subject(&self, subject: &str) -> Option<Self> {
            match &self.authority {
                OriginAuthority::Host { authority, .. } => Some(Self {
                    authority: OriginAuthority::Host { authority: authority.clone(), subject: subject.to_owned() },
                    method: self.method.clone(),
                }),
                _ => None,
            }
        }
        pub fn principal(&self) -> &str { match &self.authority {
            OriginAuthority::Connection(origin)=>origin.principal(), OriginAuthority::OAuth(origin)=>origin.principal(),
            OriginAuthority::Host { subject, .. }=>subject } }
        pub fn route(&self) -> Option<&str> { match &self.authority {
            OriginAuthority::Connection(origin)=>Some(origin.route()), OriginAuthority::OAuth(origin)=>Some(origin.route()),
            OriginAuthority::Host { .. }=>None } }
        pub fn revision(&self) -> Option<&str> { match &self.authority {
            OriginAuthority::Connection(origin)=>Some(origin.revision()), OriginAuthority::OAuth(origin)=>Some(origin.revision()),
            OriginAuthority::Host { .. }=>None } }
        pub fn host_principal(&self) -> Option<&str> { match &self.authority {
            OriginAuthority::Host { authority, .. }=>Some(authority.principal()), _=>None } }
        pub fn is_current(&self) -> bool { match &self.authority {
            OriginAuthority::Connection(origin)=>origin.is_current(&self.method), OriginAuthority::OAuth(origin)=>origin.is_current(),
            OriginAuthority::Host { authority, .. }=>authority.is_current() } }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum BindingPhase { Admission, BeforeOffer }

    /// Finite private child queries. The parent checks their original request,
    /// exact recipient, sender and payload before invoking the host callback.
    pub enum ContextQuery {
        ResolveTargets { query: Value },
        InspectBinding { request: Value, phase: BindingPhase },
        Offer { request: Value, offer: Value },
        Reconcile { request: Value, offer: Value, receipt_ref: Option<String> },
    }

    pub type ContextHostFuture<'a> = Pin<Box<dyn Future<Output = Result<Value>> + Send + 'a>>;

    /// Installed receiving-host integration, never loaded from client JSON.
    ///
    /// ResolveTargets and InspectBinding read authoritative runtime and Dispatch
    /// records, including the original commission and relayed human source.
    /// Offer must atomically compare the pinned active native turn at insertion;
    /// it may not start/wake/interrupt a turn, change owner/model/account, or use
    /// an unowned transport. Reconcile is an independent runtime read, not an
    /// acknowledgement or a replay. The shared core validates returned records
    /// and alone commits admission, attempts and receipts in EventService.
    /// A runtime_no_effect record must atomically retire that attempt at the
    /// receiver: an already-entered delayed Offer may never commit afterwards.
    /// Sender lease checks cannot provide this receiving-runtime fence.
    ///
    /// The concrete host owns cancellation and uncertain effects. This port
    /// supplies no default provider, guessed connection, retry or polling loop.
    pub trait ContextHost: Send + Sync + 'static {
        fn query<'a>(&'a self, origin: &'a ContextOrigin, query: ContextQuery) -> ContextHostFuture<'a>;
    }

    fn keys(value: &Value, required: &[&str], optional: &[&str]) -> bool {
        value.as_object().is_some_and(|object| required.iter().all(|key| object.contains_key(*key))
            && object.keys().all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str())))
    }
    fn text(value: &Value) -> bool {
        value.as_str().is_some_and(|value| !value.is_empty() && value.len() <= 2048 && !value.chars().any(char::is_control))
    }
    fn retained_request(method: &str, params: &Value, request: &Value) -> bool {
        request.is_object() && request["protocol"] == PROTOCOL && match method {
            "context/notify" => request == params,
            "context/status" => text(&params["message_id"]) && request["message_id"] == params["message_id"],
            _ => false,
        }
    }
    fn scoped_offer(principal: &str, request: &Value, offer: &Value) -> bool {
        let target = &request["target"];
        let recipient = &offer["recipient"];
        let identity_matches = if target["fence_kind"] == "runner_request" {
            keys(target, &["binding_id","binding_revision","expected_owner_generation",
                "expected_execution_id","fence_kind","expected_request_id"], &[])
                && keys(recipient, &["lane_id","task_id","owner_id","owner_generation","execution_id",
                    "runtime_kind","identity_evidence_ref","connection_id","request_id"], &[])
                && text(&recipient["connection_id"]) && text(&recipient["request_id"])
                && recipient["request_id"] == target["expected_request_id"]
                && matches!(request["delivery"]["mechanism"].as_str(), Some("next_runner_result" | "best_qualified"))
                && offer["delivery"]["selected_mechanism"] == "next_runner_result"
        } else {
            target.get("fence_kind").is_none() && target.get("expected_request_id").is_none()
                && recipient.get("connection_id").is_none() && recipient.get("request_id").is_none()
                && text(&target["expected_turn_id"]) && recipient["native_turn_id"] == target["expected_turn_id"]
        };
        keys(offer, &["message_id","event_id","attempt_id","sender_id","target","recipient",
            "payload","payload_sha256","delivery","idempotency_key"], &[])
            && offer["sender_id"] == principal && offer["message_id"] == request["message_id"]
            && offer["target"] == request["target"] && text(&offer["event_id"]) && text(&offer["attempt_id"])
            && offer["idempotency_key"] == offer["event_id"]
            && offer["recipient"]["owner_generation"] == request["target"]["expected_owner_generation"]
            && offer["recipient"]["execution_id"] == request["target"]["expected_execution_id"]
            && identity_matches
            && offer["payload"].is_object() && offer["delivery"].is_object()
            && crate::scheduler::digest(&offer["payload"]).is_ok_and(|digest| offer["payload_sha256"] == digest)
    }

    pub(crate) fn from_worker(principal: &str, method: &str, params: &Value,
        operation: &str, query: &Value) -> Result<ContextQuery> {
        let invalid = || "context_host_query_scope_invalid".to_string();
        match operation {
            "resolve_targets" if method == "context/targets" && keys(query, &["query"], &[])
                && query["query"] == *params => Ok(ContextQuery::ResolveTargets { query: params.clone() }),
            "inspect_binding" if keys(query, &["request","phase"], &[])
                && retained_request(method,params,&query["request"]) => {
                let phase = match query["phase"].as_str() {
                    Some("admission") if method=="context/notify" => BindingPhase::Admission,
                    Some("before_offer") => BindingPhase::BeforeOffer,
                    _ => return Err(invalid()),
                };
                Ok(ContextQuery::InspectBinding { request: query["request"].clone(), phase })
            },
            "offer" | "reconcile" if keys(query, &["request","offer"], if operation == "reconcile" { &["receipt_ref"] } else { &[] })
                && retained_request(method, params, &query["request"])
                && scoped_offer(principal, &query["request"], &query["offer"])
                && (operation != "offer" || method == "context/notify") => {
                if operation == "offer" {
                    Ok(ContextQuery::Offer { request: query["request"].clone(), offer: query["offer"].clone() })
                } else {
                    let receipt_ref = query.get("receipt_ref").map(|value| {
                        if !text(value) { return Err(invalid()); }
                        Ok(value.as_str().unwrap().to_owned())
                    }).transpose()?;
                    Ok(ContextQuery::Reconcile { request: query["request"].clone(), offer: query["offer"].clone(), receipt_ref })
                }
            },
            _ => Err(invalid()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::native_events::{AdapterLimits, AuthenticatedLocalPeer, BackendFuture, EventBackend,
            EventBridge, HostRouteGrant, HostRouteResolver};
        use std::sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering}};

        struct Routes { grant: HostRouteGrant, current: Arc<AtomicBool> }
        impl HostRouteResolver for Routes {
            fn bind(&self, _: &AuthenticatedLocalPeer) -> Option<HostRouteGrant> { Some(self.grant.clone()) }
            fn is_current(&self, _: &AuthenticatedLocalPeer, grant: &HostRouteGrant, method: &str) -> bool {
                self.current.load(Ordering::SeqCst) && *grant == self.grant && grant.permits(method)
            }
        }
        struct Backend { calls: Arc<AtomicUsize> }
        impl EventBackend for Backend {
            fn dispatch_with_authority<'a>(&'a self, authority: EventCallAuthority,
                method: &'a str, _: Value) -> BackendFuture<'a> {
                Box::pin(async move {
                    assert_eq!(authority.principal(), "host-observed-sender");
                    assert!(authority.is_current(method));
                    self.calls.fetch_add(1, Ordering::SeqCst);
                    Ok(json!({"targets":[]}))
                })
            }
        }
        #[tokio::test]
        async fn context_requires_its_own_current_grant_and_cannot_use_generic_rpc() {
            let calls = Arc::new(AtomicUsize::new(0));
            let current = Arc::new(AtomicBool::new(true));
            let grant = |methods: Vec<String>| HostRouteGrant::new("host-observed-sender".into(),
                "owned-route".into(), "revision-one".into(), methods).unwrap();
            let events = grant(vec!["events/list".into()]);
            let context = grant(vec!["context/targets".into()]);
            assert!(events != context);
            let bind = |grant| EventBridge::with_host_runtime(
                Arc::new(Routes { grant, current: current.clone() }),
                Arc::new(Backend { calls: calls.clone() }), AdapterLimits::default()).unwrap()
                .bind_verified_peer(AuthenticatedLocalPeer::after_host_verification(7, "test-config".into()).unwrap());
            let query = json!({"protocol":PROTOCOL});
            assert!(bind(events).dispatch_context("context/targets", query.clone()).await.is_err());
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            let connection = bind(context);
            assert!(!connection.advertises_events());
            assert!(connection.dispatch_context("context/targets", query.clone()).await.is_ok());
            let mut forged = query.clone(); forged["sender_id"] = json!("other-sender");
            assert!(connection.dispatch_context("context/targets", forged).await.is_err());
            current.store(false, Ordering::SeqCst);
            assert!(connection.dispatch_context("context/targets", query).await.is_err());
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(crate::native_rpc::access("runner.context.notify").is_none());
            let alias = json!({"method":"runner.context.notify","params":{"message_id":"m1"},
                "_meta":{"sender":"forged"}});
            assert_eq!(tool_request("runner_rpc_call", &alias).unwrap(), ("context/notify", alias["params"].clone()));
            assert_eq!(unavailable("context/notify").unwrap_err(), "context_receiver_unbound");
            assert_eq!(unavailable("context/targets").unwrap()["coverage"]["complete"], false);
        }

        #[test]
        fn private_queries_cannot_change_the_sender_target_or_turn_or_offer_from_status() {
            // Independently computed with EventService's Python json.dumps
            // encoding: multibyte/non-BMP, negative zero and exponent edges.
            assert_eq!(crate::scheduler::digest(&json!({"text":"é😀","small":1e-6,"large":1e20,
                "negative_zero":-0.0,"rounded":0.10000000000000002,"nested":{"x":[1.0,0.0001,1e15]}})).unwrap(),
                "a405dd4fb9a250073c16d57badbae1b70d44ac01061bbc86b846b9de3aeed0f6");
            let request = json!({"protocol":PROTOCOL,"message_id":"m1","target":{
                "binding_id":"b1","binding_revision":1,"expected_owner_generation":"g1",
                "expected_execution_id":"e1","expected_turn_id":"t1"}});
            let payload = json!({"message":"independent fixture"});
            let offer = json!({"message_id":"m1","event_id":"ev1","attempt_id":"a1","sender_id":"p1",
                "target":request["target"],"recipient":{"owner_generation":"g1","execution_id":"e1","native_turn_id":"t1"},
                "payload":payload,"payload_sha256":crate::scheduler::digest(&payload).unwrap(),"delivery":{},"idempotency_key":"ev1"});
            let query = json!({"request":request,"offer":offer});
            assert!(from_worker("p1","context/notify",&request,"offer",&query).is_ok());
            assert!(from_worker("p2","context/notify",&request,"offer",&query).is_err());
            let status = json!({"protocol":PROTOCOL,"message_id":"m1"});
            assert!(from_worker("p1","context/status",&status,"offer",&query).is_err());
            assert!(from_worker("p1","context/status",&status,"reconcile",&query).is_ok());
            let mut changed = query.clone(); changed["offer"]["recipient"]["native_turn_id"] = json!("t2");
            assert!(from_worker("p1","context/notify",&request,"offer",&changed).is_err());
            changed = query.clone(); changed["offer"]["payload"]["message"] = json!("altered");
            assert!(from_worker("p1","context/notify",&request,"offer",&changed).is_err());
            changed = query; changed["sender"] = json!("forged");
            assert!(from_worker("p1","context/notify",&request,"offer",&changed).is_err());
        }

        #[test]
        fn request_fence_queries_cannot_mix_native_identity_or_change_the_pending_request() {
            let request = json!({"protocol":PROTOCOL,"message_id":"request-note","target":{
                "binding_id":"b1","binding_revision":1,"expected_owner_generation":"g1",
                "expected_execution_id":"job1","fence_kind":"runner_request","expected_request_id":"invocation1"},
                "delivery":{"mechanism":"next_runner_result"}});
            let payload = json!({"message":"pending request note"});
            let offer = json!({"message_id":"request-note","event_id":"ev1","attempt_id":"a1","sender_id":"p1",
                "target":request["target"],"recipient":{"lane_id":"lane1","task_id":"task1","owner_id":"owner1",
                    "owner_generation":"g1","execution_id":"job1","runtime_kind":"runner_pending_response",
                    "identity_evidence_ref":"authority1","connection_id":"connection1","request_id":"invocation1"},
                "payload":payload,"payload_sha256":crate::scheduler::digest(&payload).unwrap(),
                "delivery":{"selected_mechanism":"next_runner_result"},"idempotency_key":"ev1"});
            let query = json!({"request":request,"offer":offer});
            assert!(from_worker("p1","context/notify",&request,"offer",&query).is_ok());
            let status = json!({"protocol":PROTOCOL,"message_id":"request-note"});
            assert!(from_worker("p1","context/status",&status,"reconcile",&query).is_ok());
            assert!(from_worker("p1","context/status",&status,"offer",&query).is_err());
            for (field, value) in [("request_id",json!("later-invocation")),
                ("native_turn_id",json!("invented-turn")),("connection_id",json!(""))] {
                let mut changed = query.clone(); changed["offer"]["recipient"][field] = value;
                assert!(from_worker("p1","context/notify",&request,"offer",&changed).is_err());
            }
            let mut changed = query.clone();
            changed["offer"]["delivery"]["selected_mechanism"] = json!("native_append");
            assert!(from_worker("p1","context/notify",&request,"offer",&changed).is_err());
        }
    }
}
#[cfg(target_os = "linux")]
pub use host::{BindingPhase, ContextHost, ContextHostFuture, ContextOrigin, ContextQuery};
#[cfg(target_os = "linux")]
pub(crate) use host::from_worker;

#[cfg(all(test,target_os="linux"))]
#[path="agent_context_tests.rs"]
mod integration_tests;
