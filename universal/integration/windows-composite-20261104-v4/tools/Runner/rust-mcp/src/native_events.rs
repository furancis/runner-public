//! A connection-scoped adapter for the incumbent Runner host and rmcp 3.5.1.
//!
//! This module starts no host, task executor, timer, child process or listener.
//! The host owns both policy and the durable EventEndpoint backend. No request
//! metadata is an identity source. A disabled bridge is the production default
//! in the accompanying source patch; merely importing this module grants none.

use std::{collections::BTreeSet, fmt, future::Future, pin::Pin, sync::Arc};

use rmcp::{
    ErrorData, RoleServer,
    model::{ClientJsonRpcMessage, CustomRequest, CustomResult, ErrorCode,
            JsonRpcMessage, ServerJsonRpcMessage, ServerResult},
    service::RequestContext,
    transport::Transport,
};
use serde_json::{Value, json};

pub const EVENT_METHODS: [&str; 3] = ["events/list", "events/subscribe", "events/unsubscribe"];
// Separate, explicit grants. Having an Events subscription never grants a send.
pub const CONTEXT_METHODS: [&str; 3] = ["context/targets", "context/notify", "context/status"];

pub type BackendFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Value, ErrorData>> + Send + 'a>>;

/// The existing host's durable EventEndpoint is the intended implementation.
///
/// The non-serializable authority retains the exact immutable connection grant.
/// Its principal is separate from request parameters. An implementation must preserve
/// that separation, enforce its own current whole-subscription policy before
/// and after callback verification, and never log secrets or raw request bodies.
/// Dropping the future must leave any owned resources under the incumbent's
/// cancellation/custody policy. An uncertain completed write is reconciled, not
/// blindly replayed. This adapter never retries a dispatch.
pub trait EventBackend: Send + Sync + 'static {
    fn dispatch_with_authority<'a>(&'a self, authority: EventCallAuthority,
                                    method: &'a str, params: Value) -> BackendFuture<'a>;
}

/// Evidence supplied by host code *after* successful local peer authentication.
/// There is deliberately no Deserialize implementation or request constructor.
/// It is not, by itself, an event grant or a remote-user authentication claim.
#[derive(Clone)]
pub struct AuthenticatedLocalPeer {
    pid: u32,
    config_hash: String,
}

impl AuthenticatedLocalPeer {
    /// Caller obligation: peer PID came from the OS pipe, the incumbent's
    /// verify_local_peer succeeded, and the config-hash handshake succeeded.
    /// The resolver must independently qualify the route/process lifetime. A
    /// PID alone, or a value copied from a client hello, cannot select a grant.
    pub fn after_host_verification(pid: u32, config_hash: String) -> Result<Self, ErrorData> {
        if pid == 0 || !valid_label(&config_hash, 512) {
            return Err(denied());
        }
        Ok(Self { pid, config_hash })
    }
    pub fn pid(&self) -> u32 { self.pid }
    pub fn config_hash(&self) -> &str { &self.config_hash }
}

/// A host-owned owner/route grant, never a ChatGPT user assertion.
///
/// The revision is immutable for a bound connection. Revocation or replacement
/// must make `HostRouteResolver::is_current` false for the old binding. The
/// principal is stable across permitted renewal; revision is not a subscription
/// owner identifier. Methods are explicit so advertisement cannot overstate a
/// partially authorised implementation. This is not a durable grant store.
#[derive(Clone, PartialEq, Eq)]
pub struct HostRouteGrant {
    principal: String,
    route: String,
    revision: String,
    methods: BTreeSet<String>,
}

impl HostRouteGrant {
    pub fn new(principal: String, route: String, revision: String,
               methods: impl IntoIterator<Item = String>) -> Result<Self, ErrorData> {
        if !valid_label(&principal, 512) || !valid_label(&route, 512)
            || !valid_label(&revision, 512) {
            return Err(denied());
        }
        let methods: BTreeSet<_> = methods.into_iter().collect();
        if methods.is_empty() || methods.iter().any(|m| !EVENT_METHODS.contains(&m.as_str())
            && !CONTEXT_METHODS.contains(&m.as_str())) {
            return Err(denied());
        }
        Ok(Self { principal, route, revision, methods })
    }
    pub fn principal(&self) -> &str { &self.principal }
    pub fn route(&self) -> &str { &self.route }
    pub fn revision(&self) -> &str { &self.revision }
    pub fn permits(&self, method: &str) -> bool { self.methods.contains(method) }
}

/// The incumbent's route authority. Neither function receives request metadata.
///
/// A real implementation must bind the OS-verified frontend instance and its
/// verified route to a current explicit owner grant. In particular, a tunnel
/// grant must not match a separate Gemini frontend merely because both use the
/// same executable/SID/config. `is_current` must fail closed on observation,
/// revocation, policy or process-lifetime failure, and must revalidate the same
/// revision. A generic same-user predicate is insufficient.
pub trait HostRouteResolver: Send + Sync + 'static {
    fn bind(&self, peer: &AuthenticatedLocalPeer) -> Option<HostRouteGrant>;
    fn is_current(&self, peer: &AuthenticatedLocalPeer,
                  grant: &HostRouteGrant, method: &str) -> bool;
}

/// Explicit host resource policy, not a new protocol limit. Defaults match the
/// existing portable endpoint's 256 KiB request-copy boundary. The host may
/// choose another positive bound when it also qualifies the backend contract.
#[derive(Clone, Copy)]
pub struct AdapterLimits { pub max_request_bytes: usize, pub max_result_bytes: usize }

impl Default for AdapterLimits {
    fn default() -> Self { Self { max_request_bytes: 262_144, max_result_bytes: 262_144 } }
}

#[derive(Clone, Default)]
pub struct EventBridge { runtime: Option<Arc<HostRuntime>> }

struct HostRuntime {
    resolver: Arc<dyn HostRouteResolver>,
    backend: Arc<dyn EventBackend>,
    limits: AdapterLimits,
}

impl EventBridge {
    pub fn disabled() -> Self { Self::default() }
    /// Host-only composition. No decoder/config/default branch invokes this.
    pub fn with_host_runtime(resolver: Arc<dyn HostRouteResolver>,
                             backend: Arc<dyn EventBackend>, limits: AdapterLimits)
        -> Result<Self, ErrorData>
    {
        if limits.max_request_bytes == 0 || limits.max_result_bytes == 0 {
            return Err(ErrorData::internal_error("Invalid host event limits", None));
        }
        Ok(Self { runtime: Some(Arc::new(HostRuntime { resolver, backend, limits })) })
    }
    pub fn bind_verified_peer(&self, peer: AuthenticatedLocalPeer) -> ConnectionEvents {
        let Some(runtime) = &self.runtime else { return ConnectionEvents::unbound(); };
        let Some(grant) = runtime.resolver.bind(&peer) else { return ConnectionEvents::unbound(); };
        ConnectionEvents { bound: Some(Arc::new(BoundConnection {
            runtime: runtime.clone(), peer, grant,
        })) }
    }
}

struct BoundConnection { runtime: Arc<HostRuntime>, peer: AuthenticatedLocalPeer, grant: HostRouteGrant }

/// Opaque, per-call authority passed separately from MCP data. No Deserialize,
/// Debug, public arbitrary-principal constructor, or grant mutation is exposed.
/// A backend uses this same handle for every policy query from its owned child;
/// looking up only a principal string could accidentally authorize a newer grant.
#[derive(Clone)]
pub struct EventCallAuthority { bound: Arc<BoundConnection> }
impl EventCallAuthority {
    pub fn principal(&self) -> &str { self.bound.grant.principal() }
    pub fn route(&self) -> &str { self.bound.grant.route() }
    pub fn revision(&self) -> &str { self.bound.grant.revision() }
    pub fn is_current(&self, method: &str) -> bool {
        self.bound.grant.permits(method)
            && self.bound.runtime.resolver.is_current(&self.bound.peer, &self.bound.grant, method)
    }
}

#[derive(Clone, Default)]
pub struct ConnectionEvents { bound: Option<Arc<BoundConnection>> }

impl ConnectionEvents {
    pub fn unbound() -> Self { Self::default() }

    pub(crate) fn is_bound(&self) -> bool { self.bound.is_some() }

    fn authorised(&self, method: &str) -> Option<&Arc<BoundConnection>> {
        let bound = self.bound.as_ref()?;
        (bound.grant.permits(method)
            && bound.runtime.resolver.is_current(&bound.peer, &bound.grant, method))
            .then_some(bound)
    }

    /// Checked at the outbound send boundary, not cached at startup.
    pub fn advertises_events(&self) -> bool {
        EVENT_METHODS.iter().all(|method| self.authorised(method).is_some())
    }

    /// Raw event parameters are never part of an identity object. rmcp has
    /// already validated protocol metadata before its custom handler reaches
    /// this method. `_meta` is then discarded, not forwarded to the endpoint.
    pub async fn dispatch(&self, method: &str, params: Option<Value>) -> Result<Value, ErrorData> {
        if !EVENT_METHODS.contains(&method) { return Err(method_not_found()); }
        let bound = self.authorised(method).ok_or_else(denied)?;
        let params = clean_parameters(method, params, bound.runtime.limits.max_request_bytes)?;
        self.dispatch_bound(method, params, bound).await
    }

    /// Called only by the native tool handler. Context methods are not custom
    /// Events methods, and require their own explicit immutable route grant.
    pub(crate) async fn dispatch_context(&self, method: &str, params: Value) -> Result<Value, ErrorData> {
        if !CONTEXT_METHODS.contains(&method) { return Err(method_not_found()); }
        let bound = self.authorised(method).ok_or_else(denied)?;
        let params = clean_context_parameters(method, params, bound.runtime.limits.max_request_bytes)?;
        self.dispatch_bound(method, params, bound).await
    }

    async fn dispatch_bound(&self, method: &str, params: Value, bound: &Arc<BoundConnection>) -> Result<Value, ErrorData> {
        let authority = EventCallAuthority { bound: bound.clone() };
        let result = bound.runtime.backend.dispatch_with_authority(authority, method, params)
            .await.map_err(safe_backend_error)?;
        // Revocation while the backend awaited cannot disclose a successful
        // result. The backend separately gates its durable commit; this check
        // is not advertised as rollback of effects that already happened.
        if self.authorised(method).is_none() { return Err(denied()); }
        if !result.is_object() || encoded_size(&result)? > bound.runtime.limits.max_result_bytes {
            return Err(ErrorData::internal_error("Invalid event backend result", None));
        }
        Ok(result)
    }

    pub async fn on_custom_request(&self, request: CustomRequest,
                                    context: RequestContext<RoleServer>)
        -> Result<CustomResult, ErrorData>
    {
        // Keep the existing SDK dispatcher/lifecycle. No custom Service impl
        // bypasses supported-version or required-metadata validation.
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => Err(ErrorData::new(ErrorCode(-32000),
                "Event operation cancelled; reconcile before retrying", None)),
            result = self.dispatch(&request.method, request.params) => result.map(CustomResult::new),
        }
    }
}

fn valid_label(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}
fn denied() -> ErrorData {
    ErrorData::new(ErrorCode(-32003), "Event operation is not authorised", None)
}
fn method_not_found() -> ErrorData {
    ErrorData::new(ErrorCode::METHOD_NOT_FOUND, "Event method not found", None)
}
fn invalid_params() -> ErrorData { ErrorData::invalid_params("Invalid event parameters", None) }
fn encoded_size(value: &Value) -> Result<usize, ErrorData> {
    serde_json::to_vec(value).map(|v| v.len()).map_err(|_| invalid_params())
}

pub(crate) fn clean_parameters(method: &str, params: Option<Value>, max: usize) -> Result<Value, ErrorData> {
    let mut value = params.unwrap_or_else(|| json!({}));
    if encoded_size(&value)? > max { return Err(invalid_params()); }
    let object = value.as_object_mut().ok_or_else(invalid_params)?;
    let allowed: &[&str] = match method {
        "events/list" => &["cursor", "_meta"],
        "events/subscribe" => &["name", "arguments", "delivery", "cursor", "ttlMs", "_meta"],
        "events/unsubscribe" => &["name", "arguments", "delivery", "_meta"],
        _ => return Err(method_not_found()),
    };
    if object.keys().any(|key| !allowed.contains(&key.as_str()))
        || object.get("_meta").is_some_and(|meta| !meta.is_object()) {
        return Err(invalid_params());
    }
    object.remove("_meta");
    Ok(value)
}

fn clean_context_parameters(method: &str, value: Value, max: usize) -> Result<Value, ErrorData> {
    if encoded_size(&value)? > max { return Err(invalid_params()); }
    let object = value.as_object().ok_or_else(invalid_params)?;
    let (required, optional): (&[&str], &[&str]) = match method {
        "context/targets" => (&["protocol"], &["task_ref", "project_ref", "binding_id"]),
        "context/notify" => (&["protocol", "message_id", "target", "content", "origin", "delivery"], &["supersedes_message_id"]),
        "context/status" => (&["protocol", "message_id"], &[]),
        _ => return Err(method_not_found()),
    };
    if value["protocol"] != "runner.context-notify/v1"
        || required.iter().any(|key| !object.contains_key(*key))
        || object.keys().any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str())) {
        return Err(invalid_params());
    }
    // The existing shared core validates the complete nested public schema.
    // No field in this decoded request is a source of connection authority.
    Ok(value)
}

/// Defensive normalisation of a trusted backend's safe wire error. Do not
/// return arbitrary exception text or arbitrary `data` fields to MCP clients.
fn safe_backend_error(error: ErrorData) -> ErrorData {
    let code = error.code.0;
    let message = match code {
        -32601 => "Event method not found",
        -32003 => "Event operation is not authorised",
        -32602 => "Invalid event parameters",
        -32009 => "Event state changed; reconcile before retrying",
        -32015 => "Callback endpoint verification failed",
        -32000 => "Event service is unavailable",
        _ => return ErrorData::internal_error("Event service failed", None),
    };
    let data = if code == -32015 {
        let reason = error.data.as_ref().and_then(|d| d.get("reason")).and_then(Value::as_str);
        let reason = reason.filter(|r| ["transport_failed", "http_rejected", "challenge_failed",
            "verification_failed"].contains(r)).unwrap_or("verification_failed");
        Some(json!({"reason": reason}))
    } else { None };
    ErrorData::new(error.code, message, data)
}

/// Insert exactly the documented top-level capability without changing any
/// other result field. Conflicting upstream declarations fail closed.
pub(crate) fn add_events_capability(mut result: Value) -> Result<Value, CapabilityError> {
    let caps = result.get_mut("capabilities").and_then(Value::as_object_mut)
        .ok_or(CapabilityError::InvalidShape)?;
    if let Some(existing) = caps.get("events") {
        if existing != &json!({}) { return Err(CapabilityError::ConflictingDeclaration); }
    } else { caps.insert("events".into(), json!({})); }
    Ok(result)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityError { InvalidShape, ConflictingDeclaration, Serialization }

impl fmt::Display for CapabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "event_capability_{self:?}") }
}
impl std::error::Error for CapabilityError {}

pub enum EventTransportError<E> { Inner(E), Capability(CapabilityError) }
impl<E> fmt::Debug for EventTransportError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inner(_) => f.write_str("EventTransportError::Inner(<redacted>)"),
            Self::Capability(error) => f.debug_tuple("EventTransportError::Capability").field(error).finish(),
        }
    }
}
impl<E: std::error::Error> fmt::Display for EventTransportError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { Self::Inner(_) => f.write_str("underlying_event_transport_error"),
            Self::Capability(e) => fmt::Display::fmt(e, f) }
    }
}
impl<E: std::error::Error + 'static> std::error::Error for EventTransportError<E> {}

/// Outbound-only capability extension. rmcp retains its *typed* internal
/// InitializeResult and performs version negotiation before this wrapper sees
/// the message. CustomResult exists only in the final outbound response.
pub struct EventTransport<T> { inner: T, connection: ConnectionEvents }

impl<T> EventTransport<T> {
    pub fn new(inner: T, connection: ConnectionEvents) -> Self { Self { inner, connection } }
}

fn augment_outbound(mut message: ServerJsonRpcMessage, connection: &ConnectionEvents)
    -> Result<ServerJsonRpcMessage, CapabilityError>
{
    if !connection.advertises_events() { return Ok(message); }
    if let JsonRpcMessage::Response(response) = &mut message {
        let value = match &response.result {
            ServerResult::InitializeResult(result) => Some(serde_json::to_value(result)),
            ServerResult::DiscoverResult(result) => Some(serde_json::to_value(result)),
            _ => None,
        };
        if let Some(value) = value {
            let value = value.map_err(|_| CapabilityError::Serialization)?;
            response.result = ServerResult::CustomResult(CustomResult::new(add_events_capability(value)?));
        }
    }
    Ok(message)
}

impl<T: Transport<RoleServer>> Transport<RoleServer> for EventTransport<T> {
    type Error = EventTransportError<T::Error>;
    fn send(&mut self, item: ServerJsonRpcMessage)
        -> impl Future<Output = Result<(), Self::Error>> + Send + 'static
    {
        let (send, failure) = match augment_outbound(item, &self.connection) {
            Ok(item) => (Some(self.inner.send(item)), None),
            Err(error) => (None, Some(error)),
        };
        async move {
            if let Some(error) = failure { return Err(EventTransportError::Capability(error)); }
            match send { Some(send) => send.await.map_err(EventTransportError::Inner),
                None => Err(EventTransportError::Capability(CapabilityError::InvalidShape)) }
        }
    }
    fn receive(&mut self) -> impl Future<Output = Option<ClientJsonRpcMessage>> + Send {
        self.inner.receive()
    }
    async fn close(&mut self) -> Result<(), Self::Error> {
        self.inner.close().await.map_err(EventTransportError::Inner)
    }
}

#[cfg(test)]
#[path = "../tests/fixtures/native_events.rs"]
mod tests;
