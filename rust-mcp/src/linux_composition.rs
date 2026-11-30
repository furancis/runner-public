//! One host-owned canonical generation for bounded jobs and the shared Events bridge.
//! This inactive seam is qualification-only; no CLI/configuration enables production.
use crate::{config::{Config, ExecutionMode}, linux_events::{HostEventAuthority, LinuxEventPolicy,
    LinuxEvents, NativeLinuxEventWorker}, native_events::{AuthenticatedLocalPeer, HostRouteGrant,
    HostRouteResolver}, server::App, LinuxExecutionAuthority, Result};
use serde_json::Value;
use std::{path::PathBuf, sync::Arc};

struct OwnerBinding { authority: LinuxExecutionAuthority }
impl OwnerBinding {
    fn current(&self) -> bool { self.authority.current_binding().is_ok() }
}

struct OwnerRoutes { owner: Arc<OwnerBinding>, inner: Arc<dyn HostRouteResolver> }
impl HostRouteResolver for OwnerRoutes {
    fn bind(&self, peer: &AuthenticatedLocalPeer) -> Option<HostRouteGrant> {
        if !self.owner.current() { return None; }
        let grant = self.inner.bind(peer)?;
        self.owner.current().then_some(grant)
    }
    fn is_current(&self, peer: &AuthenticatedLocalPeer, grant: &HostRouteGrant, method: &str) -> bool {
        self.owner.current() && self.inner.is_current(peer, grant, method) && self.owner.current()
    }
}

struct OwnerPolicy { owner: Arc<OwnerBinding>, inner: Arc<dyn LinuxEventPolicy> }
impl LinuxEventPolicy for OwnerPolicy {
    fn allow(&self, principal: &str, method: &str, kind: &str, request: &Value) -> bool {
        if method == "host/publish" && kind == "event"
            && request["arguments"]["task_ref"] != self.owner.authority.task_id() { return false; }
        self.owner.current() && self.inner.allow(principal, method, kind, request) && self.owner.current()
    }
}

pub struct LinuxHostComposition { app: App, events: LinuxEvents, owner: Arc<OwnerBinding> }
impl LinuxHostComposition {
    /// The installed host supplies the existing owner and actual provider route/policy.
    /// Neither caller metadata nor a copied database is an authority source.
    pub fn qualification(config: Config, config_path: PathBuf, authority: LinuxExecutionAuthority,
        resolver: Arc<dyn HostRouteResolver>, mut worker: NativeLinuxEventWorker, principal: String) -> Result<Self> {
        if config.execution_mode != ExecutionMode::NativeQualification {
            return Err("dispatch_composition_requires_isolated_qualification".into());
        }
        let authority = authority.pin_current()?;
        let owner = Arc::new(OwnerBinding { authority: authority.clone() });
        let routes = Arc::new(OwnerRoutes { owner: owner.clone(), inner: resolver });
        worker.policy = Arc::new(OwnerPolicy { owner: owner.clone(), inner: worker.policy.clone() });
        let host_owner = owner.clone();
        let host = HostEventAuthority::from_current_owner(principal, Arc::new(move || host_owner.current()))?;
        let events = LinuxEvents::with_host_runtime(routes, worker, host)?;
        let app = App::qualification_with_authority(config, config_path, authority)?;
        Ok(Self { app, events, owner })
    }
    pub fn app(&self) -> &App { &self.app }
    pub fn events(&self) -> &LinuxEvents { &self.events }
    pub async fn serve(self) -> Result<()> {
        if !self.owner.current() { return Err("dispatch_composition_owner_not_current".into()); }
        crate::host::serve_host_with_events(self.app, self.events).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Policy(Arc<AtomicUsize>);
    impl LinuxEventPolicy for Policy {
        fn allow(&self, _: &str, _: &str, _: &str, _: &Value) -> bool {
            self.0.fetch_add(1, Ordering::SeqCst); true
        }
    }
    #[test]
    fn foreign_task_publication_is_refused_before_owner_or_provider_calls() {
        let calls=Arc::new(AtomicUsize::new(0));let observed=calls.clone();
        let authority=LinuxExecutionAuthority::from_host(PathBuf::from("/unavailable/db"),
            PathBuf::from("/usr/bin/python3"),PathBuf::from("/unavailable/bridge"),"task-a".into(),None,
            move||{observed.fetch_add(1,Ordering::SeqCst);Err("unavailable".into())}).unwrap();
        let policy=OwnerPolicy {owner:Arc::new(OwnerBinding{authority}),inner:Arc::new(Policy(calls.clone()))};
        assert!(!policy.allow("principal","host/publish","event",
            &serde_json::json!({"arguments":{"task_ref":"task-b"}})));
        assert_eq!(calls.load(Ordering::SeqCst),0);
        assert!(!policy.allow("principal","host/publish","event",
            &serde_json::json!({"arguments":{"task_ref":"task-a"}})));
        assert_eq!(calls.load(Ordering::SeqCst),1);
    }
}
