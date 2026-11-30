//! Linux process adapter for the existing host-owned event grant projection.
//! This reads kernel identity only; no command line, profile, credential or grant file.
use crate::{linux_identity::{self, ProcessIdentity, ProcessLease}, native_events::{AuthenticatedLocalPeer,
    HostRouteGrant, HostRouteResolver}, Result};
use std::{collections::{BTreeMap, BTreeSet}, path::{Path, PathBuf}, sync::{Arc, Mutex, RwLock}};

type GrantKey=(String,String);

/// Retain the original SO_PEERPIDFD lease across slow route-source work and
/// every backend policy check. A new process cannot inherit an old socket grant.
pub(crate) struct SocketRoutes {
    pub inner: Arc<dyn HostRouteResolver>, pub peer: Arc<ProcessLease>, pub executable: PathBuf,
}
impl SocketRoutes {
    fn current(&self, peer: &AuthenticatedLocalPeer) -> bool {
        peer.pid()==self.peer.pid && self.peer.verify_current(&self.executable).is_ok()
    }
}
impl HostRouteResolver for SocketRoutes {
    fn bind(&self, peer: &AuthenticatedLocalPeer) -> Option<HostRouteGrant> {
        if !self.current(peer) {return None;}
        let grant=self.inner.bind(peer)?;self.current(peer).then_some(grant)
    }
    fn is_current(&self, peer: &AuthenticatedLocalPeer, grant: &HostRouteGrant, method: &str) -> bool {
        self.current(peer) && self.inner.is_current(peer,grant,method) && self.current(peer)
    }
}

#[derive(Clone)]
pub struct ProcessPin { identity: ProcessIdentity, executable: PathBuf, lease: Arc<ProcessLease> }
impl ProcessPin {
    /// Permission-free observation for the installed owner, not a provider grant.
    pub fn observe(pid: u32, expected_executable: &Path) -> Result<Self> {
        if !expected_executable.is_absolute() {return Err("linux_event_absolute_image_required".into());}
        let lease=Arc::new(ProcessLease::observe(pid,expected_executable)?);
        Ok(Self {identity:lease.identity().clone(),executable:expected_executable.into(),lease})
    }
    pub fn identity(&self) -> &ProcessIdentity { &self.identity }
    fn current(&self) -> bool {self.lease.verify_current(&self.executable).is_ok()}
    fn equivalent(&self, other: &Self) -> bool {
        self.identity==other.identity && self.executable==other.executable && self.current() && other.current()
    }
}

#[derive(Clone)]
pub struct NativeRouteSpec { grant: HostRouteGrant, frontend: ProcessPin, parent: ProcessPin, config_hash: String }
impl NativeRouteSpec {
    pub fn new(grant: HostRouteGrant, frontend: ProcessPin, parent: ProcessPin, config_hash: String) -> Result<Self> {
        if !frontend.current() || !parent.current() || frontend.identity.local_pid==parent.identity.local_pid
            || parent.identity.start_ticks>frontend.identity.start_ticks
            || parent.identity.pid_namespace!=frontend.identity.pid_namespace
            || config_hash.is_empty() || config_hash.len()>512 || config_hash.chars().any(char::is_control) {
            return Err("linux_event_route_invalid".into());
        }
        Ok(Self {grant,frontend,parent,config_hash})
    }
    fn key(&self) -> GrantKey { (self.grant.route().into(),self.grant.revision().into()) }
    fn matches_peer(&self, peer: &AuthenticatedLocalPeer) -> bool {
        peer.pid()==self.frontend.identity.local_pid && peer.config_hash()==self.config_hash
    }
    fn equivalent(&self, other: &Self) -> bool {
        self.frontend.equivalent(&other.frontend) && self.parent.equivalent(&other.parent) && self.config_hash==other.config_hash
            && grants_equal(&self.grant,&other.grant)
    }
}
fn grants_equal(a: &HostRouteGrant, b: &HostRouteGrant) -> bool {
    a == b
}

struct RetainedRoute { frontend: Arc<ProcessLease>, parent: Arc<ProcessLease> }
impl RetainedRoute {
    fn observe(peer: &AuthenticatedLocalPeer, spec: &NativeRouteSpec) -> Result<Self> {
        if !spec.matches_peer(peer) {return Err("linux_event_route_process_mismatch".into());}
        let frontend=spec.frontend.lease.clone();
        frontend.verify_current(&std::env::current_exe().map_err(|_|"linux_event_host_image_unavailable")?)?;
        let parent=spec.parent.lease.clone();
        let route=Self {frontend,parent};
        if !route.matches(spec) {return Err("linux_event_route_process_mismatch".into());}
        Ok(route)
    }
    fn alive(&self) -> bool { self.frontend.alive() && self.parent.alive() }
    fn matches(&self, spec: &NativeRouteSpec) -> bool {
        self.frontend.identity()==&spec.frontend.identity && self.parent.identity()==&spec.parent.identity
            && self.frontend.verify_current(&spec.frontend.executable).is_ok()
            && self.parent.verify_current(&spec.parent.executable).is_ok()
            && linux_identity::parent_local_is(self.frontend.pid,self.parent.pid)==Ok(true) && self.alive()
    }
}

#[derive(Default)]
struct Projection {
    specs: BTreeMap<GrantKey,NativeRouteSpec>, retired: BTreeSet<GrantKey>,
    retained: BTreeMap<GrantKey,Arc<RetainedRoute>>,
}

/// The existing installed owner supplies current grants; no decoder creates one.
pub trait HostRouteSource: Send + Sync + 'static {
    fn current(&self) -> Result<Vec<NativeRouteSpec>>;
}
impl<F> HostRouteSource for F where F: Fn() -> Result<Vec<NativeRouteSpec>> + Send + Sync + 'static {
    fn current(&self) -> Result<Vec<NativeRouteSpec>> {self()}
}

/// In-memory projection supplied by the existing owner, never a durable authority.
/// Default admission is empty. Only host code can replace the projection.
#[derive(Default)]
pub struct LinuxRouteResolver {
    state: RwLock<Projection>, source: Option<Arc<dyn HostRouteSource>>, update: Mutex<()>,
}
impl LinuxRouteResolver {
    pub fn new(specs: Vec<NativeRouteSpec>) -> Result<Self> {
        let resolver=Self::default();resolver.replace_from_host(specs)?;Ok(resolver)
    }
    pub fn from_host_source(source: Arc<dyn HostRouteSource>) -> Result<Self> {
        let resolver=Self {source:Some(source),..Self::default()};resolver.refresh()?;Ok(resolver)
    }
    fn refresh(&self) -> Result<()> {
        if let Some(source)=&self.source {
            let _update=self.update.lock().map_err(|_|"linux_event_route_projection_unavailable")?;
            self.apply(source.current()?)?;
        }
        Ok(())
    }
    pub fn replace_from_host(&self, specs: Vec<NativeRouteSpec>) -> Result<()> {
        if self.source.is_some() {return Err("linux_event_host_source_owns_projection".into());}
        let _update=self.update.lock().map_err(|_|"linux_event_route_projection_unavailable")?;
        self.apply(specs)
    }
    fn apply(&self, specs: Vec<NativeRouteSpec>) -> Result<()> {
        let mut replacement=BTreeMap::new();let mut peers=BTreeSet::new();
        for spec in specs {
            let pin=&spec.frontend.identity;
            if !peers.insert((pin.local_pid,pin.start_ticks,pin.pid_namespace,spec.config_hash.clone()))
                || replacement.insert(spec.key(),spec).is_some() {
                return Err("linux_event_route_ambiguous_grant".into());
            }
        }
        let mut state=self.state.write().map_err(|_|"linux_event_route_projection_unavailable")?;
        for (key,spec) in &replacement {
            if state.retired.contains(key) || state.specs.get(key).is_some_and(|old|!old.equivalent(spec)) {
                return Err("linux_event_route_revision_reused".into());
            }
        }
        let removed:Vec<_>=state.specs.keys().filter(|key|!replacement.contains_key(*key)).cloned().collect();
        for key in removed {state.retired.insert(key.clone());state.retained.remove(&key);}
        state.specs=replacement;state.retained.retain(|_,route|route.alive());Ok(())
    }
}
impl HostRouteResolver for LinuxRouteResolver {
    fn bind(&self, peer: &AuthenticatedLocalPeer) -> Option<HostRouteGrant> {
        self.refresh().ok()?;
        let spec={
            let state=self.state.read().ok()?;
            let mut candidates=state.specs.values().filter(|spec|spec.matches_peer(peer));
            let spec=candidates.next()?.clone();if candidates.next().is_some() {return None;}spec
        };
        let route=Arc::new(RetainedRoute::observe(peer,&spec).ok()?);
        self.refresh().ok()?;
        let mut state=self.state.write().ok()?;
        if state.retired.contains(&spec.key()) || !state.specs.get(&spec.key())?.equivalent(&spec) {return None;}
        state.retained.retain(|_,route|route.alive());state.retained.insert(spec.key(),route);Some(spec.grant)
    }
    fn is_current(&self, peer: &AuthenticatedLocalPeer, grant: &HostRouteGrant, method: &str) -> bool {
        if self.refresh().is_err() {return false;}
        let Ok(state)=self.state.read() else {return false;};
        let key=(grant.route().to_owned(),grant.revision().to_owned());
        let Some(spec)=state.specs.get(&key) else {return false;};
        let Some(route)=state.retained.get(&key) else {return false;};
        !state.retired.contains(&key) && spec.matches_peer(peer) && grants_equal(&spec.grant,grant)
            && grant.permits(method) && route.matches(spec)
    }
}

#[cfg(test)]
mod tests {
    use crate::native_events::EVENT_METHODS;
    use super::*;
    use std::{io::{BufRead,BufReader,Read,Write}, process::{Child,Command,Stdio}};
    struct Fixture(Child);
    impl Fixture {
        fn start() -> Self {
            let mut command=Command::new(std::env::current_exe().unwrap());command.args([
                "--exact","linux_event_route::tests::peer_fixture","--ignored","--nocapture"])
                .env("RUNNER_EVENT_ROUTE_TEST_PEER","1");Self::from_command(command)
        }
        fn from_command(mut command: Command) -> Self {
            let mut child=command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
            let mut reader=BufReader::new(child.stdout.take().unwrap());let mut line=String::new();
            loop {line.clear();assert!(reader.read_line(&mut line).unwrap()>0,"fixture ended before readiness");
                if line.contains("RUNNER_ROUTE_PEER_READY") {break;}}
            Self(child)
        }
        fn pin(&self) -> ProcessPin {ProcessPin::observe(self.0.id(),&std::env::current_exe().unwrap()).unwrap()}
        fn peer(&self, hash: &str) -> AuthenticatedLocalPeer {
            AuthenticatedLocalPeer::after_host_verification(self.0.id(),hash.into()).unwrap()
        }
        fn stop(&mut self) {let _=self.0.kill();let _=self.0.wait();}
    }
    impl Drop for Fixture {fn drop(&mut self) {self.stop();}}
    fn parent() -> ProcessPin {ProcessPin::observe(std::process::id(),&std::env::current_exe().unwrap()).unwrap()}
    fn grant(route: &str, revision: &str, methods: &[&str]) -> HostRouteGrant {
        HostRouteGrant::new("fixture-principal".into(),route.into(),revision.into(),methods.iter().map(|v|v.to_string())).unwrap()
    }
    fn spec(child: &Fixture, revision: &str) -> NativeRouteSpec {
        NativeRouteSpec::new(grant("provider-route",revision,&EVENT_METHODS),child.pin(),parent(),"fixture-config".into()).unwrap()
    }
    #[test]
    #[ignore="subprocess fixture only; does nothing without the parent marker"]
    fn peer_fixture() {
        if std::env::var("RUNNER_EVENT_ROUTE_TEST_PEER").as_deref()!=Ok("1") {return;}
        println!("RUNNER_ROUTE_PEER_READY");std::io::stdout().flush().unwrap();
        let _=std::io::stdin().read(&mut [0u8;1]);
    }
    #[test]
    fn exact_native_route_binds_and_exit_revokes_the_retained_process() {
        let mut child=Fixture::start();let resolver=LinuxRouteResolver::new(vec![spec(&child,"v1")]).unwrap();
        let peer=child.peer("fixture-config");let bound=resolver.bind(&peer).unwrap();
        assert!(resolver.is_current(&peer,&bound,"events/list"));
        assert!(resolver.bind(&child.peer("another-config")).is_none());
        child.stop();assert!(!resolver.is_current(&peer,&bound,"events/list"));assert!(resolver.bind(&peer).is_none());
    }
    #[test]
    fn observation_retains_the_exact_lifetime_before_first_bind() {
        let mut child=Fixture::start();let one=spec(&child,"v1");let pin=one.frontend.clone();
        assert!(Arc::ptr_eq(&pin.lease,&one.frontend.lease));
        let peer=child.peer("fixture-config");let resolver=LinuxRouteResolver::new(vec![one]).unwrap();
        child.stop();assert!(!pin.current());assert!(resolver.bind(&peer).is_none());
    }
    #[test]
    fn unrelated_same_executable_or_parent_never_selects_a_provider_grant() {
        let first=Fixture::start();let second=Fixture::start();
        let resolver=LinuxRouteResolver::new(vec![spec(&first,"v1")]).unwrap();
        assert!(resolver.bind(&second.peer("fixture-config")).is_none());
        let wrong=NativeRouteSpec::new(grant("wrong-parent","v1",&EVENT_METHODS),second.pin(),first.pin(),"fixture-config".into()).unwrap();
        let resolver=LinuxRouteResolver::new(vec![wrong]).unwrap();
        assert!(resolver.bind(&second.peer("fixture-config")).is_none());
    }
    #[test]
    fn a_host_supplied_pin_does_not_bypass_the_actual_runner_image_check() {
        let python=std::fs::canonicalize("/usr/bin/python3").unwrap();
        let mut command=Command::new(&python);command.args(["-u","-c",
            "import sys; print('RUNNER_ROUTE_PEER_READY',flush=True); sys.stdin.buffer.read(1)"]);
        let child=Fixture::from_command(command);
        let foreign=ProcessPin::observe(child.0.id(),&python).unwrap();
        let one=NativeRouteSpec::new(grant("provider-route","v1",&EVENT_METHODS),foreign,parent(),"fixture-config".into()).unwrap();
        let resolver=LinuxRouteResolver::new(vec![one]).unwrap();
        assert!(resolver.bind(&child.peer("fixture-config")).is_none());
    }
    #[test]
    fn empty_projection_revocation_and_revision_retirement_fail_closed() {
        let child=Fixture::start();let peer=child.peer("fixture-config");let one=spec(&child,"v1");
        let resolver=LinuxRouteResolver::default();assert!(resolver.bind(&peer).is_none());
        resolver.replace_from_host(vec![one.clone()]).unwrap();let bound=resolver.bind(&peer).unwrap();
        let changed=NativeRouteSpec::new(grant("provider-route","v1",&["events/list"]),child.pin(),parent(),"fixture-config".into()).unwrap();
        assert!(resolver.replace_from_host(vec![changed]).is_err());
        assert!(resolver.is_current(&peer,&bound,"events/list"));
        resolver.replace_from_host(vec![]).unwrap();assert!(!resolver.is_current(&peer,&bound,"events/list"));
        assert!(resolver.replace_from_host(vec![one]).is_err());
        resolver.replace_from_host(vec![spec(&child,"v2")]).unwrap();
        let new=resolver.bind(&peer).unwrap();assert!(!resolver.is_current(&peer,&bound,"events/list"));
        assert!(resolver.is_current(&peer,&new,"events/list"));
    }
    #[test]
    fn ambiguous_projection_and_forged_permission_never_replace_the_original() {
        let child=Fixture::start();let one=spec(&child,"v1");
        assert!(LinuxRouteResolver::new(vec![one.clone(),spec(&child,"v2")]).is_err());
        let resolver=LinuxRouteResolver::new(vec![one]).unwrap();let peer=child.peer("fixture-config");
        let bound=resolver.bind(&peer).unwrap();
        let forged=HostRouteGrant::new("someone-else".into(),bound.route().into(),bound.revision().into(),
            EVENT_METHODS.map(str::to_owned)).unwrap();
        assert!(!resolver.is_current(&peer,&forged,"events/list"));
        assert!(!resolver.is_current(&peer,&bound,"host/publish"));
    }
    #[test]
    fn current_host_source_failure_or_revocation_never_uses_cached_authority() {
        let child=Fixture::start();let original=spec(&child,"v1");
        let projection=Arc::new(RwLock::new(Some(vec![original.clone()])));let source=projection.clone();
        let resolver=LinuxRouteResolver::from_host_source(Arc::new(move ||
            source.read().unwrap().clone().ok_or("existing_provider_owner_unavailable".into()))).unwrap();
        let peer=child.peer("fixture-config");let bound=resolver.bind(&peer).unwrap();
        assert!(resolver.is_current(&peer,&bound,"events/list"));
        *projection.write().unwrap()=None;assert!(!resolver.is_current(&peer,&bound,"events/list"));
        *projection.write().unwrap()=Some(vec![original.clone()]);assert!(resolver.is_current(&peer,&bound,"events/list"));
        *projection.write().unwrap()=Some(vec![]);assert!(!resolver.is_current(&peer,&bound,"events/list"));
        *projection.write().unwrap()=Some(vec![original]);assert!(!resolver.is_current(&peer,&bound,"events/list"));
        *projection.write().unwrap()=Some(vec![spec(&child,"v2")]);
        let newer=resolver.bind(&peer).unwrap();assert!(resolver.is_current(&peer,&newer,"events/list"));
        assert!(!resolver.is_current(&peer,&bound,"events/list"));
    }
    #[test]
    fn socket_lifetime_is_rechecked_after_route_work_and_on_each_call() {
        struct UntrustedTiming { child:Mutex<Fixture>, grant:HostRouteGrant, stop_on_bind:bool }
        impl HostRouteResolver for UntrustedTiming {
            fn bind(&self,_:&AuthenticatedLocalPeer)->Option<HostRouteGrant> {
                if self.stop_on_bind {self.child.lock().unwrap().stop();}Some(self.grant.clone())
            }
            fn is_current(&self,_:&AuthenticatedLocalPeer,_:&HostRouteGrant,_:&str)->bool {
                self.child.lock().unwrap().stop();true
            }
        }
        for stop_on_bind in [true,false] {
            let child=Fixture::start();let peer=child.peer("fixture-config");
            let lease=child.pin().lease;let one=grant("provider-route","v1",&EVENT_METHODS);
            let routes=SocketRoutes{inner:Arc::new(UntrustedTiming{child:Mutex::new(child),grant:one.clone(),stop_on_bind}),
                peer:lease,executable:std::env::current_exe().unwrap()};
            assert_eq!(routes.bind(&peer).is_none(),stop_on_bind);
            assert!(!routes.is_current(&peer,&one,"events/list"));
        }
    }
    #[test]
    fn current_source_reads_are_serialized_with_projection_retirement() {
        use std::sync::{atomic::{AtomicUsize,Ordering},mpsc};
        use std::time::Duration;
        let first=Fixture::start();let second=Fixture::start();
        let one=spec(&first,"v1");let two=NativeRouteSpec::new(grant("second-route","v1",&EVENT_METHODS),
            second.pin(),parent(),"fixture-config".into()).unwrap();
        let projection=Arc::new(Mutex::new(vec![one.clone()]));let source_projection=projection.clone();
        let calls=Arc::new(AtomicUsize::new(0));let active=Arc::new(AtomicUsize::new(0));
        let max_active=Arc::new(AtomicUsize::new(0));let observed=max_active.clone();
        let (entered_tx,entered_rx)=mpsc::channel();let (release_tx,release_rx)=mpsc::channel();
        let release=Mutex::new(release_rx);
        let resolver=Arc::new(LinuxRouteResolver::from_host_source(Arc::new(move||{
            let count=active.fetch_add(1,Ordering::SeqCst)+1;observed.fetch_max(count,Ordering::SeqCst);
            let snapshot=source_projection.lock().unwrap().clone();
            if calls.fetch_add(1,Ordering::SeqCst)==1 {
                entered_tx.send(()).unwrap();release.lock().unwrap().recv_timeout(Duration::from_secs(5)).unwrap();
            }
            active.fetch_sub(1,Ordering::SeqCst);Ok(snapshot)
        })).unwrap());
        let old=resolver.clone();let old=std::thread::spawn(move||old.refresh());
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        *projection.lock().unwrap()=vec![one.clone(),two];
        let new=resolver.clone();let new=std::thread::spawn(move||new.refresh());
        release_tx.send(()).unwrap();old.join().unwrap().unwrap();new.join().unwrap().unwrap();
        assert_eq!(max_active.load(Ordering::SeqCst),1);
        assert!(resolver.bind(&first.peer("fixture-config")).is_some());
        assert!(resolver.bind(&second.peer("fixture-config")).is_some());
        assert!(resolver.replace_from_host(vec![one]).is_err(),"fresh source must not have an independent mutable override");
    }
}
