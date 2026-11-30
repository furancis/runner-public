//! Host-owned observation bindings for existing browser and Windows executors.
//! Semantic selection remains in the existing Decision Layer. This module does
//! not connect to a surface, infer permission, or execute an action.
use crate::{files::{hash_bytes, public}, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::{BTreeSet, HashMap}, sync::{Arc, Mutex}, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

const SCHEMA: &str = "runner.surface-binding/v1";
const MAX_OBSERVATIONS: usize = 256;
const MAX_CONTROLS: usize = 512;
const FRESHNESS: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Adapter { Cdp, Windows }

/// Supplied by the owning host from its actual adapter and Decision Layer.
/// An independent app must provide a supported adapter with these identities;
/// accepting this contract is not interception of arbitrary app REPL code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub source_sha256: String,
    pub host_id: String,
    pub decision_fingerprint: String,
}

#[derive(Clone)]
struct Control {
    raw: Value,
    reference: String,
    role: String,
    name: String,
    visible: bool,
    enabled: bool,
    sensitive: bool,
    selector: Option<Value>,
}

#[derive(Clone)]
struct Observation {
    adapter: Adapter,
    identity: Identity,
    key: String,
    id: String,
    calibration_id: String,
    binding: Value,
    controls: Vec<Control>,
    recorded: Instant,
}

struct State {
    epoch: String,
    revision: u64,
    calibrations: HashMap<String, Instant>,
    semantic_readiness: HashMap<String, Value>,
    observations: HashMap<String, Observation>,
}

#[derive(Clone)]
pub struct Surfaces { state: Arc<Mutex<State>> }

#[derive(Clone)]
pub struct PreparedAction {
    observation: Observation,
    arguments: Value,
    needs_decision: bool,
    decision: Option<Value>,
}

pub struct Admission {
    pub arguments: Value,
    pub execution_intent: Value,
}

fn hash(value: &Value) -> String { hash_bytes(value.to_string().as_bytes()) }
fn text<'a>(value: &'a Value, key: &str, max: usize) -> Result<&'a str> {
    value[key].as_str().filter(|s| !s.is_empty() && s.len() <= max && !s.contains('\0'))
        .ok_or_else(|| format!("surface_{key}_required"))
}
fn flag(value: &Value, key: &str) -> Result<bool> {
    value[key].as_bool().ok_or_else(|| format!("surface_observed_{key}_required"))
}
fn fingerprint(value: &str) -> bool { value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) }
fn now() -> f64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64() }
fn binding_field(adapter: Adapter) -> &'static str { match adapter { Adapter::Cdp => "binding", Adapter::Windows => "window" } }
fn validate_identity(identity: &Identity) -> Result<()> {
    if !fingerprint(&identity.source_sha256) || !fingerprint(&identity.decision_fingerprint)
        || identity.host_id.is_empty() || identity.host_id.len() > 200 || identity.host_id.contains('\0') {
        return Err("surface_source_host_and_decision_identity_required".into());
    }
    Ok(())
}
#[cfg(target_os="linux")]
fn linux_process_incarnation(value: &Value) -> bool {
    // Exact native browser token: kernel boot UUID, process start ticks, and
    // executable device/inode. This validates shape only; host-owned equality
    // and the executor's fresh native identity observation remain mandatory.
    let Some(token) = value.as_str().filter(|s| s.len() <= 99) else { return false; };
    let mut fields = token.split(':');
    let Some(boot) = fields.next() else { return false; };
    if !uuid::Uuid::parse_str(boot).is_ok_and(|id| !id.is_nil() && id.hyphenated().to_string() == boot) {
        return false;
    }
    let mut values = [0u64; 3];
    for value in &mut values {
        let Some(field) = fields.next() else { return false; };
        let Ok(number) = field.parse::<u64>() else { return false; };
        if number.to_string() != field { return false; }
        *value = number;
    }
    fields.next().is_none() && values[0] > 0 && values[2] > 0
}
fn process_incarnation(adapter: Adapter, value: &Value) -> bool {
    // Retain the existing portable numeric contract, including Windows CDP.
    let numeric = value.as_f64().is_some_and(|p| p.is_finite() && p > 0.0);
    #[cfg(target_os="linux")]
    { numeric || (adapter == Adapter::Cdp && linux_process_incarnation(value)) }
    #[cfg(not(target_os="linux"))]
    { let _ = adapter; numeric }
}
fn validate_binding(adapter: Adapter, binding: &Value) -> Result<()> {
    if !binding.is_object() || !binding["pid"].as_u64().is_some_and(|p| p > 0 && p <= u32::MAX as u64)
        || !process_incarnation(adapter, &binding["process_created"]) {
        return Err("surface_process_incarnation_required".into());
    }
    let observed = binding["observed_at"].as_f64().filter(|v| v.is_finite()).ok_or("surface_observation_time_required")?;
    let age = now() - observed;
    if !(0.0..=FRESHNESS.as_secs_f64()).contains(&age) { return Err("surface_observation_expired_reobserve".into()); }
    match adapter {
        Adapter::Cdp => {
            if !binding["port"].as_u64().is_some_and(|p| (1..=65535).contains(&p)) { return Err("surface_browser_port_required".into()); }
            text(binding, "target_id", 256)?; text(binding, "document_id", 256)?; text(binding, "url", 16384)?;
        },
        Adapter::Windows => {
            if !binding["hwnd"].as_u64().is_some_and(|h| h > 0) { return Err("surface_window_handle_required".into()); }
        },
    }
    Ok(())
}
fn browser_access_boundary(binding: &Value, observation_nonce: &Value) -> Value {
    // reqwest already exposes the URL parser used by Runner. Reuse only an
    // HTTP(S) tuple origin; opaque/local URLs stay usable but never share
    // readiness with another observation, even of the same document.
    if let Ok(url)=reqwest::Url::parse(binding["url"].as_str().unwrap_or("")) {
        if matches!(url.scheme(),"http"|"https") && url.host_str().is_some() {
            let origin=url.origin().ascii_serialization();
            if origin!="null" { return json!({"kind":"http_origin","origin":origin}); }
        }
    }
    json!({"kind":"document_snapshot","url":binding["url"],"document_id":binding["document_id"],
        "observed_at":binding["observed_at"],"nonce":observation_nonce})
}
fn target(adapter: Adapter, binding: &Value, observation_nonce: &Value) -> Value {
    match adapter {
        Adapter::Cdp => json!({"adapter":adapter,"port":binding["port"],"target_id":binding["target_id"],"pid":binding["pid"],"process_created":binding["process_created"],
            "access_boundary":browser_access_boundary(binding,observation_nonce)}),
        Adapter::Windows => json!({"adapter":adapter,"hwnd":binding["hwnd"],"pid":binding["pid"],"process_created":binding["process_created"]}),
    }
}
fn address(adapter: Adapter, binding: &Value) -> Value {
    match adapter {
        Adapter::Cdp => json!({"adapter":adapter,"port":binding["port"],"target_id":binding["target_id"]}),
        Adapter::Windows => json!({"adapter":adapter,"hwnd":binding["hwnd"]}),
    }
}
fn controls(adapter: Adapter, observed: &Value) -> Result<Vec<Control>> {
    let key = if adapter == Adapter::Cdp { "controls" } else { "elements" };
    let items = observed[key].as_array().filter(|v| v.len() <= MAX_CONTROLS).ok_or("surface_bounded_observed_controls_required")?;
    let mut seen = BTreeSet::new();
    let mut result: Vec<Control> = items.iter().map(|raw| {
        let reference = text(raw, "ref", 256)?.to_owned();
        if !seen.insert(reference.clone()) { return Err("surface_duplicate_observed_ref".into()); }
        let role = text(raw, if adapter == Adapter::Cdp { "role" } else { "control_type" }, 256)?.to_owned();
        let name = raw["name"].as_str().filter(|s| s.len() <= 4096).ok_or("surface_observed_name_required")?.to_owned();
        let sensitive = if raw.get("sensitive").is_some() { flag(raw, "sensitive")? } else if adapter == Adapter::Windows { flag(raw, "password")? } else { return Err("surface_observed_sensitive_required".into()); };
        let selector = if adapter == Adapter::Cdp {
            let value = raw["selector"].clone();
            if value != json!({"role":role,"name":name}) { return Err("surface_exact_observed_selector_required".into()); }
            Some(value)
        } else {
            let ids = raw["runtime_id"].as_array().filter(|v| !v.is_empty()).ok_or("surface_uia_runtime_id_required")?;
            if !ids.iter().all(|v| v.as_i64().is_some()) { return Err("surface_uia_runtime_id_required".into()); }
            None
        };
        Ok(Control { raw:raw.clone(), reference, role, name, visible:flag(raw,"visible")?, enabled:flag(raw,"enabled")?, sensitive, selector })
    }).collect::<Result<Vec<_>>>()?;
    if adapter == Adapter::Windows {
        if let Some(apps)=observed.get("applications") {
            for raw in apps.as_array().filter(|a|a.len()<=16).ok_or("surface_bounded_apps_required")? {
                if raw["provider"]!="windows-shell-apps/v1" || raw["available"]!=true {return Err("surface_installed_application_required".into());}
                let reference=text(raw,"ref",256)?.to_owned();
                if !seen.insert(reference.clone()){return Err("surface_duplicate_observed_ref".into());}
                let name=text(raw,"name",200)?.to_owned();text(raw,"application_id",32768)?;
                result.push(Control{raw:raw.clone(),reference,role:"installed_application".into(),name,visible:false,enabled:true,sensitive:false,selector:None});
            }
        }
    }
    Ok(result)
}
fn checked_action(adapter: Adapter, args: &Value) -> Result<&str> {
    let action = text(args,"action",64)?;
    let allowed: &[&str] = match adapter {
        Adapter::Cdp => &["navigate","click","fill","press","select","check","uncheck","hover","scroll_into_view","scroll","drag","upload","download","wait_visible"],
        Adapter::Windows => &["invoke","set_value","toggle","select","expand","collapse","scroll","set_range","launch","press"],
    };
    if !allowed.contains(&action) {
        return Err(if adapter == Adapter::Windows && ["click","double_click","right_click","move","keys","drag"].contains(&action) {
            "raw_input_requires_measured_mapping_and_qualified_adapter"
        } else { "surface_action_not_implemented_by_adapter" }.into());
    }
    Ok(action)
}
fn actionable(control: &Control, action: &str) -> Result<()> {
    if control.role=="installed_application" {return if action=="launch" && control.raw["available"]==true {Ok(())} else {Err("surface_application_requires_launch".into())};}
    if action=="launch" {return Err("surface_launch_requires_installed_application".into());}
    if control.sensitive { return Err("surface_sensitive_target_requires_host_flow".into()); }
    if action=="scroll_into_view" && control.enabled && !control.visible {
        let measured=control.raw["visibility_measured"]==true && control.raw["rectangle"].as_array().is_some_and(|r|
            r.len()==4 && r.iter().all(|v|v.as_f64().is_some_and(f64::is_finite))
                && r[2].as_f64().unwrap()>r[0].as_f64().unwrap() && r[3].as_f64().unwrap()>r[1].as_f64().unwrap());
        if measured {return Ok(());}
    }
    if action != "wait_visible" && (!control.visible || !control.enabled) { return Err("surface_target_not_currently_actionable".into()); }
    Ok(())
}
fn semantic_operation(adapter: Adapter, action: &str) -> Result<&str> {
    match (adapter,action) {
        (Adapter::Cdp,"click"|"fill"|"select"|"check"|"uncheck"|"scroll") => Ok(action),
        // The shared selector chooses a target; the existing UIA executor still
        // receives invoke/select, never a replacement physical click.
        (Adapter::Windows,"invoke"|"select") => Ok("click"),
        (Adapter::Windows,"set_value") => Ok("fill"),
        (Adapter::Windows,"scroll") => Ok("scroll"),
        (Adapter::Windows,"launch"|"press") => Ok(action),
        _ => Err("surface_action_requires_exact_target_shared_selector_has_no_adapter".into()),
    }
}
fn select_control(adapter: Adapter, controls: &[Control], args: &mut Value, reference: &str) -> Result<()> {
    let control = controls.iter().find(|c| c.reference == reference).ok_or("surface_selected_ref_not_observed")?;
    actionable(control, text(args,"action",64)?)?;
    if adapter == Adapter::Cdp {
        if controls.iter().filter(|other|other.selector==control.selector).count()!=1 { return Err("surface_selected_locator_is_not_unique".into()); }
        args["selector"] = control.selector.clone().unwrap();
    }
    else { args["element"] = control.raw.clone(); }
    Ok(())
}

impl Default for Surfaces { fn default() -> Self { Self::new() } }
impl Surfaces {
    pub fn new() -> Self { Self { state:Arc::new(Mutex::new(State { epoch:uuid::Uuid::new_v4().to_string(), revision:0, calibrations:HashMap::new(), semantic_readiness:HashMap::new(), observations:HashMap::new() })) } }

    /// Call only with a fresh result from the current, source-verified adapter.
    /// Readiness proves source/host/policy and observation binding shape. It does
    /// not measure provider accuracy, coordinate mapping, or task success.
    /// Browser reuse is confined to an HTTP(S) origin. Opaque origins receive
    /// per-observation readiness, without blocking observation or navigation.
    pub fn record_observation(&self, adapter: Adapter, identity: &Identity, mut observed: Value) -> Result<Value> {
        validate_identity(identity)?;
        let field = binding_field(adapter);
        let binding = observed[field].clone();
        validate_binding(adapter, &binding)?;
        if binding.get("_runner_surface").is_some() { return Err("reserved_surface_binding_metadata".into()); }
        let controls = controls(adapter, &observed)?;
        let key = hash(&address(adapter,&binding));
        let mut state = self.state.lock().map_err(|_|"surface_state_lock_poisoned")?;
        state.observations.retain(|_, value| value.recorded.elapsed() <= FRESHNESS);
        if !state.observations.contains_key(&key) && state.observations.len() >= MAX_OBSERVATIONS { return Err("surface_observation_capacity_reached".into()); }
        state.revision = state.revision.checked_add(1).ok_or("surface_observation_revision_exhausted")?;
        let nonce=json!({"epoch":state.epoch,"revision":state.revision});
        let calibration_id = hash(&json!({"schema":SCHEMA,"identity":identity,"target":target(adapter,&binding,&nonce)}));
        let cache_hit = state.calibrations.contains_key(&calibration_id);
        if !cache_hit && state.calibrations.len() >= MAX_OBSERVATIONS {
            if let Some(oldest) = state.calibrations.iter().min_by_key(|(_,time)|**time).map(|(key,_)|key.clone()) {
                state.calibrations.remove(&oldest);state.semantic_readiness.remove(&oldest);
            }
        }
        state.calibrations.insert(calibration_id.clone(),Instant::now());
        let id = hash(&json!({"epoch":state.epoch,"revision":state.revision,"calibration_id":calibration_id,"observed":observed}));
        state.observations.insert(key.clone(),Observation { adapter,identity:identity.clone(),key,id:id.clone(),calibration_id:calibration_id.clone(),binding,controls,recorded:Instant::now() });
        observed[field]["_runner_surface"] = json!({"schema":SCHEMA,"observation_sha256":id,"calibration_id":calibration_id,
            "source_sha256":identity.source_sha256,"host_id":identity.host_id,"decision_fingerprint":identity.decision_fingerprint,
            "calibration_cache_hit":cache_hit,"readiness_scope":"source_host_policy_and_observation_binding",
            "model_accuracy_calibrated":false,"coordinate_mapping_calibrated":false});
        Ok(observed)
    }

    pub fn prepare_action(&self, adapter: Adapter, identity: &Identity, args: &Value) -> Result<PreparedAction> {
        validate_identity(identity)?;
        let action = checked_action(adapter,args)?;
        let expected = &args["expected"];
        validate_binding(adapter,expected)?;
        let key = hash(&address(adapter,expected));
        let state = self.state.lock().map_err(|_|"surface_state_lock_poisoned")?;
        let observed = state.observations.get(&key).ok_or("surface_first_use_observation_required")?;
        if observed.adapter != adapter || &observed.identity != identity { return Err("surface_source_host_or_decision_identity_changed_reobserve".into()); }
        if observed.recorded.elapsed() > FRESHNESS { return Err("surface_observation_expired_reobserve".into()); }
        let receipt = &expected["_runner_surface"];
        if receipt["schema"] != SCHEMA || receipt["observation_sha256"] != observed.id || receipt["calibration_id"] != observed.calibration_id
            || receipt["source_sha256"]!=identity.source_sha256 || receipt["host_id"]!=identity.host_id || receipt["decision_fingerprint"]!=identity.decision_fingerprint {
            return Err("surface_observation_receipt_changed_reobserve".into());
        }
        let mut supplied = expected.clone(); supplied.as_object_mut().unwrap().remove("_runner_surface");
        if supplied != public(observed.binding.clone()) { return Err("surface_expected_binding_changed".into()); }
        let mut arguments = args.clone();
        arguments["expected"] = observed.binding.clone();
        let descriptor = if adapter == Adapter::Cdp { args.get("selector") } else { args.get("element") }.filter(|v|!v.is_null());
        let needs_target = !(adapter == Adapter::Cdp && ["navigate","scroll"].contains(&action));
        let needs_decision = needs_target && descriptor.is_none();
        if let Some(descriptor) = descriptor {
            let matching:Vec<_> = observed.controls.iter().filter(|control| {
                if adapter == Adapter::Cdp { control.selector.as_ref().is_some_and(|selector|*descriptor==public(selector.clone())) }
                else { descriptor["ref"] == control.reference && *descriptor == public(control.raw.clone()) }
            }).collect();
            if matching.len() != 1 { return Err("surface_target_missing_or_ambiguous_reobserve".into()); }
            select_control(adapter,&observed.controls,&mut arguments,&matching[0].reference)?;
        }
        if adapter == Adapter::Cdp && action == "drag" {
            let destination = &args["destination"];
            let matching:Vec<_> = observed.controls.iter().filter(|control|control.selector.as_ref().is_some_and(|selector|*destination==public(selector.clone()))).collect();
            if matching.len()!=1 { return Err("surface_drag_destination_not_observed".into()); }
            actionable(matching[0],action)?;
            arguments["destination"]=matching[0].selector.clone().unwrap();
        }
        Ok(PreparedAction { observation:observed.clone(),arguments,needs_decision,decision:None })
    }

    fn current<'a>(state: &'a State, prepared: &PreparedAction) -> Result<&'a Observation> {
        let current=state.observations.get(&prepared.observation.key).ok_or("surface_observation_consumed_reconcile_or_reobserve")?;
        if current.id!=prepared.observation.id || current.identity!=prepared.observation.identity { return Err("surface_observation_changed_before_submission".into()); }
        validate_binding(current.adapter,&current.binding)?;
        if current.recorded.elapsed()>FRESHNESS { return Err("surface_observation_expired_reobserve".into()); }
        Ok(current)
    }

    pub fn has_semantic_readiness(&self, prepared: &PreparedAction) -> Result<bool> {
        let state=self.state.lock().map_err(|_|"surface_state_lock_poisoned")?;
        let current=Self::current(&state,prepared)?;
        Ok(state.semantic_readiness.contains_key(&current.calibration_id))
    }

    /// Internal host evidence from two bounded, no-action shared-selector calls:
    /// positive { expected_ref, exact_label, exact_role, result }, negative { absent_label,
    /// result }. The host owns the probe requests and actual returned receipts.
    /// This establishes selector/protocol readiness, never model accuracy.
    pub fn record_semantic_readiness(&self, prepared: &PreparedAction, evidence: Value) -> Result<Value> {
        if !prepared.needs_decision || evidence.to_string().len()>32000 { return Err("surface_bounded_semantic_readiness_evidence_required".into()); }
        let positive=&evidence["positive"];
        let negative=&evidence["negative"];
        let expected=text(positive,"expected_ref",256)?;
        let label=text(positive,"exact_label",400)?;
        let role=text(positive,"exact_role",400)?;
        let absent=text(negative,"absent_label",400)?;
        let controls=&prepared.observation.controls;
        if controls.iter().filter(|c|c.visible&&c.enabled&&!c.sensitive&&c.name==label&&c.role==role).count()!=1
            || !controls.iter().any(|c|c.reference==expected&&c.name==label&&c.role==role&&c.visible&&c.enabled&&!c.sensitive)
            || controls.iter().any(|c|c.name==absent) { return Err("surface_readiness_probe_truth_not_observed".into()); }
        let success=&positive["result"];
        prepared.selected_action(success)?;
        if success["action"]["ref"]!=expected { return Err("surface_readiness_positive_target_mismatch".into()); }
        let abstention=&negative["result"];
        if abstention["status"]!="needs_host" || abstention["reason"]!="NO_MATCH" || abstention["execution_performed"]!=false || abstention["permission_granted"]!=false
            || abstention["requires_fresh_native_validation"]!=true || abstention["observation_sha256"]!=prepared.observation.id
            || abstention["decision_identity"]["fingerprint"]!=prepared.observation.identity.decision_fingerprint {
            return Err("surface_readiness_negative_did_not_abstain".into());
        }
        let negative_id=text(abstention,"decision_id",256)?;
        if success["decision_id"]==negative_id { return Err("surface_readiness_requires_distinct_actual_receipts".into()); }
        let mut state=self.state.lock().map_err(|_|"surface_state_lock_poisoned")?;
        let current=Self::current(&state,prepared)?;
        let key=current.calibration_id.clone();
        let proof=json!({"schema":"runner.selector-readiness/v1","calibration_id":key,"identity":current.identity,
            "observation_sha256":current.id,"readiness_scope":"observed_positive_and_abstaining_selector_protocol",
            "model_accuracy_calibrated":false,"coordinate_mapping_calibrated":false,"evidence":evidence});
        state.semantic_readiness.insert(key,proof.clone());
        Ok(proof)
    }

    /// The callback must submit to the existing scheduler, not perform the UI
    /// effect. Reconcile an existing job through that scheduler before prepare.
    /// Failed local admission/submission retains the observation. Successful
    /// submission consumes it atomically; execution must revalidate the binding.
    pub fn submit<T>(&self, prepared: &PreparedAction, job_id: &str, submit: impl FnOnce(&Admission) -> Result<T>) -> Result<T> {
        crate::scheduler::checked_id(job_id)?;
        if prepared.needs_decision { return Err("surface_observed_decision_required_before_submission".into()); }
        let mut state = self.state.lock().map_err(|_|"surface_state_lock_poisoned")?;
        let current = Self::current(&state,prepared)?;
        let mut intent = json!({"schema":"runner.surface-intent/v1","adapter":current.adapter,"job_id":job_id,
            "observation_id":current.id,"calibration_id":current.calibration_id,"identity":current.identity,
            "binding_hash":hash(&current.binding),"operation_hash":hash(&prepared.arguments),
            "decision_mode":if prepared.decision.is_some(){"shared_decision_layer"}else{"exact_target_deterministic"},
            "requires_fresh_native_validation":true,"execution_authority":false});
        for key in ["task_id","session_id"] { if let Some(value)=prepared.arguments.get(key) { intent[key]=value.clone(); } }
        if let Some(decision)=prepared.decision.as_ref() {
            let readiness=state.semantic_readiness.get(&current.calibration_id).ok_or("surface_first_semantic_use_readiness_required")?;
            intent["selector_readiness"]=readiness.clone();intent["decision_id"]=decision["decision_id"].clone();intent["decision_receipt"]=decision.clone();
        }
        else { intent["provider_calls"]=json!(0); }
        let result = submit(&Admission { arguments:prepared.arguments.clone(),execution_intent:intent })?;
        state.observations.remove(&prepared.observation.key);
        Ok(result)
    }
}

impl PreparedAction {
    pub fn requires_decision(&self) -> bool { self.needs_decision }
    pub fn arguments(&self) -> &Value { &self.arguments }
    pub fn observation_sha256(&self) -> &str { &self.observation.id }
    pub fn calibration_id(&self) -> &str { &self.observation.calibration_id }

    /// Effect classification comes from the authorized host plan. It is never
    /// guessed from an arbitrary button label. Literal inputs remain in Runner.
    pub fn gui_request(&self, goal: &str, effect: &str) -> Result<Value> {
        if !self.needs_decision { return Err("surface_exact_target_needs_no_semantic_selection".into()); }
        if goal.is_empty() || goal.len()>2000 || !["none","local"].contains(&effect) { return Err("surface_bounded_goal_and_supported_host_effect_required".into()); }
        let action = self.arguments["action"].as_str().unwrap();
        let operation = semantic_operation(self.observation.adapter,action)?;
        let literal = ["fill","select","press"].contains(&operation);
        if literal && self.arguments.get("value").is_none_or(Value::is_null) { return Err("surface_literal_input_required_and_withheld".into()); }
        let mut actions = Vec::new();
        for control in &self.observation.controls {
            if actionable(control,action).is_err() { continue; }
            if control.name.len()>400 || control.role.len()>400 { return Err("surface_candidate_text_requires_narrower_observation".into()); }
            let mut candidate=json!({"ref":control.reference,"operation":operation,"role":control.role,"label":control.name,
                "visible":control.visible,"enabled":control.enabled,"sensitive":false,"effect":effect});
            if action=="launch" {candidate["provider"]=json!("windows-shell-apps/v1");candidate["available"]=json!(true);}
            if literal { candidate["input_ref"]=json!("value");candidate["literal_available"]=json!(true); }
            actions.push(candidate);
        }
        if actions.is_empty() || actions.len()>64 { return Err("surface_decision_requires_1_to_64_observed_candidates_no_truncation".into()); }
        Ok(json!({"goal":goal,"observation_sha256":self.observation.id,"actions":actions}))
    }

    /// Accept the existing gui_decide output, not a raw provider label. Root's
    /// Decisions adapter verifies its owner/model identity before this method.
    pub fn selected_action(&self, result: &Value) -> Result<Self> {
        if !self.needs_decision { return Err("surface_selection_not_requested".into()); }
        if result["status"]!="selected" || result["execution_performed"]!=false || result["permission_granted"]!=false
            || result["requires_fresh_native_validation"]!=true || result["observation_sha256"]!=self.observation.id
            || result["decision_identity"]["fingerprint"]!=self.observation.identity.decision_fingerprint {
            return Err("surface_shared_decision_not_selected_or_binding_changed".into());
        }
        text(result,"decision_id",256)?;
        let selected=&result["action"];
        let reference=text(selected,"ref",256)?;
        let action=self.arguments["action"].as_str().unwrap();
        let expected=semantic_operation(self.observation.adapter,action)?;
        if selected["operation"]!=expected || (["fill","select","press"].contains(&expected) && selected["input_ref"]!="value") {
            return Err("surface_selected_operation_or_literal_binding_changed".into());
        }
        let mut prepared=self.clone();
        select_control(self.observation.adapter,&self.observation.controls,&mut prepared.arguments,reference)?;
        prepared.needs_decision=false;
        prepared.decision=Some(result.clone());
        Ok(prepared)
    }
}
