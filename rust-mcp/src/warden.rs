//! Native Warden policy: one coherent snapshot, one admitted request, one final-send check.
//! Catalog discovery is not authentication, entitlement, or authority to invoke a model.
use crate::{files::hash_bytes, scheduler::canonical, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WardenConfig {
    pub spec: PathBuf,
    pub catalog: PathBuf,
    pub gateway_state: PathBuf,
}

#[derive(Clone)]
pub struct Warden {
    spec: Value,
    catalog: Value,
    gateway: Value,
    fingerprint: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Admitted {
    pub task_id: String,
    pub requested: Value,
    pub route: Value,
    pub effective_effort: Option<String>,
    pub service_tier: Option<String>,
    pub policy_fingerprint: String,
    pub fast_granted: bool,
}

fn text(v: &Value) -> Option<&str> { v.as_str().filter(|s| !s.is_empty()) }
fn effort(value: &str) -> Option<&'static str> {
    match value {
        "light" | "low" => Some("low"), "medium" => Some("medium"),
        "high" => Some("high"), "extrahigh" | "xhigh" => Some("xhigh"),
        "max" => Some("max"), _ => None,
    }
}
fn load(path: &Path) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path).map_err(|_| format!("warden_source_unavailable:{}", path.display()))?;
    if bytes.len() > 8 * 1024 * 1024 { return Err("warden_source_exceeds_limit".into()); }
    Ok(bytes)
}

impl Warden {
    pub fn load(config: &WardenConfig) -> Result<Self> {
        let paths = [&config.spec, &config.catalog, &config.gateway_state];
        let bytes = paths.iter().map(|p| load(p)).collect::<Result<Vec<_>>>()?;
        // Do not combine half of an old policy update with half of a new one.
        for (path, before) in paths.iter().zip(&bytes) {
            if load(path)? != *before { return Err("warden_sources_changed_during_read".into()); }
        }
        let values = bytes.iter().map(|b| serde_json::from_slice(b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b))
            .map_err(|_| "warden_source_invalid_json".into())).collect::<Result<Vec<Value>>>()?;
        Self::from_values(values[0].clone(), values[1].clone(), values[2].clone())
    }

    pub fn from_values(spec: Value, catalog: Value, gateway: Value) -> Result<Self> {
        if !spec["modelFamilyResolution"].is_object() || !catalog.is_object() || !gateway.is_object() {
            return Err("warden_policy_shape_invalid".into());
        }
        let fingerprint = hash_bytes(canonical(&json!([spec, catalog, gateway]))?.as_bytes());
        Ok(Self { spec, catalog, gateway, fingerprint })
    }

    pub fn fingerprint(&self) -> &str { &self.fingerprint }

    /// Exact Codex included-allowance interpretation, ported from the incumbent
    /// Warden request contract. All utilization values are whole percentages.
    /// This is normalization of supplied evidence, not an entitlement probe.
    pub fn require_included_allowance(raw:&Value)->Result<Value> {
        fn present(v:&Value)->bool {
            match v {
                Value::Null=>false, Value::Bool(x)=>*x,
                Value::Number(n)=>n.as_f64().is_some_and(|v|v!=0.0),
                Value::String(s)=>!s.is_empty(),
                Value::Array(_) | Value::Object(_)=>true,
            }
        }
        let limits=[
            raw.pointer("/rateLimitsByLimitId/codex"),raw.get("rateLimits"),raw.get("rate_limit")
        ].into_iter().flatten().find(|v|present(v)).ok_or("codex_included_quota_unavailable")?;
        let allowed=raw.get("ordinaryUsageAllowed").filter(|v|!v.is_null())
            .or_else(||limits.get("allowed"));
        if allowed!=Some(&Value::Bool(true)) ||
            ["rateLimitReachedType","limit_reached","spendControlReached"]
                .into_iter().any(|key|limits.get(key).is_some_and(present)) {
            return Err("codex_included_quota_denied_or_reached".into());
        }
        let windows=["primary","secondary","primary_window","secondary_window"]
            .into_iter().filter_map(|key|limits.get(key)).filter(|v|present(v)).collect::<Vec<_>>();
        if windows.is_empty() {return Err("codex_included_quota_windows_missing".into());}
        let mut max_used=0.0f64;
        for window in windows {
            let used=window.get("usedPercent").filter(|v|!v.is_null())
                .or_else(||window.get("used_percent"))
                .and_then(Value::as_f64).ok_or("codex_quota_percent_unavailable")?;
            if !used.is_finite() || !(0.0..100.0).contains(&used) {
                return Err("codex_included_quota_exhausted_or_invalid".into());
            }
            max_used=max_used.max(used);
        }
        Ok(json!({"ordinaryUsageAllowed":true,"usedPercent":max_used}))
    }


    /// Port of the canonical family resolver. Exact unmatched routes stay unresolved;
    /// a guessed upstream is worse than an explicit adapter requirement.
    pub fn resolve(&self, requested: &str) -> Result<Value> {
        if requested.is_empty() || requested.len() > 240 { return Err("model_id_required".into()); }
        let policy = &self.spec["modelFamilyResolution"];
        let prefix = ["rootr/", "cx/", "codex/"].into_iter().find(|p| requested.starts_with(p)).unwrap_or("");
        let bare = requested.strip_prefix(prefix).unwrap_or(requested).strip_prefix("codex/")
            .unwrap_or(requested.strip_prefix(prefix).unwrap_or(requested));
        if let Some(families) = policy["families"].as_object() {
            for (family, row) in families {
                for alias in row["aliases"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                    let variant = if bare == alias { Some("") } else {
                        bare.strip_prefix(&format!("{alias}-")).filter(|v| ["default", "1m", "900k"].contains(v) || effort(v).is_some())
                    };
                    if let Some(variant) = variant {
                        let selected = &self.catalog["modelFamilyResolution"][family];
                        let model = text(&selected["model"]).or_else(|| text(&row["minimumModel"])).ok_or("family_head_missing")?;
                        if !model.starts_with("gpt-") || !model.ends_with(&format!("-{family}")) { return Err("family_head_invalid".into()); }
                        let wire = if prefix.is_empty() { model.to_owned() } else if prefix == "cx/" { format!("cx/{model}") } else { format!("codex/{model}") };
                        let mut route = json!({"requested":requested, "upstream":if prefix.is_empty(){"native"}else{"rootr"},
                            "model":wire,"modelFamily":family,"effectiveModel":model});
                        if let Some(e) = effort(variant) { route["effort"] = json!(e); }
                        return Ok(route);
                    }
                }
            }
        }
        let bare = requested.strip_prefix("rootr/").unwrap_or(requested);
        if let Some(families) = policy["gatewayFamilies"].as_object() {
            for (family, row) in families {
                if !row["aliases"].as_array().is_some_and(|a| a.iter().any(|v| v == bare)) { continue; }
                let head = &self.gateway["selected"][family];
                let effective = text(&head["model"]).ok_or("gateway_family_not_activated")?;
                let direct = row["upstream"] == "vertex-direct";
                let model = if direct { effective.split_once('/').map(|(_, v)| v).unwrap_or(effective) }
                    else { text(&head["routeModel"]).ok_or("gateway_route_model_missing")? };
                return Ok(json!({"requested":requested,"upstream":if direct{"vertex-direct"}else{"rootr"},
                    "model":model,"modelFamily":family,"effectiveModel":effective}));
            }
        }
        // Provider wire IDs are not moving family aliases. Admit only an exact
        // current Claude head already present in the canonical gateway snapshot;
        // preserve the direct wire ID rather than substituting the family combo.
        let exact = requested.strip_prefix("rootr/").unwrap_or(requested);
        let wire = if exact.starts_with("claude/claude-") {
            Some(exact.to_owned())
        } else if exact.starts_with("claude-") {
            Some(format!("claude/{exact}"))
        } else {
            None
        };
        if let Some(wire) = wire {
            let mut matched = None;
            for (family, row) in policy["gatewayFamilies"].as_object().into_iter().flatten() {
                if row["upstream"] == "vertex-direct"
                    || !text(&row["minimumModel"]).is_some_and(|m| m.starts_with("claude/"))
                    || text(&self.gateway["selected"][family]["model"]) != Some(wire.as_str())
                {
                    continue;
                }
                let pattern = text(&row["idPattern"]).ok_or("gateway_family_pattern_missing")?;
                let valid = gateway_pattern_matches(pattern, &wire)?;
                if !valid {
                    return Err("gateway_family_head_invalid".into());
                }
                if matched.replace(family).is_some() {
                    return Err("ambiguous_exact_gateway_model".into());
                }
            }
            if let Some(family) = matched {
                return Ok(json!({"requested":requested,"upstream":"rootr",
                    "model":wire,"modelFamily":family,"effectiveModel":wire}));
            }
        }
        // Exact versioned pins are not moving family aliases. Resolve only IDs
        // actually present in the native catalog; do not invent an older release.
        // Generic aliases were resolved above and deliberately track the family head.
        let outer = ["rootr/", "cx/", "codex/"].into_iter()
            .find(|prefix|requested.starts_with(prefix)).unwrap_or("");
        let unwrapped=requested.strip_prefix(outer).unwrap_or(requested);
        let model=unwrapped.strip_prefix("codex/").unwrap_or(unwrapped);
        let listed=self.catalog["models"].as_array().is_some_and(|rows|rows.iter().any(|row|
            (row["slug"]==model||row["id"]==model)
            && row["deprecated"]!=true && row["supported_in_api"]!=false));
        for (family,head) in self.catalog["modelFamilyResolution"].as_object().into_iter().flatten() {
            let suffix=format!("-{family}");
            let version=model.strip_prefix("gpt-").and_then(|s|s.strip_suffix(&suffix));
            let valid_version=version.is_some_and(|v|!v.is_empty() &&
                v.split('.').all(|part|!part.is_empty()&&part.bytes().all(|c|c.is_ascii_digit())));
            if valid_version && (listed || head["model"]==model) {
                let routed=!outer.is_empty();
                let wire=if !routed {model.to_string()} else if outer=="cx/" {
                    format!("cx/{model}")
                } else {format!("codex/{model}")};
                return Ok(json!({"requested":requested,"upstream":if routed{"rootr"}else{"native"},
                    "model":wire,"modelFamily":family,"effectiveModel":model}));
            }
        }
        Err(format!("model_route_not_resolved_by_canonical_family_policy:{requested}"))
    }

    pub fn contract_for(&self, task_id: &str) -> Result<Value> {
        let rows: Vec<&Value> = self.spec["workerRoutingPolicy"]["taskOverrides"].as_array().into_iter().flatten()
            .filter(|r| r["parentTaskId"] == task_id && r["requestScope"] == "parent-session").collect();
        let Some(first) = rows.first() else { return Ok(Value::Null) };
        let fields = ["lockModel", "model", "effort", "serviceTier", "route", "upstreamModel", "quotaMode"];
        if fields.iter().any(|k| (*k != "lockModel" && text(&first[*k]).is_none()) || rows.iter().any(|r| r[*k] != first[*k]))
            || rows.iter().any(|r| text(&r["authorizationSource"]).is_none() || !r["fast"].is_boolean() || r["fast"] != first["fast"])
            || (first["fast"] == true && first["serviceTier"] != "ultrafast") {
            return Err("task_contract_incomplete_or_contradictory".into());
        }
        Ok((*first).clone())
    }

    pub fn admit_task(&self, task_id: &str, body: &Value) -> Result<Admitted> {
        self.admit(task_id, body, &self.contract_for(task_id)?)
    }

    pub fn admit(&self, task_id: &str, body: &Value, contract: &Value) -> Result<Admitted> {
        if task_id.is_empty() || task_id.len() > 240 { return Err("task_identity_required".into()); }
        let requested = text(&body["model"]).ok_or("model_required")?;
        let route = self.resolve(requested)?;
        let fast = contract["fast"] == true && contract["serviceTier"] == "ultrafast" && contract["parentTaskId"] == task_id;
        if body["service_tier"] == "ultrafast" && !fast { return Err("ultrafast_requires_exact_task_grant".into()); }
        let mut selected_effort = text(&body["reasoning"]["effort"]).map(str::to_owned);
        if let Some(forced) = text(&route["effort"]) {
            if selected_effort.as_deref().is_some_and(|e| e != forced) { return Err("explicit_effort_conflicts_with_fixed_alias".into()); }
            selected_effort = Some(forced.to_owned());
        }
        let mut tier = text(&body["service_tier"]).map(str::to_owned);
        if !contract.is_null() {
            if contract["parentTaskId"] != task_id { return Err("task_contract_owner_mismatch".into()); }
            if contract["lockModel"] == false {
                if route["upstream"] == "native" {
                    let wanted = text(&contract["serviceTier"]).ok_or("contract_tier_missing")?;
                    if tier.as_deref().is_some_and(|t| t != wanted) { return Err("task_tier_changed".into()); }
                    tier = Some(wanted.into());
                }
            } else {
                if contract["model"] != requested || contract["route"] != route["upstream"] || contract["upstreamModel"] != route["model"]
                    || selected_effort.as_deref().is_some_and(|e| contract["effort"] != e)
                    || tier.as_deref().is_some_and(|t| contract["serviceTier"] != t) { return Err("exact_task_route_not_permitted".into()); }
                selected_effort = text(&contract["effort"]).map(str::to_owned);
                tier = text(&contract["serviceTier"]).map(str::to_owned);
            }
        }
        if tier.as_deref() == Some("ultrafast") && !fast { return Err("ultrafast_requires_exact_task_grant".into()); }
        Ok(Admitted { task_id:task_id.into(), requested:body.clone(), route,
            effective_effort:selected_effort, service_tier:tier, policy_fingerprint:self.fingerprint.clone(), fast_granted:fast })
    }

    /// Provider projection may normalize the alias but may not make another routing decision.
    pub fn validate_outbound(&self, decision: &Admitted, body: &Value, upstream: &str, revoked: bool) -> Result<()> {
        if revoked { return Err("task_revoked_before_send".into()); }
        if decision.policy_fingerprint != self.fingerprint { return Err("policy_changed_reconcile_before_send".into()); }
        if body["model"] != decision.route["model"] || decision.route["upstream"] != upstream
            || text(&body["reasoning"]["effort"]) != decision.effective_effort.as_deref()
            || text(&body["service_tier"]) != decision.service_tier.as_deref() {
            return Err("outbound_semantics_differ_from_admitted_request".into());
        }
        if body["service_tier"] == "ultrafast" && !decision.fast_granted { return Err("ultrafast_requires_exact_task_grant".into()); }
        Ok(())
    }

    pub fn discovery(&self) -> Value {
        let rows: Vec<Value> = self.spec["codexPickerCatalog"]["models"].as_array().into_iter().flatten().map(|row| {
            let slug = row["slug"].as_str().unwrap_or("");
            let resolved = self.resolve(slug);
            json!({"model":slug,"label":row["displayName"],"declared_description":row["description"],
                "resolved":resolved.as_ref().ok(),"resolution_error":resolved.err(),"evidence":"configured_not_entitlement",
                "invocation_eligible":false,"allowance":Value::Null,"policy_fingerprint":self.fingerprint})
        }).collect();
        json!({"implementation":"native-rust-warden","policy_fingerprint":self.fingerprint,"models":rows,
            "provider_calls":0,"credentials_exposed":false,"catalog_is_not_entitlement":true})
    }
}

#[path = "warden_invocation.rs"]
mod invocation_policy;

// Adapt only the policy grammars currently owned by Routing Warden. Unknown
// declarations are reported rather than silently interpreted differently.
fn gateway_pattern_matches(pattern: &str, wire: &str) -> Result<bool> {
    let mut selected = None;
    for family in ["opus", "sonnet", "fable", "haiku"] {
        let date = family != "fable";
        let suffix = if date { "(?:-[0-9]{8})?" } else { "" };
        let configured = format!("^claude/claude-{family}-([0-9]+(?:-[0-9]{{1,2}})*){suffix}$");
        let fixture = format!("^claude/claude-{family}-[0-9]+(?:-[0-9]{{1,2}})*$");
        if pattern == configured { selected = Some((family, date)); break; }
        if pattern == fixture { selected = Some((family, false)); break; }
    }
    let (family, date) = selected.ok_or("gateway_family_pattern_invalid")?;
    let Some(version) = wire.strip_prefix(&format!("claude/claude-{family}-")) else { return Ok(false) };
    let parts: Vec<&str> = version.split('-').collect();
    if parts.is_empty() || parts.iter().any(|s| s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit())) {
        return Ok(false);
    }
    Ok(parts[1..].iter().enumerate().all(|(i, part)| {
        part.len() <= 2 || (date && i + 2 == parts.len() && part.len() == 8)
    }))
}

#[cfg(test)]
mod exact_gateway_identity_tests {
    use super::*;
    #[test]
    fn configured_gateway_pattern_contract() {
        for family in ["opus", "sonnet", "fable", "haiku"] {
            let suffix = if family == "fable" { "" } else { "(?:-[0-9]{8})?" };
            let pattern = format!("^claude/claude-{family}-([0-9]+(?:-[0-9]{{1,2}})*){suffix}$");
            for (version, expected) in [("5",true),("55-1-22",true),("5-123",false),
                ("5-20261107",family != "fable"),("5-1-20261107",family != "fable"),
                ("5-1-2026110",false),("5-1-20261107-x",false),("",false),("5-",false)] {
                assert_eq!(gateway_pattern_matches(&pattern, &format!("claude/claude-{family}-{version}")), Ok(expected), "{family} {version}");
            }
        }
        let fixture = r"^claude/claude-sonnet-[0-9]+(?:-[0-9]{1,2})*$";
        assert_eq!(gateway_pattern_matches(fixture, "claude/claude-sonnet-5-5"), Ok(true));
        assert_eq!(gateway_pattern_matches(fixture, "claude/claude-sonnet-5-123"), Ok(false));
        assert_eq!(gateway_pattern_matches("[", "anything"), Err("gateway_family_pattern_invalid".into()));
    }
    fn fixture() -> Warden {
        Warden::from_values(
            json!({"modelFamilyResolution":{
                "families":{"sol":{"aliases":["sol"],"minimumModel":"gpt-6.1-sol"}},
                "gatewayFamilies":{"sonnet":{"aliases":["sonnet","sonnet-5"],
                    "minimumModel":"claude/claude-sonnet-5-5","comboName":"sonnet",
                    "idPattern":r"^claude/claude-sonnet-[0-9]+(?:-[0-9]{1,2})*$"}}
            }}),
            json!({"models":[],"modelFamilyResolution":{"sol":{"model":"gpt-6.1-sol"}}}),
            json!({"selected":{"sonnet":{"model":"claude/claude-sonnet-5-5","routeModel":"sonnet"}}})
        ).unwrap()
    }
    #[test]
    fn configured_exact_forms_keep_direct_wire_and_original_request() {
        let w=fixture();
        for requested in ["claude-sonnet-5-5","claude/claude-sonnet-5-5","rootr/claude/claude-sonnet-5-5"] {
            let r=w.resolve(requested).unwrap();
            assert_eq!(r["requested"],requested);
            assert_eq!(r["upstream"],"rootr");
            assert_eq!(r["model"],"claude/claude-sonnet-5-5");
            assert_eq!(r["effectiveModel"],"claude/claude-sonnet-5-5");
            assert_eq!(r["modelFamily"],"sonnet");
        }
    }
    #[test]
    fn family_alias_keeps_its_existing_combo_route() {
        let r=fixture().resolve("sonnet-5").unwrap();
        assert_eq!(r["model"],"sonnet");
        assert_eq!(r["effectiveModel"],"claude/claude-sonnet-5-5");
    }
    #[test]
    fn absent_older_and_other_provider_ids_stay_unresolved() {
        let w=fixture();
        for id in ["claude-sonnet-5-4","claude/claude-sonnet-9-9",
            "cursor/claude-sonnet-5-5","unknown/claude-sonnet-5-5","claude/claude-haiku-5-5"] {
            assert!(w.resolve(id).is_err(),"{id}");
        }
    }
    #[test]
    fn native_family_and_exact_pin_behavior_is_unchanged() {
        let w=fixture();
        assert_eq!(w.resolve("sol").unwrap()["upstream"],"native");
        assert_eq!(w.resolve("gpt-6.1-sol").unwrap()["model"],"gpt-6.1-sol");
        assert!(w.resolve("gpt-6.2-sol").is_err());
    }
    #[test]
    fn exact_identity_does_not_weaken_task_effort_or_outbound_checks() {
        let w=fixture();
        let contract=json!({"parentTaskId":"task","lockModel":true,
            "model":"claude-sonnet-5-5","route":"rootr",
            "upstreamModel":"claude/claude-sonnet-5-5","effort":"medium","serviceTier":"default"});
        let body=json!({"model":"claude-sonnet-5-5","reasoning":{"effort":"medium"},"service_tier":"default"});
        let admitted=w.admit("task",&body,&contract).unwrap();
        assert!(w.validate_outbound(&admitted,
            &json!({"model":"claude/claude-sonnet-5-5","reasoning":{"effort":"medium"},"service_tier":"default"}),
            "rootr",false).is_ok());
        assert!(w.validate_outbound(&admitted,
            &json!({"model":"sonnet","reasoning":{"effort":"medium"},"service_tier":"default"}),
            "rootr",false).is_err());
        assert!(w.admit("task",
            &json!({"model":"claude-sonnet-5-5","reasoning":{"effort":"high"}}),&contract).is_err());
        assert!(w.admit("task",
            &json!({"model":"claude/claude-sonnet-5-5","reasoning":{"effort":"medium"}}),&contract).is_err());
    }
    #[test]
    fn ambiguous_configured_head_is_not_guessed() {
        let mut w=fixture();
        let duplicate=w.spec["modelFamilyResolution"]["gatewayFamilies"]["sonnet"].clone();
        w.spec["modelFamilyResolution"]["gatewayFamilies"]["duplicate"]=duplicate;
        w.gateway["selected"]["duplicate"]=json!({"model":"claude/claude-sonnet-5-5","routeModel":"other"});
        assert_eq!(w.resolve("claude-sonnet-5-5").unwrap_err(),"ambiguous_exact_gateway_model");
    }
    #[test]
    fn direct_vertex_family_is_not_reclassified_as_rootr() {
        let mut w=fixture();
        w.spec["modelFamilyResolution"]["gatewayFamilies"]["sonnet"]["upstream"]=json!("vertex-direct");
        assert!(w.resolve("claude-sonnet-5-5").is_err());
    }
    #[test]
    fn malformed_head_or_pattern_cannot_mislabel_another_family() {
        let mut w=fixture();
        w.gateway["selected"]["sonnet"]["model"]=json!("claude/claude-haiku-5-5");
        assert_eq!(w.resolve("claude-haiku-5-5").unwrap_err(),"gateway_family_head_invalid");
        let mut w=fixture();
        w.spec["modelFamilyResolution"]["gatewayFamilies"]["sonnet"]["idPattern"]=Value::Null;
        assert_eq!(w.resolve("claude-sonnet-5-5").unwrap_err(),"gateway_family_pattern_missing");
        let mut w=fixture();
        w.spec["modelFamilyResolution"]["gatewayFamilies"]["sonnet"]["idPattern"]=json!("[");
        assert_eq!(w.resolve("claude-sonnet-5-5").unwrap_err(),"gateway_family_pattern_invalid");
    }

}
