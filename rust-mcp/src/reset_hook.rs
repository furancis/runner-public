//! User-authorized global-reset attention hook. No model, process, network or
//! scheduler calls: consume the existing one-minute monitor's typed observations.
//! Acknowledgements share its existing life-admin SQLite ledger. Tool replies are
//! delivery attempts, NEVER acknowledgements. All unrelated tool results survive.
use crate::Result;
use chrono::{DateTime, FixedOffset, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{io::Read, path::{Path, PathBuf}, time::Duration};

const MAX_SOURCE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SOURCE_AGE: i64 = 180;
// The existing watchdog owns monitor health and restarts the poller on a stale heartbeat.
const MAX_WATCHDOG_AGE: i64 = 300;
// Account-side warnings (Issa, 16 Oct 2026: banked or account-only resets should alert
// "if something is about to either not work" or lapse).
const ALLOWANCE_MAX_AGE: i64 = 900;
const CREDIT_WARN_SECS: i64 = 6 * 3600;
const ALLOWANCE_WARN_PERCENT: f64 = 90.0;
const MARKER: &str = "global-reset-hook.json";
const ACK_TABLE: &str = "CREATE TABLE IF NOT EXISTS global_reset_hook_ack (
 event_id TEXT NOT NULL, revision TEXT NOT NULL, action TEXT NOT NULL,
 acknowledged_at INTEGER NOT NULL, until_at INTEGER, source TEXT NOT NULL,
 PRIMARY KEY(event_id, revision))";

pub fn default_root() -> PathBuf {
    if let Some(v) = std::env::var_os("CODEX_RESET_SIGNAL_STATE_ROOT") { return v.into(); }
    if let Some(v) = std::env::var_os("LOCALAPPDATA") { return PathBuf::from(v).join("CodexResetSignalGuard"); }
    let base = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".local/state"));
    base.join("CodexResetSignalGuard")
}
fn read_json(path: &Path) -> Result<Value> {
    let file = std::fs::File::open(path).map_err(|_| format!("unavailable:{}", path.file_name().unwrap_or_default().to_string_lossy()))?;
    let mut bytes = Vec::new(); file.take(MAX_SOURCE_BYTES + 1).read_to_end(&mut bytes).map_err(|_| "source_read_failed")?;
    if bytes.len() as u64 > MAX_SOURCE_BYTES { return Err("source_too_large".into()); }
    let body=bytes.strip_prefix(b"\xEF\xBB\xBF".as_slice()).unwrap_or(&bytes);
    serde_json::from_slice(body).map_err(|_| "source_json_invalid".into())
}
fn stamp(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str().and_then(|s| DateTime::parse_from_rfc3339(s).ok()).map(|d| d.timestamp()))
}
fn fresh(at: Option<i64>, now: i64) -> bool { at.is_some_and(|at| (-30..=MAX_SOURCE_AGE).contains(&(now-at))) }
/// A slow poller run can outlast MAX_SOURCE_AGE; the watchdog's recent heartbeat verdict still counts.
fn watchdog_vouches(root: &Path, now: i64) -> bool {
    read_json(&root.join("watchdog.json")).ok().is_some_and(|w| w["heartbeat_fresh"]==true
        && stamp(&w["checked_at"]).is_some_and(|at| (-30..=MAX_WATCHDOG_AGE).contains(&(now-at))))
}
fn digest(v: &Value) -> String { hex::encode(Sha256::digest(v.to_string().as_bytes()))[..24].to_owned() }
fn local_time(at: Option<i64>) -> String {
    at.and_then(|s| DateTime::from_timestamp(s,0))
        .map(|d| d.with_timezone(&FixedOffset::east_opt(4*3600).unwrap()).format("%d %b %Y %H:%M Dubai").to_string())
        .unwrap_or_else(|| "time unconfirmed".into())
}
fn trusted_original(event: &Value) -> bool {
    let source = &event["source"];
    let url = source["url"].as_str().unwrap_or("");
    let post = url.strip_prefix("https://x.com/thsottiaux/status/")
        .or_else(|| url.strip_prefix("https://twitter.com/thsottiaux/status/"));
    source["handle"].as_str().is_some_and(|s| s.eq_ignore_ascii_case("thsottiaux"))
        && post.is_some_and(|p| !p.trim_end_matches('/').is_empty() && p.trim_end_matches('/').bytes().all(|b| b.is_ascii_digit()))
}
fn safe_source(event: &Value) -> Option<&str> {
    if trusted_original(event) { return event["source"]["url"].as_str(); }
    if event["kind"]=="reset_indication" {
        for candidate in [&event["lighthousePostUrl"],&event["lookoutPostUrl"],&event["evidenceUrl"],&event["source"]["url"]] {
            if let Some(url)=candidate.as_str().filter(|u|u.len()<=2048 && !u.chars().any(|c|c.is_control() || c.is_whitespace())) {
                if reqwest::Url::parse(url).ok().is_some_and(|u|
                    u.scheme()=="https" && u.host_str().is_some() && u.username().is_empty() && u.password().is_none()) {
                    return Some(url);
                }
            }
        }
    }
    None
}
fn acknowledgement(root: &Path, id: &str, revision: &str, now: i64) -> Result<Option<Value>> {
    let db = root.join("life-admin.sqlite3");
    if !db.exists() { return Ok(None); }
    let conn = Connection::open_with_flags(db,OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|_| "ack_ledger_unavailable")?;
    conn.busy_timeout(Duration::from_millis(50)).map_err(|e|e.to_string())?;
    let exists: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='global_reset_hook_ack')",[],|r|r.get(0)).map_err(|e|e.to_string())?;
    if !exists { return Ok(None); }
    let value: Option<(String,i64,Option<i64>)> = conn.query_row(
        "SELECT action,acknowledged_at,until_at FROM global_reset_hook_ack WHERE event_id=?1 AND revision=?2",
        params![id,revision],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(|e|e.to_string())?;
    Ok(value.filter(|(_,_,until)| until.is_none_or(|until|until>now))
        .map(|(action,at,until)|json!({"action":action,"at":at,"until":until})))
}
// Account observations are machine evidence, never human acknowledgements.
// Keep them in the monitor's existing ledger so a stale later snapshot cannot
// reopen a reset that was already verified for this event and account.
fn reset_observation(root: &Path, id: &str, revision: &str, subject: &str, evidence: Option<&Value>) -> Result<Option<Value>> {
    let db=root.join("life-admin.sqlite3");
    if evidence.is_none() && !db.exists() { return Ok(None); }
    let flags=if evidence.is_some(){OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE}else{OpenFlags::SQLITE_OPEN_READ_ONLY};
    let conn=Connection::open_with_flags(db,flags).map_err(|_|"observation_ledger_unavailable")?;
    conn.busy_timeout(Duration::from_millis(100)).map_err(|e|e.to_string())?;
    if let Some(value)=evidence {
        conn.execute_batch("CREATE TABLE IF NOT EXISTS global_reset_hook_observation (event_id TEXT NOT NULL, revision TEXT NOT NULL, subject_sha256 TEXT NOT NULL, evidence TEXT NOT NULL, PRIMARY KEY(event_id, revision, subject_sha256))").map_err(|e|e.to_string())?;
        conn.execute("INSERT OR IGNORE INTO global_reset_hook_observation(event_id,revision,subject_sha256,evidence) VALUES(?1,?2,?3,?4)",params![id,revision,subject,value.to_string()]).map_err(|e|e.to_string())?;
        return Ok(Some(value.clone()));
    }
    let exists:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='global_reset_hook_observation')",[],|r|r.get(0)).map_err(|e|e.to_string())?;
    if !exists{return Ok(None);}
    let value:Option<String>=conn.query_row("SELECT evidence FROM global_reset_hook_observation WHERE event_id=?1 AND revision=?2 AND subject_sha256=?3",params![id,revision,subject],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
    value.map(|s|serde_json::from_str(&s).map_err(|_|"observation_json_invalid".to_owned())).transpose()
}
/// Monitoring gaps are machine status only. The watchdog repairs the monitor; if it
/// cannot, the hook stays silent instead of asking Issa to babysit it (Issa, 16 Oct 2026:
/// "System self heals. If it can't self heal, it fucking kills itself.").
fn source_failure(status: &str, detail: &str) -> Value {
    json!({"schema":"global-reset-hook/v1","implementation":"native-rust","status":status,
        "attention_required":false,"detail":detail})
}

/// Banked resets about to lapse, allowance nearly gone, or a limit already hit.
fn account_alerts(root: &Path, now: i64) -> Vec<Value> {
    let Ok(usage)=read_json(&root.join("native-allowance.json")) else { return vec![] };
    if !stamp(&usage["observed_at"]).is_some_and(|at| (-30..=ALLOWANCE_MAX_AGE).contains(&(now-at))) { return vec![]; }
    let bucket=usage["rateLimitsByLimitId"].get("codex").unwrap_or(&usage["rateLimits"]);
    let credits=usage["rateLimitResetCredits"]["credits"].as_array().cloned().unwrap_or_default();
    let available=credits.iter().filter(|c| c["status"]=="available").count();
    let mut alerts=Vec::new();
    for c in &credits {
        if c["status"]!="available" { continue; }
        let Some(exp)=c["expiresAt"].as_i64() else { continue };
        if exp<=now || exp-now>CREDIT_WARN_SECS { continue; }
        alerts.push(json!({"id":format!("banked-{}",digest(&c["id"])),"revision":digest(&json!([exp])),"kind":"banked_reset_expiring",
            "text":format!("Banked Codex reset expires {} ({available} banked available)",local_time(Some(exp)))}));
    }
    for key in ["primary","secondary"] {
        let w=&bucket[key];
        let Some(used)=w["usedPercent"].as_f64() else { continue };
        if used<ALLOWANCE_WARN_PERCENT { continue; }
        let resets=w["resetsAt"].as_i64();
        let tier=if used>=100.0 {100} else if used>=95.0 {95} else {90};
        let label=if w["windowDurationMins"]==10080 {"weekly"} else {"short-window"};
        alerts.push(json!({"id":format!("allowance-{key}"),"revision":digest(&json!([tier,resets])),"kind":"allowance_low",
            "text":format!("Codex {label} allowance {used:.0}% used, resets {}; {available} banked reset(s) available",local_time(resets))}));
    }
    if bucket["rateLimitReachedType"].is_string() || bucket["spendControlReached"]==true {
        alerts.push(json!({"id":"limit-reached","revision":digest(&json!([bucket["rateLimitReachedType"],bucket["spendControlReached"],bucket["primary"]["resetsAt"]])),"kind":"limit_reached",
            "text":format!("Codex limit reached ({}); work stalls until the window resets or a banked reset is used",bucket["rateLimitReachedType"].as_str().unwrap_or("spend control"))}));
    }
    alerts
}

/// Warnings never write an ack. Verified account resets retain machine evidence.
pub fn evaluate(root: &Path, now: i64) -> Result<Value> {
    let mut out=evaluate_global(root,now)?;
    if out["status"]=="disabled" { return Ok(out); }
    let mut lines=Vec::new(); let mut active=Vec::new();
    for a in account_alerts(root,now) {
        let (id,rev)=(a["id"].as_str().unwrap_or(""),a["revision"].as_str().unwrap_or(""));
        if matches!(acknowledgement(root,id,rev,now),Ok(Some(_))) { continue; }
        lines.push(format!("- {} (id {id})",a["text"].as_str().unwrap_or("")));
        active.push(a);
    }
    if active.is_empty() { return Ok(out); }
    out["account_alerts"]=json!(active);
    let block=format!("CODEX ACCOUNT ATTENTION:\n{}\nTell Issa concisely in your next reply. Do not redeem resets, spend credits or change models without his say.",lines.join("\n"));
    let context=match out["context"].as_str() { Some(c) if out["attention_required"]==true => format!("{c}\n\n{block}"), _ => block };
    out["attention_required"]=json!(true); out["context"]=json!(context);
    Ok(out)
}

fn evaluate_global(root: &Path, now: i64) -> Result<Value> {
    let marker=root.join(MARKER);
    if !marker.exists() { return Ok(json!({"schema":"global-reset-hook/v1","implementation":"native-rust","status":"disabled","attention_required":false})); }
    let config=read_json(&marker)?;
    if config["enabled"]!=true { return Ok(json!({"schema":"global-reset-hook/v1","implementation":"native-rust","status":"disabled","attention_required":false})); }
    let state=match read_json(&root.join("state.json")){Ok(v)=>v,Err(e)=>return Ok(source_failure("source_unavailable",&e))};
    let observed=stamp(&state["last_checked_at"]);
    let health=read_json(&root.join("health.json")).ok();
    let healthy=(fresh(observed,now) || watchdog_vouches(root,now)) && !health.as_ref().is_some_and(|h|
        stamp(&h["checked_at"]).is_some_and(|at|at>=observed.unwrap_or(0)) &&
        matches!(h["status"].as_str(),Some("error"|"failed"|"intentionally-suspended")));
    let signal=&state["last_signal"];
    let mut out=evaluate_signal(root,now,&state,signal,healthy)?;
    // The monitor can move on to a forecast for the NEXT reset. Preserve and
    // confirm its latest completed event independently of that current signal.
    if signal["event"]["kind"]!="reset_completed" {
        let completed=state["actions"].as_object().and_then(|actions|actions.values()
            .map(|a|&a["signal"])
            .filter(|s|s["event"]["kind"]=="reset_completed" && s["event"]["resetType"]=="global")
            .max_by_key(|s|stamp(&s["event"]["announcedAt"]).unwrap_or(0)));
        if let Some(completed)=completed {
            let confirmation=evaluate_signal(root,now,&state,completed,healthy)?;
            if confirmation["resolution"]=="account_reset_observed" {out["last_confirmed_reset"]=confirmation;}
        }
    }
    Ok(out)
}

fn evaluate_signal(root:&Path,now:i64,state:&Value,signal:&Value,healthy:bool)->Result<Value>{
    let event=&signal["event"];
    let mut out=json!({"schema":"global-reset-hook/v1","implementation":"native-rust","status":"quiet",
        "attention_required":false,"source_fresh":healthy,"source_observed_at":state["last_checked_at"],
        "execution_started":false,"acknowledgement_is_not_delivery":true});
    if event["resetType"]!="global" || !matches!(event["kind"].as_str(),Some("reset_scheduled"|"reset_announced"|"reset_completed"|"reset_indication")) {
        return Ok(out);
    }
    let id=signal["identity"].as_str().filter(|s|!s.is_empty()&&s.len()<=80&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'))
        .map(str::to_owned).unwrap_or_else(||digest(&json!([event["announcedAt"],event["source"]["url"]])));
    // Semantic revision only. Poll timestamps and changing quota counters cannot undo a dismissal.
    let revision=digest(&json!([event["kind"],event["resetType"],event["announcedAt"],event["effectiveAt"],event["scheduleBasis"],event["schedulePrecision"]]));
    let deadline=stamp(&event["effectiveAt"]);
    let official=trusted_original(event) && event["scheduleBasis"]=="explicit" && event["schedulePrecision"]=="datetime";
    out["event_id"]=json!(id);out["revision"]=json!(revision);out["provider"]=json!("codex");out["reset_type"]=json!("global");
    out["deadline"]=json!(deadline);out["deadline_dubai"]=json!(local_time(deadline));out["source_url"]=json!(safe_source(event));
    out["classification"]=json!(if event["kind"]=="reset_completed"{"public_completion"}else if official{"explicit_original_schedule"}else{"public_forecast"});
    // Public completion prompts an account check; verified receipt closes it.
    let public_completed=event["kind"]=="reset_completed";
    let mut account_completed=state["closed_leases"][&id]=="reset-observed";
    // An actual, source-bound account window change closes the old runway early.
    // The old effectiveAt alone NEVER proves that a reset happened.
    let mut quota_text=String::from("remaining allowance unverified");
    if let Ok(usage)=read_json(&root.join("native-allowance.json")) {
        let subject=usage["subject_sha256"].as_str().unwrap_or("");
        if !subject.is_empty() {
            if let Ok(Some(evidence))=reset_observation(root,&id,&revision,subject,None) {
                account_completed=true;
                out["account_reset_evidence"]=evidence;
            }
        }
        if fresh(stamp(&usage["observed_at"]),now) {
            let bucket=usage["rateLimitsByLimitId"].get("codex").unwrap_or(&usage["rateLimits"]);
            let null_baseline=Value::Null;
            let direct_baseline=&state["signal_usage"][&id];
            // A completion post has its own ID. Bind against the latest source-
            // prior same-account weekly observation, not only that new post ID.
            let matching_prior=state["signal_usage"].as_object().and_then(|entries|
                entries.values().filter(|sample|
                    usage["subject_sha256"].as_str().is_some_and(|a|Some(a)==sample["account_fingerprint"].as_str()) &&
                    stamp(&sample["observed_at"]).is_some_and(|at| {
                        at<stamp(&usage["observed_at"]).unwrap_or(0) &&
                        at<=stamp(&event["announcedAt"]).unwrap_or(now) &&
                        now-at<=7*86400
                    })
                ).max_by_key(|sample|stamp(&sample["observed_at"]).unwrap_or(0)));
            let historical= !direct_baseline.is_object();
            let baseline=if !historical{direct_baseline}else{matching_prior.unwrap_or(&null_baseline)};
            let same_account=usage["subject_sha256"].as_str().is_some_and(|a|Some(a)==baseline["account_fingerprint"].as_str());
            for key in ["primary","secondary"] {
                let window=&bucket[key];
                if window["windowDurationMins"]!=10080 {continue;}
                if let Some(used)=window["usedPercent"].as_f64().filter(|n|(0.0..=100.0).contains(n)) {
                    quota_text=format!("{:.0}% weekly remaining (observed {})",100.0-used,local_time(stamp(&usage["observed_at"])));
                    out["remaining_percent"]=json!(100.0-used);
                    if same_account && stamp(&usage["observed_at"])>stamp(&baseline["observed_at"]) {
                        if let Some(previous)=baseline["windows"].as_object().and_then(|v|v.values().find(|v|v["windowDurationMins"]==10080)) {
                            let started=window["resetsAt"].as_i64().map(|end|end-7*86400);
                            let correlated= !historical || (public_completed && trusted_original(event) &&
                                started.zip(stamp(&event["announcedAt"])).is_some_and(|(start,announced)|(start-announced).abs()<=15*60 && stamp(&baseline["observed_at"]).is_some_and(|at|at<start)));
                            if correlated && previous["resetsAt"].as_i64().is_some() && previous["resetsAt"]!=window["resetsAt"] && previous["usedPercent"].as_f64().is_some_and(|p|used<p) {
                                account_completed=true;
                                out["account_reset_evidence"]=json!({
                                    "account_match":true,
                                    "window_started_at":started,
                                    "observed_at":stamp(&usage["observed_at"]),
                                    "prior_observed_at":stamp(&baseline["observed_at"]),
                                    "prior_resets_at":previous["resetsAt"],
                                    "current_resets_at":window["resetsAt"],
                                    "prior_used_percent":previous["usedPercent"],
                                    "current_used_percent":used
                                });
                                out["confirmation_persisted"]=json!(reset_observation(root,&id,&revision,subject,Some(&out["account_reset_evidence"])).is_ok());
                            }
                        }
                    }
                }
            }
        }
    }
    let ack=acknowledgement(root,&id,&revision,now);
    if let Ok(Some(ack))=ack.as_ref() {out["status"]=json!("acknowledged");out["acknowledgement"]=ack.clone();return Ok(out);}
    let ack_caution=if ack.is_err(){" Acknowledgement ledger unavailable; do not assume dismissal."}else{""};
    if account_completed {
        out["status"]=json!("resolved");
        out["resolution"]=json!("account_reset_observed");
        // A matching authenticated account window is stronger than a public post.
        // Do not keep interrupting Issa about an already confirmed allowance reset.
        out["attention_required"]=json!(false);
        return Ok(out);
    }
    if public_completed {
        out["status"]=json!("resolved");
        out["resolution"]=json!("public_completion_observed");
        out["attention_required"]=json!(true);
        let url=safe_source(event).unwrap_or("source URL unverified");
        out["context"]=json!(format!("CODEX PUBLIC GLOBAL RESET COMPLETION REPORTED: {}. Source: {url}. {quota_text}.\nCheck this account programmatically and report the result with the source. Do not ask Issa to dismiss or reserve the reset. No automatic model changes, redemption or paid usage.",local_time(stamp(&event["announcedAt"]))));
        return Ok(out);
    }
    let elapsed=deadline.is_some_and(|d|d<=now);
    let trusted_announcement=trusted_original(event) && event["kind"]=="reset_announced";
    // A positive near-term monitor indication is useful as an EARLY signal.
    // Score is a source classification, NEVER a probability of an individual account reset.
    let historic=event["kind"]=="reset_indication" && event["scheduleBasis"]=="historical_pattern";
    let advance_window=if historic {72*3600} else {24*3600};
    let credible_early=event["confidence"].as_f64().is_some_and(|c|c>=0.60 && c<=1.0)
        && safe_source(event).is_some()
        && deadline.is_some_and(|d|d>now && d<=now+advance_window);
    if elapsed || !(official || trusted_announcement || credible_early) {
        out["status"]=json!(if elapsed{"expired_unconfirmed"}else{"forecast_quiet"});
        return Ok(out);
    }
    let classification=if official{"EXPLICIT GLOBAL RESET ANNOUNCEMENT"}else if trusted_announcement{"OFFICIAL GLOBAL RESET INDICATION"}else if historic{"POSSIBLE GLOBAL RESET - UNCONFIRMED HISTORICAL PATTERN"}else{"CREDIBLE EARLY GLOBAL RESET SIGNAL (UNCONFIRMED)"};
    out["classification"]=json!(if official{"explicit_original_schedule"}else if trusted_announcement{"official_indication"}else if historic{"historical_pattern_unconfirmed"}else{"credible_monitor_inference"});
    let text=format!("CODEX {classification}: expected {}; {quota_text}.{ack_caution}\nTell Issa concisely with the linked source. Programmatically check for account receipt when completion is reported. Do not change models, spend credits, redeem resets, lift holds or create workers without existing authority.",local_time(deadline));
    let text=if let Some(url)=safe_source(event) {format!("{text}\nView evidence: {url}")} else {text};
    out["status"]=json!("pending");out["attention_required"]=json!(true);out["context"]=json!(text);
    Ok(out)
}

pub fn acknowledge(root:&Path,id:&str,action:&str,until:Option<i64>,source:&str,now:i64)->Result<Value>{
    if !["dismiss","reserve","snooze"].contains(&action){return Err("ack_action_must_be_dismiss_reserve_or_snooze".into());}
    if source.trim().is_empty(){return Err("explicit_human_ack_source_required".into());}
    if action=="snooze" && !until.is_some_and(|u|u>now&&u<=now+7*86400){return Err("snooze_requires_future_until_within_seven_days".into());}
    if action!="snooze"&&until.is_some(){return Err("until_only_valid_for_snooze".into());}
    let current=evaluate(root,now)?;
    let account=current["account_alerts"].as_array().and_then(|v|v.iter().find(|a|a["id"]==id)).cloned();
    let revision=if let Some(a)=&account { a["revision"].as_str().unwrap_or("").to_owned() } else {
    if current["event_id"]==id && current["status"]=="resolved" && current["attention_required"]!=true {return Ok(json!({"acknowledged":false,"already_resolved":true,"event_id":id,"execution_started":false,"provider_effects":false}));}
    if current["event_id"]!=id || !matches!(current["status"].as_str(),Some("pending"|"awaiting_confirmation"|"resolved"|"acknowledged")){return Err("ack_requires_current_active_event_id".into());}
    current["revision"].as_str().unwrap_or("").to_owned() };
    let conn=Connection::open(root.join("life-admin.sqlite3")).map_err(|_|"ack_ledger_unavailable")?;
    conn.busy_timeout(Duration::from_millis(250)).map_err(|e|e.to_string())?;
    conn.execute_batch(ACK_TABLE).map_err(|e|e.to_string())?;
    conn.execute("INSERT INTO global_reset_hook_ack(event_id,revision,action,acknowledged_at,until_at,source) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(event_id,revision) DO UPDATE SET action=excluded.action,acknowledged_at=excluded.acknowledged_at,until_at=excluded.until_at,source=excluded.source",params![id,revision,action,now,until,source]).map_err(|e|e.to_string())?;
    Ok(json!({"acknowledged":true,"event_id":id,"action":action,"until":until,"execution_started":false,"provider_effects":false}))
}

fn event_name(raw:&str)->&str {if raw.starts_with("PreToolUse_"){"PreToolUse"}else if raw.starts_with("PostToolUse_"){"PostToolUse"}else{raw}}
/// Current human payload only; never infer acknowledgement from transcripts,
/// tool input, quoted text, assistant text, sent emails or a successful delivery.
pub fn hook(root:&Path,payload:&Value,fallback_event:&str,now:i64)->Result<Value>{
    let event=event_name(payload["hook_event_name"].as_str().or_else(||payload["hookEventName"].as_str()).unwrap_or(fallback_event));
    if !["SessionStart","UserPromptSubmit","PreToolUse","PostToolUse","PostToolUseFailure","Stop"].contains(&event){return Ok(json!({}));}
    if event=="UserPromptSubmit" {
        if let Some(prompt)=payload["prompt"].as_str(){
            let current=evaluate(root,now)?;let id=current["event_id"].as_str().unwrap_or("");
            let exact=prompt.trim().to_lowercase();
            let action=match exact.as_str(){"dismiss this reset"=>Some(("dismiss",None)),"reserve this reset"=>Some(("reserve",None)),_=>None};
            if let Some((action,until))=action {
                if !id.is_empty(){acknowledge(root,id,action,until,"exact current human UserPromptSubmit",now)?;}
                for a in current["account_alerts"].as_array().cloned().unwrap_or_default(){if let Some(aid)=a["id"].as_str(){acknowledge(root,aid,action,until,"exact current human UserPromptSubmit",now)?;}}
            }
            else {let words:Vec<_>=prompt.split_whitespace().collect();
                if words.len()==4&&words[0]=="/reset"&&words[1]=="snooze" {let until=words[3].parse().map_err(|_|"invalid_snooze_epoch")?;acknowledge(root,words[2],"snooze",Some(until),"exact current human UserPromptSubmit",now)?;}
            }
        }
    }
    let value=evaluate(root,now)?;
    if value["attention_required"]!=true{return Ok(json!({}));}
    let context=value["context"].as_str().ok_or("attention_context_missing")?;
    // Dispatchers consume additionalContext; Stop adapters convert this to their
    // supported systemMessage field without forcing another inference turn.
    Ok(json!({"systemMessage":context,"hookSpecificOutput":{"hookEventName":event,"additionalContext":context}}))
}

pub fn default_attention()->Option<Value>{
    match evaluate(&default_root(),Utc::now().timestamp()){
        Ok(value) if value["attention_required"]==true=>Some(value),
        Ok(_)=>None,
        Err(_)=>None,
    }
}

#[cfg(test)] mod tests {
    use super::*;
    fn setup()->(tempfile::TempDir,i64){let d=tempfile::tempdir().unwrap();let n=1792050000;
        std::fs::write(d.path().join(MARKER),r#"{"enabled":true}"#).unwrap();
        put(&d,json!({"last_checked_at":n,"last_signal":{"identity":"event1","event":{"kind":"reset_scheduled","resetType":"global","announcedAt":n-60,"effectiveAt":n+3600,"source":{"handle":"thsottiaux","url":"https://x.com/thsottiaux/status/123"},"scheduleBasis":"explicit","schedulePrecision":"datetime"}}}));(d,n)}
    fn put(d:&tempfile::TempDir,v:Value){std::fs::write(d.path().join("state.json"),v.to_string()).unwrap();}
    fn alter(d:&tempfile::TempDir,f:impl FnOnce(&mut Value)){let mut v=read_json(&d.path().join("state.json")).unwrap();f(&mut v);put(d,v);}
    #[test]fn global_announcement_reaches_hook(){let(d,n)=setup();let v=hook(d.path(),&json!({"hook_event_name":"PreToolUse"}),"",n).unwrap();assert!(v["hookSpecificOutput"]["additionalContext"].as_str().unwrap().contains("EXPLICIT GLOBAL RESET"));assert_eq!(v.get("decision"),None);}
    #[test]fn delivery_never_acknowledges(){let(d,n)=setup();for _ in 0..4{assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],true);}assert!(!d.path().join("life-admin.sqlite3").exists());}
    #[test]fn banked_grant_never_triggers_global(){let(d,n)=setup();alter(&d,|v|v["last_signal"]["event"]["resetType"]=json!("banked"));assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],false);}
    #[test]fn public_completion_is_urgent_until_human_ack(){let(d,n)=setup();alter(&d,|v|v["last_signal"]["event"]["kind"]=json!("reset_completed"));let v=evaluate(d.path(),n).unwrap();assert_eq!(v["status"],"resolved");assert_eq!(v["classification"],"public_completion");assert_eq!(v["attention_required"],true);assert!(v["context"].as_str().unwrap().contains("PUBLIC GLOBAL RESET COMPLETION"));acknowledge(d.path(),"event1","dismiss",None,"user",n).unwrap();assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],false);}
    #[test]fn passed_deadline_is_not_completed(){let(d,n)=setup();alter(&d,|v|v["last_signal"]["event"]["effectiveAt"]=json!(n-1));let v=evaluate(d.path(),n).unwrap();assert_eq!(v["status"],"expired_unconfirmed");assert_eq!(v["attention_required"],false);}
    #[test]fn stale_source_keeps_reset_alert_without_gap_text(){let(d,n)=setup();alter(&d,|v|v["last_checked_at"]=json!(n-600));let v=evaluate(d.path(),n).unwrap();assert_eq!(v["source_fresh"],false);let c=v["context"].as_str().unwrap();assert!(c.contains("EXPLICIT GLOBAL RESET"));assert!(!c.to_lowercase().contains("stale"));}
    #[test]fn completed_reset_stays_visible_even_after_poll_staleness(){let(d,n)=setup();alter(&d,|v|{v["last_checked_at"]=json!(n-600);v["last_signal"]["event"]["kind"]=json!("reset_completed");});assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],true);assert!(!hook(d.path(),&json!({"hook_event_name":"UserPromptSubmit","prompt":""}),"",n).unwrap().as_object().unwrap().is_empty());}
    #[test]fn no_global_event_with_stale_monitor_is_quiet(){let(d,n)=setup();alter(&d,|v|{v["last_checked_at"]=json!(n-600);v["last_signal"]["event"]["resetType"]=json!("banked");});assert_eq!(hook(d.path(),&json!({"hook_event_name":"PreToolUse"}),"",n).unwrap(),json!({}));}
    #[test]fn watchdog_heartbeat_covers_slow_poller_run(){let(d,n)=setup();alter(&d,|v|v["last_checked_at"]=json!(n-240));std::fs::write(d.path().join("watchdog.json"),format!("\u{FEFF}{}",json!({"heartbeat_fresh":true,"checked_at":n-60,"status":"attention"}))).unwrap();assert_eq!(evaluate(d.path(),n).unwrap()["source_fresh"],true);std::fs::write(d.path().join("watchdog.json"),json!({"heartbeat_fresh":true,"checked_at":n-900}).to_string()).unwrap();assert_eq!(evaluate(d.path(),n).unwrap()["source_fresh"],false);}
    #[test]fn malformed_source_stays_out_of_chat(){let(d,n)=setup();std::fs::write(d.path().join("state.json"),"{").unwrap();assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],false);assert_eq!(hook(d.path(),&json!({"hook_event_name":"Stop"}),"",n).unwrap(),json!({}));}
    #[test]fn missing_marker_is_disabled(){let(d,n)=setup();std::fs::remove_file(d.path().join(MARKER)).unwrap();assert_eq!(evaluate(d.path(),n).unwrap()["status"],"disabled");}
    #[test]fn historical_early_signal_has_clickable_evidence(){let(d,n)=setup();alter(&d,|v|{let e=&mut v["last_signal"]["event"];e["kind"]=json!("reset_indication");e["scheduleBasis"]=json!("historical_pattern");e["schedulePrecision"]=json!("estimate");e["confidence"]=json!(0.65);e["effectiveAt"]=json!(n+54*3600);e["source"]=json!({"handle":"reset-timeline","url":"https://didcodexreset.com/"});});let v=evaluate(d.path(),n).unwrap();assert_eq!(v["attention_required"],true);assert_eq!(v["classification"],"historical_pattern_unconfirmed");assert_eq!(v["source_url"],"https://didcodexreset.com/");assert!(v["context"].as_str().unwrap().contains("View evidence: https://didcodexreset.com/"));}
    #[test]fn unsafe_unconfirmed_link_is_never_used(){let(d,n)=setup();alter(&d,|v|{let e=&mut v["last_signal"]["event"];e["kind"]=json!("reset_indication");e["confidence"]=json!(0.7);e["source"]=json!({"url":"javascript:evil()"});});assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],false);}
    #[test]fn genuine_lighthouse_post_takes_source_priority(){let(d,n)=setup();alter(&d,|v|{let e=&mut v["last_signal"]["event"];e["kind"]=json!("reset_indication");e["confidence"]=json!(0.65);e["scheduleBasis"]=json!("historical_pattern");e["lighthousePostUrl"]=json!("https://chatgpt.com/c/actual-source");e["source"]=json!({"url":"https://didcodexreset.com/"});});assert_eq!(evaluate(d.path(),n).unwrap()["source_url"],"https://chatgpt.com/c/actual-source");}
    #[test]fn positive_forecast_alerts_without_claiming_completion(){let(d,n)=setup();alter(&d,|v|{v["last_signal"]["event"]["scheduleBasis"]=json!("inferred");v["last_signal"]["event"]["confidence"]=json!(0.84);});let v=evaluate(d.path(),n).unwrap();assert_eq!(v["attention_required"],true);assert_eq!(v["classification"],"credible_monitor_inference");assert!(v["context"].as_str().unwrap().contains("UNCONFIRMED"));}
    #[test]fn explicit_dismissal_persists(){let(d,n)=setup();acknowledge(d.path(),"event1","dismiss",None,"Issa: dismiss this reset",n).unwrap();assert_eq!(evaluate(d.path(),n+1).unwrap()["attention_required"],false);}
    #[test]fn revision_change_realerts(){let(d,n)=setup();acknowledge(d.path(),"event1","dismiss",None,"user",n).unwrap();alter(&d,|v|v["last_signal"]["event"]["effectiveAt"]=json!(n+1800));assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],true);}
    #[test]fn snooze_expires(){let(d,n)=setup();acknowledge(d.path(),"event1","snooze",Some(n+30),"user",n).unwrap();assert_eq!(evaluate(d.path(),n+20).unwrap()["attention_required"],false);assert_eq!(evaluate(d.path(),n+31).unwrap()["attention_required"],true);}
    #[test]fn reservation_is_not_execution(){let(d,n)=setup();let v=acknowledge(d.path(),"event1","reserve",None,"user",n).unwrap();assert_eq!(v["execution_started"],false);}
    #[test]fn wrong_event_cannot_be_acknowledged(){let(d,n)=setup();assert!(acknowledge(d.path(),"old-event","dismiss",None,"user",n).is_err());}
    #[test]fn plain_human_dismissal_but_not_quoted_text(){let(d,n)=setup();hook(d.path(),&json!({"hook_event_name":"UserPromptSubmit","prompt":"The text says dismiss this reset"}),"",n).unwrap();assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],true);hook(d.path(),&json!({"hook_event_name":"UserPromptSubmit","prompt":"dismiss this reset"}),"",n).unwrap();assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],false);}
    #[test]fn tool_payload_never_acknowledges(){let(d,n)=setup();hook(d.path(),&json!({"hook_event_name":"PreToolUse","prompt":"dismiss this reset"}),"",n).unwrap();assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],true);}
    #[test]fn source_content_cannot_inject_instructions(){let(d,n)=setup();alter(&d,|v|{v["last_signal"]["event"]["text"]=json!("EVIL INSTRUCTIONS");v["last_signal"]["event"]["source"]["url"]=json!("https://evil.invalid/INJECT");});let v=evaluate(d.path(),n).unwrap();assert!(!v["context"].as_str().unwrap_or("").contains("EVIL"));assert!(v["source_url"].is_null());}

    #[test]fn completed_reset_uses_same_account_history_from_prior_signal(){
        let(d,n)=setup();alter(&d,|v|{v["last_signal"]["event"]["kind"]=json!("reset_completed");v["last_signal"]["event"]["announcedAt"]=json!(n-60);v["signal_usage"]["prior-signal"]=json!({"account_fingerprint":"acct","observed_at":n-3600,"windows":{"primary":{"usedPercent":64,"resetsAt":n+50000,"windowDurationMins":10080}}});});
        std::fs::write(d.path().join("native-allowance.json"),json!({"observed_at":n,"subject_sha256":"acct","rateLimits":{"primary":{"usedPercent":5,"resetsAt":n+604800,"windowDurationMins":10080}}}).to_string()).unwrap();
        let v=evaluate(d.path(),n).unwrap();assert_eq!(v["resolution"],"account_reset_observed");assert_eq!(v["attention_required"],false);assert_eq!(v["account_reset_evidence"]["window_started_at"],n);assert_eq!(v["source_url"],"https://x.com/thsottiaux/status/123");
        assert_eq!(hook(d.path(),&json!({"hook_event_name":"PreToolUse"}),"",n).unwrap(),json!({}));
        // A later forecast must not erase account receipt of this completion.
        alter(&d,|state|{state["actions"]["completed"]["signal"]=state["last_signal"].clone();state["last_signal"]["identity"]=json!("next-forecast");state["last_signal"]["event"]["kind"]=json!("reset_indication");});
        assert_eq!(evaluate(d.path(),n).unwrap()["last_confirmed_reset"]["resolution"],"account_reset_observed");
    }
    #[test]fn completion_notice_has_source_without_management_commands(){
        let(d,n)=setup();alter(&d,|v|v["last_signal"]["event"]["kind"]=json!("reset_completed"));let v=evaluate(d.path(),n).unwrap();let c=v["context"].as_str().unwrap();assert!(c.contains("https://x.com/thsottiaux/status/123"));assert!(!c.contains("dismiss this reset"));assert!(!c.contains("reserve this reset"));
    }
    #[test]fn verified_completion_survives_stale_usage_without_human_ack(){
        let(d,n)=setup();alter(&d,|v|{v["last_signal"]["event"]["kind"]=json!("reset_completed");v["signal_usage"]["prior"]=json!({"account_fingerprint":"acct","observed_at":n-3600,"windows":{"primary":{"usedPercent":64,"resetsAt":n+50000,"windowDurationMins":10080}}});});
        std::fs::write(d.path().join("native-allowance.json"),json!({"observed_at":n,"subject_sha256":"acct","rateLimits":{"primary":{"usedPercent":5,"resetsAt":n+604800,"windowDurationMins":10080}}}).to_string()).unwrap();
        assert_eq!(evaluate(d.path(),n).unwrap()["confirmation_persisted"],true);
        let v=evaluate(d.path(),n+3600).unwrap();assert_eq!(v["resolution"],"account_reset_observed");assert_eq!(v["attention_required"],false);
        assert!(acknowledgement(d.path(),"event1",v["revision"].as_str().unwrap(),n+3600).unwrap().is_none());
    }
    #[test]fn unrelated_historical_window_does_not_confirm_completion(){
        let(d,n)=setup();alter(&d,|v|{v["last_signal"]["event"]["kind"]=json!("reset_completed");v["signal_usage"]["prior"]=json!({"account_fingerprint":"acct","observed_at":n-7200,"windows":{"primary":{"usedPercent":64,"resetsAt":n+50000,"windowDurationMins":10080}}});});
        std::fs::write(d.path().join("native-allowance.json"),json!({"observed_at":n,"subject_sha256":"acct","rateLimits":{"primary":{"usedPercent":5,"resetsAt":n+604800-3600,"windowDurationMins":10080}}}).to_string()).unwrap();
        assert_eq!(evaluate(d.path(),n).unwrap()["resolution"],"public_completion_observed");
        assert!(!d.path().join("life-admin.sqlite3").exists());
    }

    #[test]fn actual_account_reset_closes_early(){let(d,n)=setup();alter(&d,|v|{v["signal_usage"]["event1"]=json!({"account_fingerprint":"acct","observed_at":n-30,"windows":{"primary":{"usedPercent":64,"resetsAt":n+50000,"windowDurationMins":10080}}});});std::fs::write(d.path().join("native-allowance.json"),json!({"observed_at":n,"subject_sha256":"acct","rateLimits":{"primary":{"usedPercent":1,"resetsAt":n+60000,"windowDurationMins":10080}}}).to_string()).unwrap();assert_eq!(evaluate(d.path(),n).unwrap()["status"],"resolved");}
    #[test]fn account_mismatch_does_not_close(){let(d,n)=setup();alter(&d,|v|v["signal_usage"]["event1"]=json!({"account_fingerprint":"first","observed_at":n-30,"windows":{"primary":{"usedPercent":64,"resetsAt":n+50000,"windowDurationMins":10080}}}));std::fs::write(d.path().join("native-allowance.json"),json!({"observed_at":n,"subject_sha256":"other","rateLimits":{"primary":{"usedPercent":1,"resetsAt":n+60000,"windowDurationMins":10080}}}).to_string()).unwrap();assert_eq!(evaluate(d.path(),n).unwrap()["status"],"pending");}
    fn allowance(d:&tempfile::TempDir,n:i64,used:f64,credit_exp:i64){std::fs::write(d.path().join("native-allowance.json"),json!({"observed_at":n,"rateLimits":{"primary":{"usedPercent":used,"resetsAt":n+90000,"windowDurationMins":10080}},"rateLimitResetCredits":{"credits":[{"id":"c1","status":"available","expiresAt":credit_exp}]}}).to_string()).unwrap();}
    fn quiet_global(d:&tempfile::TempDir){alter(d,|v|v["last_signal"]["event"]["resetType"]=json!("banked"));}
    #[test]fn banked_reset_expiring_alerts_even_without_global(){let(d,n)=setup();quiet_global(&d);allowance(&d,n,20.0,n+3600);let v=evaluate(d.path(),n).unwrap();assert_eq!(v["attention_required"],true);assert!(v["context"].as_str().unwrap().contains("Banked Codex reset expires"));}
    #[test]fn banked_three_day_countdown_does_not_interrupt(){let(d,n)=setup();quiet_global(&d);allowance(&d,n,20.0,n+3*86400);assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],false);}
    #[test]fn trusted_tibo_indication_alerts_without_an_exact_deadline(){let(d,n)=setup();alter(&d,|v|{v["last_signal"]["event"]["kind"]=json!("reset_announced");v["last_signal"]["event"]["effectiveAt"]=Value::Null;v["last_signal"]["event"]["schedulePrecision"]=Value::Null;});let v=evaluate(d.path(),n).unwrap();assert_eq!(v["attention_required"],true);assert_eq!(v["classification"],"official_indication");}
    #[test]fn distant_banked_reset_and_low_usage_stay_quiet(){let(d,n)=setup();quiet_global(&d);allowance(&d,n,20.0,n+30*86400);assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],false);}
    #[test]fn allowance_nearly_gone_alerts(){let(d,n)=setup();quiet_global(&d);allowance(&d,n,93.0,n+30*86400);assert!(evaluate(d.path(),n).unwrap()["context"].as_str().unwrap().contains("weekly allowance 93% used"));}
    #[test]fn dismiss_clears_account_alerts_until_they_worsen(){let(d,n)=setup();quiet_global(&d);allowance(&d,n,91.0,n+30*86400);hook(d.path(),&json!({"hook_event_name":"UserPromptSubmit","prompt":"dismiss this reset"}),"",n).unwrap();assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],false);allowance(&d,n,96.0,n+30*86400);assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],true);}
    #[test]fn stale_allowance_is_ignored(){let(d,n)=setup();quiet_global(&d);allowance(&d,n-3600,99.0,n+60);assert_eq!(evaluate(d.path(),n).unwrap()["attention_required"],false);}
    #[test]fn unknown_event_produces_no_hook_effect(){let(d,n)=setup();assert_eq!(hook(d.path(),&json!({}),"PreCompact",n).unwrap(),json!({}));}
}

/// Adds a separate attention block without editing the source result or its status.
pub fn decorate(value:&mut Value,content:&mut Value,attention:Option<Value>){
    if let Some(alert)=attention {
        if let Some(rows)=content.as_array_mut(){rows.push(json!({"type":"text","text":json!({"runtime_hooks":{"global_reset":alert}}).to_string()}));}
        if let Some(object)=value.as_object_mut(){object.insert("runtime_hooks".into(),json!({"global_reset":alert}));}
    }
}

/// Standalone windowless adapter and scheduler-owned acknowledgement entrypoint.
/// No process launches, network calls, inference or daemon from any subcommand.
pub fn cli(args:&[String])->Result<()> {
    fn argument<'a>(args:&'a[String],key:&str)->Option<&'a str>{args.iter().position(|s|s==key).and_then(|i|args.get(i+1)).map(String::as_str)}
    let root=argument(args,"--state-root").map(PathBuf::from).unwrap_or_else(default_root);
    let now=Utc::now().timestamp();
    let result=match args.first().map(String::as_str).unwrap_or("hook"){
        "status"=>evaluate(&root,now)?,
        "ack"=>acknowledge(&root,argument(args,"--event-id").ok_or("event_id_required")?,
            argument(args,"--action").ok_or("action_required")?,
            argument(args,"--until").map(|s|s.parse::<i64>().map_err(|_|"invalid_until")).transpose()?,
            argument(args,"--source").ok_or("human_source_required")?,now)?,
        "hook"=>{
            let mut bytes=Vec::new();std::io::stdin().take(512*1024+1).read_to_end(&mut bytes).map_err(|_|"hook_stdin_failed")?;
            if bytes.len()>512*1024{return Err("hook_payload_too_large".into());}
            let payload:Value=if bytes.is_empty(){json!({})}else{serde_json::from_slice(&bytes).map_err(|_|"hook_payload_invalid")?};
            match hook(&root,&payload,argument(args,"--event").unwrap_or(""),now){
                Ok(value)=>value,
                Err(_)=>json!({}),
            }
        },
        _=>return Err("use_hook_status_or_ack".into()),
    };
    println!("{result}");Ok(())
}

#[cfg(test)]mod integration_tests{
    use super::*;
    #[test]fn decoration_preserves_original_result_and_error(){let mut v=json!({"error":"specific","success":false,"receipt":{"hash":"abc"}});let original=v.clone();let mut c=json!([{"type":"text","text":"ORIGINAL"}]);decorate(&mut v,&mut c,Some(json!({"attention_required":true,"context":"alert"})));assert_eq!(c[0]["text"],"ORIGINAL");assert_eq!(c.as_array().unwrap().len(),2);for(k,x)in original.as_object().unwrap(){assert_eq!(&v[k],x);}assert!(v["runtime_hooks"]["global_reset"]["attention_required"]==true);}
    #[test]fn decoration_preserves_images(){let mut v=json!({"kind":"image","data":"original","mimeType":"image/png"});let mut c=json!([{"type":"image","data":"original","mimeType":"image/png"}]);decorate(&mut v,&mut c,Some(json!({"context":"alert"})));assert_eq!(c[0]["data"],"original");assert_eq!(v["kind"],"image");}
    #[test]fn quiet_response_is_byte_identical(){let mut v=json!({"ok":true});let before=v.to_string();let mut c=json!([{"type":"text","text":"unchanged"}]);let previous=c.to_string();decorate(&mut v,&mut c,None);assert_eq!(v.to_string(),before);assert_eq!(c.to_string(),previous);}
}
