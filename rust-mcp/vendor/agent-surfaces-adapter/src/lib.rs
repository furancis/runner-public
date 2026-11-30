//! Runner's host-owned surface binding -> native CLI argv. This crate is not an
//! admission authority: Runner retains identity, freshness, task/effect and
//! scheduler checks, and must serialize each bound CLI session across calls.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fmt, process::Command};

pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}
fn fail<T>(code: &str) -> Result<T> {
    Err(Error(code.into()))
}
fn field<'a>(v: &'a Value, name: &str) -> Result<&'a str> {
    v[name]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 131072 && !s.contains('\0'))
        .ok_or_else(|| Error(format!("missing_or_invalid_{name}")))
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 120
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

/// Construct only from Runner's trusted observation store, never from caller args.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Binding {
    Browser {
        session: String,
        port: u16,
        target_id: String,
        controls: Vec<Control>,
        no_focus_qualified: bool,
    },
    Desktop {
        session: String,
        app: String,
        window_id: String,
        snapshot_id: String,
        controls: Vec<Control>,
    },
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Control {
    pub reference: String,
    pub role: String,
    pub name: String,
    pub sensitive: bool,
}

/// Payload is withheld from Debug output. Runner must withhold it from receipts.
#[derive(Clone, Serialize, Deserialize)]
pub struct Invocation {
    pub program: String,
    pub argv: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
}
impl fmt::Debug for Invocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invocation")
            .field("program", &self.program)
            .field("argument_count", &self.argv.len())
            .field("stdin", &self.stdin.as_ref().map(|_| "<withheld>"))
            .finish()
    }
}
impl Invocation {
    pub fn command(&self) -> Command {
        let mut command = Command::new(&self.program);
        command.args(&self.argv);
        command
    }
}
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Plan {
    /// Read-only precondition; execute and validate before command under SAME lock.
    pub preflight: Option<Invocation>,
    pub expected_target: Option<String>,
    pub command: Invocation,
}
fn invocation(program: &str, argv: Vec<String>) -> Invocation {
    Invocation {
        program: program.into(),
        argv,
        stdin: None,
    }
}
fn desktop_ref(binding: &Binding, args: &Value) -> Result<String> {
    let Binding::Desktop {
        snapshot_id,
        controls,
        ..
    } = binding
    else {
        return fail("desktop_binding_required");
    };
    let reference = field(&args["element"], "ref")?;
    if !reference.starts_with(&format!("@{snapshot_id}:e"))
        || !controls
            .iter()
            .any(|c| c.reference == reference && !c.sensitive)
    {
        return fail("fresh_nonsensitive_qualified_desktop_ref_required");
    }
    Ok(reference.into())
}
fn browser_ref(binding: &Binding, args: &Value) -> Result<String> {
    let Binding::Browser { controls, .. } = binding else {
        return fail("browser_binding_required");
    };
    let role = field(&args["selector"], "role")?;
    let name = field(&args["selector"], "name")?;
    let matches: Vec<_> = controls
        .iter()
        .filter(|c| c.role == role && c.name == name && !c.sensitive)
        .collect();
    if matches.len() != 1 {
        return fail("unique_nonsensitive_observed_selector_required");
    }
    let reference = &matches[0].reference;
    if !reference
        .strip_prefix("@e")
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    {
        return fail("invalid_browser_ref");
    }
    Ok(reference.clone())
}
fn literal(args: &Value) -> Result<String> {
    field(args, "value").map(str::to_owned)
}
fn path(path: Option<&str>) -> Result<String> {
    path.filter(|s| {
        s.starts_with('/')
            && !s.contains('\0')
            && !s.starts_with("/mnt/windows/")
            && !s.ends_with('/')
    })
    .map(str::to_owned)
    .ok_or_else(|| Error("host_owned_linux_capture_path_required".into()))
}

/// `capture_path` is allocated by Runner under its own evidence directory.
/// Paths/programs are never taken from caller arguments. No launch or raw input
/// fallback exists. no_focus_qualified is a host qualification receipt, not an
/// override supplied by the caller.
pub fn plan(
    tool: &str,
    args: &Value,
    binding: &Binding,
    capture_path: Option<&str>,
) -> Result<Plan> {
    match binding {
        Binding::Browser {
            session,
            port,
            target_id,
            no_focus_qualified,
            ..
        } => {
            if !identifier(session)
                || *port == 0
                || target_id.is_empty()
                || !target_id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || b == b'-')
            {
                return fail("invalid_host_browser_binding");
            }
            // Released agent-browser can activate a discarded renderer even on
            // attach. The host must qualify its exact binary before this route.
            if !no_focus_qualified {
                return fail("agent_browser_no_focus_route_unqualified");
            }
            let expected = if tool == "browser_action" {
                &args["expected"]
            } else {
                args
            };
            if ((tool != "browser_tabs" || expected.get("port").is_some())
                && expected["port"].as_u64() != Some(*port as u64))
                || (tool != "browser_tabs" && expected["target_id"].as_str() != Some(target_id))
            {
                return fail("browser_binding_mismatch");
            }
            let base = vec![
                "--json".into(),
                "--session".into(),
                session.clone(),
                "--cdp".into(),
                format!("http://127.0.0.1:{port}"),
                "--pin-tab".into(),
            ];
            let mut command = base.clone();
            match tool {
                "browser_tabs" => command.extend(["tab".into(), "list".into()]),
                "browser_observe" => {
                    if args.get("selectors").is_some() || args.get("max_chars").is_some() {
                        return fail("browser_narrowing_requires_runner_postprocessing");
                    }
                    command.extend(["snapshot".into(), "-i".into()]);
                }
                "browser_screenshot" => {
                    command.extend(["screenshot".into(), path(capture_path)?]);
                    if args["full_page"] == true {
                        command.push("--full".into());
                    }
                }
                "browser_action" => {
                    let action = field(args, "action")?;
                    match action {
                        "navigate" => {
                            let url = literal(args)?;
                            if !(url.starts_with("https://") || url.starts_with("http://")) {
                                return fail("http_navigation_required");
                            }
                            command.extend(["open".into(), url]);
                        }
                        "click" | "hover" | "check" | "uncheck" => {
                            command.extend([action.into(), browser_ref(binding, args)?])
                        }
                        "fill" => command.extend([
                            action.into(),
                            browser_ref(binding, args)?,
                            "--".into(),
                            literal(args)?,
                        ]),
                        "select" => {
                            let value = literal(args)?;
                            if value.starts_with('-') {
                                return fail("browser_select_flag_literal_unsupported");
                            };
                            command.extend([action.into(), browser_ref(binding, args)?, value]);
                        }
                        "scroll_into_view" => {
                            command.extend(["scrollintoview".into(), browser_ref(binding, args)?])
                        }
                        "wait_visible" => command.extend([
                            "wait".into(),
                            browser_ref(binding, args)?,
                            "--state".into(),
                            "visible".into(),
                        ]),
                        // Key, drag, file transfer and two-axis scrolling do not
                        // have identical focus/effect semantics. Never approximate.
                        _ => return fail("browser_action_requires_qualified_semantic_mapping"),
                    }
                }
                _ => return fail("tool_does_not_match_browser_binding"),
            }
            let preflight = if tool == "browser_tabs" {
                None
            } else {
                let mut p = base;
                p.extend(["tab".into(), "list".into()]);
                Some(invocation("agent-browser", p))
            };
            Ok(Plan {
                preflight,
                expected_target: Some(target_id.clone()),
                command: invocation("agent-browser", command),
            })
        }
        Binding::Desktop {
            session,
            app,
            window_id,
            snapshot_id,
            ..
        } => {
            if !identifier(session)
                || !identifier(snapshot_id)
                || app.is_empty()
                || app.contains('\0')
                || window_id.is_empty()
                || window_id.contains('\0')
            {
                return fail("invalid_host_desktop_binding");
            }
            let mut command = vec!["--session".into(), session.clone()];
            let mut stdin = None;
            match tool {
                "computer_windows" => {
                    if args.get("limit").is_some() {
                        return fail("desktop_limit_requires_runner_postprocessing");
                    }
                    command.push("list-windows".into());
                }
                "computer_observe" => {
                    if args.get("control_refs").is_some()
                        || args.get("application_names").is_some()
                        || args.get("max_nodes").is_some()
                    {
                        return fail("desktop_narrowing_requires_runner_postprocessing");
                    }
                    command.extend([
                        "snapshot".into(),
                        "--app".into(),
                        app.clone(),
                        "--window-id".into(),
                        window_id.clone(),
                    ]);
                    if let Some(depth) = args.get("max_depth") {
                        let depth = depth
                            .as_u64()
                            .filter(|d| *d <= 255)
                            .ok_or_else(|| Error("invalid_max_depth".into()))?;
                        command.extend(["--max-depth".into(), depth.to_string()]);
                    }
                }
                "computer_action" => {
                    // Runner must compare its host binding to expected identity
                    // BEFORE planning. A Linux AT-SPI ID is never an HWND.
                    let reference = desktop_ref(binding, args)?;
                    let action = field(args, "action")?;
                    match action {
                        "invoke" => command.extend(["click".into(), reference]),
                        "toggle" | "expand" | "collapse" => {
                            command.extend([action.into(), reference])
                        }
                        "set_value" => {
                            command.extend(["set-value".into(), reference, "--stdin".into()]);
                            stdin = Some(literal(args)?);
                        }
                        "select" => command.extend([
                            "select".into(),
                            reference,
                            "--".into(),
                            literal(args)?,
                        ]),
                        "scroll" => {
                            let direction = literal(args)?;
                            if !["up", "down", "left", "right"].contains(&direction.as_str()) {
                                return fail("invalid_scroll_direction");
                            };
                            command.extend([
                                "scroll".into(),
                                reference,
                                "--direction".into(),
                                direction,
                            ]);
                        }
                        _ => return fail("desktop_action_requires_qualified_semantic_mapping"),
                    }
                }
                "computer_input" => {
                    return fail("raw_input_requires_measured_mapping_and_qualified_adapter");
                }
                _ => return fail("tool_does_not_match_desktop_binding"),
            }
            Ok(Plan {
                preflight: None,
                expected_target: None,
                command: Invocation {
                    program: "agent-desktop".into(),
                    argv: command,
                    stdin,
                },
            })
        }
    }
}

/// Both CLI tools have JSON success flags; preserve structured failures even
/// when the process itself returned zero. Never classify parse failure as success.
pub fn decode(exit_code: i32, stdout: &[u8]) -> Result<Value> {
    if stdout.len() > 8_000_000 {
        return fail("cli_output_limit_exceeded");
    }
    let value: Value =
        serde_json::from_slice(stdout).map_err(|_| Error("invalid_cli_json".into()))?;
    if exit_code != 0 || value["ok"] == false || value["success"] == false {
        return Err(Error(json!({"code":"surface_cli_failed","exit_code":exit_code,"upstream":value.get("error").cloned().unwrap_or(Value::Null)}).to_string()));
    }
    if value["ok"] != true && value["success"] != true {
        return fail("missing_cli_success_flag");
    }
    Ok(value)
}
/// Validate the agent-browser daemon's selected target, without `tab <id>`:
/// upstream tab switching calls Page.bringToFront and is forbidden here.
pub fn validate_preflight(plan: &Plan, envelope: &Value) -> Result<()> {
    let target = plan
        .expected_target
        .as_ref()
        .ok_or_else(|| Error("expected_target_required".into()))?;
    let tabs = envelope["data"]["tabs"]
        .as_array()
        .ok_or_else(|| Error("browser_tab_list_missing".into()))?;
    let active: Vec<_> = tabs.iter().filter(|t| t["active"] == true).collect();
    if active.len() != 1 || active[0]["targetId"].as_str() != Some(target) {
        return fail("browser_session_target_mismatch_no_focus_fallback");
    }
    Ok(())
}
