# Runner agent surface adapter

Standalone Rust command mapper; it does not change Runner or grant desktop input.
Source contracts: Runner `rust-mcp/src/tools.json`, `server.rs`, `surfaces.rs`;
agent-browser 0.41.2 and agent-desktop 1.2.0 (upstream Linux AT-SPI implementation).
The maintained prior art is the native CLI JSON protocol and Runner's existing
immutable observations, scheduler, source fingerprints and first-use admission.

## Interface

`plan(tool, &arguments, &Binding, capture_path) -> Result<Plan>` yields `program`,
`argv` and optional private `stdin`. `Invocation::command()` constructs a native
`std::process::Command`, never a shell. `decode(exit_code, stdout)` requires a
valid success envelope and preserves upstream failure codes in a structured
error. `validate_preflight(&Plan, &decoded_envelope)` checks the sole active CLI
target against the host-bound target. Payloads are withheld from Rust Debug.
The optional stdin/stdout binary is a deterministic planning probe for synthetic
fixtures, not a recommended place for private live payloads or receipts.

## Integration task (Runner owner)

1. Preserve `Scheduler`, exact job ID reconciliation, `Surfaces` identity,
   fresh observation/document/process checks, task authorization, effect claims,
   source fingerprints and first-use readiness. This crate supplies no authority.
   Host `Binding` is constructed from the observation store, NEVER caller args.
2. Add a path dependency only after source/lockfile review; bind this whole crate
   and the exact installed CLI binary hash into Runner's source identity. Absolute
   executable paths must be resolved through Runner's existing executable owner.
3. Browser binding stores `session`, loopback `port`, exact `target_id`, fresh CLI
   snapshot refs, role/name, sensitivity, and a real no-focus qualification receipt
   for this binary/host/config. Take CLI snapshot and native document identity
   under one per-session lock, reject intervening document changes, and store
   `@eN` refs only in that immutable observation. Existing Runner native CDP can
   supply process/document identity and sensitive/visible/enabled measurements;
   CLI snapshot does not supply all those fields and must not fabricate them.
4. Before each page command, execute Plan.preflight (`tab list`), `decode`, then
   `validate_preflight` under the same session lock. Repeat fresh process/document
   identity validation at execution. A target mismatch fails; NEVER run `tab ID`
   as fallback. All agent sessions must use a single Runner-owned gateway/lock;
   arbitrary parallel CLI use invalidates this isolation proof. Browser daemon
   launch/attach can create its own blank tab and restore a pinned binding; only
   an actually qualified host connection may set `no_focus_qualified=true`.
5. AT-SPI desktop binding stores application, opaque Linux window ID, snapshot ID
   and qualified refs (`@snapshot:eN`), plus Runner-owned process incarnation and
   freshness metadata. Add a Linux desktop adapter variant; do not reinterpret
   AT-SPI IDs as HWNDs, use Windows runtime IDs, or put Linux into Adapter::Windows.
   Runner's current computer_observe schema requires `hwnd`: introduce a Linux
   `window_id` schema branch before advertising that tool on Linux.
6. Map read-only calls only into the current read-only Linux origin. Mutations
   remain hidden until canonical Linux execution authority and admission are
   genuinely bound. Scheduled native execution consumes argv and private stdin,
   existing timeout/output cap and process limits; no custom subprocess daemon.
   Keep stdout/snapshots local; private payloads and auth state never enter logs.
7. Browser screenshots get a Runner-allocated Linux evidence path and existing
   image envelope. For the user journey proof use the upper monitor capture;
   a page-only screenshot is not a monitor-placement proof.
8. Normalize responses AFTER successful decode into existing Runner bindings;
   preserve raw CLI snapshot ID/refs as adapter metadata. Reject >512 controls and
   require explicit narrowing. Do not silently truncate requested controls.

## Mappings and explicit gaps

| Runner tool/action | Native CLI mapping |
|---|---|
| browser_tabs | agent-browser --json --session S --cdp http://127.0.0.1:P --pin-tab tab list |
| browser_observe | same prefix + snapshot -i; retain fresh refs |
| browser_screenshot | same prefix + screenshot HOST_PATH [--full] |
| navigate | open HTTP(S)_URL on already bound own tab |
| click/hover/check/uncheck | corresponding command on unique observed ref |
| fill | fill @eN -- LITERAL (sentinel protects global-flag literals) |
| select | select @eN VALUE; leading-dash values rejected (CLI lacks sentinel parsing here) |
| scroll_into_view/wait_visible | scrollintoview @eN / wait @eN --state visible |
| computer_windows | agent-desktop --session S list-windows |
| computer_observe | snapshot --app APP --window-id AT_SPI_ID [--max-depth N] |
| invoke/toggle/expand/collapse | click/toggle/expand/collapse QUALIFIED_REF |
| set_value | set-value QUALIFIED_REF --stdin (private input pipe) |
| select/scroll | select QUALIFIED_REF -- VALUE / scroll QUALIFIED_REF --direction DIR |

Unsupported exact mappings fail explicitly: computer_input, focus/global press,
set_range, desktop launch, browser press, two-axis scrolling, drag, file transfer.
These have differing focus, effect, or security semantics; no coordinates or
approximate commands are substituted. `selectors`, `max_chars`, `control_refs`,
`max_nodes`, and application discovery narrowing require host postprocessing and
are rejected until implemented. This is an honest adapter seam, not complete
Runner Linux integration.

Upstream gap: agent-browser `native/browser.rs::tab_switch` unconditionally sends
`Page.bringToFront`; renderer recovery can send `Target.activateTarget` even on
attach. The mapper never switches. A host-proven existing responsive, pinned
session can qualify its exact route, but this is not a universal no-focus claim.
Named agent-browser profile mode must not be used to copy login state; attach to
the user's existing CDP endpoint and preserve auth in place.

## Reproduction and anti-tautology

`ulimit -c 0; nice -n 10 cargo test -j 2` and `cargo fmt -- --check`.
Nine contract tests cover wrong target, unqualified focus route, stale/sensitive
refs, raw-input fallback, argv/stdin separation, literal parsing, and structured
runtime errors. These prove the mapper, not real desktop control or account auth.

On a COPY only: remove the mismatch condition in `validate_preflight`; test
`browser_session_targets_exact_observed_page_without_fronting_it` must fail.
Remove the `ok == false` / `success == false` error condition in `decode`; test
`structured_runtime_errors_cannot_turn_into_success` must fail. Change desktop
`set-value` to a different command; its private stdin/qualified ref test fails.
A fresh cross-family reviewer must rerun these commands and mutations; do not
launch another model CLI to perform that review.
