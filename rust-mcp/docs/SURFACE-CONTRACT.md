# Existing-surface Decision Layer contract

Runner owns observation, native scheduling, execution and reconciliation. The existing
Decision Layer owns bounded semantic judgments. Use it wherever selection, grouped
questions, supported evidence reuse or interpretation helps the task. Mechanical
matching of an explicitly known target stays deterministic inside the same contract.
No decision grants permission, starts a browser, switches a profile, focuses a window,
or proves a UI action happened.

## Enforced entry points

`browser_observe` / `browser.observe` and `computer_observe` / `computer.observe`
return fresh host-owned bindings. `browser_action` / `browser.act` and
`computer_action` / `computer.act` admit effects through those bindings and the existing
native resident. Raw scheduler RPC operations for these action aliases are rejected;
call the native surface endpoint instead. Opaque terminal commands and arbitrary
vendor REPL JavaScript are not intercepted by this contract.

The current `computer_input` endpoint rejects input until a host has actual coordinate
mapping qualification. Windows Invoke and LegacyIAccessible remain semantic actions.
An unavailable semantic pattern never falls through to focus, key injection or a
mouse click. A COM failure after dispatch is never automatically replayed.

## First use

1. Use the current vendor initialization/documentation contract for the actual host.
   Runner's own structured endpoints already own their registered adapter bootstrap.
2. Observe the existing authorized target. Runner hashes the actual observation and
   executor sources, records its actual resident incarnation and obtains the existing
   Decision Layer provider/model/policy identity without inference.
3. The returned `binding` (browser) or `window` (Windows) contains `_runner_surface`.
   Preserve it intact as the next action's `expected`. A caller flag such as
   `calibrated:true` cannot replace this host-owned record.
4. For the first semantic choice on that calibrated target, Runner performs two
   no-action checks over the actual observed controls: an independently known unique
   role/label must be selected, and a generated label absent from the observation must
   produce `NO_MATCH`. The signed decision IDs must be distinct and bind to the same
   observation and current model identity. Only then can the real selection be admitted.
5. Immediately before queued execution, the resident verifies its owner epoch, source
   hashes and observation age. The existing native backend checks the target process
   incarnation, document/window and element again before the effect.

These checks establish source, host, binding and selector-protocol readiness. They do
not estimate production accuracy. Every readiness receipt explicitly retains
`model_accuracy_calibrated:false` and `coordinate_mapping_calibrated:false`. The
owner's GUI probability, confidence and margin thresholds remain unchanged.

Warm readiness is bound to the adapter source, resident, Decision Layer identity,
process incarnation, target and HTTP(S) origin. It can be reused for a fresh document
on the same origin; an old observation or decision cannot be reused. Opaque/local
origins have per-observation readiness only. No cookie, credential or editable input
value becomes a calibration identity or model candidate.

## Observation and target selection

Browser observation reads the exact existing page connection. Accessibility controls
map to unique exact `{role,name}` selectors. Batched DOM reads measure visibility and
geometry without input, focus or page changes. Ambiguous names and protected controls
are excluded. Editable values stay with the host.

Use `selectors:[{role,name}, ...]` to observe and measure 1–64 exact controls on large
pages. The full accessibility list is deduplicated before narrowing. A broad list over
64 remains complete and explicitly unmeasured; a list over the host's 512-control
capacity returns `needs_narrowing` without an actionable receipt. There is no silent
truncation. Windows observation similarly supports `control_refs` over its bounded
UIA traversal and reports the observed node count and traversal bounds.

An exact browser selector or full Windows element must match the retained observation.
For semantic selection, omit that descriptor and provide a bounded `goal`, the planned
effect `none` or `local`, and the actual `task_id` and `session_id` from
`runner_workspace.open`. The session must belong to that task. Literal fill/select
values stay in Runner; the Decision Layer receives an input reference only.

The existing `gui_eligible_actions` owner helper supplies the same eligibility policy
to selection and first-use canary choice. Ineligible controls are removed locally
before the bounded semantic request. Unsupported action classes still require an
exact observed target. User permission for a visible effect remains explicit through
the existing `allow_visible` contract.

## Admission, execution and acceptance

One observation revision admits at most one new action job. Failed local validation or
failed scheduler submission preserves it. Successful submission consumes it atomically.
Requests sharing a job or observation serialize selection and admission, preventing
duplicate inference. Locks are released before waiting for job completion.

The exact immutable job ID is reconciled before looking up a consumed observation.
The original normalized request hash must agree. Repeated requests never select or
execute again; a changed request cannot reuse that ID. A native owner restart or an
adapter change invalidates queued surface work before effects. Source hashes and
execution intent are retained with the native receipt.

An admitted job is not an executed action. A successful process exit is not a verified
postcondition. Browser `after_error`, explicit false value/selection checks and uncertain
transport remain distinct. Observe the actual result and validate the planned
postcondition. When interpreting that evidence benefits from judgment, use the shared
Decision Layer over bounded evidence, then validate its answer against the observations.
Do not retry an uncertain effect automatically.

## Retained caller loops and independent app hosts

`client/runner-surface.mjs` exports `runRunnerSurface` for an existing Runner RPC
transport and exact browser/window target. Supply the actual task/session, an explicit
bounded plan with retained job IDs, and a trusted postcondition function over fresh
observations. Native `act` owns first-use qualification and semantic target selection;
the helper never selects the same target twice. It checks all planned job IDs before
dispatch, validates native execution output and its source/owner/decision proof,
observes again after each action, and advances only after observed progress. Useful
uncertain outcome judgments use the existing `runner.decision` operation. Pending
execution is reconciled once by exact job ID and returned to the host if unresolved.
It never replays a step or treats process exit as goal completion.

`client/surface-loop.mjs` supplies a bounded retained loop over explicit existing-host
callbacks: initialize, observe, decide, act and verify. It separates exact selection,
semantic selection, execution and observed acceptance; stops on uncertainty, deadline,
staleness or lack of progress; and exports no browser or native handles across hosts.
`runner_workspace.guide` supplies both modules and this contract for the caller
workspace. The transport is supplied by the owning host; these modules create no
connection, scheduler, provider or browser instance.

An app-hosted Codex CUA or official Browser/Chrome plugin must load an adapter through
its supported host callback/dispatch mechanism and preserve that host's required
initialization. A Windows module does not intercept a remote plugin or arbitrary CUA
JavaScript. Until the actual host supplies that integration and qualified launch, its
coverage remains external to Runner's enforcement. Do not manufacture a native pipe,
core registration, import path, permission or production calibration to hide that gap.

## Verification evidence

The regression suite uses fake providers, fake CDP sessions, fake UIA interfaces and
the existing native scheduler in isolated OS-temp fixtures. These test the contract,
source/owner invalidation, shared-policy use, concurrency and no replay. They make no
real model calls or UI actions. Live first-use receipts are collected only during an
authorized supported surface task; fixture timing is not production latency.
