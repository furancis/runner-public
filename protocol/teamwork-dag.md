# Teamwork: clear lanes and one notification

Version: 2026-10-08. Owner: the existing Mate task, not a new coordinator.

## Human instruction and precedence

Issa, current conversation, 8 October 2026; message ID not exposed:

> ok I don't want to see the same thing here and there... it screams token inefficiencies, PLEASE sort this out, clear lanes. and DAG

This amends the routing, repeated context loading, peer activation and notification behaviour of the existing four roles. It supersedes earlier instructions to paste incidents into every task prompt, have every recipient repeat a warning, reconcile all peer schedules on each tick, or wake peers merely to catch up. It does not cancel unresolved work, recognize a sign-in, grant account authority, resume a paused project, change an enabled state or schedule, or remove any substantive research/production remit.

Earlier human instruction remains binding within this boundary:

> Mate should be sorting that out straight away. When you get a message like that, you're all supposed to be working together. Honestly, the whole point is that you're all working together, okay? So amend your contracts accordingly, please.

## Expiring-value handoff - one reporter, existing executor

Issa's 13 October 2026 direct instruction makes **all expiring quota, banked resets, prepaid credit and promotional allocations** P0 loss-prevention material, not Codex-only and not passive reminders. Lookout alone detects, assesses, prioritizes and reports the value/expiry/useful allocation in its existing hourly bulletin. At the actionable horizon, unreserved available value is routed as a same-correlation source record to Mate **and** the already-bound project/provider owner, specifying actual remaining credits, deadline, eligible no-new-charge useful work and approved authority; Mate reconciles adoption and results. Failure to reply is not a reservation but also not approval for unrelated project execution, new billed spend or bypassing existing stop markers. A user self-use reservation overrides fallback allocation. Approved owner actual value-producing work must start with sufficient lead time; 95% of an applicable Codex window should be consumed by T-minus-1-hour where feasible, no artificial burn or early banked-reset use. Lookout confirms actual consumed amounts/outcomes rather than equating an owner handoff with successful utilization. Do not create a replacement worker, task, schedule or all-role broadcast. Retain existing source ledger identity and reporter dedup.

## One owner per responsibility
## One execution transport, no new reporter

Existing role owners and project owners with a functioning Runner MCP connection use the direct MCP/V3 resident for Windows actions and publication jobs previously transported via GitHub inbox/outbox. GitHub still hosts canonical source, immutable packet commits and destination readback; it is not the default command transport. Pending or ambiguous GitHub-mailbox jobs retain their original IDs, owners and execution state and must be reconciled, never automatically replayed or replaced. An owner without a connected MCP surface retains the existing documented GitHub-mailbox fallback. This policy changes neither native task schedules nor role notifications, work permissions, paused projects or the existing Dispatch DAG.


| Role | Owns | Does not own |
|---|---|---|
| Lookout | External AI/tool signals; account, quota, deadline and loss-prevention evidence; personal-risk warning and recognition-request delivery | Engineering repair, repeating Mate's delivery reports, whole-person essays |
| Mate | Operational triage, existing Dispatch/project-owner binding, authorized repair and implementation, dependencies and delivery follow-through | Repeating Lookout's personal warnings, parallel research or another project manager |
| Bosun | Existing Harbour knowledge, synthesis, evidence-backed decisions, Kant curation/consumption, outcome compounding | Raw security/CI alert broadcasting, blocking routine repairs on editorial publication |
| Lighthouse | Private whole-person understanding, intent, preparation, relationships, taste and genuinely changed choices | Technical status monitoring, parallel risk scans, repeating recognition requests, exporting private Library continuity |

Kant and its six existing lanes remain research producers under their existing parent. Actual project owners perform their existing work. Dispatch remains task/claim/provenance authority. Runner remains the sole desktop bridge. A role may act at several forward stages; this does not create another owner or worker.

## Stage DAG, not a ring of agents

The companion `teamwork-dag.json` is the machine-readable **routing contract**, not a second executable task graph or scheduler. The existing Dispatch graph retains live task identities, ownership, authorizations, dependencies and results.

```mermaid
flowchart LR
  S[Verified source / scoped human intent] --> C[Classify and attach existing correlation]
  C --> W[Lookout: personal warning once, when needed]
  C --> T[Mate: operational triage, when actionable]
  T --> E[Existing project owner + Dispatch + Runner]
  E --> O[Mate: observed outcome or specific blocker]
  O --> N[Designated reporter: material delta once]
  O --> K[Bosun: knowledge integration when warranted]
  K --> L[Lighthouse: changed personal context only]
  C --> R[Kant: relevant research through existing parent]
  R --> B[Bosun: curated finding / prepared decision]
  B --> T
```

Edges are conditional. A security warning does not wait for Mate, Bosun, a research cycle or publication. A routine repair goes directly to Mate and the actual owner. An alert needing only human recognition has no engineering branch unless available evidence offers a concrete useful operation. A knowledge-only result can end at Bosun. Only a material change in personal context reaches Lighthouse.

A receiving owner records acceptance once, then returns the actual result or blocker. Those are fields/receipts on the same record, **not fresh incidents or commands to rerun the sender**. Receipt and knowledge consumers do not acknowledge acknowledgements or generate notification chains. Feedback creates a later evidence revision with a predecessor reference; it never adds a back-edge or reopens a completed node without new evidence.

For Kant cycle C: freeze the available input revision set, reconcile existing completions/claims, let all six existing lanes perform their own substantive remit without mutual same-pass waiting, curate through the existing parent, then consume in Bosun. Relevant sibling results become forward-stage inputs or inputs for C+1. Preserve the mandatory complete six-lane cycle and source-linked consumption; no replacement lanes, schedule changes or repeated completed cycles.

## Shared state, small handoffs

Store complete source evidence once at its current authorized owner. Source material is not scheduler configuration. Keep incident history, pending work and exact human quotations in existing owner continuity / project records, with versioned pointers. Preserve earlier records and native conversation history; do not copy them into the four prompts again.

Use the existing record with these logical fields when supported: correlation and child/source event ID; source reference and revision; observation time; evidence owner; current work owner and Dispatch task; state and authority; next operation; waiting condition; result reference; receiver acceptance/disposition; reporter; notification key and actual delivery state. These are an extension of current records, not permission to create a new database. If the local record is unavailable, retain the same exact pending reference in the existing owner continuity. Do not substitute a queued message for acceptance.

A handoff contains only the identity, exact source pointer/revision, changed fact, consequence, authorized next operation, acceptance condition and destination owner. Include the minimal relevant verbatim human instruction once or its already-retained authenticated pointer. No copied email body, complete run diary, unrelated account history or all-lane broadcast by default. Only recipients with a concrete role receive it.

Each role reads its own pending frontier and newly relevant source revisions. Reuse unchanged source verification and loaded contracts while applicable. Refresh a source when freshness affects the decision, the source changed, a contradiction appears or a real failure occurs. Another role's timestamp or another hourly wake is not alone a reason to repeat the same full email/repository/host inspection. This is not permission to invent current state or skip a real contradictory observation.

## One user-facing reporter

Default reporter by topic: personal security, loss-prevention, deadlines, quota and external AI news = Lookout; engineering delivery, operational blockers and implementation decisions = Mate; developed knowledge and Harbour research choices = Bosun; personal preparation/context = Lighthouse. Bind a single reporter to each existing correlation or user decision. Do not have multiple roles independently narrate the same material transition.

For an explicit direct user request, its existing conversation remains the delivery surface. A peer may update the corresponding internal record but must not echo that answer in its own scheduled output. A single canonical record can have quiet dashboard views; these are projections, not additional notifications. Existing platform push/email mirrors of the same task result are separate settings and are not changed by this contract.

Before a scheduled notification, compare the existing record's semantic notification key:

`correlation + child-event-or-decision-scope + material-action-or-outcome-revision + notification-phase + genuine-deadline-threshold`

Do NOT add the reporting role, channel, retry number, observation timestamp, receipt timestamp, commit ID for unchanged data, or polling cycle to make a duplicate look new. `accepted`, `handed_off`, `read`, `pending`, `no_change`, saved-contract and repeated coverage-gap transitions are silent. Emit only a changed consequence, action, decision, usable result, substantive correction or genuine urgency threshold. Reconcile ambiguous delivery rather than assume it failed and send again.

Keep evidence identity separate from notification identity. Distinct provider sign-ins remain distinct decisions even if grouped into one account-level recognition item. A new significant child event gets at most one timely Lookout delta; no repetition of the earlier alert body across all roles. Already-delivered recognition requests stay `waiting_human` until recognition, new account evidence or materially changed risk. The user's request to reduce duplicates is NOT recognition, dismissal or authorization to change an account.

Recipient silence must not cause another reporter to repeat an alert already delivered. For a genuinely new urgent threat whose normal reporter is unavailable, the discoverer may issue one minimal safety warning and record the same notification identity. Other roles consume that receipt silently; they do not echo it. No claim of guaranteed exactly-once platform delivery follows from a prompt edit.

## Continuation and context cost

Keep the existing hourly offsets (:00 Lookout, :15 Lighthouse, :30 Bosun, :45 Mate), identities, notifications, history, enabled states and all project stops. No peer schedule scans, peer-catchup activation, recursive wakeups, replacement coordinators or receipt-only model turns. Existing pending catchup IDs are historical continuity, never a request to replay them. Data-only handoffs to current owners remain permitted.

An eligible wake consumes its own changed/pending work and continues independently ready authorized work. `waiting_human` or unchanged `blocked_external` nodes have a named waiting condition; polling them is not substantive progress. A local outage cannot block independent cloud research or contract persistence. Reconcile exact accepted Runner jobs before any fresh operation; a dead lease is not proof of process death. Never resubmit an ambiguous mutation.

Native prompts contain stable remit, boundaries, reporter and canonical pointers only. Normal incidents must not edit another automation's prompt. Keep a compact current frontier in the appropriate owner record; history is fetched only when relevant. No receipt-only commits or giant append-only active guides. New contract versions require a change reason, not routine regeneration.

## Browser CUA latency and local Laya exception — 10 October 2026

Issa's later instruction: "Also make sure that they will use Laya for quick browser use. I want to see measurements. I would like things browsable and usable using Laya in, like, we're talking milliseconds, not seconds." This narrowly supersedes older "no local inference" clauses **only for local action-selection inside authorized browser/Windows computer-use execution**. Ordinary scheduled reasoning remains native ChatGPT; there is no permission for local reasoning workers, Codex/Work, paid Jev, API substitutions or independent browser agents.

For the four roles, and for any separately authorized reminder's web/page interaction, use the existing Runner/Decision Layer bridge and current `skills/laya/SKILL.md`: observe structured native controls; select a unique exact authorized target deterministically, with zero inference; use the shared warm local Laya Decision Gateway for ambiguous legal action selection only; execute through the existing caller-owned browser/UIA controller; verify real postconditions. Preserve authenticated original sessions, fresh observation identities, no-popup/no-focus requirements and literal-input custody. Never extract session credentials or switch to an anonymous browser for authenticated work. If the exact authenticated session or qualified execution route is not available, preserve the task and report the specific boundary without guessing or silently launching another browser. No background browser may take over Issa's active interface.

Performance evidence, **measured on 10 October 2026** with five actual verified operations in a single existing owned headless local fixture session: five of five Apply-versus-Cancel Laya decisions and real clicks succeeded; warm Laya decision median 71.3 ms, click command median 117.8 ms, verified observe/fill/select/click/check iteration median 835.0 ms. Initial isolated-browser setup 2,839.6 ms; whole five-iteration probe 7,204.1 ms including bootstrap and cleanup. Receipt: `D:/Dev/Control Plane/tools/Decision Layer/state/laya-actions-v2/browser-hotloop-20261010.json`. This proves the qualified fixture, **not** authenticated ChatGPT or every site. Reuse one long-lived owner/browser session for a multi-step task; do not start a new Laya CLI or browser daemon per click. No false <100-ms end-to-end claim. Existing model gateway routes `laya`, `remote_enabled=false`, `paid_remote_enabled=false`.

## Boundaries and rollout

No new spending, paid model substitution, production promotion, external sends, credential extraction, password reset, session revocation, new service, stopped-lane resumption, permission bypass, visible UI or schedule change. Preserve existing included-worker exceptions only through their actual qualified owners and current authority. Paid Jev remains off. MX remains stopped outside its already-authorized narrow Mixar asset exception; Evrel stopped lanes and BG-REVENUE inactivity remain unchanged.

This contract governs the four existing native role prompts when loaded. Saved updates prove configuration, not that an already-running invocation has reloaded them. Native cross-task output interception and an atomic global notification-delivery transaction are not exposed here; do not claim a new runtime service or a retroactive deletion of prior messages. Audit outcomes from real subsequent work, not artificial peer wakeups.

Design reference: idempotent event consumers and separate producer/consumer responsibilities, https://learn.microsoft.com/en-us/azure/architecture/guide/architecture-styles/event-driven . The local responsibility and routing choices above are Issa's policy, not claims that Azure infrastructure is installed.
