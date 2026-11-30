/**
 * Bounded composition of EXISTING Runner RPCs, for an already authorized surface.
 * rpc({method, params}, {signal, deadline_ms}) returns the decoded Runner value.
 * It is supplied by the existing caller/Runner transport; this module opens no
 * connection, starts no provider, grants no permission and creates no scheduler.
 * Matching execution_intent and surface_guard proofs are required for native
 * execution; missing or invalid proof retains the exact job for reconciliation.
 *
 * runRunnerSurface({rpc, surface:"browser"|"computer", observe:{...}, task,
 *   task_id, session_id, steps:[{job_id, action, goal?, effect?, selector?,
 *     element?, value?, destination?, allow_visible?, resources?}], postcondition})
 *
 * IDs and exact human task come from the owning host. Steps are an explicit plan,
 * never model-generated executable code. An ambiguous target has no selector or
 * element: native act performs its existing first-use qualification and shared
 * target selection exactly once. Literal values go only to native act. This
 * helper NEVER calls gui_select and never invents a selected ref or decision ID.
 * Fresh observations can change calibration scope across origins or local
 * documents. Native act owns readiness for each new scope; executor continuity
 * and postcondition verification remain bound to the same source/host/process.
 *
 * postcondition({observation, before?, step?, execution?, assessment?}) is trusted
 * local code over actual observations. It returns {status:"complete"|"continue"|
 * "uncertain"|"needs_decision", observation_id, evidence_refs, progress?}.
 * Complete requires observed goal evidence; continue after an action requires
 * progress:true. For useful ambiguous evidence, needs_decision also supplies
 * judgment:{query,candidates:[{id,description}],evidence:[{id,text,sensitivity}]}.
 * The helper calls existing runner.decision/select, preserving its policy and
 * receipt, then postcondition validates the assessment against the same evidence.
 * A selected outcome is advisory and never independently establishes completion.
 *
 * A step dispatches once. Native act waits up to wait_seconds (default 5); a
 * nonterminal response is reconciled once by runner.job.results, then returned
 * to the host if still pending. No resubmission, retry, polling loop or synthetic
 * cancellation proof. A transport timeout may leave a job running: retain its
 * exact ID and reconcile before continuing. Existing plan IDs are checked before
 * any dispatch, so reusing a plan is reconciliation work, not an automatic replay.
 *
 * Actual coverage: Runner's existing registered browser/UIA adapters only. This
 * is not integration with arbitrary vendor CUA/Browser plugin REPLs and does not
 * establish empirical model accuracy or coordinate calibration.
 */

import {createHash} from 'node:crypto';

const SHA = /^[0-9a-f]{64}$/i;
const isText = (value, max = 200) => typeof value === 'string' && value.length > 0
  && value.length <= max && !value.includes('\0');
const bytes = value => new TextEncoder().encode(value).length;
const evidenceRefs = value => Array.isArray(value) && value.length > 0 && value.length <= 64
  && value.every(ref => isText(ref, 2048));
class Stop extends Error { constructor(reason, status='needs_host') { super(reason); this.status=status; } }
const check = (condition, reason) => { if (!condition) throw new Stop(reason); };

function observedBinding(observation, surface, now) {
  const binding = observation?.[surface === 'browser' ? 'binding' : 'window'];
  const receipt = binding?._runner_surface;
  check(receipt?.schema === 'runner.surface-binding/v1' && SHA.test(receipt.observation_sha256)
    && SHA.test(receipt.calibration_id) && SHA.test(receipt.source_sha256)
    && SHA.test(receipt.decision_fingerprint) && isText(receipt.host_id), 'qualified_surface_observation_required');
  check(Number.isFinite(binding.observed_at) && now / 1000 >= binding.observed_at
    && now / 1000 - binding.observed_at <= 300, 'surface_observation_expired');
  check(Number.isInteger(binding.pid) && binding.pid > 0 && binding.pid <= 0xffffffff
    && Number.isFinite(binding.process_created) && binding.process_created > 0,
  'surface_process_incarnation_required');
  return binding;
}

function hostIdentity(binding, surface) {
  const r = binding._runner_surface;
  // Calibration is scoped to an origin or individual opaque observation. Native
  // admission validates that scope; it is not the identity of this executor.
  return JSON.stringify([surface,r.source_sha256,r.host_id,r.decision_fingerprint,
    binding.pid,binding.process_created,
    surface === 'browser' ? [binding.port,binding.target_id] : binding.hwnd]);
}

function judgmentRequest(judgment, attribution, observationId) {
  check(judgment && isText(judgment.query,4096), 'bounded_postcondition_query_required');
  const candidates = judgment.candidates;
  const evidence = judgment.evidence;
  check(Array.isArray(candidates) && candidates.length > 0 && candidates.length <= 32,
    'bounded_postcondition_candidates_required');
  check(Array.isArray(evidence) && evidence.length > 0 && evidence.length <= 8,
    'observed_postcondition_evidence_required');
  let total = 0;
  const ids = new Set();
  for (const item of candidates) {
    check(isText(item?.id) && item.id !== 'no_match' && !ids.has(item.id)
      && isText(item.description,2048) && bytes(item.description) <= 2048, 'invalid_postcondition_candidate');
    ids.add(item.id); total += bytes(item.description);
  }
  ids.clear();
  for (const item of evidence) {
    check(isText(item?.id) && !ids.has(item.id) && isText(item.text,4096) && bytes(item.text) <= 4096
      && ['public','internal'].includes(item.sensitivity), 'invalid_or_secret_postcondition_evidence');
    ids.add(item.id); total += bytes(item.text);
  }
  check(total <= 16384 && bytes(judgment.query) <= 4096, 'postcondition_evidence_budget_exceeded');
  // Copy only this actual RPC's defined fields; never spread action values or
  // accept caller overrides for source observation or real attribution.
  return {operation:'select', semantic_required:true, ...attribution,
    observation_id:observationId, query:judgment.query,
    candidates:candidates.map(({id,description}) => ({id,description})),
    evidence:evidence.map(({id,text,sensitivity}) => ({id,text,sensitivity}))};
}

function nativeExecution(job, step) {
  check(job?.job_id === step.job_id && job.terminal === true && job.success === true
    && job.status === 'completed', 'native_job_not_successfully_terminal');
  const receipt = job.receipt;
  check(receipt?.id === step.job_id && receipt.status === 'completed'
    && receipt.native_implementation === 'rust' && SHA.test(receipt.job_sha256)
    && Array.isArray(receipt.operations) && receipt.operations.length === 1,
  'native_execution_receipt_required');
  const operation = receipt.operations[0];
  check(operation.type === 'exec' && operation.exit_code === 0 && operation.error == null
    && operation.stdout_truncated === false && typeof operation.stdout === 'string'
    && bytes(operation.stdout) <= 2000000, 'complete_native_output_required');
  let output;
  try { output = JSON.parse(operation.stdout); } catch { throw new Stop('native_output_not_json'); }
  check(output?.ok === true && output.result?.executed === true && output.result.action === step.action,
    'native_action_execution_not_confirmed');
  return output.result;
}

function surfaceProof(job, step, observation, surface, execution, attribution) {
  const receipt=job.receipt;
  const intent=receipt.execution_intent, guard=receipt.surface_guard;
  const expected=observation[surface === 'browser' ? 'binding' : 'window'];
  const source=expected._runner_surface;
  const sameIdentity=value=>value?.source_sha256 === source.source_sha256
    && value.host_id === source.host_id && value.decision_fingerprint === source.decision_fingerprint;
  check(intent?.schema === 'runner.surface-intent/v1' && intent.job_id === step.job_id
    && intent.task_id === attribution.task_id && intent.session_id === attribution.session_id
    && intent.adapter === (surface === 'browser' ? 'cdp' : 'windows')
    && intent.observation_id === source.observation_sha256 && intent.calibration_id === source.calibration_id
    && sameIdentity(intent.identity) && SHA.test(intent.binding_hash) && SHA.test(intent.operation_hash)
    && intent.requires_fresh_native_validation === true && intent.execution_authority === false,
  'native_intent_binding_mismatch');
  check(guard?.schema === 'runner.surface-execution-guard/v1' && isText(guard.owner_epoch)
    && guard.owner_epoch === receipt.owner_epoch && guard.observed_at === expected.observed_at
    && Array.isArray(guard.source_preconditions) && guard.source_preconditions.length > 0
    && guard.source_preconditions.length <= 8 && guard.source_preconditions.every(item=>
      isText(item?.path,32768) && SHA.test(item.sha256)), 'native_source_guard_mismatch');
  // surface_sources() hashes exactly this ordered list of {path,sha256} objects.
  const sources=guard.source_preconditions.map(({path,sha256})=>({path,sha256}));
  check(createHash('sha256').update(JSON.stringify(sources)).digest('hex') === source.source_sha256,
    'native_source_digest_mismatch');
  if (intent.decision_mode === 'exact_target_deterministic') {
    check(intent.provider_calls === 0 && intent.decision_receipt == null, 'native_exact_route_receipt_mismatch');
    return {status:'bound_native_intent_and_guard',decision_mode:intent.decision_mode,
      selected:execution.element_ref ? {ref:execution.element_ref,native_operation:step.action,source:'native_execution_output'} : null,
      model_accuracy_calibrated:false};
  }
  check(intent.decision_mode === 'shared_decision_layer','native_target_route_unknown');
  const decision=intent.decision_receipt;
  const validDecision=(value,observationId)=>value?.observation_sha256 === observationId
    && value.execution_performed === false && value.permission_granted === false
    && value.requires_fresh_native_validation === true
    && value.decision_identity?.fingerprint === source.decision_fingerprint && isText(value.decision_id,256);
  check(validDecision(decision,source.observation_sha256) && decision.status === 'selected'
    && decision.decision_id === intent.decision_id, 'native_selected_decision_binding_mismatch');
  const operation=surface === 'browser' ? step.action
    : ({invoke:'click',select:'click',set_value:'fill',scroll:'scroll'})[step.action];
  const controls=observation[surface === 'browser' ? 'controls' : 'elements'];
  check(isText(decision.action?.ref,256) && operation && decision.action.operation === operation
    && (!['fill','select'].includes(operation) || decision.action.input_ref === 'value')
    && Array.isArray(controls) && controls.filter(control=>control.ref === decision.action.ref).length === 1
    && (execution.element_ref == null || execution.element_ref === decision.action.ref),
  'native_selected_target_or_operation_mismatch');
  const readiness=intent.selector_readiness;
  const positive=readiness?.evidence?.positive, negative=readiness?.evidence?.negative;
  check(readiness?.schema === 'runner.selector-readiness/v1' && readiness.calibration_id === source.calibration_id
    && sameIdentity(readiness.identity) && SHA.test(readiness.observation_sha256)
    && validDecision(positive?.result,readiness.observation_sha256) && positive.result.status === 'selected'
    && positive.result.action?.ref === positive.expected_ref
    && validDecision(negative?.result,readiness.observation_sha256) && negative.result.status === 'needs_host'
    && negative.result.reason === 'NO_MATCH' && positive.result.decision_id !== negative.result.decision_id,
  'native_selector_readiness_binding_mismatch');
  return {status:'bound_native_intent_and_guard',decision_mode:intent.decision_mode,
    selected:{ref:decision.action.ref,operation:decision.action.operation,native_operation:step.action,
      input_ref:decision.action.input_ref ?? null,decision_id:decision.decision_id,source:'native_bound_decision_receipt'},
    selector_readiness:readiness,model_accuracy_calibrated:false};
}

export async function runRunnerSurface({rpc, surface, observe, task, task_id, session_id,
  steps, postcondition, signal, wait_seconds=5, timeout_ms=60000, now=Date.now} = {}) {
  if (typeof rpc !== 'function' || typeof postcondition !== 'function' || typeof now !== 'function') throw new TypeError('existing_rpc_and_postcondition_required');
  if (!['browser','computer'].includes(surface) || !observe || typeof observe !== 'object') throw new TypeError('existing_surface_required');
  if (surface === 'browser' && (!Number.isInteger(observe.port) || observe.port < 1 || observe.port > 65535 || !isText(observe.target_id,256))) throw new TypeError('exact_existing_browser_target_required');
  if (surface === 'computer' && (!Number.isSafeInteger(observe.hwnd) || observe.hwnd < 1)) throw new TypeError('exact_existing_window_required');
  if (!isText(task,100000) || !isText(task_id) || !isText(session_id)) throw new TypeError('actual_task_and_session_required');
  if (!Array.isArray(steps) || steps.length < 1 || steps.length > 32) throw new TypeError('explicit_plan_1_to_32_steps_required');
  if (!Number.isFinite(wait_seconds) || wait_seconds < 0 || wait_seconds > 30
    || !Number.isInteger(timeout_ms) || timeout_ms < 1 || timeout_ms > 300000) throw new TypeError('bounded_wait_and_deadline_required');
  const fields = new Set(['job_id','action','selector','element','goal','effect','value','destination','allow_visible','resources','lane']);
  const plannedIds = new Set();
  for (const step of steps) {
    if (!isText(step?.job_id) || plannedIds.has(step.job_id) || !isText(step.action,64)
      || Object.keys(step).some(key => !fields.has(key))) throw new TypeError('unique_job_and_literal_step_required');
    if (surface === 'computer' && ['click','double_click','right_click','move','keys','drag'].includes(step.action)) throw new TypeError('measured_coordinate_adapter_required');
    plannedIds.add(step.job_id);
  }
  const started = now();
  const deadline_ms = started + timeout_ms;
  const metrics = {rpc_calls:0, observations:0, actions_dispatched:0, executions:0,
    postcondition_checks:0, outcome_decisions:0, elapsed_ms:0};
  const trace = [];
  let pendingJob = null;
  let latestObservation;
  let unknownEffect = false;
  const finish = (status, reason) => ({status,reason,coverage:'runner_registered_adapters',
    verified_postcondition:status === 'verified',
    execution_performed:unknownEffect ? null : metrics.executions > 0,
    reconciliation_job_id:pendingJob, trace, observation:latestObservation,
    metrics:{...metrics,elapsed_ms:Math.max(0,now()-started)}});

  const bounded = async (operation, label) => {
    if (signal?.aborted) throw new Stop('host_cancelled','cancelled');
    const remaining = deadline_ms - now();
    if (remaining <= 0) throw new Stop('sequence_deadline_reached','deadline');
    const controller = new AbortController();
    let timer, onAbort;
    try {
      const interrupted = new Promise((_, reject) => {
        onAbort = () => { controller.abort(signal?.reason); reject(new Stop('host_cancelled','cancelled')); };
        signal?.addEventListener('abort',onAbort,{once:true});
        timer = setTimeout(() => { controller.abort(); reject(new Stop(`${label}_deadline_reached`,'deadline')); },remaining);
      });
      return await Promise.race([Promise.resolve().then(() => operation(controller.signal)),interrupted]);
    } finally { clearTimeout(timer); signal?.removeEventListener('abort',onAbort); }
  };
  const call = async (method, params) => {
    return bounded(callSignal => {
      metrics.rpc_calls++;
      if (method === `${surface}.act`) { pendingJob=params.job_id; metrics.actions_dispatched++; }
      return rpc({method,params},{signal:callSignal,deadline_ms});
    },method);
  };
  const takeObservation = async () => {
    metrics.observations++;
    const value = await call(`${surface}.observe`,observe);
    const binding = observedBinding(value,surface,now());
    check(surface === 'browser' ? binding.port === observe.port && binding.target_id === observe.target_id
      : binding.hwnd === observe.hwnd, 'observed_surface_target_mismatch');
    latestObservation = value;
    return value;
  };
  const assess = async (observation, before, step, execution) => {
    const observationId = observedBinding(observation,surface,now())._runner_surface.observation_sha256;
    const inspect = async assessment => {
      metrics.postcondition_checks++;
      const result = await bounded(callSignal => postcondition({observation,before,step,execution,assessment,
        signal:callSignal,deadline_ms}), 'postcondition');
      check(result && ['complete','continue','uncertain','needs_decision'].includes(result.status)
        && result.observation_id === observationId, 'postcondition_observation_mismatch');
      if (result.status !== 'uncertain') check(evidenceRefs(result.evidence_refs),'observed_postcondition_refs_required');
      if (before && result.status === 'continue') check(result.progress === true,'no_observed_progress');
      return result;
    };
    let result = await inspect();
    if (result.status === 'needs_decision') {
      const request = judgmentRequest(result.judgment,{task_id,session_id},observationId);
      metrics.outcome_decisions++;
      const assessment = await call('runner.decision',request);
      trace.push({kind:'outcome_assessment',observation_id:observationId,receipt:assessment});
      check(assessment?.advisory === true && assessment.execution_authority === false
        && assessment.observation_id === observationId && SHA.test(assessment.binding_hash)
        && assessment.decision?.contract_version === 'jev.contract/v1'
        && assessment.decision.operation === 'select'
        && isText(assessment.decision.receipt?.decision_id) && isText(assessment.decision.receipt?.model),
      'shared_postcondition_receipt_mismatch');
      check(assessment.decision.disposition === 'selected'
        && request.candidates.some(item => item.id === assessment.decision.result?.candidate_id),
      'postcondition_judgment_uncertain');
      result = await inspect(assessment);
      check(result.status !== 'needs_decision','postcondition_still_requires_host_evidence');
    }
    return result;
  };

  try {
    // One bounded read prevents replaying a previous plan or colliding with an
    // existing job halfway through otherwise-new work. Never resubmit here.
    const existing = await call('runner.job.results',{job_ids:[...plannedIds]});
    check(Array.isArray(existing?.results) && existing.results.length === plannedIds.size,
      'complete_existing_job_results_required');
    const foundIds = new Set();
    for (const job of existing.results) {
      check(plannedIds.has(job?.job_id) && !foundIds.has(job.job_id),'existing_job_result_binding_mismatch');
      foundIds.add(job.job_id);
      if (job.status !== 'not_found') {
        trace.push({kind:'existing_job',job});
        pendingJob = job.job_id;
        unknownEffect = true;
        return finish('needs_reconciliation','plan_job_already_exists');
      }
    }
    let observation = await takeObservation();
    const sourceIdentity = hostIdentity(observedBinding(observation,surface,now()),surface);
    let verification = await assess(observation);
    if (verification.status === 'complete') return finish('verified','observed_postcondition');
    if (verification.status !== 'continue') return finish('needs_host','observed_outcome_uncertain');
    for (const step of steps) {
      const expected = observedBinding(observation,surface,now());
      check(hostIdentity(expected,surface) === sourceIdentity,'surface_identity_changed');
      const args = {action:step.action,job_id:step.job_id,expected,task,task_id,session_id,
        wait_seconds:Math.min(wait_seconds,Math.max(0,(deadline_ms-now())/1000))};
      for (const key of ['selector','element','goal','effect','value','destination','allow_visible','resources','lane']) {
        if (Object.hasOwn(step,key)) args[key] = step[key];
      }
      const entry = {kind:'native_action',job_id:step.job_id,action:step.action,
        target_selection_owner:'runner_native_act',
        requested_target:args.selector || args.element ? 'explicit' : 'native_resolution',
        observation_id:expected._runner_surface.observation_sha256,executed:false,verified:false};
      trace.push(entry);
      let job = await call(`${surface}.act`,args);
      entry.job = job;
      if (job?.job_id === step.job_id && job.status === 'needs_host' && job.admitted === false
        && job.execution_performed === false) {
        pendingJob = null;
        return finish('needs_host','native_selector_or_admission_needs_host');
      }
      check(job?.job_id === step.job_id,'native_job_id_mismatch');
      if (job.terminal !== true) {
        const reconciled = await call('runner.job.results',{job_ids:[step.job_id]});
        check(Array.isArray(reconciled?.results) && reconciled.results.length === 1
          && reconciled.results[0]?.job_id === step.job_id,'native_job_reconciliation_mismatch');
        job = reconciled.results[0];
        entry.reconciled_job = job;
      }
      if (job.terminal !== true) { unknownEffect=true; return finish('needs_reconciliation','native_execution_pending'); }
      const execution = nativeExecution(job,step);
      entry.surface_proof = surfaceProof(job,step,observation,surface,execution,{task_id,session_id});
      entry.executed = true;
      entry.execution = execution;
      metrics.executions++;
      pendingJob = null;
      const before = observation;
      observation = await takeObservation();
      const after = observedBinding(observation,surface,now());
      check(hostIdentity(after,surface) === sourceIdentity,'surface_identity_changed');
      check(after._runner_surface.observation_sha256 !== expected._runner_surface.observation_sha256,
        'post_action_observation_must_be_new');
      verification = await assess(observation,before,step,execution);
      entry.verification = verification;
      entry.verified = verification.status === 'complete';
      if (entry.verified) return finish('verified','observed_postcondition');
      if (verification.status !== 'continue') return finish('needs_host','observed_outcome_uncertain');
    }
    return finish('needs_host','explicit_plan_exhausted_without_postcondition');
  } catch (error) {
    if (pendingJob) { unknownEffect=true; return finish('needs_reconciliation',error instanceof Stop ? error.message : 'native_dispatch_outcome_unknown'); }
    return finish(error instanceof Stop ? error.status : 'failed',error instanceof Stop ? error.message : 'existing_host_callback_failed');
  }
}
