/** Versioned managed task data. This is not a heap snapshot or an effect-replay log.
 * Credentials and live handles stay with their owners. Name screening below is a
 * diagnostic, not a general secret detector or an isolation boundary.
 */
import { serialize, deserialize } from 'node:v8';
import { Buffer } from 'node:buffer';
import { types } from 'node:util';

const MAX_BYTES = 4 * 1024 * 1024;
const SENSITIVE_NAMES = /^(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|authorization|cookie|cookies|credentials)$/i;
const objectSource = Function.prototype.toString.call(Object);

const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const arrayBufferByteLength = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength').get;
const typedArrayLength = Object.getOwnPropertyDescriptor(typedArrayPrototype, 'length').get;
const viewDescriptors = {
  typed: Object.getOwnPropertyDescriptors(typedArrayPrototype),
  data: Object.getOwnPropertyDescriptors(DataView.prototype),
};

// DefaultSerializer reads these view properties. Verify their effective
// descriptors before serialization, including inherited shadows, without
// invoking a caller getter. Native getter source also admits other VM realms.
function requireViewDescriptor(value, key, expected) {
  let current = value;
  for (let depth = 0; current !== null && depth <= 128; depth += 1) {
    if (types.isProxy(current)) throw new Error('durable_state_proxy_not_supported');
    const descriptor = Object.getOwnPropertyDescriptor(current, key);
    if (descriptor) {
      const nativeGetter = expected.get && descriptor.get
        && !types.isProxy(descriptor.get)
        && Function.prototype.toString.call(descriptor.get)
          === Function.prototype.toString.call(expected.get);
      if (('value' in expected && 'value' in descriptor && descriptor.value === expected.value)
        || (nativeGetter && descriptor.set === undefined)) return;
      throw new Error('durable_state_view_metadata_must_remain_intrinsic');
    }
    current = Object.getPrototypeOf(current);
  }
  throw new Error('durable_state_view_metadata_must_remain_intrinsic');
}

function bufferViewInfo(value) {
  const dataView = types.isDataView(value);
  const descriptors = dataView ? viewDescriptors.data : viewDescriptors.typed;
  for (const key of ['buffer', 'byteLength', 'byteOffset', Symbol.toStringTag]) {
    requireViewDescriptor(value, key, descriptors[key]);
  }
  return {
    byteLength: descriptors.byteLength.get.call(value),
    buffer: descriptors.buffer.get.call(value),
    elementCount: dataView ? 0 : typedArrayLength.call(value),
  };
}

function validateBuiltinProperties(value, view = null) {
  for (const key of Reflect.ownKeys(value)) {
    // Integer-indexed elements are the data of a typed array, not custom fields.
    if (view && typeof key === 'string') {
      const index = Number(key);
      if (Number.isInteger(index) && index >= 0 && index < view.elementCount
        && String(index) === key) continue;
    }
    if (types.isRegExp(value) && key === 'lastIndex'
      && Object.getOwnPropertyDescriptor(value, key)?.value === 0) continue;
    throw new Error('durable_state_builtin_custom_properties_not_supported');
  }
}

function validateNamespace(state) {
  if (!state || typeof state !== 'object' || types.isProxy(state) || !isPlain(state)) {
    throw new Error('durable_namespace_must_be_plain_object');
  }
  validate(state);
}

function isPlain(value) {
  const proto = Object.getPrototypeOf(value);
  if (proto === null) return true;
  // Module evaluation and v8.deserialize can return different-realm objects.
  // Inspect descriptors rather than executing a caller-provided constructor getter.
  if (types.isProxy(proto) || Object.getPrototypeOf(proto) !== null) return false;
  const descriptor = Object.getOwnPropertyDescriptor(proto, 'constructor');
  if (!descriptor || !('value' in descriptor)) return false;
  const ctor = descriptor.value;
  return typeof ctor === 'function' && !types.isProxy(ctor)
    && Function.prototype.toString.call(ctor) === objectSource;
}

function validate(value, seen = new Set(), budget = { bytes: 0 }, depth = 0) {
  if (depth > 128) throw new Error('durable_state_graph_too_deep');
  if (typeof value === 'function' || typeof value === 'symbol') throw new Error('durable_state_requires_data_not_functions_or_symbols');
  if (typeof value === 'string') budget.bytes += Buffer.byteLength(value);
  if (budget.bytes > MAX_BYTES) throw new Error('durable_state_exceeds_4_mib');
  if (!value || typeof value !== 'object' || seen.has(value)) return;
  if (types.isProxy(value)) throw new Error('durable_state_proxy_not_supported');
  seen.add(value);
  if (seen.size > 100000) throw new Error('durable_state_graph_too_large');
  if (types.isPromise(value) || types.isWeakMap(value) || types.isWeakSet(value)
    || types.isExternal(value) || types.isSharedArrayBuffer(value)) {
    throw new Error('durable_state_live_resource_not_supported');
  }
  const plain = Array.isArray(value) || isPlain(value);
  const map = types.isMap(value), set = types.isSet(value);
  const builtIn = map || set || types.isDate(value) || types.isRegExp(value)
    || types.isArrayBuffer(value) || types.isArrayBufferView(value);
  if (!plain && !builtIn) throw new Error('durable_state_class_requires_explicit_resource_recipe');
  const view = types.isArrayBufferView(value) ? bufferViewInfo(value) : null;
  if (map) {
    for (const [k, v] of Map.prototype.entries.call(value)) {
      validate(k, seen, budget, depth + 1); validate(v, seen, budget, depth + 1);
    }
  } else if (set) {
    for (const v of Set.prototype.values.call(value)) validate(v, seen, budget, depth + 1);
  } else if (types.isArrayBuffer(value) || types.isArrayBufferView(value)) {
    budget.bytes += view ? view.byteLength : arrayBufferByteLength.call(value);
    if (budget.bytes > MAX_BYTES) throw new Error('durable_state_exceeds_4_mib');
    if (view && types.isSharedArrayBuffer(view.buffer)) throw new Error('durable_state_shared_buffer_not_supported');
  }
  if (plain) {
    const keys = Reflect.ownKeys(value);
    if (keys.length > 100000) throw new Error('durable_state_property_count_exceeded');
    for (const key of keys) {
      if (typeof key === 'symbol') throw new Error('durable_state_symbol_keys_not_supported');
      if (SENSITIVE_NAMES.test(key)) throw new Error('durable_state_secret_field_must_remain_with_credential_owner');
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !('value' in descriptor)) throw new Error('durable_state_accessors_not_supported');
      if (!descriptor.enumerable && !(Array.isArray(value) && key === 'length')) throw new Error('durable_state_non_enumerable_data_not_supported');
      budget.bytes += Buffer.byteLength(key);
      validate(descriptor.value, seen, budget, depth + 1);
    }
  } else {
    // V8 does not retain custom properties attached to built-in objects.
    validateBuiltinProperties(value, view);
  }
}

export function encodeState(state) {
  validateNamespace(state);
  const bytes = serialize(state);
  if (bytes.length > MAX_BYTES) throw new Error('durable_state_exceeds_4_mib');
  return bytes.toString('base64');
}

export function decodeState(payload) {
  if (typeof payload !== 'string' || payload.length > Math.ceil(MAX_BYTES / 3) * 4
    || payload.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(payload)) {
    throw new Error('durable_state_payload_invalid');
  }
  const bytes = Buffer.from(payload, 'base64');
  if (bytes.length > MAX_BYTES) throw new Error('durable_state_exceeds_4_mib');
  const value = deserialize(bytes);
  validateNamespace(value);
  return value;
}

export function install(initialPayload = null) {
  const state = initialPayload === null ? Object.create(null) : decodeState(initialPayload);
  globalThis.runnerState = state;
  return { schema: 'runner.managed-state/v1', restored: initialPayload !== null, bindings: Object.keys(state) };
}
