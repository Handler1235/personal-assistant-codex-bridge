import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { digest } from '../../candidate/controller.mjs';
import { assertPayload } from './protocol.mjs';

const scopeFields = ['machine_id', 'instance_id', 'task_id', 'target_version'];
const taskFields = ['task_id', 'target_version'];
const nativeFields = ['thread_id', 'session_id', 'turn_id'];
const nativeStates = { COMPLETED: 'completed', FAILED: 'failed', CANCELLED: 'interrupted' };
const approvalMethods = new Set([
  'item/commandExecution/requestApproval', 'item/fileChange/requestApproval', 'item/permissions/requestApproval',
]);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const identifier = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(value);
const sha256 = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const matches = (a, b, fields) => fields.every(field => a?.[field] === b?.[field]);

function requireEvidence(condition, reason) {
  if (!condition) throw new Error(reason);
}

function unpack(value, scope) {
  try {
    let wrapper = value;
    if (value?.jsonrpc === '2.0') {
      const reply = value.result;
      requireEvidence(!value.error && reply && !reply.isError, 'DIRECT_REPLY_UNAVAILABLE');
      wrapper = reply.structuredContent ?? JSON.parse(reply.content?.[0]?.text);
    }
    requireEvidence(object(wrapper?.payload) && matches(wrapper, scope, ['machine_id', 'instance_id'])
      && matches(wrapper.payload, scope, taskFields), 'DIRECT_REPLY_BINDING_MISMATCH');
    return wrapper.payload;
  } catch (error) {
    if (error.message === 'DIRECT_REPLY_BINDING_MISMATCH') throw error;
    throw new Error('DIRECT_REPLY_UNAVAILABLE');
  }
}

function checkQuery(query, scope) {
  requireEvidence(matches(query.identity, scope, ['machine_id', 'instance_id'])
    && identifier(query.event_epoch) && Number.isSafeInteger(query.event_cursor)
    && identifier(query.thread_id)
    && (query.session_id === null || identifier(query.session_id)) && identifier(query.turn_id),
  'DIRECT_TASK_UNPROVEN');
}

function terminalProof({ callback, task_events, task_result }, scope, query) {
  const data = callback.data;
  const seq = data.event_seq;
  requireEvidence(Number.isSafeInteger(seq) && seq >= 1 && seq <= query.event_cursor
    && Object.hasOwn(nativeStates, data.state) && query.state === data.state, 'DIRECT_TERMINAL_UNPROVEN');
  const snapshot = unpack(task_events, scope);
  requireEvidence(snapshot.cursor_gap === false && snapshot.epoch_checked === true
    && snapshot.event_epoch === query.event_epoch && snapshot.state === data.state
    && matches(snapshot.identity, scope, ['machine_id', 'instance_id']) && matches(snapshot, query, nativeFields)
    && Array.isArray(snapshot.events), 'DIRECT_EVENT_SNAPSHOT_UNPROVEN');
  const rows = snapshot.events.filter(row => row?.seq === seq);
  requireEvidence(rows.length === 1, 'DIRECT_EVENT_ROW_MISSING_OR_AMBIGUOUS');
  const [row] = rows;
  const anchor = digest({ epoch: query.event_epoch, task_id: scope.task_id, seq });
  requireEvidence(row.method === 'turn/completed' && row.event_id === anchor && typeof row.received_at === 'string'
    && Number.isFinite(Date.parse(row.received_at))
    && row.event_epoch === query.event_epoch && row.target_version === scope.target_version
    && matches(row.execution_identity, scope, ['machine_id', 'instance_id']) && matches(row, query, nativeFields)
    && identifier(row.source_connection_id), 'DIRECT_EVENT_ROW_MISMATCH');
  requireEvidence(digest({ type: callback.name, data, anchor }) === callback.eventId, 'B_EVENT_ID_MISMATCH');

  const result = unpack(task_result, scope);
  const observed = result.terminal_observation;
  const end = result.output_capture?.end;
  requireEvidence(result.state === data.state && result.terminal_known === true && observed?.source === 'stream'
    && observed.status === nativeStates[data.state] && matches(observed, query, nativeFields)
    && observed.connection_id === row.source_connection_id && end?.terminal_source === 'stream'
    && end.event_seq === seq && end.event_epoch === query.event_epoch && end.connection_id === row.source_connection_id
    && matches(end, query, nativeFields), 'DIRECT_NATIVE_TERMINAL_MISMATCH');
  requireEvidence(sha256(result.result_id) && result.result?.sha256 === result.result_id
    && query.result_id === result.result_id && query.result_ref?.sha256 === result.result_id
    && snapshot.result_ref?.sha256 === result.result_id && result.artifact_available === true
    && object(result.artifact_errors) && Object.keys(result.artifact_errors).length === 0
    && ['terminal', 'events'].every(kind => result.artifacts?.[kind]?.stored_bytes_verified === true
      && sha256(result.artifacts[kind].sha256)), 'DIRECT_TERMINAL_ARTIFACT_UNVERIFIED');

  return { status: 'MATCHED_DIRECT_TERMINAL', event_id: callback.eventId, native_anchor: anchor,
    scope, event_epoch: query.event_epoch, event_seq: seq, native_received_at: row.received_at,
    notification_timestamp: callback.timestamp, native_outcome: observed.status.toUpperCase(),
    result_sha256: result.result_id, business_acceptance: 'UNKNOWN' };
}

function approvalProof(callback, scope, query) {
  const data = callback.data;
  requireEvidence(query.state === 'WAITING_APPROVAL' && query.storage_halted === false
    && Array.isArray(query.approvals), 'DIRECT_APPROVAL_UNPROVEN');
  const rows = query.approvals.filter(row => row?.server_request_id === data.server_request_id
    && row.connection_id === data.connection_id && row.digest === data.request_digest);
  requireEvidence(rows.length === 1, 'DIRECT_APPROVAL_ROW_MISSING_OR_AMBIGUOUS');
  const [row] = rows;
  requireEvidence(row.state === 'PENDING' && row.reply_permitted === true && approvalMethods.has(row.method)
    && matches(row, scope, taskFields) && matches(row, query, ['thread_id', 'turn_id']),
  'DIRECT_APPROVAL_ROW_MISMATCH');
  requireEvidence(digest({ type: callback.name, data, epoch: query.event_epoch }) === callback.eventId,
    'B_EVENT_ID_MISMATCH');
  return { status: 'MATCHED_DIRECT_APPROVAL_PENDING', event_id: callback.eventId, scope,
    native_anchor: { event_epoch: query.event_epoch, connection_id: row.connection_id,
      server_request_id: row.server_request_id, request_digest: row.digest, thread_id: row.thread_id,
      turn_id: row.turn_id, approval_method: row.method } };
}

/** Compare the webhook with fresh reads from the original Direct under the approved scope. */
export function correlateDirect(bundle) {
  const { callback, scope, task_query } = bundle ?? {};
  assertPayload(callback);
  requireEvidence(object(scope) && Object.keys(scope).length === scopeFields.length
    && scopeFields.every(field => identifier(scope[field])) && matches(callback.data, scope, scopeFields),
  'B_EVENT_SCOPE_MISMATCH');
  const query = unpack(task_query, scope);
  checkQuery(query, scope);
  return callback.name === 'task.terminal' ? terminalProof(bundle, scope, query) : approvalProof(callback, scope, query);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    requireEvidence(process.argv.length === 3, 'CORRELATION_BUNDLE_REQUIRED');
    const bundle = JSON.parse(readFileSync(process.argv[2], 'utf8').replace(/^\uFEFF/u, ''));
    console.log(JSON.stringify(correlateDirect(bundle), null, 2));
  } catch (error) {
    const code = typeof error?.message === 'string' && /^[A-Z_]{8,72}$/.test(error.message)
      ? error.message : 'CORRELATION_INPUT_UNAVAILABLE';
    console.log(JSON.stringify({ status: 'UNVERIFIED', code }));
    process.exitCode = 1;
  }
}
