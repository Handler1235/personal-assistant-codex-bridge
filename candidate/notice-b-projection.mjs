import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { canonical, digest } from './controller.mjs';
import {
  HUB_AUTHORIZATION_CONTRACT, notCreatedProven, safeHubPath
} from './hub-authorization.mjs';
import { nativeInputKey, nativeInputMethods } from './native-input.mjs';
import { fileIdentity, verifyStoredBytes } from './output-integrity.mjs';
import {
  MAX_EVENT_ARCHIVE_BYTES, MAX_EVENT_RECORD_BYTES, MAX_WIRE_MESSAGE_BYTES
} from './limits.mjs';
import { searchBinding } from './search-policy.mjs';
import { writeBinding } from './write-policy.mjs';

const JOURNAL_LIMIT = 8 * 1024 * 1024;
const STATES = { completed: 'COMPLETED', failed: 'FAILED', interrupted: 'CANCELLED' };
const TERMINAL = new Set(Object.values(STATES));
const ENDED_APPROVAL = new Set(['ANSWERED', 'RESOLVED', 'UNSUPPORTED']);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const id = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(value)
  && !['__proto__', 'constructor', 'prototype'].includes(value);
const taskKey = value => id(value) && value.length <= 96;
const nativeId = value => Number.isSafeInteger(value) || id(value);
const hash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const normal = file => path.resolve(file).toLowerCase();
const samePath = (a, b) => typeof a === 'string' && path.isAbsolute(a) && normal(a) === normal(b);
const same = (a, b) => canonical(a) === canonical(b);
const hasNext = file => !!fs.lstatSync(file + '.next', { throwIfNoEntry: false });
const unavailable = () => Error('COMMITTED_NOTICE_SOURCE_UNAVAILABLE');

function readRecord(root, file, maxBytes) {
  safeHubPath(root, file, { file: true });
  const descriptor = fs.openSync(file, 'r');
  try {
    const before = fs.fstatSync(descriptor);
    if (!before.isFile() || before.nlink !== 1 || before.size < 1 || before.size > maxBytes) {
      throw unavailable();
    }
    const raw = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < raw.length) {
      const count = fs.readSync(descriptor, raw, offset, raw.length - offset, offset);
      if (!count) throw unavailable();
      offset += count;
    }
    const after = fs.fstatSync(descriptor);
    safeHubPath(root, file, { file: true });
    const current = fs.lstatSync(file);
    for (const check of [after, current]) {
      if (!same(fileIdentity(before), fileIdentity(check)) || before.size !== check.size
        || before.mtimeMs !== check.mtimeMs || check.nlink !== 1) throw unavailable();
    }
    return { value: JSON.parse(raw), hash: sha(raw), at: before.mtime.toISOString() };
  } finally {
    fs.closeSync(descriptor);
  }
}

function readCommitted({ machine_id, instance_id, instanceRoot, hubRoot, liveConnection,
  hubJournalSha256, instanceJournalSha256 }) {
  if (!id(machine_id) || !id(instance_id) || !path.isAbsolute(hubRoot)
    || !samePath(instanceRoot, path.join(hubRoot, instance_id))) throw unavailable();
  const hubFile = path.join(hubRoot, 'sessions.json');
  const instanceFile = path.join(instanceRoot, 'state.json');
  if (hasNext(hubFile) || hasNext(instanceFile)) throw unavailable();
  const hubRecord = readRecord(hubRoot, hubFile, JOURNAL_LIMIT);
  const instanceRecord = readRecord(hubRoot, instanceFile, JOURNAL_LIMIT);
  const s = hubRecord.value;
  const j = instanceRecord.value;
  if (s?.format !== 2 || s.authorization_contract !== HUB_AUTHORIZATION_CONTRACT
    || s.machine_id !== machine_id || !['instances','requests','bindings','windows'].every(k => object(s[k]))
    || j?.format !== 3 || !id(j.event_epoch) || !Number.isSafeInteger(j.seq) || j.seq < 0
    || !object(j.tasks) || !object(j.pending_inputs) || !object(j.requests)
    || (hubJournalSha256 !== undefined && hubRecord.hash !== hubJournalSha256)
    || (instanceJournalSha256 !== undefined && instanceRecord.hash !== instanceJournalSha256)) {
    throw unavailable();
  }
  const instance = s.instances[instance_id];
  if (instance?.machine_id !== machine_id || instance?.instance_id !== instance_id) throw unavailable();
  // A concurrent commit could make these two source reads inconsistent.
  if (hasNext(hubFile) || hasNext(instanceFile)
    || readRecord(hubRoot, hubFile, JOURNAL_LIMIT).hash !== hubRecord.hash
    || readRecord(hubRoot, instanceFile, JOURNAL_LIMIT).hash !== instanceRecord.hash) throw unavailable();
  return {
    s, j, instance, instanceRoot, hubRoot, liveConnection, journalAt: instanceRecord.at,
    binding: { machine_id, instance_id }
  };
}

function boundTask(t, taskId, source) {
  if (!taskKey(taskId) || t?.task_id !== taskId) return false;
  if (t.origin === 'observed_external') {
    const o = source.j.observations?.[t.observation_id];
    return t.target_version === null && t.binding_confirmed === true
      && Array.isArray(o?.task_ids) && o.task_ids.includes(taskId)
      && o.thread_id === t.thread_id && o.session_id === t.session_id
      && o.identity?.machine_id === source.binding.machine_id
      && o.identity?.instance_id === source.binding.instance_id
      && same(o.identity, t.execution_identity);
  }
  return taskKey(t.target_version)
    && (!t.execution_identity || (t.execution_identity.machine_id === source.binding.machine_id
      && t.execution_identity.instance_id === source.binding.instance_id));
}

function validTimestamp(value) {
  return typeof value === 'string' && Number.isFinite(Date.parse(value))
    && new Date(value).toISOString() === value;
}

function artifact(ref, expectedPath, maxBytes, source) {
  if (!samePath(ref?.path, expectedPath) || !hash(ref.sha256)
    || !Number.isSafeInteger(ref.bytes) || ref.bytes < 1 || ref.bytes > maxBytes) throw unavailable();
  const file = safeHubPath(source.hubRoot, expectedPath, { file: true });
  verifyStoredBytes({ ...ref, path: file, prefix: false });
  return file;
}

function approvalEvent(source, t, key, ap) {
  const request = ap?.request;
  if (!nativeId(request?.id) || !nativeInputMethods.has(request.method) || !id(ap?.connection_id)
    || key !== nativeInputKey(ap.connection_id, request.id)
    || ap.target_version !== (t?.target_version ?? null) || ap.digest !== digest(request)) return null;
  if (t && (request.params?.threadId !== t.thread_id
    || (request.params?.turnId && t.turn_id && request.params.turnId !== t.turn_id))) return null;
  const name = (t?.task_id ?? 'native-input') + '-' + digest({ connection: ap.connection_id, request }) + '.json';
  const file = artifact(ap.file, path.join(source.instanceRoot, 'approval-requests', name),
    MAX_WIRE_MESSAGE_BYTES, source);
  const raw = JSON.stringify(request);
  if (Buffer.byteLength(raw) !== ap.file.bytes || sha(raw) !== ap.file.sha256) return null;
  const data = {
    ...source.binding, task_id: t?.task_id ?? null, target_version: t?.target_version ?? null,
    state: 'PENDING', server_request_id: request.id, request_digest: ap.digest, connection_id: ap.connection_id
  };
  // Unbound approvals have no per-task event time. Use the verified approval artifact's write time.
  return { eventId: digest({ type: 'approval.pending', data, epoch: source.j.event_epoch }),
    name: 'approval.pending', timestamp: fs.statSync(file).mtime.toISOString(), data };
}

function committedEvent(source, t, method, expectedSeq, suffix = '') {
  if (!Array.isArray(t.events)) return null;
  const file = path.join(source.instanceRoot, 'event-continuations', t.task_id + suffix + '.ndjson');
  const e = t.events.findLast(row => row?.method === method && row.event_epoch === source.j.event_epoch
    && Number.isSafeInteger(row.seq) && row.seq > 0 && row.seq <= source.j.seq
    && (expectedSeq === undefined || row.seq === expectedSeq) && samePath(row.artifact_path, file)
    && row.event_id === digest({ epoch: source.j.event_epoch, task_id: t.task_id, seq: row.seq })
    && row.target_version === t.target_version && row.thread_id === (t.thread_id ?? null)
    && row.session_id === (t.session_id ?? null) && row.turn_id === (t.turn_id ?? null)
    && row.execution_identity?.machine_id === source.binding.machine_id
    && row.execution_identity?.instance_id === source.binding.instance_id && validTimestamp(row.received_at));
  return e ?? null;
}

function terminalProof(source, t) {
  const terminal = t.terminal_observation;
  if (t.state === 'CANCELLED' && !terminal && t.dispatch?.model_turn === 'NOT_SENT'
    && !t.thread_id && !t.turn_id && t.operations?.length === 0) {
    const returned = Object.entries(source.j.requests).some(([request_id, receipt]) =>
      taskKey(request_id) && receipt?.kind === 'cancel' && receipt.state === 'RETURNED'
      && receipt.task_id === t.task_id && receipt.result?.task_id === t.task_id
      && receipt.result.state === 'CANCELLED' && receipt.hash === digest({ kind: 'cancel',
        args: { request_id, task_id: t.task_id, target_version: t.target_version } }));
    if (!returned) return null;
    // Controller sets CANCELLED before appending this record, so the committed
    // queue-cancellation record is intentionally in its .late archive.
    const e = committedEvent(source, t, 'bridge/cancelledQueued', undefined, '.late');
    const file = path.join(source.instanceRoot, 'event-continuations', t.task_id + '.late.ndjson');
    if (e) artifact({ ...t.event_integrity?.['.late'], path: file }, file, MAX_EVENT_ARCHIVE_BYTES, source);
    return e && { timestamp: e.received_at, event_seq: e.seq, anchor: e.event_id };
  }
  if (t.state === 'FAILED' && !terminal && t.storage_halted === true && !t.thread_id
    && !t.turn_id && t.operations?.length === 0 && t.origin !== 'observed_external'
    && t.dispatch?.model_turn === 'NOT_SENT' && t.reason === 'OUTPUT_FAILURE_BEFORE_DISPATCH') {
    const request = source.j.requests[t.request_id];
    if (request?.kind === 'submit' && request.state === 'RETURNED' && hash(request.hash)
      && request.result?.task_id === t.task_id && request.result.state === 'FAILED'
      && request.result.dispatch_state === 'NOT_SENT') {
      return { timestamp: source.journalAt, anchor: request.hash };
    }
    return null;
  }
  if (!terminal || STATES[terminal.status] !== t.state || terminal.turn_id !== t.turn_id
    || terminal.thread_id !== t.thread_id || terminal.session_id !== (t.session_id ?? null)) return null;
  const method = terminal.source === 'stream' ? 'turn/completed' : 'bridge/writePolicyRejected';
  if (terminal.source !== 'stream' && (terminal.source !== 'bridge' || t.state !== 'FAILED'
    || t.turn_id !== null || t.policy_receipt?.stage !== 'REJECTED_BEFORE_MODEL_TURN'
    || t.policy_receipt.model_turn_sent !== false
    || !['NOT_SENT', 'REPLIED_ERROR'].includes(t.dispatch?.model_turn))) return null;
  const receipts = path.join(source.instanceRoot, 'terminal-receipts');
  const prefix = t.task_id + '-' + t.target_version + '-';
  if (typeof t.result_ref?.path !== 'string') return null;
  const resultName = path.basename(t.result_ref.path);
  if (!resultName.startsWith(prefix + 'result-')) return null;
  const resultSeq = /^(\d+)\.json$/.exec(resultName.slice((prefix + 'result-').length));
  const seq = Number(resultSeq?.[1]);
  if (!Number.isSafeInteger(seq) || seq < 1 || seq > source.j.seq) return null;
  const e = committedEvent(source, t, method, seq);
  if (t.events?.some(row => row?.seq === seq) && (!e || e.source_connection_id !== terminal.connection_id)) return null;
  const resultFile = artifact(t.result_ref, path.join(receipts, prefix + 'result-' + seq + '.json'),
    1024 * 1024, source);
  const result = readRecord(source.hubRoot, resultFile, 1024 * 1024);
  const m = result.value;
  const eventFile = path.join(source.instanceRoot, 'event-continuations', t.task_id + '.ndjson');
  if (result.hash !== t.result_ref.sha256 || m.task_id !== t.task_id || m.target_version !== t.target_version
    || m.thread_id !== t.thread_id || m.session_id !== (t.session_id ?? null) || m.turn_id !== t.turn_id
    || m.identity?.machine_id !== source.binding.machine_id || m.identity?.instance_id !== source.binding.instance_id
    || (t.execution_identity && !same(m.identity, t.execution_identity))
    || !same(m.terminal_observation, terminal) || !samePath(m.events?.path, eventFile)
    || !same(m.events, { ...t.event_integrity.main, path: m.events?.path })) return null;
  artifact(m.events, eventFile, MAX_EVENT_ARCHIVE_BYTES, source);
  const terminalSeq = terminal.source === 'stream' ? seq : seq + 1;
  artifact(m.terminal, path.join(receipts, prefix + terminalSeq + '.json'), MAX_EVENT_RECORD_BYTES, source);
  return { timestamp: e?.received_at ?? result.at, event_seq: seq,
    anchor: digest({ epoch: source.j.event_epoch, task_id: t.task_id, seq }) };
}

function noCliOutcome(source) {
  const i = source.instance;
  const f = i.creation_outcome;
  if (!id(f?.request_id) || !hash(f.request_hash) || !validTimestamp(f.observed_at)
    || !notCreatedProven({ s: source.s }, i, Object.values(source.j.tasks))
    || Object.keys(source.j.pending_inputs).length || Object.keys(source.j.requests).length
    || source.j.seq !== 0) return null;
  const search = i.search_binding ? searchBinding(i.search_binding) : null;
  const write = i.write_scope ? writeBinding(i.write_scope) : null;
  const b = search ?? write;
  if (!b || (search && search.instance_id !== i.instance_id)
    || (search && write && (search.task_id !== write.task_id || search.target_version !== write.target_version))
    || !taskKey(b.task_id) || !taskKey(b.target_version)) return null;
  const args = {
    ...source.binding, request_id: f.request_id, cwd: i.cwd,
    ...(search ? { search_mode: search.search_mode, task_id: search.task_id, target_version: search.target_version } : {}),
    ...(write ? { write_scope: i.write_scope } : {}),
    ...(i.text_only === true ? { text_only: true } : {})
  };
  const request = source.s.requests[f.request_id];
  if (digest({ kind: 'instance_create', args }) !== f.request_hash
    || request.result.dispatch_state !== 'NOT_SENT') return null;
  const data = {
    ...source.binding, task_id: b.task_id, target_version: b.target_version,
    state: 'FAILED', request_id: f.request_id
  };
  return { name: 'task.terminal', eventId: digest({ type: 'task.terminal', data, anchor: f.request_hash }),
    timestamp: f.observed_at, data };
}

function tryEvidence(operation) {
  try { return operation(); } catch { return null; }
}

export function projectCommitted(input) {
  let source;
  try { source = readCommitted(input); } catch { throw unavailable(); }
  const { j, instance, liveConnection } = source;
  const results = [];
  const push = event => { if (event) results.push(event); };
  const connected = instance.state === 'READY' && liveConnection?.ready === true
    && id(instance.connection_id) && liveConnection.connection_id === instance.connection_id
    && typeof liveConnection.hasPending === 'function';
  const approvals = (task, store) => {
    if (!connected || !object(store)) return;
    for (const [key, ap] of Object.entries(store)) {
      if (task && (task.storage_halted || (task.state !== 'WAITING_APPROVAL'
        && !(TERMINAL.has(task.state) && ap?.request?.method === 'mcpServer/elicitation/request')))) continue;
      if (ap?.state === 'PENDING' && ap.connection_id === instance.connection_id
        && liveConnection.hasPending(ap.request?.id, ap.digest) === true) {
        push(tryEvidence(() => approvalEvent(source, task, key, ap)));
      }
    }
  };
  approvals(null, j.pending_inputs);
  for (const [task_id, task] of Object.entries(j.tasks)) {
    if (!boundTask(task, task_id, source)) continue;
    approvals(task, task.approvals);
    if (!TERMINAL.has(task.state)) continue;
    const proof = tryEvidence(() => terminalProof(source, task));
    if (!proof) continue;
    const data = { ...source.binding, task_id, target_version: task.target_version, state: task.state,
      ...(proof.event_seq !== undefined ? { event_seq: proof.event_seq } : {}) };
    push({ name: 'task.terminal', eventId: digest({ type: 'task.terminal', data, anchor: proof.anchor }),
      timestamp: proof.timestamp, data });
  }
  push(tryEvidence(() => noCliOutcome(source)));
  return results.sort((a, b) => a.timestamp.localeCompare(b.timestamp) || a.eventId.localeCompare(b.eventId));
}

export function approvalDisposition(input, event) {
  if (event?.name !== 'approval.pending') return 'UNPROVEN';
  const outcome = tryEvidence(() => {
    const source = readCommitted(input);
    const { task_id, server_request_id, connection_id } = event.data;
    if (!nativeId(server_request_id) || !id(connection_id) || (task_id !== null && !taskKey(task_id))) return null;
    const t = task_id === null ? null : source.j.tasks[task_id];
    if (task_id !== null && !boundTask(t, task_id, source)) return null;
    const version = event.data.target_version;
    if (t && version !== null && !taskKey(version)) return null;
    const key = nativeInputKey(connection_id, server_request_id);
    const ap = (t ? t.approvals : source.j.pending_inputs)?.[key];
    if (!ENDED_APPROVAL.has(ap?.state)) return null;
    // A resolved approval keeps its original target even when a later steer
    // advances this task's current version.
    const proved = approvalEvent(source, t ? { ...t, target_version: version } : null, key, ap);
    return proved?.eventId === event.eventId && same(proved.data, event.data) ? 'ENDED' : null;
  });
  return outcome ?? 'UNPROVEN';
}
