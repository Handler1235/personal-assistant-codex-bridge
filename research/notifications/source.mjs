import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';

const releaseRoot = fileURLToPath(new URL(
  '../../candidate/', import.meta.url));
export const directVersion = '0.12.49-r131-cli-selection-isolated.6-text.6';
export const directManifest = '6c8f935b78ffa09008badc96771f1b43e38ed8173c359c931aeee84bd2868a2f';
export const directFields = ['machine_id', 'instance_id', 'task_id', 'target_version'];
const scopeFields = [...directFields, 'project_id'];
const limit = 8 * 1024 * 1024;
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const hash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const id = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(value)
  && !['constructor', 'prototype', '__proto__'].includes(value);
const matches = (a, b, fields) => fields.every(field => a?.[field] === b?.[field]);
const terminalStates = { completed: 'COMPLETED', failed: 'FAILED', interrupted: 'CANCELLED' };
const approvalMethods = new Set([
  'item/commandExecution/requestApproval', 'item/fileChange/requestApproval', 'item/permissions/requestApproval'
]);
const endApproval = new Set(['ANSWERED', 'RESOLVED', 'UNSUPPORTED']);
const unavailable = () => Error('DIRECT_SOURCE_UNAVAILABLE');

// Import the sealed dependency closure before starting any notification process.
const manifestBytes = fs.readFileSync(path.join(releaseRoot, 'source-manifest.json'));
if (sha256(manifestBytes) !== directManifest) throw Error('DIRECT_RELEASE_MANIFEST_MISMATCH');
const manifest = JSON.parse(manifestBytes);
for (const [file, expected] of Object.entries(manifest)) {
  if (!/^[A-Za-z0-9.-]+\.mjs$/.test(file)) continue;
  if (sha256(fs.readFileSync(path.join(releaseRoot, file))) !== expected) {
    throw Error('DIRECT_RELEASE_SOURCE_MISMATCH');
  }
}
const fromRelease = file => import(pathToFileURL(path.join(releaseRoot, file)));
const [
  { projectCommitted, approvalDisposition }, { digest }, { HUB_AUTHORIZATION_CONTRACT, safeHubPath },
  { nativeInputKey }
] = await Promise.all([
  fromRelease('notice-b-projection.mjs'), fromRelease('controller.mjs'), fromRelease('hub-authorization.mjs'),
  fromRelease('native-input.mjs')
]);

function readRecord(root, file, maxBytes = limit) {
  safeHubPath(root, file, { file: true });
  const fd = fs.openSync(file, 'r');
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size < 1 || stat.size > maxBytes) throw unavailable();
    const bytes = Buffer.alloc(stat.size);
    for (let offset = 0; offset < bytes.length;) {
      const count = fs.readSync(fd, bytes, offset, bytes.length - offset, offset);
      if (!count) throw unavailable();
      offset += count;
    }
    safeHubPath(root, file, { file: true });
    const identity = ['dev', 'ino', 'size', 'mtimeMs', 'ctimeMs', 'nlink'];
    if (!matches(stat, fs.fstatSync(fd), identity) || !matches(stat, fs.lstatSync(file), identity)) {
      throw unavailable();
    }
    return { value: JSON.parse(bytes), sha256: sha256(bytes) };
  } finally {
    fs.closeSync(fd);
  }
}

function committedFile(root, file) {
  const nextExists = () => !!fs.lstatSync(file + '.next', { throwIfNoEntry: false });
  if (nextExists()) throw unavailable();
  const record = readRecord(root, file);
  if (nextExists()) throw unavailable();
  return record;
}

function snapshot(hubRoot, scope) {
  const hubFile = path.join(hubRoot, 'sessions.json');
  const hub = committedFile(hubRoot, hubFile);
  if (hub.value?.format !== 2 || hub.value.authorization_contract !== HUB_AUTHORIZATION_CONTRACT
    || hub.value.machine_id !== scope.machine_id
    || !['instances', 'requests', 'bindings', 'windows'].every(key => object(hub.value[key]))) {
    throw unavailable();
  }
  if (!Object.hasOwn(hub.value.instances, scope.instance_id)) return null;
  const instance = hub.value.instances[scope.instance_id];
  if (!matches(instance, scope, ['machine_id', 'instance_id'])) throw unavailable();
  const instanceRoot = path.join(hubRoot, scope.instance_id);
  const instanceFile = path.join(instanceRoot, 'state.json');
  const state = committedFile(hubRoot, instanceFile);
  const journal = state.value;
  if (journal?.format !== 3 || !id(journal.event_epoch)
    || !Number.isSafeInteger(journal.seq) || journal.seq < 0
    || !['tasks', 'pending_inputs', 'requests'].every(key => object(journal[key]))) throw unavailable();
  return {
    journal, instance, task: journal.tasks[scope.task_id],
    input: {
      machine_id: scope.machine_id, instance_id: scope.instance_id, instanceRoot, hubRoot,
      hubJournalSha256: hub.sha256, instanceJournalSha256: state.sha256
    },
    stillCurrent: () => committedFile(hubRoot, hubFile).sha256 === hub.sha256
      && committedFile(hubRoot, instanceFile).sha256 === state.sha256
  };
}

function storageFailure(hubRoot, instanceId) {
  const file = path.join(hubRoot, instanceId, 'failure-diagnostic.json');
  try {
    const { value: failure } = readRecord(hubRoot, file, 4096);
    if (failure?.format !== 1 || failure.diagnostic_schema !== 2 || failure.version !== directVersion
      || failure.instance_id !== instanceId || !Number.isSafeInteger(failure.sequence)
      || !Number.isSafeInteger(failure.committed_sequence) || failure.committed_sequence < 0
      || failure.sequence < failure.committed_sequence
      || !/^[A-Z0-9_]{1,48}$/.test(failure.stage) || !/^[A-Z0-9_]{1,48}$/.test(failure.code)) return null;
    return {
      stage: failure.stage, error_code: failure.code, sequence: failure.sequence,
      committed_sequence: failure.committed_sequence
    };
  } catch {
    return null;
  }
}

function terminalEvent(event, scope, { journal, task }) {
  const native = task.terminal_observation;
  const seq = event.data.event_seq;
  if (native?.source !== 'stream' || !Object.hasOwn(terminalStates, native.status)
    || terminalStates[native.status] !== event.data.state || !Number.isSafeInteger(seq) || seq < 1
    || !id(native.thread_id) || (native.session_id !== null && !id(native.session_id))
    || !id(native.turn_id) || !id(native.connection_id) || !hash(task.result_ref?.sha256)) return null;
  const anchor = digest({ epoch: journal.event_epoch, task_id: scope.task_id, seq });
  if (digest({ type: event.name, data: event.data, anchor }) !== event.eventId) return null;
  return {
    type: event.name, event_id: event.eventId, anchor, scope, timestamp: event.timestamp,
    result: native.status.toUpperCase(),
    data: {
      ...event.data, event_epoch: journal.event_epoch, native_anchor: anchor, thread_id: native.thread_id,
      session_id: native.session_id, turn_id: native.turn_id, connection_id: native.connection_id,
      result_sha256: task.result_ref.sha256
    }
  };
}

function currentApproval(event, scope, { journal, task }) {
  const key = nativeInputKey(event.data.connection_id, event.data.server_request_id);
  const row = task.approvals?.[key];
  const turn = row?.request?.params?.turnId;
  if (task.state !== 'WAITING_APPROVAL' || task.storage_halted === true || row?.state !== 'PENDING'
    || !approvalMethods.has(row.request?.method) || !id(turn) || turn !== task.turn_id) return null;
  const anchor = {
    event_epoch: journal.event_epoch, connection_id: event.data.connection_id,
    server_request_id: event.data.server_request_id, request_digest: event.data.request_digest,
    thread_id: task.thread_id, turn_id: turn, approval_method: row.request.method
  };
  return {
    type: event.name, event_id: event.eventId, anchor, scope, timestamp: event.timestamp,
    data: { ...event.data, ...anchor }
  };
}

function businessFact(readBusinessReceipt, scope, anchor) {
  const unknown = { state: 'UNKNOWN' };
  try {
    const receipt = readBusinessReceipt?.(scope, anchor);
    if (!matches(receipt?.scope, scope, scopeFields)
      || receipt.native_anchor !== anchor || !hash(receipt.receipt_sha256)) return unknown;
    const fact = state => ({ state, receipt_sha256: receipt.receipt_sha256 });
    if (receipt.system === 'film' && receipt.accepted === true) return fact('FILM_ACCEPTED');
    if (receipt.system === 'film' && receipt.confirmation_valid === true && receipt.user_action_required === true) {
      return fact('FILM_CONFIRMATION_PENDING');
    }
    if (receipt.system !== 'writer') return unknown;
    if (receipt.writer_sent === true && receipt.body_recovered === true && receipt.publication_committed === true) {
      return fact('WRITER_PUBLISHED');
    }
    if (receipt.writer_state === 'NOT_SENT' && receipt.sent_count === 0) {
      return { ...fact('WRITER_NOT_SENT'),
        application_confirmation_required: receipt.confirmation_valid === true && receipt.user_action_required === true };
    }
    return unknown;
  } catch {
    return unknown;
  }
}

function scopeBinding(value) {
  if (!scopeFields.every(key => id(value?.[key])) || value.task_id.length > 96
    || value.target_version.length > 96) throw Error('DIRECT_SCOPE_INVALID');
  return Object.freeze(Object.fromEntries(scopeFields.map(key => [key, value[key]])));
}

export function createSource({ hubRoot, liveConnection, businessReceipt } = {}) {
  if (typeof hubRoot !== 'string' || !path.isAbsolute(hubRoot)
    || (liveConnection !== undefined && typeof liveConnection !== 'function')
    || (businessReceipt !== undefined && typeof businessReceipt !== 'function')) throw Error('DIRECT_SOURCE_CONFIGURATION');
  hubRoot = path.resolve(hubRoot);
  function read(value) {
    const scope = scopeBinding(value);
    const attention = [];
    const note = (code, details) => attention.push({ code, scope, deliverable: false, ...details });
    let state;
    try {
      state = snapshot(hubRoot, scope);
    } catch {
      const failure = storageFailure(hubRoot, scope.instance_id);
      if (failure) note('DIRECT_STORAGE_FAILURE', failure);
      note('DIRECT_SOURCE_UNAVAILABLE');
      return { events: [], attention };
    }
    if (!state?.task || !matches(state.task, scope, ['task_id', 'target_version'])) return { events: [], attention };
    let live;
    try { live = liveConnection?.(scope); } catch { /* The persisted task remains available. */ }
    const failure = storageFailure(hubRoot, scope.instance_id);
    const { task } = state;
    if (task.storage_halted === true || failure?.stage.startsWith('STATE_')) note('DIRECT_STORAGE_FAILURE', failure);
    const events = [];
    try {
      const pending = live && !failure?.stage.startsWith('STATE_') && {
        ready: live.ready === true, connection_id: live.connection_id,
        hasPending: (nativeId, requestDigest) => {
          const row = task.approvals?.[nativeInputKey(live.connection_id, nativeId)];
          if (!row || row.digest !== requestDigest || typeof live.hasPending !== 'function') return false;
          try { return live.hasPending(nativeId, requestDigest, row.request?.params?.turnId) === true; }
          catch { return false; }
        }
      };
      for (const row of projectCommitted({ ...state.input, liveConnection: pending })) {
        if (!matches(row.data, scope, directFields)) continue;
        const event = row.name === 'task.terminal' ? terminalEvent(row, scope, state) : currentApproval(row, scope, state);
        if (!event) continue;
        event.business = event.type === 'task.terminal'
          ? businessFact(businessReceipt, scope, event.anchor) : { state: 'UNKNOWN' };
        events.push(event);
      }
      if (!state.stillCurrent()) throw unavailable();
    } catch {
      note('DIRECT_SOURCE_UNAVAILABLE');
      return { events: [], attention };
    }
    if (task.state === 'WAITING_APPROVAL' && task.wait_kind !== 'INPUT'
      && !events.some(event => event.type === 'approval.pending')) {
      note('APPROVAL_IDENTITY_OR_LIVENESS_UNPROVEN');
    }
    if (task.state === 'UNKNOWN' || (state.instance.state === 'CLOSED' && events.length === 0)
      || (['COMPLETED', 'FAILED', 'CANCELLED'].includes(task.state) && events.length === 0)) {
      note('DIRECT_OUTCOME_UNPROVEN');
    }
    return { events, attention };
  }
  return {
    read,
    lookup(scope, eventId) {
      if (!hash(eventId)) return null;
      return read(scope).events.find(event => event.event_id === eventId) ?? null;
    },
    disposition(value, event) {
      const scope = scopeBinding(value);
      if (event?.type !== 'approval.pending' || !matches(event.scope, scope, scopeFields)
        || !hash(event.event_id) || !matches(event.data, scope, directFields)) return 'UNPROVEN';
      if (read(scope).events.some(current => current.event_id === event.event_id)) return 'PENDING';
      try {
        const state = snapshot(hubRoot, scope);
        const key = nativeInputKey(event.data.connection_id, event.data.server_request_id);
        const row = state?.task?.approvals?.[key];
        if (!endApproval.has(row?.state) || !approvalMethods.has(row.request?.method)
          || row.request.params?.turnId !== event.data.turn_id || state.journal.event_epoch !== event.data.event_epoch
          || !matches(event.anchor, event.data,
            ['connection_id', 'server_request_id', 'request_digest', 'thread_id', 'turn_id', 'approval_method', 'event_epoch'])) {
          return 'UNPROVEN';
        }
        const data = Object.fromEntries([...directFields, 'state', 'server_request_id', 'request_digest', 'connection_id']
          .map(field => [field, event.data[field]]));
        return approvalDisposition(state.input, { name: event.type, data, eventId: event.event_id });
      } catch {
        return 'UNPROVEN';
      }
    }
  };
}
