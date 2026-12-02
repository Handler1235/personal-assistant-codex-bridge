import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { digest } from './controller.mjs';
import { checkEnvelope, toolCallParams } from './session-mcp.mjs';
import { projectCommitted } from './notice-b-projection.mjs';

const bindingFields = ['machine_id', 'instance_id', 'task_id', 'target_version'];
const windowFields = ['schema', 'scope', 'operation_id', 'boot_ticks', 'host_pid', 'host_started_ticks',
  'release_id', 'manifest_sha256', 'case_id', ...bindingFields, 'start_utc', 'end_utc', 'proof'];
const sourceFields = ['schema', 'case_id', ...bindingFields, 'event_epoch', 'event_seq', 'native_anchor',
  'event_id', 'hub_journal_sha256', 'instance_journal_sha256'];
const maximumWindowMs = 20 * 60 * 1000;
const maxRecordBytes = 8192;

const obj = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const hash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const sha = data => createHash('sha256').update(data).digest('hex');
const id = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(value)
  && !['__proto__', 'constructor', 'prototype'].includes(value);
const ticks = value => typeof value === 'string' && /^[1-9][0-9]{16,18}$/.test(value);
const matches = (a, b, fields) => fields.every(key => a?.[key] === b?.[key]);
const keys = (value, fields) => obj(value) && Object.keys(value).length === fields.length
  && fields.every(key => Object.hasOwn(value, key));
const sameFile = (a, b) => a.dev === b.dev && a.ino === b.ino && a.size === b.size
  && a.mtimeMs === b.mtimeMs && a.nlink === 1 && b.nlink === 1;
const isoMillis = value => {
  const ms = Date.parse(value);
  return Number.isFinite(ms) && new Date(ms).toISOString() === value ? ms : NaN;
};

function canonicalFile(file) {
  const absolute = path.resolve(file);
  let component = path.parse(absolute).root;
  for (const name of absolute.slice(component.length).split(path.sep).filter(Boolean)) {
    component = path.join(component, name);
    if (fs.lstatSync(component).isSymbolicLink()) throw Error('NOTICE_B_READBACK_LINK');
  }
  if (fs.realpathSync(absolute).toLowerCase() !== absolute.toLowerCase()) {
    throw Error('NOTICE_B_READBACK_CANONICAL_PATH');
  }
  return absolute;
}

export function readFixedNoticeBRecord(file) {
  const fixed = canonicalFile(file);
  const before = fs.lstatSync(fixed);
  if (!before.isFile() || before.nlink !== 1 || before.size < 1 || before.size > maxRecordBytes) {
    throw Error('NOTICE_B_READBACK_RECORD');
  }
  const descriptor = fs.openSync(fixed, 'r');
  try {
    if (!sameFile(before, fs.fstatSync(descriptor))) throw Error('NOTICE_B_READBACK_CHANGED');
    const bytes = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < bytes.length) {
      const count = fs.readSync(descriptor, bytes, offset, bytes.length - offset, offset);
      if (count === 0) throw Error('NOTICE_B_READBACK_INCOMPLETE');
      offset += count;
    }
    if (!sameFile(before, fs.fstatSync(descriptor))
        || !sameFile(before, fs.lstatSync(canonicalFile(fixed)))) throw Error('NOTICE_B_READBACK_CHANGED');
    return { value: JSON.parse(bytes.toString('utf8')), sha256: sha(bytes) };
  } finally {
    fs.closeSync(descriptor);
  }
}

function validateWindow(window, binding, lifecycle, at) {
  if (!keys(window, windowFields) || window.schema !== 1 || window.scope !== 'ORIGINAL_DIRECT_CASE_B_READ_ONLY'
    || !matches(window, binding, ['case_id', ...bindingFields])
    || !matches(window, lifecycle, ['operation_id', 'boot_ticks', 'host_pid', 'host_started_ticks',
      'release_id', 'manifest_sha256'])) return false;
  const start = isoMillis(window.start_utc);
  const end = isoMillis(window.end_utc);
  return start <= at && at < end && end - start <= maximumWindowMs
    && (window.proof === null || (keys(window.proof, ['receipt_sha256', 'event_id', 'native_anchor'])
      && Object.values(window.proof).every(hash)));
}

export function correlateNoticeBReadback({ binding, proof, record, hubRoot, project = projectCommitted }) {
  const source = record?.value;
  if (record?.sha256 !== proof.receipt_sha256 || !keys(source, sourceFields) || source.schema !== 1
    || !matches(source, binding, ['case_id', ...bindingFields]) || !matches(source, proof, ['event_id', 'native_anchor'])
    || !id(source.event_epoch) || !Number.isSafeInteger(source.event_seq) || source.event_seq < 1
    || !hash(source.hub_journal_sha256) || !hash(source.instance_journal_sha256)) throw Error('NOTICE_B_PROOF_MISMATCH');
  const anchor = digest({ epoch: source.event_epoch, task_id: binding.task_id, seq: source.event_seq });
  if (anchor !== proof.native_anchor) throw Error('NOTICE_B_PROOF_MISMATCH');
  const projected = project({
    machine_id: binding.machine_id,
    instance_id: binding.instance_id,
    hubRoot: path.resolve(hubRoot),
    instanceRoot: path.resolve(hubRoot, binding.instance_id),
    hubJournalSha256: source.hub_journal_sha256,
    instanceJournalSha256: source.instance_journal_sha256
  });
  const committed = projected.filter(event => event.name === 'task.terminal'
    && matches(event.data, binding, bindingFields) && event.data.event_seq === source.event_seq);
  const event = committed[0];
  if (committed.length !== 1 || event.data.state !== 'COMPLETED' || event.eventId !== proof.event_id
    || digest({ type: 'task.terminal', data: event.data, anchor }) !== proof.event_id) {
    throw Error('NOTICE_B_PROOF_MISMATCH');
  }
  return {
    task_id: binding.task_id,
    target_version: binding.target_version,
    state: event.data.state,
    event_id: event.eventId,
    native_event_id: anchor,
    event_epoch: source.event_epoch,
    event_seq: source.event_seq,
    committed_at: event.timestamp
  };
}

function validWindowLocation({ lifecycle, windowFile } = {}) {
  return id(lifecycle?.operation_id) && ticks(lifecycle.boot_ticks) && ticks(lifecycle.host_started_ticks)
    && Number.isSafeInteger(lifecycle.host_pid) && lifecycle.host_pid > 0
    && id(lifecycle.release_id) && hash(lifecycle.manifest_sha256)
    && typeof windowFile === 'string' && path.isAbsolute(windowFile);
}

export function createNoticeBReadbackRoute({ normal, binding, lifecycle, windowFile, caseRoot, resolveWindow,
  now = Date.now, readRecord = readFixedNoticeBRecord, project = projectCommitted }) {
  const fixedLocation = { lifecycle: Object.freeze({ ...lifecycle }), windowFile };
  if (!keys(binding, ['case_id', ...bindingFields]) || !Object.values(binding).every(id)
    || typeof caseRoot !== 'string' || !path.isAbsolute(caseRoot)
    || (resolveWindow === undefined ? !validWindowLocation(fixedLocation) : typeof resolveWindow !== 'function')) {
    throw Error('NOTICE_B_ROUTE_SETUP_INVALID');
  }
  const expected = Object.freeze({ ...binding });
  const hubRoot = path.join(caseRoot, 'state');
  const sourceFile = path.join(caseRoot, 'TERMINAL_PROOF.json');
  let open = true;
  let activeWindow = null;
  let activeProof = null;
  const readWindow = () => {
    const location = resolveWindow ? resolveWindow() : fixedLocation;
    if (!location || !validWindowLocation(location)) throw Error('NOTICE_B_WINDOW_LOCATION_UNAVAILABLE');
    return { location, ticket: readRecord(location.windowFile) };
  };
  return {
    revoke() { open = false; },
    handle(message) {
      const args = message?.method === 'tools/call' ? message.params?.arguments : null;
      const scoped = obj(args) && ['instance_id', 'task_id', 'target_version', 'case_id']
        .some(key => Object.hasOwn(args, key) && args[key] === expected[key]);
      if (!scoped) return normal.handle(message);
      const envelope = checkEnvelope(message);
      if (envelope.error) return envelope.error;
      if (envelope.notification) return null;
      const reply = (content, isError = false) => ({ jsonrpc: '2.0', id: message.id, result: {
        ...(isError ? { isError } : {}), content: [{ type: 'text', text: content }]
      } });
      const reject = reason => reply(reason, true);
      const scopedReply = payload => reply(JSON.stringify({
        machine_id: expected.machine_id, instance_id: expected.instance_id, payload
      }));
      let call;
      try { call = toolCallParams(message.params); }
      catch { return reject('NOTICE_B_BINDING_MISMATCH'); }
      if (call.name !== 'task_result') return reject('NOTICE_B_READ_ONLY');
      const exactShape = keys(call.arguments, bindingFields);
      if (!exactShape || !matches(call.arguments, expected, bindingFields)) {
        // The sealed negative control exposes a status only in the current pending window.
        const wrongVersionProbe = { ...expected, target_version: expected.target_version + '-wrong' };
        if (normal.ready && open && !activeProof && exactShape
          && matches(call.arguments, wrongVersionProbe, bindingFields)) {
          try {
            const { location, ticket } = readWindow();
            const window = ticket.value;
            if (window.proof === null && validateWindow(window, expected, location.lifecycle, now())
              && (!activeWindow || matches(window, activeWindow, ['start_utc', 'end_utc']))) {
              return scopedReply({ state: 'NOTICE_B_BINDING_MISMATCH' });
            }
          } catch { /* Absent or unavailable ticket retains the original error envelope. */ }
        }
        return reject('NOTICE_B_BINDING_MISMATCH');
      }
      if (!normal.ready) return reject('INITIALIZE_REQUIRED');
      if (!open) return reject('NOTICE_B_WINDOW_CLOSED');
      let ticket;
      let location;
      try {
        ({ location, ticket } = readWindow());
      }
      catch {
        if (activeWindow) open = false;
        return reject('NOTICE_B_WINDOW_CLOSED');
      }
      const { value: window } = ticket;
      if (!validateWindow(window, expected, location.lifecycle, now())) {
        if (activeWindow) open = false;
        return reject('NOTICE_B_WINDOW_CLOSED');
      }
      if (activeWindow && !matches(window, activeWindow, ['start_utc', 'end_utc'])) {
        open = false;
        return reject('NOTICE_B_WINDOW_CLOSED');
      }
      activeWindow = window;
      if (!window.proof) {
        if (activeProof) open = false;
        if (!open) return reject('NOTICE_B_WINDOW_CLOSED');
        return scopedReply({ state: 'NOTICE_B_AWAITING_COMMITTED_EVENT' });
      }
      if (activeProof && !matches(window.proof, activeProof, ['receipt_sha256', 'event_id', 'native_anchor'])) {
        open = false;
        return reject('NOTICE_B_WINDOW_CLOSED');
      }
      activeProof = window.proof;
      try {
        const payload = correlateNoticeBReadback({ binding: expected, proof: activeProof,
          record: readRecord(sourceFile), hubRoot, project });
        let unchanged = false;
        try {
          const current = resolveWindow ? resolveWindow() : fixedLocation;
          unchanged = !!current && validWindowLocation(current)
            && current.windowFile === location.windowFile
            && validateWindow(window, expected, current.lifecycle, now())
            && readRecord(current.windowFile).sha256 === ticket.sha256;
        } catch { /* window withdrawn */ }
        if (!unchanged) {
          open = false;
          return reject('NOTICE_B_WINDOW_CLOSED');
        }
        return scopedReply(payload);
      } catch { return reject('NOTICE_B_PROOF_UNAVAILABLE'); }
    }
  };
}
