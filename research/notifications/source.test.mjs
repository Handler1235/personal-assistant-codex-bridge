import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { createSource, directManifest, directVersion } from './source.mjs';
import { Controller, digest } from '../../candidate/controller.mjs';
import { HUB_AUTHORIZATION_CONTRACT } from '../../candidate/hub-authorization.mjs';

const evidence = fileURLToPath(new URL('../../../evidence/b-business-sol-field-20261128-r4/', import.meta.url));
const r9 = new URL('../../../evidence/notice-dots-20261124-01/native-events-b-04/direct/response-visibility-adoption-04/idle-wake-r9/FIELD_RESULT.json',
  import.meta.url);
const machine_id = 'synthetic-b-machine';
const instance_id = 'synthetic-b-instance';
const connection_id = 'synthetic-b-connection';
const target_version = 'B_VERSION';
const project_id = 'synthetic-project';
const unavailable = 'DIRECT_SOURCE_UNAVAILABLE';

function fixture(t) {
  const hubRoot = fs.mkdtempSync(path.join(evidence, 'source-fixture-'));
  const instanceRoot = path.join(hubRoot, instance_id);
  fs.mkdirSync(instanceRoot);
  const transport = {
    connectionId: connection_id, closed: false, serverRequests: new Map(),
    rpc() { assert.fail('The source fixture cannot invoke a native RPC'); }
  };
  const instance = { machine_id, instance_id, connection_id, state: 'READY', cwd: instanceRoot };
  const hub = {
    format: 2, authorization_contract: HUB_AUTHORIZATION_CONTRACT, machine_id,
    instances: { [instance_id]: instance }, requests: {}, bindings: {}, windows: {}
  };
  const commitHub = () => fs.writeFileSync(path.join(hubRoot, 'sessions.json'), JSON.stringify(hub));
  commitHub();
  const controller = new Controller({ root: instanceRoot, transport, identity: { machine_id, instance_id } });
  controller.ready = true;
  t.after(() => controller.close());
  const live = {
    ready: true, connection_id,
    hasPending(id, requestDigest, turn) {
      const frame = transport.serverRequests.get(id);
      return !!frame && frame.params.turnId === turn && digest(frame) === requestDigest;
    }
  };
  const source = createSource({ hubRoot, liveConnection: () => live });
  function add(task_id, state = 'RUNNING') {
    const active = state !== 'QUEUED';
    const scope = { machine_id, instance_id, task_id, target_version, project_id };
    const task = {
      task_id, target_version, state,
      thread_id: active ? task_id + '-thread' : null, session_id: active ? task_id + '-session' : null,
      turn_id: active ? task_id + '-turn' : null, operations: [], events: [], approvals: {},
      dispatch: { model_turn: active ? 'REPLIED' : 'NOT_SENT' }
    };
    controller.s.tasks[task_id] = task;
    controller.persist();
    return { scope, task };
  }
  function emit(frame) {
    if (Object.hasOwn(frame, 'id')) transport.serverRequests.set(frame.id, frame);
    if (frame.method === 'serverRequest/resolved') transport.serverRequests.delete(frame.params.requestId);
    transport.onMessage(frame, Buffer.from(JSON.stringify(frame)));
  }
  function terminal(task, status) {
    return emit({
      method: 'turn/completed',
      params: { threadId: task.thread_id, turn: { id: task.turn_id, status, items: [] } }
    });
  }
  function approval(task, id, params = {}, method = 'item/commandExecution/requestApproval') {
    emit({ jsonrpc: '2.0', id, method,
      params: { threadId: task.thread_id, turnId: task.turn_id, command: 'synthetic body; never project', ...params } });
  }
  return { hubRoot, instanceRoot, instance, commitHub, controller, source, add, emit, terminal, approval, live };
}

test('uses the exact sealed R9 Direct release recorded in its historical field receipt', () => {
  const raw = fs.readFileSync(r9);
  assert.equal(createHash('sha256').update(raw).digest('hex'),
    '6ebab995d092c755dd5783106a754bfba588da34b44d0cac3b5197e102e50dd0');
  const receipt = JSON.parse(raw);
  assert.equal(receipt.release.version, directVersion);
  assert.equal(receipt.release.manifest_sha256, directManifest);
  assert.match(receipt.positive.event_id, /^[a-f0-9]{64}$/);
  assert.match(receipt.positive.native_anchor, /^[a-f0-9]{64}$/);
});

test('native-shaped completed, failed and interrupted events keep the exact R9 ID across source restart', t => {
  const f = fixture(t);
  for (const [status, state] of [['completed', 'COMPLETED'], ['failed', 'FAILED'], ['interrupted', 'CANCELLED']]) {
    const { scope, task } = f.add('test-' + status);
    f.terminal(task, status);
    const { events, attention } = f.source.read(scope);
    assert.deepEqual(attention, []);
    assert.equal(events.length, 1);
    const [event] = events;
    assert.equal(event.type, 'task.terminal');
    assert.equal(event.result, status.toUpperCase());
    assert.equal(event.data.state, state);
    assert.deepEqual(event.business, { state: 'UNKNOWN' });
    const direct = f.controller.result({ task_id: scope.task_id, target_version });
    const native = task.events.find(row => row.seq === event.data.event_seq);
    assert.equal(native.method, 'turn/completed');
    assert.equal(event.data.native_anchor, native.event_id);
    assert.equal(event.data.result_sha256, direct.result_id);
    assert.equal(event.data.connection_id, connection_id);
    assert.equal(event.data.turn_id, task.turn_id);
    const reopened = createSource({ hubRoot: f.hubRoot });
    assert.deepEqual(reopened.lookup(scope, event.event_id), event);
    assert.equal(reopened.lookup({ ...scope, target_version: 'wrong-version' }, event.event_id), null);
    assert.equal(reopened.lookup(scope, native.event_id), null);
  }
  const q = f.add('queued-cancelled', 'QUEUED');
  return f.controller.cancel({ request_id: 'cancel-queued-once', task_id: q.scope.task_id, target_version })
    .then(() => assert.deepEqual(f.source.read(q.scope).events, []));
});

test('only a typed native approval still pending in the exact live turn is actionable', t => {
  const f = fixture(t);
  const { scope, task } = f.add('waiting-for-real-approval');
  f.approval(task, 0);
  f.approval(task, '0');
  const initial = f.source.read(scope);
  assert.deepEqual(initial.attention, []);
  assert.equal(initial.events.length, 2);
  const numeric = initial.events.find(event => event.data.server_request_id === 0);
  const string = initial.events.find(event => event.data.server_request_id === '0');
  assert.equal(numeric.data.turn_id, task.turn_id);
  assert.equal(numeric.data.connection_id, connection_id);
  assert.notEqual(numeric.event_id, string.event_id);
  assert.equal(f.source.disposition(scope, numeric), 'PENDING');
  assert.ok(!JSON.stringify(initial).includes('synthetic body'));
  const diskOnly = createSource({ hubRoot: f.hubRoot });
  assert.deepEqual(diskOnly.read(scope).events, []);
  assert.equal(diskOnly.read(scope).attention[0].code, 'APPROVAL_IDENTITY_OR_LIVENESS_UNPROVEN');
  assert.equal(diskOnly.disposition(scope, numeric), 'UNPROVEN');
  f.emit({ method: 'serverRequest/resolved', params: { requestId: 0, threadId: task.thread_id } });
  assert.equal(f.source.lookup(scope, numeric.event_id), null);
  assert.equal(f.source.disposition(scope, numeric), 'ENDED');
  assert.equal(f.source.disposition(scope, { ...numeric, anchor: { ...numeric.anchor, turn_id: 'forged' } }), 'UNPROVEN');
  assert.deepEqual(f.source.lookup(scope, string.event_id), string);
  const unbound = f.add('waiting-without-exact-turn');
  f.approval(unbound.task, 22, { turnId: undefined });
  assert.deepEqual(f.source.read(unbound.scope).events, []);
  assert.equal(f.source.read(unbound.scope).attention[0].code, 'APPROVAL_IDENTITY_OR_LIVENESS_UNPROVEN');
});

test('WUIL-shaped resolved old ID, identity loss, interruption and closed unknown stay distinct', t => {
  const f = fixture(t);
  const { scope, task } = f.add('wuil-synthetic');
  f.approval(task, 0);
  const old = f.source.read(scope).events[0];
  f.emit({ method: 'serverRequest/resolved', params: { requestId: 0, threadId: task.thread_id } });
  task.state = 'WAITING_APPROVAL';
  task.wait_kind = 'APPROVAL';
  f.controller.persist();
  assert.equal(f.source.disposition(scope, old), 'ENDED');
  const waiting = f.source.read(scope);
  assert.deepEqual(waiting.events, []);
  assert.equal(waiting.attention[0].code, 'APPROVAL_IDENTITY_OR_LIVENESS_UNPROVEN');
  assert.equal(waiting.attention[0].deliverable, false);
  f.terminal(task, 'interrupted');
  const interrupted = f.source.read(scope).events[0];
  assert.equal(interrupted.result, 'INTERRUPTED');
  assert.equal(interrupted.business.state, 'UNKNOWN');
  const unknown = f.add('closed-unknown', 'UNKNOWN');
  f.instance.state = 'CLOSED';
  f.commitHub();
  assert.deepEqual(f.source.read(unknown.scope).events, []);
  assert.equal(f.source.read(unknown.scope).attention[0].code, 'DIRECT_OUTCOME_UNPROVEN');
  assert.deepEqual(f.source.lookup(scope, interrupted.event_id), interrupted);
});

test('real Controller STATE_RENAME/EPERM failure preserves stable watermark and blocks pending approval', t => {
  const f = fixture(t);
  const { scope, task } = f.add('wuil-state-rename');
  const state = path.join(f.instanceRoot, 'state.json');
  const archive = path.join(f.instanceRoot, 'event-continuations', task.task_id + '.ndjson');
  const committed = f.controller.committedSeq;
  const rename = fs.renameSync;
  fs.renameSync = (before, after) => {
    if (before === state + '.next' && after === state) throw Object.assign(Error('injected EPERM'), {
      code: 'EPERM', syscall: 'rename'
    });
    return rename(before, after);
  };
  try {
    f.approval(task, 7);
  } finally {
    fs.renameSync = rename;
  }
  assert.equal(f.controller.committedSeq, committed);
  assert.equal(f.controller.s.seq, committed + 1);
  assert.equal(JSON.parse(fs.readFileSync(state)).seq, committed);
  assert.equal(JSON.parse(fs.readFileSync(archive)).seq, committed + 1);
  const result = f.source.read(scope);
  assert.deepEqual(result.events, []);
  assert.deepEqual(result.attention.map(a => a.code), ['DIRECT_STORAGE_FAILURE', unavailable]);
  assert.deepEqual(result.attention[0], {
    code: 'DIRECT_STORAGE_FAILURE', scope, deliverable: false, stage: 'STATE_RENAME',
    error_code: 'EPERM', sequence: committed + 1, committed_sequence: committed
  });
});

test('a mismatched or uncommitted artifact never yields a terminal event', t => {
  const f = fixture(t);
  const { scope, task } = f.add('tampered-event');
  f.terminal(task, 'completed');
  const old = f.source.read(scope).events[0];
  fs.appendFileSync(path.join(f.instanceRoot, 'event-continuations', task.task_id + '.ndjson'), 'UNCOMMITTED\n');
  assert.equal(f.source.lookup(scope, old.event_id), null);
  assert.equal(f.source.read(scope).attention[0].code, 'DIRECT_OUTCOME_UNPROVEN');
  fs.writeFileSync(path.join(f.instanceRoot, 'state.json.next'), '{}', { flag: 'wx' });
  assert.equal(f.source.read(scope).attention[0].code, unavailable);
  assert.deepEqual(f.source.read({ ...scope, instance_id: 'planned-only' }), { events: [], attention: [] });
});

test('business receipts keep Film and Writer acceptance separate from the native turn', t => {
  const f = fixture(t);
  const { scope, task } = f.add('business-receipt');
  f.terminal(task, 'completed');
  const { anchor, event_id } = f.source.read(scope).events[0];
  let receipt;
  const source = createSource({ hubRoot: f.hubRoot, businessReceipt: () => receipt });
  const matching = { scope, native_anchor: anchor, receipt_sha256: 'a'.repeat(64) };
  receipt = { ...matching, system: 'film', confirmation_valid: false, accepted: false };
  assert.deepEqual(source.lookup(scope, event_id).business, { state: 'UNKNOWN' });
  receipt = { ...matching, system: 'film', confirmation_valid: true, user_action_required: true };
  assert.equal(source.lookup(scope, event_id).business.state, 'FILM_CONFIRMATION_PENDING');
  receipt = { ...matching, system: 'writer', writer_state: 'NOT_SENT', sent_count: 0,
    confirmation_valid: true, user_action_required: true };
  assert.deepEqual(source.lookup(scope, event_id).business, {
    state: 'WRITER_NOT_SENT', receipt_sha256: matching.receipt_sha256, application_confirmation_required: true
  });
  const published = { ...matching, system: 'writer', writer_sent: true, body_recovered: true, publication_committed: true };
  receipt = { ...published, publication_committed: false };
  assert.deepEqual(source.lookup(scope, event_id).business, { state: 'UNKNOWN' });
  receipt = published;
  assert.equal(source.lookup(scope, event_id).business.state, 'WRITER_PUBLISHED');
  receipt = { ...published, native_anchor: 'b'.repeat(64) };
  assert.deepEqual(source.lookup(scope, event_id).business, { state: 'UNKNOWN' });
  assert.ok(source.read(scope).events.every(event => event.type === 'task.terminal'));
});
