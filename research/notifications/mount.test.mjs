import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createNotificationMount } from './mount.mjs';
import { Controller, digest } from '../../candidate/controller.mjs';
import { HUB_AUTHORIZATION_CONTRACT } from '../../candidate/hub-authorization.mjs';
import { dispatchReadOnly } from '../readonly.mjs';

const evidence = fileURLToPath(new URL('../../../evidence/b-business-sol-field-20261128-r4/', import.meta.url));

async function until(predicate) {
  const deadline = Date.now() + 3500;
  while (!predicate()) {
    assert.ok(Date.now() < deadline, 'Commit watch did not dispatch');
    await wait(20);
  }
}

test('field mode requires the guarded sender from an approved hostname before opening a ledger', () => {
  const dir = fs.mkdtempSync(path.join(evidence, 'field-config-test-'));
  const ledgerFile = path.join(dir, 'events.sqlite');
  const unused = () => assert.fail('Field configuration must be checked before starting');
  const fieldConfig = {
    hubRoot: dir, ledgerFile,
    watchScopes: [{ machine_id: 'fixture', instance_id: 'fixture', task_id: 'fixture',
      target_version: 'fixture', project_id: 'fixture' }],
    authenticate: unused, dispatchReadOnly: unused, authorize: unused, callbackAllowed: unused,
    callbackHostname: 'approved.example', protect: unused, unprotect: unused,
  };
  assert.throws(() => createNotificationMount({ ...fieldConfig, callbackSend: unused }),
    /NOTIFICATION_CALLBACK_TRANSPORT_CONFIGURATION/);
  assert.throws(() => createNotificationMount({ ...fieldConfig, approvalTrial: true }),
    /NATIVE_APPROVAL_PROOF_PROVIDER_REQUIRED/);
  assert.equal(fs.existsSync(ledgerFile), false);
});

test('existing R3 dispatcher + Direct commit watchers + R9 event service on one test mount', async t => {
  const dir = fs.mkdtempSync(path.join(evidence, 'integrated-mount-'));
  const machine_id = 'MountFixture';
  const instance_id = 'mount-fixture-instance';
  const connection_id = 'mount-fixture-connection';
  const target_version = 'MountFixtureV1';
  const project_id = 'test-only';
  const instanceRoot = path.join(dir, instance_id);
  fs.mkdirSync(instanceRoot);
  const wire = { connectionId: connection_id, serverRequests: new Map(), closed: false,
    rpc() { assert.fail('No native invocation from this mount'); } };
  const controller = new Controller({ root: instanceRoot, transport: wire, identity: { machine_id, instance_id } });
  controller.ready = true;
  t.after(() => controller.close());
  fs.writeFileSync(path.join(dir, 'sessions.json'), JSON.stringify({
    format: 2, authorization_contract: HUB_AUTHORIZATION_CONTRACT, machine_id,
    instances: { [instance_id]: { instance_id, machine_id, connection_id, state: 'READY' } },
    requests: {}, bindings: {}, windows: {},
  }));
  const scopes = ['mount-terminal', 'mount-approval', 'mount-unsubscribed'].map(task_id => ({
    machine_id, instance_id, task_id, target_version, project_id,
  }));
  const envelopes = [];
  const faults = [];
  const vault = new Map();
  let enabled = true;
  const url = 'https://example.invalid';
  const secret = randomBytes(32);
  function createMount() {
    return createNotificationMount({
      hubRoot: dir, ledgerFile: path.join(dir, 'events.sqlite'), watchScopes: scopes, mode: 'local',
      eventNames: ['task.terminal', 'approval.pending'], enabled: () => enabled,
      liveConnection: () => ({
        ready: true, connection_id,
        hasPending(id, expected, turn) {
          const frame = wire.serverRequests.get(id);
          return frame?.params.turnId === turn && digest(frame) === expected;
        },
      }),
      authenticate: authorization => authorization === 'TEST_ONLY' ? 'test-owner' : null,
      dispatchReadOnly: (req, version) => dispatchReadOnly(req, version, 'wake:test'),
      authorize(owner, parsed) {
        if (owner === 'test-owner' && parsed.url === url) {
          return scopes.find(scope => Object.entries(parsed.filter).every(([key, value]) => scope[key] === value));
        }
        return null;
      },
      callbackAllowed: ({ url: to }) => to === url,
      async callbackSend(_url, request) {
        assert(request.beforeRequest());
        const payload = JSON.parse(request.body);
        if (payload.type === 'verification') return { status: 200, json: async () => ({ challenge: payload.challenge }) };
        assert.equal(request.headers['webhook-id'], payload.eventId);
        envelopes.push(payload);
        return { status: 204 };
      },
      protect(bytes) {
        const slot = randomUUID();
        vault.set(slot, Buffer.from(bytes));
        return slot;
      },
      unprotect: slot => Buffer.from(vault.get(slot)),
      report: item => faults.push(item.code),
    });
  }

  for (const { task_id } of scopes) {
    controller.s.tasks[task_id] = { task_id, target_version, state: 'RUNNING',
      thread_id: task_id + '-thread', session_id: task_id + '-session', turn_id: task_id + '-turn',
      operations: [], events: [], approvals: {}, dispatch: { model_turn: 'REPLIED' } };
  }
  controller.persist();
  let mount = createMount();
  t.after(() => mount.close());
  let id = 0;
  async function call(method, params) {
    const reply = await mount.dispatch({ jsonrpc: '2.0', id: ++id, method, params }, { authorization: 'TEST_ONLY' });
    assert.equal(reply.status, 200);
    assert.equal(reply.body.error, undefined);
    return reply.body.result;
  }
  const { tools } = await call('tools/list', {});
  assert.deepEqual(tools.map(tool => tool.name), ['oauth_test_status']);
  const args = (index, name, includeSecret = true) => {
    const { project_id, ...filter } = scopes[index];
    const delivery = { mode: 'webhook', url };
    if (includeSecret) delivery.secret = 'whsec_' + secret.toString('base64');
    return { name, arguments: filter, delivery };
  };
  const [terminalSub, approvalSub] = await Promise.all([
    call('events/subscribe', args(0, 'task.terminal')), call('events/subscribe', args(1, 'approval.pending')),
    call('events/subscribe', args(2, 'task.terminal')),
  ]);
  await call('events/unsubscribe', args(2, 'task.terminal', false));

  function emit(message) {
    wire.onMessage(message, Buffer.from(JSON.stringify(message)));
  }
  function complete(index, status) {
    const task = controller.s.tasks[scopes[index].task_id];
    emit({ method: 'turn/completed', params: { threadId: task.thread_id,
      turn: { id: task.turn_id, status, items: [] } } });
  }
  complete(0, 'interrupted');
  complete(2, 'completed');
  const task = controller.s.tasks[scopes[1].task_id];
  const pending = { jsonrpc: '2.0', id: 0, method: 'item/commandExecution/requestApproval',
    params: { threadId: task.thread_id, turnId: task.turn_id, command: 'TEST_ONLY raw params excluded' } };
  wire.serverRequests.set(0, pending);
  emit(pending);
  await until(() => envelopes.length === 2);
  const terminal = envelopes.find(e => e.name === 'task.terminal');
  const approval = envelopes.find(e => e.name === 'approval.pending');
  assert.equal(terminal.data.state, 'CANCELLED');
  assert.equal(approval.data.server_request_id, 0);
  assert.equal(JSON.stringify(envelopes).includes('raw params excluded'), false);
  const terminalRead = mount.lookup('test-owner', { subscriptionId: terminalSub.id, eventId: terminal.eventId });
  assert.equal(terminalRead.event.result, 'INTERRUPTED');
  assert.equal(terminalRead.event.business.state, 'UNKNOWN');
  wire.serverRequests.delete(0);
  emit({ method: 'serverRequest/resolved', params: { requestId: 0, threadId: task.thread_id } });
  assert.equal(mount.lookup('test-owner', { subscriptionId: approvalSub.id, eventId: approval.eventId }), null);

  await mount.close();
  mount = createMount();
  enabled = false;
  await call('tools/list', {});
  enabled = true;
  await call('events/subscribe', { ...args(0, 'task.terminal'), cursor: terminal.cursor });
  await wait(120);
  assert.equal(envelopes.length, 2);
  assert.deepEqual(faults, []);
});
