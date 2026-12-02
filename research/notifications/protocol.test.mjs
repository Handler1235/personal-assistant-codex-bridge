import test from 'node:test';
import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';

import {dispatchReadOnly} from '../readonly.mjs';
import {
  assertPayload,
  createEventProtocol,
  createR9CallbackSender,
  createVerifiedCallbackTransport,
  cursorFor,
  parseCursor,
  subscriptionId,
} from './protocol.mjs';

const owner = 'original-dot-fixture';
const token = 'Bearer local-test';
const accepted = {authorization: token, protocolVersion: '2026-07-28'};
const url = 'https://callback.example.test/events';
const secret = Buffer.alloc(32, 19);
const scope = {
  machine_id: 'ExampleBridge', instance_id: 'instance-test', task_id: 'task-test', target_version: 'v1',
};
const subscription = {
  name: 'task.terminal',
  arguments: scope,
  delivery: {mode: 'webhook', url, secret: 'whsec_' + secret.toString('base64')},
  ttlMs: 60000,
};
const id = subscriptionId(owner, {name: 'task.terminal', filter: scope, url});

const makeRpc = (method, params, id = 1) => ({jsonrpc: '2.0', id, method, params});

function protocol(options = {}) {
  return createEventProtocol({
    service: {
      subscribe(currentOwner, parsed) {
        assert.equal(currentOwner, owner);
        assert.deepEqual(parsed, {
          name: subscription.name, filter: scope, url, secret, cursor: null, ttlMs: subscription.ttlMs,
        });
        return {id, refreshBefore: '2026-11-28T05:01:00.000Z', cursor: cursorFor(id, 0), truncated: false};
      },
      unsubscribe(currentOwner, parsed) {
        assert.equal(currentOwner, owner);
        assert.equal(parsed.name, subscription.name);
        assert.equal(parsed.url, url);
        assert.equal(parsed.secret, undefined);
      },
    },
    authenticate(value) { return value === token ? owner : null; },
    dispatchReadOnly,
    enabled: () => true,
    ...options,
  });
}

test('auth belongs to transport and modern discovery preserves the existing read-only routes', async () => {
  const dispatch = protocol();
  const denied = await dispatch({...makeRpc('events/subscribe', subscription), authorization: token}, {});
  assert.deepEqual(denied, {status: 401});
  const discovery = await dispatch(makeRpc('server/discover'), accepted);
  assert.deepEqual(discovery.body.result.capabilities, {tools: {}, events: {}});
  assert.equal(discovery.body.result.resultType, 'complete');
  const readOnly = await dispatch(makeRpc('tools/call', {name: 'oauth_test_status'}), accepted);
  assert.equal(readOnly.body.result.content[0].text, 'ISOLATED_OAUTH_VERIFIED');
  const disabled = protocol({enabled() { throw new Error('private source outage'); }});
  assert.deepEqual((await disabled(makeRpc('server/discover'), accepted)).body.result.capabilities, {tools: {}});
  assert.equal((await disabled(makeRpc('events/list'), accepted)).body.error.code, -32601);
  assert.equal((await disabled(makeRpc('tools/call', {name: 'oauth_test_status'}), accepted)).status, 200);
});

test('terminal-only field catalog, exact four scope fields, and same-shape unsubscribe', async () => {
  const dispatch = protocol();
  const result = await dispatch(makeRpc('events/list', {_meta: {'io.modelcontextprotocol/protocolVersion': '2026-07-28'}}), accepted);
  assert.deepEqual(result.body.result.events.map(event => event.name), ['task.terminal']);
  assert.equal(result.body.result.resultType, 'complete');
  const invalidScope = {...subscription, arguments: {...scope, project_id: 'body-cannot-supply-grant'}};
  assert.equal((await dispatch(makeRpc('events/subscribe', invalidScope), accepted)).body.error.code, -32602);
  const unsupportedType = {...subscription, name: 'approval.pending'};
  assert.equal((await dispatch(makeRpc('events/subscribe', unsupportedType), accepted)).body.error.code, -32003);
  assert.equal((await dispatch(makeRpc('events/list', {cursor: 'additional-page'}), accepted)).body.error.code, -32602);
  const notification = {jsonrpc: '2.0', method: 'events/subscribe', params: subscription};
  assert.deepEqual(await dispatch(notification, accepted), {status: 202});
  const active = await dispatch(makeRpc('events/subscribe', subscription, 0), accepted);
  assert.equal(active.body.id, 0);
  assert.deepEqual(active.body.result, {
    id, cursor: cursorFor(id, 0), refreshBefore: '2026-11-28T05:01:00.000Z', truncated: false, resultType: 'complete',
  });
  const removed = await dispatch(makeRpc('events/unsubscribe', {
    name: subscription.name, arguments: scope, delivery: {mode: 'webhook', url},
  }), accepted);
  assert.deepEqual(removed.body.result, {resultType: 'complete'});
});

test('approvals can be tested locally without advertising unproven field types', async () => {
  assert.throws(() => protocol({eventNames: ['approval.pending']}), /INVALID_EVENT_PROTOCOL_CONFIGURATION/);
  assert.throws(() => protocol({mode: 'local', eventNames: ['task.attention']}), /INVALID_EVENT_PROTOCOL_CONFIGURATION/);
  const dispatch = protocol({mode: 'local', eventNames: ['task.terminal', 'approval.pending']});
  const events = (await dispatch(makeRpc('events/list'), accepted)).body.result.events;
  assert.ok(events.some(event => event.name === 'approval.pending'));
  const trial = protocol({approvalTrial: true, eventNames: ['task.terminal', 'approval.pending']});
  assert.ok((await trial(makeRpc('events/list'), accepted)).body.result.events
    .some(event => event.name === 'approval.pending'));
  const unboundScope = {...scope, task_id: null, target_version: null};
  const unbound = {...subscription, arguments: unboundScope, name: 'approval.pending'};
  assert.equal((await dispatch(makeRpc('events/subscribe', unbound), accepted)).body.error.code, -32602);
  const event = {
    eventId: 'a'.repeat(64), name: 'approval.pending', timestamp: '2026-11-28T05:01:00.000Z',
    data: {...scope, state: 'PENDING', server_request_id: 0, request_digest: '0'.repeat(64), connection_id: 'native-c'},
  };
  assert.equal(assertPayload(event).data.server_request_id, 0);
  assert.throws(() => assertPayload({...event, data: {...event.data, server_request_id: null}}));
  assert.throws(() => assertPayload({...event, data: {...event.data, user_command: 'sensitive'}}));
});

test('cursors are canonical and scoped to one R9 subscription identity', () => {
  assert.equal(parseCursor(cursorFor(id, 0), id), 0);
  assert.equal(parseCursor(cursorFor(id, 12), id), 12);
  for (const cursor of [null, `v1.${id}.`, `v1.${id}.00`, `v1.${id}.-1`, 'unissued']) {
    assert.throws(() => parseCursor(cursor, id), {code: -32602});
  }
  const other = subscriptionId(owner, {name: 'task.terminal', filter: {...scope, task_id: 'different'}, url});
  assert.throws(() => parseCursor(cursorFor(other, 0), id), {code: -32602});
});

test('R9 challenge echo and signed callback use the correct identity without default egress', async () => {
  const seen = [];
  let permitted = true;
  const transport = createVerifiedCallbackTransport({
    authorize: request => permitted && request.id === id && request.url === url,
    now: () => Date.parse('2026-11-28T05:01:00.000Z'),
    async send(destination, init) {
      assert.equal(destination, url);
      assert.equal(init.method, 'POST');
      assert.equal(init.redirect, 'error');
      assert.equal(init.headers['X-MCP-Subscription-Id'], id);
      const messageId = init.headers['webhook-id'];
      const timestamp = init.headers['webhook-timestamp'];
      const hmac = createHmac('sha256', secret).update(`${messageId}.${timestamp}.`).update(init.body).digest('base64');
      assert.equal(init.headers['webhook-signature'], `v1,${hmac}`);
      const body = JSON.parse(init.body);
      seen.push(body);
      return {status: 200, json: async () => ({challenge: body.challenge})};
    },
  });
  await transport.verify({id, url, secret});
  assert.equal(seen[0].type, 'verification');
  const payload = {
    eventId: 'b'.repeat(64), name: 'task.terminal', timestamp: '2026-11-28T05:01:00.000Z',
    data: {...scope, state: 'CANCELLED', event_seq: 7}, cursor: cursorFor(id, 1),
  };
  assert.equal((await transport.send({id, url, secret, payload})).status, 200);
  assert.deepEqual(seen[1], payload);
  permitted = false;
  await assert.rejects(transport.send({id, url, secret, payload}), {code: 'CALLBACK_SCOPE_DENIED', dispatchState: 'NOT_SENT'});
  assert.equal(seen.length, 2);
});

test('R9 guarded sender rejects a nonpublic DNS answer before HTTP', async () => {
  let http = 0;
  const send = createR9CallbackSender({
    approvedHostname: 'callback.example.test',
    resolveAll: async () => [{address: '127.0.0.1', family: 4}],
    request() { http++; },
  });
  const transport = createVerifiedCallbackTransport({send, authorize: () => true});
  await assert.rejects(transport.verify({id, url, secret}), {code: -32015, data: {reason: 'transport_failed'}});
  await assert.rejects(transport.verify({id, url: 'https://other.example.test/events', secret}), {code: -32015});
  assert.equal(http, 0);
});

test('grant revocation during awaited DNS denies the HTTPS request and proves no send', async () => {
  let http = 0;
  let active = true;
  const started = Promise.withResolvers();
  const answers = Promise.withResolvers();
  const send = createR9CallbackSender({
    approvedHostname: 'callback.example.test',
    resolveAll() {
      started.resolve();
      return answers.promise;
    },
    request() { http++; },
  });
  const transport = createVerifiedCallbackTransport({send, authorize: () => true});
  const payload = {
    eventId: 'a'.repeat(64), name: 'task.terminal', timestamp: '2026-11-28T05:01:00.000Z',
    data: {...scope, state: 'COMPLETED'}, cursor: cursorFor(id, 1),
  };
  const attempt = transport.send({id, url, secret, payload, beforeRequest: () => active});
  await started.promise;
  active = false;
  answers.resolve([{address: '8.8.8.8', family: 4}]);
  await assert.rejects(attempt, {code: 'CALLBACK_SCOPE_DENIED', dispatchState: 'NOT_SENT'});
  assert.equal(http, 0);
});
