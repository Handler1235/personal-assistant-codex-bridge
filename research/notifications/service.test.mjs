import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { openLedger } from './ledger.mjs';
import { NotificationService } from './service.mjs';

const root = fileURLToPath(new URL('../../../evidence/b-business-sol-field-20261128-r4/', import.meta.url));
const sha = value => createHash('sha256').update(value).digest('hex');
const owner = 'synthetic-owner';
const url = 'https://example.invalid';
const secret = randomBytes(32);

function scope(task_id) {
  return { project_id: 'test-only', machine_id: 'fixture', instance_id: 'fixture-instance', task_id, target_version: 'v1' };
}

function subscription(binding, name = 'task.terminal', patch = {}) {
  const { project_id, ...filter } = binding;
  return { url, name, filter, secret, ttlMs: 45000, ...patch };
}

function candidate(binding, sequence, state = 'COMPLETED') {
  const { project_id, ...direct } = binding;
  const data = { ...direct, state, event_seq: sequence };
  const id = sha(JSON.stringify(data));
  return { type: 'task.terminal', event_id: id, anchor: sha('anchor-' + id), scope: binding,
    data, timestamp: '2026-11-28T01:00:00.000Z', business: { state: 'UNKNOWN' } };
}

function fixture(t, setup = {}) {
  const folder = fs.mkdtempSync(path.join(root, 'delivery-test-'));
  const file = path.join(folder, 'outbox.sqlite');
  const events = [];
  const calls = [];
  const receipts = [];
  const withdrawn = new Set();
  const vault = randomBytes(32);
  let attemptTime = Date.parse('2026-11-28T01:00:00.000Z');
  let context;
  let paused = false;
  const source = {
    read(binding) { return { events: events.filter(e => e.scope.task_id === binding.task_id), attention: [] }; },
    lookup(binding, id) { return events.find(e => e.scope.task_id === binding.task_id && e.event_id === id) ?? null; },
    disposition: setup.disposition ?? (() => 'UNPROVEN'),
  };
  const transport = {
    async verify({ beforeRequest }) { assert(beforeRequest()); },
    async send({ payload, beforeRequest }) {
      assert(beforeRequest());
      calls.push(payload);
      return setup.send ? setup.send(payload) : { status: 204 };
    },
  };
  function protect(key, id) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', vault, iv).setAAD(Buffer.from(id));
    return Buffer.concat([iv, cipher.update(key), cipher.final(), cipher.getAuthTag()]).toString('base64');
  }
  function unprotect(sealed, id) {
    const bytes = Buffer.from(sealed, 'base64');
    const decipher = createDecipheriv('aes-256-gcm', vault, bytes.subarray(0, 12)).setAAD(Buffer.from(id));
    decipher.setAuthTag(bytes.subarray(-16));
    return Buffer.concat([decipher.update(bytes.subarray(12, -16)), decipher.final()]);
  }
  function open() {
    const ledger = openLedger(file, { beforeCommit: setup.beforeCommit, onFailure: row => receipts.push(row) });
    const service = new NotificationService({ ledger, source, transport, protect, unprotect, report: row => receipts.push(row),
      now: () => attemptTime, enabled: () => !paused,
      authorize(subject, parsed) { return subject === owner && parsed.url === url && !withdrawn.has(parsed.filter.task_id)
        ? scope(parsed.filter.task_id) : null; } });
    context = { ledger, service };
    return context;
  }
  t.after(() => context.service.close());
  return { file, events, calls, receipts, withdrawn, open, advance: delta => { attemptTime += delta; },
    pause: value => { paused = value; } };
}

test('exact 4-field subscription, stable event/anchor and 2xx separated from business result', async t => {
  const f = fixture(t);
  const { service, ledger } = f.open();
  const a = scope('complete');
  f.events.push(candidate(a, 1));
  const sub = await service.subscribe(owner, subscription(a));
  const e = candidate(a, 2);
  f.events.push(e, e);
  await service.notifyCommit();
  await service.notifyCommit();
  assert.deepEqual(f.calls.map(x => x.eventId), [e.event_id]);
  const read = service.lookup(owner, { subscriptionId: sub.id, eventId: e.event_id });
  assert.equal(read.delivery, 'WEBHOOK_RECEIVED');
  assert.equal(read.event.anchor, e.anchor);
  assert.equal(read.event.business.state, 'UNKNOWN');
  assert.equal(service.lookup('other', { subscriptionId: sub.id, eventId: e.event_id }), null);
  assert.equal(ledger.read().subscriptions[sub.id].cursor, 1);
  assert.equal(fs.readFileSync(f.file).includes(secret), false);
});

test('lost 2xx leaves an unresolved head across reopen and renewal while another subscription delivers', async t => {
  const receiver = [];
  const f = fixture(t, { send(payload) {
    receiver.push(payload.eventId);
    if (payload.data.task_id === 'lost') throw Error('Response lost after receiver accepted');
    return { status: 204 };
  } });
  let { service, ledger } = f.open();
  const a = scope('lost');
  const b = scope('interrupted');
  const [first, second] = await Promise.all([service.subscribe(owner, subscription(a)), service.subscribe(owner, subscription(b))]);
  const event = candidate(a, 1);
  f.events.push(event, candidate(a, 2), candidate(b, 1, 'CANCELLED'));
  await service.notifyCommit();
  const saved = ledger.read().subscriptions;
  assert.equal(saved[first.id].rows[0].status, 'ACK_UNKNOWN');
  assert.equal(saved[first.id].rows[1].status, 'PENDING');
  assert.equal(saved[first.id].cursor, 0);
  assert.equal(saved[second.id].cursor, 1);
  const seen = receiver.slice();
  await service.close();
  ({ service, ledger } = f.open());
  const renewed = await service.subscribe(owner, subscription(a, 'task.terminal', { cursor: first.cursor }));
  assert.equal(renewed.id, first.id);
  assert.equal(renewed.cursor, first.cursor);
  await assert.rejects(service.subscribe(owner, subscription(a, 'task.terminal', {
    cursor: first.cursor.replace(/\.0$/, '.1'),
  })), /UNCONFIRMED_EVENT_CURSOR/);
  await service.notifyCommit();
  assert.deepEqual(receiver, seen);
  assert.equal(ledger.read().subscriptions[first.id].rows[0].status, 'ACK_UNKNOWN');
});

test('a new commit reaches a different subscription while the first response is outstanding', async t => {
  const held = Promise.withResolvers();
  const entered = Promise.withResolvers();
  const independent = Promise.withResolvers();
  const f = fixture(t, { async send(payload) {
    if (payload.data.task_id === 'held') {
      entered.resolve();
      return held.promise;
    }
    independent.resolve();
    return { status: 204 };
  } });
  const { service, ledger } = f.open();
  const slow = scope('held');
  const fast = scope('independent');
  const first = await service.subscribe(owner, subscription(slow));
  const second = await service.subscribe(owner, subscription(fast));
  f.events.push(candidate(slow, 1));
  const initial = service.notifyCommit();
  await entered.promise;
  let timer;
  try {
    f.events.push(candidate(fast, 1));
    const later = service.notifyCommit();
    await Promise.race([independent.promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(Error('Unrelated subscription blocked')), 1000);
    })]);
    await service.deliveryPass(second.id);
    assert.equal(ledger.read().subscriptions[first.id].cursor, 0);
    assert.equal(ledger.read().subscriptions[second.id].cursor, 1);
    held.resolve({ status: 204 });
    await Promise.all([initial, later]);
  } finally {
    clearTimeout(timer);
    held.resolve({ status: 204 });
  }
});

test('ledger write failure before intent prevents egress and persists the actual first stage', async t => {
  const f = fixture(t, { beforeCommit(stage) {
    if (stage === 'intent') throw Object.assign(Error('test-only disk fault'), { code: 'EPERM' });
  } });
  const { service, ledger } = f.open();
  const a = scope('pre-send-commit-fail');
  await service.subscribe(owner, subscription(a));
  f.events.push(candidate(a, 1));
  const [delivery] = await service.notifyCommit();
  assert.equal(delivery.reason.stage, 'intent');
  assert.deepEqual(f.receipts, [{ code: 'LEDGER_WRITE_FAILED', stage: 'intent', native_code: 'EPERM' }]);
  assert.deepEqual(f.calls, []);
  assert.throws(() => ledger.read(), /LEDGER_UNAVAILABLE/);
});

test('ledger failure after 2xx reopens from durable intent as ACK_UNKNOWN with zero replay', async t => {
  const f = fixture(t, { beforeCommit(stage) {
    if (stage === 'confirm') throw Object.assign(Error('test-only disk fault after response'), { code: 'EPERM' });
  } });
  let { service, ledger } = f.open();
  const a = scope('post-ack-commit-fail');
  const sub = await service.subscribe(owner, subscription(a));
  f.events.push(candidate(a, 1));
  const [delivery] = await service.notifyCommit();
  assert.equal(delivery.reason.stage, 'confirm');
  assert.equal(f.calls.length, 1);
  await service.close();
  ({ service, ledger } = f.open());
  await service.notifyCommit();
  assert.equal(f.calls.length, 1);
  assert.equal(ledger.read().subscriptions[sub.id].rows[0].status, 'ACK_UNKNOWN');
});

test('only certified NOT_SENT retries with the same ID, and an expired lease waits for renewal', async t => {
  let sends = 0;
  const f = fixture(t, { send() { return ++sends === 1 ? { delivery: 'NOT_SENT' } : { status: 200 }; } });
  const { service, ledger } = f.open();
  const a = scope('short-link-outage');
  const parsed = subscription(a, 'task.terminal', { ttlMs: 900 });
  const sub = await service.subscribe(owner, parsed);
  const event = candidate(a, 1);
  f.events.push(event);
  await service.notifyCommit();
  assert.equal(ledger.read().subscriptions[sub.id].rows[0].status, 'RETRY');
  f.advance(1100);
  await service.notifyCommit();
  assert.equal(sends, 1);
  const renewed = await service.subscribe(owner, { ...parsed, cursor: sub.cursor });
  assert.equal(renewed.id, sub.id);
  await service.notifyCommit();
  assert.deepEqual(f.calls.map(x => x.eventId), [event.event_id, event.event_id]);
  assert.equal(ledger.read().subscriptions[sub.id].cursor, 1);
});

test('stop/resume preserves lease, revocation persists, and post-unsubscribe fresh event produces zero callbacks', async t => {
  const f = fixture(t);
  let { service, ledger } = f.open();
  const a = scope('unsubscribe');
  const b = scope('grant-revocation');
  const sub = await service.subscribe(owner, subscription(a));
  const withdrawn = await service.subscribe(owner, subscription(b));
  f.pause(true);
  f.events.push(candidate(a, 1));
  await service.notifyCommit();
  assert.equal(f.calls.length, 0);
  assert.equal(ledger.read().subscriptions[sub.id].status, 'ACTIVE');
  f.pause(false);
  f.withdrawn.add(b.task_id);
  await service.notifyCommit();
  assert.equal(ledger.read().subscriptions[withdrawn.id].revocation.reason, 'GRANT_REVOKED');
  assert.equal(f.calls.length, 1);
  await service.unsubscribe(owner, subscription(a));
  await service.close();
  ({ service, ledger } = f.open());
  f.events.push(candidate(a, 2));
  await service.notifyCommit();
  assert.equal(f.calls.length, 1);
  assert.equal(ledger.read().subscriptions[sub.id].revocation.reason, 'UNSUBSCRIBED');
  assert.equal(ledger.read().subscriptions[sub.id].key, undefined);
  await assert.rejects(service.subscribe(owner, subscription(a)), /SUBSCRIPTION_REVOKED/);
});

test('single writer and native SQLite lock release after writer process exits without close', t => {
  const f = fixture(t);
  const { ledger, service } = f.open();
  const script = new URL('./ledger.mjs', import.meta.url).href;
  const run = source => spawnSync(process.execPath,
    ['--input-type=module', '-e', `import {openLedger} from ${JSON.stringify(script)}; ${source}`, f.file],
    { encoding: 'utf8', timeout: 5000, windowsHide: true });
  const competing = run('try { openLedger(process.argv[1]); process.exit(3); } catch (e) { if (e.errcode !== 5) throw e; }');
  assert.equal(competing.status, 0, competing.stderr || competing.error?.code);
  ledger.close();
  const abrupt = run("const d = openLedger(process.argv[1]); d.change('test-exit', state => { state.test_exit = true; }); process.exit(0);");
  assert.equal(abrupt.status, 0, abrupt.stderr || abrupt.error?.code);
  const reopened = openLedger(f.file);
  try { assert.equal(reopened.read().test_exit, true); } finally { reopened.close(); }
  return service.close();
});

test('separate notification process renews the original lease and resumes from the durable cursor', () => {
  const file = path.join(fs.mkdtempSync(path.join(root, 'renewal-process-')), 'outbox.sqlite');
  const program = `
import {openLedger} from ${JSON.stringify(new URL('./ledger.mjs', import.meta.url).href)};
import {NotificationService} from ${JSON.stringify(new URL('./service.mjs', import.meta.url).href)};
const ledger = openLedger(process.argv[1]);
const filter = {machine_id:'machine',instance_id:'instance',task_id:'renewed',target_version:'v1'};
const scope = {...filter,project_id:'test-only'};
const callbacks = [];
const rows = [];
const row = (n) => ({type:'task.terminal', event_id:String(n).repeat(64), anchor:'TEST_ONLY_'+n,
  scope, data:{...filter,state:'COMPLETED',event_seq:n}, timestamp:'2026-11-28T01:00:00.000Z'});
const service = new NotificationService({
  ledger,
  source:{read:()=>({events:rows,attention:[]}),lookup:(_scope,id)=>rows.find(e=>e.event_id===id)},
  authorize:()=>scope,
  protect:()=>'TEST_ONLY_VAULT_SLOT',
  unprotect:()=>Buffer.alloc(32,21),
  transport:{verify:async()=>{},send:async ({payload}) => {callbacks.push(payload.eventId);return {status:204};}}
});
const parsed = {name:'task.terminal',url:'https://example.invalid',filter,secret:Buffer.alloc(32,21),
  cursor:process.argv[2]??null};
if(parsed.cursor) rows.push(row(1));
const sub = await service.subscribe('same-test-owner',parsed);
rows.push(row(parsed.cursor ? 2 : 1));
await service.notifyCommit();
const cursor = callbacks[0] && service.lookup('same-test-owner',{subscriptionId:sub.id,eventId:callbacks[0]}).cursor;
await service.close();
process.stdout.write(JSON.stringify({sub,cursor,callbacks}));
`;
  const run = (...args) => {
    const outcome = spawnSync(process.execPath, ['--input-type=module', '-e', program, file, ...args],
      { encoding: 'utf8', timeout: 5000, windowsHide: true });
    assert.equal(outcome.status, 0, outcome.stderr || outcome.error?.code);
    return JSON.parse(outcome.stdout);
  };
  const initial = run();
  assert.deepEqual(initial.callbacks, ['1'.repeat(64)]);
  const renewed = run(initial.cursor);
  assert.equal(renewed.sub.id, initial.sub.id);
  assert.equal(renewed.sub.cursor, initial.cursor);
  assert.deepEqual(renewed.callbacks, ['2'.repeat(64)]);
  assert.equal(renewed.cursor, initial.cursor.replace(/\.1$/, '.2'));
});
