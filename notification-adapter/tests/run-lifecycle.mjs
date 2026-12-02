import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { dispatchReadOnly, inspectBearer } from '../readonly.mjs';
import { isNativePollAuthRejection } from '../run.mjs';
import { supervise } from '../supervisor.mjs';

const fixture = fileURLToPath(new URL('./fake-client.mjs', import.meta.url));
const evidence = fileURLToPath(new URL('../../../evidence/b-tunnel-persistence-20261128-03/', import.meta.url));
const run = await mkdtemp(path.join(evidence, 'test-only-lifecycle-'));
const syntheticKey = `b_fixture_${randomBytes(32).toString('hex')}`;
const timing = {
  pollMs: 15,
  startupMs: 2500,
  disconnectMs: 180,
  healthyResetMs: 850,
  stopMs: 900,
  delaysMs: [45, 95, 145],
  maxSessionMs: 10_000,
};
const summary = [];

function redact(error) {
  return String(error?.stack ?? error).replaceAll(syntheticKey, '[fixture key removed]');
}

async function until(check, context, timeoutMs = 4500) {
  const expires = Date.now() + timeoutMs;
  while (Date.now() < expires) {
    const value = await check();
    if (value) return value;
    await delay(15);
  }
  assert.fail(`Timed out waiting for ${context}`);
}

async function readOptional(file) {
  try {
    return await readFile(file, 'utf8');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return '';
  }
}

function isAlive(child) {
  return child.exitCode === null && child.signalCode === null;
}

async function scenario(name, body) {
  const stateDir = path.join(run, name);
  await mkdir(stateDir);
  const children = [];
  const workers = [];
  let stopRequested = false;
  let healthOverride;
  let overlap = false;
  async function snapshot(handle) {
    const raw = await readOptional(handle.healthFile);
    return raw ? JSON.parse(raw) : undefined;
  }
  function start(modes, overrides = {}) {
    const job = supervise({
      stateDir,
      timing: { ...timing, ...overrides },
      stopped: () => stopRequested,
      spawnClient: async () => {
        const number = children.length;
        const mode = modes[Math.min(number, modes.length - 1)];
        overlap ||= children.some(({ process }) => isAlive(process));
        const healthFile = path.join(stateDir, `fake-child-${number + 1}.json`);
        const child = spawn(process.execPath, [fixture], {
          windowsHide: true,
          stdio: ['ignore', 'pipe', 'pipe'],
          env: {
            SystemRoot: process.env.SystemRoot,
            ExampleBridge_B_WAKE_RUNTIME_KEY: syntheticKey,
            B_FIXTURE_KEY_SHA256: createHash('sha256').update(syntheticKey).digest('hex'),
            B_FIXTURE_MODE: mode,
            B_FIXTURE_SNAPSHOT: healthFile,
          },
        });
        const handle = { process: child, healthFile, startedAt: Date.now(), hostileStdout: false, hostileStderr: false };
        child.stdout.on('data', (data) => { handle.hostileStdout ||= data.includes(syntheticKey); });
        child.stderr.on('data', (data) => { handle.hostileStderr ||= data.includes(syntheticKey); });
        if (mode === 'rejectedOnExit') {
          let rejected = false;
          child.stderr.on('data', data => {
            rejected ||= data.toString().split('\n').some(isNativePollAuthRejection);
          });
          const closed = new Promise(resolve => child.once('close', resolve));
          handle.finalAuthRejected = async () => { await closed; return rejected; };
        }
        children.push(handle);
        return handle;
      },
      health: async (handle) => {
        const override = typeof healthOverride === 'function' ? healthOverride(handle) : healthOverride;
        return override ?? (await snapshot(handle))?.status ?? 'CONNECTING';
      },
    });
    const observed = Promise.resolve(job).then((status) => ({ status }), (error) => ({ error }));
    workers.push(observed);
    return async () => {
      const result = await observed;
      if (result.error) throw result.error;
      return result.status;
    };
  }

  async function audit() {
    const raw = await readOptional(path.join(stateDir, 'supervisor.jsonl'));
    return raw.trim().split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line));
  }

  function phases(entries) {
    return entries.map((entry) => entry.phase ?? entry.code ?? entry.status);
  }

  let result;
  try {
    const observations = await body({
      stateDir,
      children,
      start,
      snapshot,
      audit,
      phases,
      setHealth: (status) => { healthOverride = status; },
      stop: () => { stopRequested = true; },
    });
    assert.equal(overlap, false, 'Supervisor had two fake clients alive at once');
    for (const handle of children) {
      assert.equal(isAlive(handle.process), false, 'Owned fake client survived scenario completion');
      assert.equal(handle.process.spawnargs.some((argument) => argument.includes(syntheticKey)), false);
      const child = await snapshot(handle);
      assert.equal(child?.receivedExpectedKey, true);
      assert.equal(child.keyInArguments, false);
      assert.equal(child.noEventInputs, true);
    }
    result = { name, status: 'PASS', spawned: children.length, overlap, ...observations };
  } catch (error) {
    result = { name, status: 'FAIL', spawned: children.length, firstError: redact(error) };
  } finally {
    stopRequested = true;
    for (const handle of children) {
      if (isAlive(handle.process)) handle.process.kill();
    }
    await Promise.all(workers);
    summary.push(result);
  }
}

await scenario('exit-restart-and-pause', async ({ stateDir, children, start, snapshot, audit, phases }) => {
  const done = start(['ready']);
  await until(async () => phases(await audit()).includes('READY'), 'first READY');
  const original = children[0].process.pid;
  assert.equal(children[0].process.kill(), true, 'Owned fake client kill failed');
  await until(async () => {
    return children.length === 2 && (await snapshot(children[1]))?.status === 'READY';
  }, 'restart READY');
  await until(async () => phases(await audit()).filter((phase) => phase === 'READY').length === 2, 'second READY');
  await writeFile(path.join(stateDir, 'paused'), '', { flag: 'wx' });
  assert.equal(await done(), 'PAUSED');
  assert.notEqual(children[1].process.pid, original);
  const events = phases(await audit());
  assert.ok(events.includes('RETRY_DELAY'));
  assert.ok(children.every((handle) => handle.hostileStdout && handle.hostileStderr), 'Both fake streams must contain the synthetic key');
  return { originalPid: original, replacementPid: children[1].process.pid, phases: events, hostileOutputOnBothStreams: true };
});

await scenario('temporary-disconnect', async ({ children, start, audit, phases, setHealth, stop }) => {
  const done = start(['ready'], { disconnectMs: 500 });
  await until(async () => phases(await audit()).includes('READY'), 'initial READY');
  setHealth('DISCONNECTED');
  await until(async () => phases(await audit()).includes('DISCONNECTED'), 'disconnect observed');
  setHealth('READY');
  await until(async () => phases(await audit()).filter((phase) => phase === 'READY').length === 2, 'same client ready again');
  assert.equal(children.length, 1);
  stop();
  assert.equal(await done(), 'STOPPED');
  return { samePid: children[0].process.pid, phases: phases(await audit()) };
});

await scenario('long-disconnect-restart', async ({ children, start, audit, phases, setHealth, stop }) => {
  const done = start(['ready']);
  await until(async () => phases(await audit()).includes('READY'), 'original READY');
  setHealth((handle) => handle === children[0] ? 'DISCONNECTED' : undefined);
  await until(async () => children.length === 2 && phases(await audit()).filter((phase) => phase === 'READY').length === 2, 'replacement ready after long disconnect');
  assert.notEqual(children[0].process.pid, children[1].process.pid);
  stop();
  assert.equal(await done(), 'STOPPED');
  const entries = await audit();
  assert.ok(entries.some(({ phase, reason }) => phase === 'CHILD_STOPPED' && reason === 'RECONNECT_TIMEOUT'));
  return { phases: phases(entries) };
});

await scenario('bounded-failure-backoff', async ({ stateDir, children, start, audit, phases }) => {
  const done = start(['crash']);
  assert.equal(await done(), 'RECOVERY_PAUSED');
  const exhaustedAt = children.length;
  assert.equal(exhaustedAt, timing.delaysMs.length + 1);
  assert.ok(await readOptional(path.join(stateDir, 'recovery-paused')));
  const gaps = children.slice(1).map((handle, index) => handle.startedAt - children[index].startedAt);
  assert.ok(gaps.every((gap, index) => gap >= timing.delaysMs[index] - 5));
  const reopen = start(['ready']);
  assert.equal(await reopen(), 'RECOVERY_PAUSED');
  assert.equal(children.length, exhaustedAt, 'Durable recovery pause failed to hold across supervisor entry');
  return { configuredDelaysMs: timing.delaysMs, observedGapsMs: gaps, durablePause: true, phases: phases(await audit()) };
});

await scenario('authentication-rejected', async ({ stateDir, children, start, audit, phases }) => {
  const done = start(['rejected']);
  assert.equal(await done(), 'AUTHENTICATION_PAUSED');
  assert.equal(children.length, 1);
  assert.ok(await readOptional(path.join(stateDir, 'authentication-paused')));
  const reopen = start(['ready']);
  assert.equal(await reopen(), 'AUTHENTICATION_PAUSED');
  assert.equal(children.length, 1, 'Auth rejection caused a second client launch');
  const events = phases(await audit());
  assert.ok(events.includes('AUTHENTICATION_PAUSED'));
  assert.ok(!events.includes('RETRY_DELAY'));
  return { durablePause: true, phases: events };
});

async function protocol(request) {
  return dispatchReadOnly({ jsonrpc: '2.0', id: 1, ...request }, '2025-11-25');
}

try {
  const initialize = await protocol({ method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'fixture', version: '1' } } });
  const discover = await protocol({ method: 'server/discover' });
  const list = await protocol({ method: 'tools/list' });
  assert.equal(initialize.status, 200);
  assert.deepEqual(Object.keys(initialize.body.result.capabilities), ['tools']);
  assert.deepEqual(Object.keys(discover.body.result.capabilities), ['tools']);
  assert.equal(discover.body.result.resultType, 'complete');
  assert.equal(list.status, 200);
  assert.deepEqual(list.body.result.tools.map(({ name }) => name), ['oauth_test_status']);
  const status = await protocol({ method: 'tools/call', params: { name: 'oauth_test_status', arguments: {} } });
  assert.equal(status.body.result.content[0].text, 'ISOLATED_OAUTH_VERIFIED');
  const methods = ['events/send', 'notifications/emit', 'resources/subscribe'];
  for (const method of methods) {
    const result = await protocol({ method, params: {} });
    assert.equal(result.body.error.code, -32601);
  }
  const call = await protocol({ method: 'tools/call', params: { name: 'send_event', arguments: {} } });
  assert.ok(call.body.error || call.body.result.isError, 'An event tool call was accepted');
  const unsolicited = await dispatchReadOnly({ jsonrpc: '2.0', method: 'notifications/emit', params: {} }, '2025-11-25');
  assert.equal(unsolicited.status, 202);
  assert.equal(unsolicited.acceptedMethod, undefined);
  assert.equal(unsolicited.body, undefined);
  summary.push({ name: 'read-only-protocol', status: 'PASS', capabilities: ['tools'], advertisedTools: ['oauth_test_status'], rejectedMethods: methods, unsolicitedEventIgnored: true });
} catch (error) {
  summary.push({ name: 'read-only-protocol', status: 'FAIL', firstError: redact(error) });
}

try {
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const hash = (value) => createHash('sha256').update(value).digest('hex');
  const generated = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const keys = { keys: [{ ...generated.publicKey.export({ format: 'jwk' }), kid: 'synthetic', use: 'sig', alg: 'RS256' }] };
  const now = 1_800_000_000;
  const payload = { iss: 'https://example.invalid', aud: 'urn:fake-b', sub: 'fixture-user', azp: 'fixture-client', scope: 'wake:test', exp: now + 30, iat: now - 5 };
  const binding = { issuer: payload.iss, audience: payload.aud, ownerSubSha256: hash(payload.sub), oauthClientIdSha256: hash(payload.azp), scope: payload.scope };
  function token(overrides, header = {}) {
    const wire = `${encode({ alg: 'RS256', kid: 'synthetic', ...header })}.${encode({ ...payload, ...overrides })}`;
    return `Bearer ${wire}.${sign('RSA-SHA256', Buffer.from(wire), generated.privateKey).toString('base64url')}`;
  }
  const checks = [
    ['valid', token({}), 'ACCEPTED'],
    ['wrong-audience', token({ aud: 'urn:other' }), 'DENIED'],
    ['wrong-subject', token({ sub: 'someone-else' }), 'DENIED'],
    ['wrong-client', token({ azp: 'other-client' }), 'DENIED'],
    ['wrong-issuer', token({ iss: 'https://example.invalid' }), 'DENIED'],
    ['expired', token({ exp: now - 1 }), 'DENIED'],
    ['bad-signature', token({}).replace(/\.[^.]+$/, '.AA'), 'DENIED'],
    ['unknown-signing-key', token({}, { kid: 'unknown' }), 'KEY_UNAVAILABLE'],
  ];
  for (const [name, encoded, expected] of checks) assert.equal(inspectBearer(encoded, binding, keys, now), expected, name);
  summary.push({ name: 'synthetic-oauth-read-only-binding', status: 'PASS', verifiedCases: checks.map(([name]) => name) });
} catch (error) {
  summary.push({ name: 'synthetic-oauth-read-only-binding', status: 'FAIL', firstError: redact(error) });
}

try {
  const poll = { component: 'controlplane', msg: 'poll failed; backing off' };
  const checks = [
    ['poll-401', { ...poll, status_code: 401 }, true],
    ['poll-403', { ...poll, status_code: 403 }, true],
    ['poll-429', { ...poll, status_code: 429 }, false],
    ['poll-500', { ...poll, status_code: 500 }, false],
    ['poll-string-status', { ...poll, status_code: '401' }, false],
    ['different-component', { ...poll, component: 'other', status_code: 401 }, false],
    ['mcp-oauth-401', { component: 'mcp', msg: 'OAuth request denied', status_code: 401 }, false],
    ['different-message', { ...poll, msg: 'unrelated', status_code: 401 }, false],
  ];
  for (const [name, entry, expected] of checks) assert.equal(isNativePollAuthRejection(JSON.stringify(entry)), expected, name);
  assert.equal(isNativePollAuthRejection('not JSON: false 401'), false);
  summary.push({ name: 'native-poll-auth-parser', status: 'PASS', verifiedCases: checks.map(([name]) => name) });
} catch (error) {
  summary.push({ name: 'native-poll-auth-parser', status: 'FAIL', firstError: redact(error) });
}

async function containsKey(directory) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const file = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      if (await containsKey(file)) return true;
    } else if ((await readFile(file)).includes(syntheticKey)) {
      return true;
    }
  }
  return false;
}

await scenario('authentication-rejected-during-exit', async ({ stateDir, children, start, audit, phases }) => {
  assert.equal(await start(['rejectedOnExit'])(), 'AUTHENTICATION_PAUSED');
  assert.equal(children.length, 1);
  assert.ok(await readOptional(path.join(stateDir, 'authentication-paused')));
  assert.ok(!phases(await audit()).includes('RETRY_DELAY'));
  return { authLatchesBeforeAnyRestart: true };
});

const materialIncludesFixtureKey = await containsKey(run);
const fixtureVariableInParentEnvironment = Object.getOwnPropertyNames(process.env)
  .some(name => name.toUpperCase() === 'ExampleBridge_B_WAKE_RUNTIME_KEY');
summary.push({
  name: 'credential-log-and-parent-environment-scan',
  status: materialIncludesFixtureKey || fixtureVariableInParentEnvironment ? 'FAIL' : 'PASS',
  materialIncludesFixtureKey,
  fixtureVariableInParentEnvironment,
  scope: 'Injected fake client and real supervisor; fixture receives credential only via its child environment and writes it to both raw streams; harness captures booleans only.',
});

const receipt = {
  classification: 'TEST_ONLY',
  runAtUtc: new Date().toISOString(),
  node: process.version,
  realRequest: 'NOT_RUN',
  realTask: 'NOT_RUN',
  acceptance: summary.every(({ status }) => status === 'PASS') ? 'PASS_SYNTHETIC' : 'FAIL_SYNTHETIC',
  results: summary,
};
const receiptFile = path.join(run, 'receipt.json');
await writeFile(receiptFile, `${JSON.stringify(receipt, null, 2)}\n`, { flag: 'wx' });
console.log(JSON.stringify({ receipt: receiptFile, acceptance: receipt.acceptance }));
if (receipt.acceptance === 'FAIL_SYNTHETIC') process.exitCode = 1;
