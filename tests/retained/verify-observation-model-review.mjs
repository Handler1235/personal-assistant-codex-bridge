import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath, pathToFileURL} from 'node:url';

const repo = fileURLToPath(new URL('../../', import.meta.url));
const source = path.join(repo, 'candidate-r1-continuity-20261201');
const temp = fs.realpathSync(os.tmpdir());
const prefix = 'continuity-observation-review-';
const fixture = fs.mkdtempSync(path.join(temp, prefix));
const fingerprint = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const checks = [];

try {
  const runtime = path.join(fixture, 'runtime');
  const store = path.join(fixture, 'ledger');
  fs.mkdirSync(runtime);
  fs.mkdirSync(store);
  for (const file of fs.readdirSync(source, {withFileTypes: true})) {
    if (file.isFile() && /\.(mjs|json)$/.test(file.name) && file.name !== 'model-settings.json') {
      fs.copyFileSync(path.join(source, file.name), path.join(runtime, file.name));
    }
  }
  fs.writeFileSync(path.join(runtime, 'model-settings.json'), JSON.stringify({
    model: 'gpt-6.2-sol', model_reasoning_effort: 'ultra', service_tier: 'fast'
  }), {flag: 'wx'});
  const load = name => import(pathToFileURL(path.join(runtime, name)));
  const {Controller} = await load('controller.mjs');
  const {modelBinding, verifyEffectiveModel} = await load('model-policy.mjs');
  const nativeReplies = [];
  const first = {
    cwd: fixture, connectionId: 'fixture-connection-first', closed: false,
    serverRequests: new Map(),
    async respond(id, response) {
      nativeReplies.push({id, response});
      this.serverRequests.delete(id);
    }
  };
  const identity = {machine_id: 'example-host', instance_id: 'fixture-instance'};
  const c = new Controller({root: store, transport: first, identity});
  try {
    c.ready = true;
    const observation = {
      observation_id: 'fixture-observation', thread_id: 'fixture-observed-thread',
      session_id: 'fixture-observed-session', cwd: fixture, identity,
      source_connection_id: first.connectionId, state: 'SUBSCRIBED', task_ids: []
    };
    c.s.observations[observation.observation_id] = observation;
    const observed = c.observedTurn(observation, 'fixture-observed-turn');
    const owned = {
      task_id: 'fixture-owned-task', cwd: fixture, target_version: 'FIXTURE_V1',
      state: 'RUNNING', thread_id: 'fixture-owned-thread', turn_id: 'fixture-owned-turn',
      session_id: 'fixture-owned-session', events: [], approvals: {}, operations: [], result: null
    };
    c.s.tasks[owned.task_id] = owned;
    const request = (id, params) => {
      const message = {jsonrpc: '2.0', id, method: 'item/commandExecution/requestApproval',
        params: {availableDecisions: ['decline', 'cancel'], ...params}};
      first.serverRequests.set(id, message);
      first.onMessage(message);
    };
    const reply = row => c.approval({request_id: `fixture-reply-${row.server_request_id}`,
      task_id: row.task_id, target_version: row.target_version,
      server_request_id: row.server_request_id, request_digest: row.digest,
      response: {decision: 'decline'}});

    request(1, {threadId: observed.thread_id, turnId: observed.turn_id});
    const observedView = c.view(observed);
    assert.equal(observedView.control_allowed, false);
    assert.equal(observedView.approvals[0].reply_permitted, false);
    await assert.rejects(reply(observedView.approvals[0]), /OBSERVATION_ONLY_TASK/);
    checks.push('OBSERVED_TASK_APPROVAL_DENIED_IN_PROJECTION_AND_HANDLER');

    request(2, {threadId: observed.thread_id, turnId: 'fixture-unassociated-turn'});
    request(3, {});
    for (const id of [2, 3]) {
      const seen = c.status().approvals.find(row => row.server_request_id === id);
      assert.equal(seen.task_id, null);
      assert.equal(seen.reply_permitted, false);
      await assert.rejects(reply(seen), /OBSERVATION_ONLY_INPUT/);
    }
    assert.deepEqual(nativeReplies, []);
    checks.push('OBSERVED_TASK_NULL_INPUTS_DENIED_FOR_EXACT_THREAD_AND_UNATTRIBUTABLE_CONNECTION');

    request(4, {threadId: owned.thread_id, turnId: owned.turn_id});
    const ownedInput = c.view(owned).approvals[0];
    assert.equal(ownedInput.reply_permitted, true);
    assert.equal((await reply(ownedInput)).approval_state, 'ANSWERED');
    assert.deepEqual(nativeReplies, [{id: 4, response: {decision: 'decline'}}]);
    assert.equal(owned.state, 'RUNNING');
    checks.push('EXACT_CURRENT_OWNED_APPROVAL_REMAINS_SUPPORTED');

    const firstMessage = first.onMessage;
    const firstLost = first.onLost;
    const second = {...first, connectionId: 'fixture-connection-second', serverRequests: new Map()};
    c.io = second;
    c.bindTransport();
    const digest = c.journalSha256;
    firstMessage({jsonrpc: '2.0', id: 5, method: 'item/commandExecution/requestApproval',
      params: {threadId: owned.thread_id, turnId: owned.turn_id}});
    firstLost('SYNTHETIC_STALE_TRANSPORT');
    assert.equal(c.journalSha256, digest);
    assert.equal(c.ready, true);
    assert.equal(c.view(owned).approvals.length, 0);
    checks.push('REPLACED_TRANSPORT_NEITHER_INJECTS_INPUT_NOR_DROPS_CURRENT_CONNECTION');
  } finally {
    c.close();
  }

  const requested = modelBinding({...identity, task_id: 'fixture-task', target_version: 'FIXTURE_V1',
    model: 'gpt-6.2-sol', reasoning_effort: 'ultra', service_tier: 'fast'});
  const native = {model: 'gpt-6.2-sol', reasoningEffort: 'ultra', serviceTier: 'priority',
    thread: {id: 'fixture-old-thread', sessionId: 'fixture-old-session', status: {type: 'idle'}}};
  const fresh = verifyEffectiveModel(native, requested, undefined, null, 'thread/start');
  const explicitResume = verifyEffectiveModel(native, requested, undefined, null, 'thread/resume');
  assert.equal(fresh.source, 'native thread/start response');
  assert.equal(explicitResume.source, 'native thread/resume response');
  assert.equal(explicitResume.actual_service_tier, null);
  assert.equal(explicitResume.service_tier, 'priority');
  assert.throws(() => verifyEffectiveModel({...native, serviceTier: 'ultrafast'}, requested,
    undefined, null, 'thread/resume'), /MODEL_EFFECTIVE_SELECTION_MISMATCH/);
  const inherited = verifyEffectiveModel({...native, model: 'gpt-6.2-astra', reasoningEffort: 'max',
    serviceTier: 'default'}, null, undefined,
  {thread_id: native.thread.id, session_id: native.thread.sessionId});
  assert.ok(inherited.source.includes('without a model override'));
  assert.equal(inherited.model, 'gpt-6.2-astra');
  assert.equal(inherited.actual_service_tier, null);
  checks.push('MODEL_FRESH_EXPLICIT_RESUME_AND_INHERITED_LABELS_FOLLOW_NATIVE_ENTRY');

  console.log(JSON.stringify({status: 'PASS_D4_CONTROLLER_FIXTURE', observed_at_utc: new Date().toISOString(),
    evidence_class: 'ISOLATED_CONTROLLER_AND_NATIVE_RESPONSE_FIXTURES', checks,
    actual_model_calls: 0, production_calls: 0, native_fixture_response_calls: nativeReplies.length,
    software_files_sha256: Object.fromEntries(['controller.mjs', 'model-policy.mjs', 'task-turn-policy.mjs']
      .map(name => [name, fingerprint(path.join(runtime, name))]))}, null, 2));
} finally {
  assert.equal(path.dirname(fixture), temp);
  assert.ok(path.basename(fixture).startsWith(prefix));
  fs.rmSync(fixture, {recursive: true, force: true});
}
