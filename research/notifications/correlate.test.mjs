import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest } from '../../candidate/controller.mjs';
import { correlateDirect } from './correlate.mjs';

const scope = { machine_id: 'fixture-machine', instance_id: 'fixture-instance',
  task_id: 'fixture-task', target_version: 'fixture-v1' };
const identity = { machine_id: scope.machine_id, instance_id: scope.instance_id };
const binding = { task_id: scope.task_id, target_version: scope.target_version };
const native = { thread_id: 'fixture-thread', session_id: null, turn_id: 'fixture-turn' };
const event_epoch = 'fixture-epoch';
const event_seq = 81;
const connection_id = 'fixture-connection';
const timestamp = '2026-11-28T04:00:00.000Z';
const manifest = digest({ fixture: 'result-ref' });
const artifact = { stored_bytes_verified: true, bytes: 10, sha256: digest({ fixture: 'artifact' }) };
const anchor = digest({ epoch: event_epoch, task_id: scope.task_id, seq: event_seq });
const reply = payload => ({ ...identity, payload: { ...binding, ...payload } });

function terminal(state, status) {
  const data = { ...scope, state, event_seq };
  const result_ref = { sha256: manifest };
  const callback = { name: 'task.terminal', timestamp, data,
    eventId: digest({ type: 'task.terminal', data, anchor }) };
  return {
    scope: { ...scope }, callback,
    task_query: reply({ identity, ...native, event_epoch, event_cursor: 82, storage_halted: false,
      state, result_id: manifest, result_ref }),
    task_events: reply({ identity, ...native, event_epoch, epoch_checked: true, cursor_gap: false,
      state, result_ref,
      events: [{ method: 'turn/completed', seq: event_seq, event_id: anchor, event_epoch,
        received_at: timestamp, execution_identity: identity, ...native, target_version: scope.target_version,
        source_connection_id: connection_id }] }),
    task_result: reply({ state, terminal_known: true, result_id: manifest, result: result_ref,
      terminal_observation: { source: 'stream', status, ...native, connection_id },
      output_capture: { end: { terminal_source: 'stream', event_epoch, event_seq, connection_id, ...native } },
      artifact_available: true, artifact_errors: {}, artifacts: { terminal: artifact, events: artifact } }),
  };
}

function approval() {
  const data = { ...scope, state: 'PENDING', server_request_id: 0, request_digest: digest({ fixture: 'request' }),
    connection_id };
  const callback = { name: 'approval.pending', timestamp, data,
    eventId: digest({ type: 'approval.pending', data, epoch: event_epoch }) };
  return { scope: { ...scope }, callback,
    task_query: reply({ identity, ...native, event_epoch, event_cursor: 82, storage_halted: false,
      state: 'WAITING_APPROVAL', approvals: [{ ...binding, ...native, state: 'PENDING', server_request_id: 0,
        connection_id, digest: data.request_digest, reply_permitted: true, method: 'item/fileChange/requestApproval',
        request: { command: 'FIXTURE_RAW_APPROVAL_MUST_NOT_APPEAR' } }] }) };
}

test('recomputes the same R9 event ID from the regular Direct receipts', () => {
  for (const [state, native] of Object.entries({ COMPLETED: 'completed', FAILED: 'failed', CANCELLED: 'interrupted' })) {
    const input = terminal(state, native);
    input.task_events = { jsonrpc: '2.0', id: 1,
      result: { content: [{ type: 'text', text: JSON.stringify(input.task_events) }] } };
    const result = correlateDirect(input);
    assert.equal(result.status, 'MATCHED_DIRECT_TERMINAL');
    assert.equal(result.native_outcome, native.toUpperCase());
    assert.equal(result.native_anchor, anchor);
    assert.equal(result.event_id, input.callback.eventId);
    assert.equal(result.result_sha256, manifest);
    assert.equal(result.business_acceptance, 'UNKNOWN');
  }
});

test('rejects changed scope, wrong epoch, stale connection, unknown or incomplete terminal evidence', () => {
  for (const [bad, error] of [
    [f => { f.scope.target_version = 'fixture-v2'; }, /B_EVENT_SCOPE_MISMATCH/],
    [f => { f.task_events.payload.event_epoch = 'wrong-epoch'; }, /DIRECT_EVENT_SNAPSHOT_UNPROVEN/],
    [f => { f.task_events.payload.events[0].turn_id = 'other-turn'; }, /DIRECT_EVENT_ROW_MISMATCH/],
    [f => { f.task_events.payload.events[0].source_connection_id = 'other-connection'; }, /DIRECT_NATIVE_TERMINAL_MISMATCH/],
    [f => { f.callback.eventId = digest({ different: true }); }, /B_EVENT_ID_MISMATCH/],
    [f => { f.task_query.payload.state = 'UNKNOWN'; }, /DIRECT_TERMINAL_UNPROVEN/],
    [f => { f.task_result.payload.terminal_observation.source = 'reconcile'; }, /DIRECT_NATIVE_TERMINAL_MISMATCH/],
    [f => { f.task_result.payload.artifact_errors = { terminal: 'CHANGED' }; }, /DIRECT_TERMINAL_ARTIFACT_UNVERIFIED/],
  ]) {
    const fixture = terminal('CANCELLED', 'interrupted');
    bad(fixture);
    assert.throws(() => correlateDirect(fixture), error);
  }
});

test('retains exact native approval types and refuses ended or stale approvals', () => {
  const fixture = approval();
  const result = correlateDirect(fixture);
  assert.equal(result.status, 'MATCHED_DIRECT_APPROVAL_PENDING');
  assert.equal(result.native_anchor.server_request_id, 0);
  assert.equal(result.event_id, fixture.callback.eventId);
  assert(!JSON.stringify(result).includes('FIXTURE_RAW_APPROVAL'));
  for (const [bad, error] of [
    [f => { f.task_query.payload.approvals[0].server_request_id = '0'; }, /DIRECT_APPROVAL_ROW_MISSING_OR_AMBIGUOUS/],
    [f => { f.task_query.payload.approvals[0].connection_id = 'other-connection'; }, /DIRECT_APPROVAL_ROW_MISSING_OR_AMBIGUOUS/],
    [f => { f.task_query.payload.approvals[0].reply_permitted = false; }, /DIRECT_APPROVAL_ROW_MISMATCH/],
    [f => { f.task_query.payload.approvals[0].state = 'RESOLVED'; }, /DIRECT_APPROVAL_ROW_MISMATCH/],
    [f => { f.task_query.payload.event_epoch = 'other-epoch'; }, /B_EVENT_ID_MISMATCH/],
  ]) {
    const changed = approval();
    bad(changed);
    assert.throws(() => correlateDirect(changed), error);
  }
});
