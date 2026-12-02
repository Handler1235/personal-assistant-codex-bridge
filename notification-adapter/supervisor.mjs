import { appendFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

export const timingDefaults = Object.freeze({
  pollMs: 1000,
  startupMs: 120000,
  disconnectMs: 120000,
  healthyResetMs: 300000,
  stopMs: 8000,
  delaysMs: Object.freeze([2000, 4000, 8000, 16000, 32000, 60000]),
  maxSessionMs: 7 * 86400000,
});

const markers = [
  ['paused', 'PAUSED'],
  ['authentication-paused', 'AUTHENTICATION_PAUSED'],
  ['recovery-paused', 'RECOVERY_PAUSED'],
  ['native-start-intent.json', 'RECOVERY_PAUSED'],
];

const gateFailures = new Set([
  'NATIVE_START_GATE_TIMEOUT',
  'NATIVE_START_GATE_ABANDONED',
  'NATIVE_START_GATE_UNAVAILABLE',
  'NATIVE_START_INTENT_UNRESOLVED',
]);

export function makeAudit(stateDir) {
  const log = path.join(stateDir, 'supervisor.jsonl');
  const status = path.join(stateDir, 'status.json');
  return (phase, fields = {}, updateStatus = true) => {
    const entry = { utc: new Date().toISOString(), phase, supervisor_pid: process.pid, ...fields, startup_protocol: 'R01-C02' };
    const line = `${JSON.stringify(entry)}\n`;
    try {
      if ((statSync(log, { throwIfNoEntry: false })?.size ?? 0) >= 512 * 1024) {
        renameSync(log, `${log}.previous`);
      }
      appendFileSync(log, line);
    } catch {
      process.stderr.write('B_TUNNEL_AUDIT_WRITE_FAILED\n');
    }
    if (updateStatus) {
      try {
        writeFileSync(`${status}.new`, line);
        renameSync(`${status}.new`, status);
      } catch {
        process.stderr.write('B_TUNNEL_STATUS_WRITE_FAILED\n');
        return false;
      }
    }
    return true;
  };
}

function observeChild(child) {
  const result = { exited: child.exitCode !== null || child.signalCode !== null, exitCode: child.exitCode };
  child.on('error', () => {
    if (!child.pid) result.exited = true;
  });
  child.once('exit', code => {
    result.exitCode = code;
    result.exited = true;
  });
  return result;
}

async function stopClient(handle, observed, stopMs) {
  if (!observed.exited) handle.process.kill();
  const deadline = performance.now() + stopMs;
  while (!observed.exited && performance.now() < deadline) await sleep(25);
  if (!observed.exited) return false;
  if (handle.dispose) await handle.dispose();
  return true;
}

export async function supervise({ stateDir, spawnClient, health, stopped = () => false,
    timing = {}, audit = makeAudit(stateDir) }) {
  const limits = { ...timingDefaults, ...timing };
  const control = () => markers.find(([file]) => statSync(path.join(stateDir, file), { throwIfNoEntry: false }))?.[1]
    ?? (stopped() ? 'STOPPED' : null);
  const finish = (phase, fields) => {
    audit(phase, fields);
    return phase;
  };
  const latch = (name, phase, fields) => {
    writeFileSync(path.join(stateDir, name), `${new Date().toISOString()} ${phase}\n`);
    return finish(phase, fields);
  };
  let failures = 0;
  let attempt = 0;

  while (true) {
    const beforeLaunch = control();
    if (beforeLaunch) return finish(beforeLaunch);
    attempt += 1;
    audit('STARTING', { attempt });
    let handle;
    let reason = 'LOCAL_START_FAILED';
    try {
      handle = await spawnClient(attempt);
    } catch (error) {
      // A launch exception can carry native paths or raw output. Persist a fixed reason only.
      if (gateFailures.has(error?.code)) return latch('recovery-paused', 'RECOVERY_PAUSED', { attempt, reason: error.code });
    }

    if (handle) {
      const startedAt = performance.now();
      const childPid = handle.process.pid;
      const observed = observeChild(handle.process);
      if (handle.startIntentUnresolved) {
        const confirmed = await stopClient(handle, observed, limits.stopMs);
        return latch('recovery-paused', 'RECOVERY_PAUSED', {
          attempt, child_pid: childPid, reason: confirmed ? 'NATIVE_START_INTENT_UNRESOLVED' : 'CHILD_EXIT_UNCONFIRMED',
        });
      }
      if (!handle.connectingPublished && !observed.exited && Number.isSafeInteger(childPid) && childPid > 0) {
        audit('CONNECTING', { attempt, child_pid: childPid });
      }
      let readySince = null;
      let lostSince = null;
      let readyOnce = false;
      try {
        while (true) {
          const requested = control();
          if (requested) { reason = requested; break; }
          let state;
          try { state = await health(handle); } catch { state = 'CONNECTING'; }
          if (state === 'AUTH_REJECTED') { reason = 'CONTROL_PLANE_AUTH_REJECTED'; break; }
          if (observed.exited) {
            reason = await handle.finalAuthRejected?.() ? 'CONTROL_PLANE_AUTH_REJECTED' : 'CHILD_EXIT';
            break;
          }
          const now = performance.now();
          if (state === 'READY') {
            if (readySince === null) audit('READY', { attempt, child_pid: childPid });
            readySince ??= now;
            lostSince = null;
            readyOnce = true;
            if (now - readySince >= limits.healthyResetMs) failures = 0;
          } else if (readyOnce) {
            if (lostSince === null) audit('DISCONNECTED', { attempt, child_pid: childPid });
            lostSince ??= now;
            readySince = null;
            if (now - lostSince >= limits.disconnectMs) { reason = 'RECONNECT_TIMEOUT'; break; }
          } else if (now - startedAt >= limits.startupMs) {
            reason = 'READINESS_TIMEOUT';
            break;
          }
          if (now - startedAt >= limits.maxSessionMs) { reason = 'CERTIFICATE_ROTATION'; break; }
          await sleep(limits.pollMs);
        }
      } finally {
        if (!await stopClient(handle, observed, limits.stopMs)) {
          latch('recovery-paused', 'RECOVERY_PAUSED', { attempt, reason: 'CHILD_EXIT_UNCONFIRMED', child_pid: childPid });
          return 'CHILD_EXIT_UNCONFIRMED';
        }
      }
      audit('CHILD_STOPPED', { attempt, child_pid: childPid, reason, exit_code: observed.exitCode });
    }

    if (reason === 'CONTROL_PLANE_AUTH_REJECTED') {
      return latch('authentication-paused', 'AUTHENTICATION_PAUSED', { attempt, reason });
    }
    const afterStop = control();
    if (afterStop) return finish(afterStop, { attempt });
    if (reason === 'CERTIFICATE_ROTATION') {
      audit('CERTIFICATE_ROTATION', { attempt });
      continue;
    }
    if (failures >= limits.delaysMs.length) {
      return latch('recovery-paused', 'RECOVERY_PAUSED', { attempt, reason });
    }
    const delayMs = limits.delaysMs[failures++];
    audit('RETRY_DELAY', { attempt, reason, delay_ms: delayMs });
    const retryAt = performance.now() + delayMs;
    while (performance.now() < retryAt) {
      const whileWaiting = control();
      if (whileWaiting) return finish(whileWaiting, { attempt });
      await sleep(Math.min(limits.pollMs, Math.max(0, retryAt - performance.now())));
    }
  }
}
