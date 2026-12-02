import {createHash} from 'node:crypto';
import {closeSync, fsyncSync, lstatSync, openSync, readFileSync, unlinkSync, writeFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import path from 'node:path';
import {setTimeout as sleep} from 'node:timers/promises';
import {fileURLToPath} from 'node:url';

const modulePath = fileURLToPath(new URL('./runtime/native-start-gate.node', import.meta.url));
const moduleSha256 = '86885b50981b2cc4028e2104bc30f4eaba6fd3afe5062253da9eab8178eedcbb';
const gateName = 'Global\\ExampleBridge.Direct.B.NativeStart.R01.C02';
export const intentName = 'native-start-intent.json';
const gateError = code => Object.assign(Error(code), {code});
const requireNative = createRequire(import.meta.url);
let native;

function loadGate() {
  if (native) return native;
  try {
    if (createHash('sha256').update(readFileSync(modulePath)).digest('hex') !== moduleSha256) {
      throw Error('module digest');
    }
    native = requireNative(modulePath);
    return native;
  } catch {
    throw gateError('NATIVE_START_GATE_UNAVAILABLE');
  }
}

function withIntent(stateDir, attempt, createAndPublish) {
  const file = path.join(stateDir, intentName);
  try {
    if (lstatSync(file, {throwIfNoEntry: false})) throw gateError('NATIVE_START_INTENT_UNRESOLVED');
    const fd = openSync(file, 'wx');
    try {
      writeFileSync(fd, JSON.stringify({schema: 'r01-c02-native-intent/1', stage: 'MAY_HAVE_DISPATCHED',
        supervisor_pid: process.pid, attempt, utc: new Date().toISOString()}));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  } catch {
    throw gateError('NATIVE_START_INTENT_UNRESOLVED');
  }

  // Both writes and the intervening child_process.spawn are synchronous under the Win32 mutex.
  // A crashed supervisor cannot resume this callback, and a surviving intent forbids a retry.
  let handle;
  try {
    handle = createAndPublish();
  } catch {
    throw gateError('NATIVE_START_INTENT_UNRESOLVED');
  }
  if (!handle?.process || !Number.isSafeInteger(handle.process.pid) ||
      handle.process.pid <= 0 || handle.connectingPublished !== true) {
    if (handle?.process) {
      handle.startIntentUnresolved = true;
      return handle;
    }
    throw gateError('NATIVE_START_INTENT_UNRESOLVED');
  }
  try {
    unlinkSync(file);
  } catch {
    handle.startIntentUnresolved = true;
  }
  return handle;
}

export async function startNativeUnderGate(stateDir, attempt, createAndPublish) {
  const gate = loadGate();
  const deadline = performance.now() + 260000;
  while (performance.now() < deadline) {
    const handle = gate.tryRun(gateName, () => withIntent(stateDir, attempt, createAndPublish));
    if (handle !== undefined) return handle;
    await sleep(Math.min(100, Math.max(0, deadline - performance.now())));
  }
  throw gateError('NATIVE_START_GATE_TIMEOUT');
}
