import { createHash } from 'node:crypto';
import { rename, writeFile } from 'node:fs/promises';

const key = process.env.ExampleBridge_B_WAKE_RUNTIME_KEY;
const receiveKey = typeof key === 'string' && createHash('sha256').update(key).digest('hex') === process.env.B_FIXTURE_KEY_SHA256;
const keyInArguments = typeof key === 'string' && process.argv.some((argument) => argument.includes(key));
const mode = process.env.B_FIXTURE_MODE;
const initialHealth = {
  ready: 'READY',
  disconnected: 'DISCONNECTED',
  rejected: 'AUTH_REJECTED',
  crash: 'CONNECTING',
  rejectedOnExit: 'CONNECTING',
};

if (!receiveKey || keyInArguments || !Object.hasOwn(initialHealth, mode)) {
  process.exit(93);
}

const snapshot = process.env.B_FIXTURE_SNAPSHOT;
await writeFile(`${snapshot}.new`, JSON.stringify({
  pid: process.pid,
  status: initialHealth[mode],
  receivedExpectedKey: receiveKey,
  keyInArguments,
  noEventInputs: !Object.keys(process.env).some((name) => /(?:EVENT|TICKET|SUBSCRIPTION)/i.test(name)),
}), { flag: 'wx' });
await rename(`${snapshot}.new`, snapshot);

// Make both raw streams hostile so the test catches accidental log forwarding.
process.stdout.write(`fixture stdout ${key}\n`);
process.stderr.write(`fixture stderr ${key}\n`);

if (mode === 'rejectedOnExit') {
  process.stderr.write('{"component":"controlplane","msg":"poll failed; backing off","status_code":403}\n');
  process.exitCode = 18;
} else if (mode === 'crash') {
  process.exitCode = 17;
} else {
  setInterval(() => {}, 60_000);
}
