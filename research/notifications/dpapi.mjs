import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Identity and PowerShell executable are pinned to B Tunnel Persistence R3.
const computer = 'EXAMPLE-DESKTOP';
const ownerSid = 'S-1-5-21-111111111-222222222-333333333-1001';
const powerShell = 'C:\\Users\\ExampleUser\\AppData\\Local\\Programs\\PowerShell\\7\\pwsh.exe';
const powerShellVersion = '7.6.5';
const powerShellHash = 'fbd5841c5b83786c2e525c68d20e3ab657009eb0b01ebd6360169d5fd938f6d9';
const script = fileURLToPath(new URL('./Protect-SigningKey.ps1', import.meta.url));
const headerLength = 69;
const maxBlob = 4096;
const keyLength = bytes => Buffer.isBuffer(bytes) && bytes.length >= 24 && bytes.length <= 64;
const blobLength = bytes => Buffer.isBuffer(bytes) && bytes.length >= 16 && bytes.length <= maxBlob;
const scriptErrors = new Set([
  'DPAPI_IDENTITY_REQUIRED', 'DPAPI_PINNED_SHELL_REQUIRED', 'DPAPI_FRAME_INVALID', 'DPAPI_PROVIDER_UNAVAILABLE',
  'DPAPI_PROTECT_FAILED', 'DPAPI_PROTECT_READBACK_FAILED', 'DPAPI_UNPROTECT_FAILED', 'DPAPI_PIPE_WRITE_FAILED',
]);

function guardPowerShell() {
  if (process.platform !== 'win32' || process.env.COMPUTERNAME?.toUpperCase() !== computer) {
    throw new Error('DPAPI_IDENTITY_REQUIRED');
  }
  const hash = createHash('sha256').update(readFileSync(powerShell)).digest('hex');
  if (hash !== powerShellHash) throw new Error('DPAPI_PINNED_SHELL_REQUIRED');
}

function transform(operation, subscriptionId, bytes) {
  if (typeof subscriptionId !== 'string' || !/^sub_[0-9a-f]{64}$/.test(subscriptionId)) {
    throw new Error('DPAPI_SUBSCRIPTION_ID_INVALID');
  }
  const frame = Buffer.alloc(headerLength + bytes.length);
  frame.write(operation, 0, 1, 'ascii');
  frame.write(subscriptionId, 1, 68, 'ascii');
  bytes.copy(frame, headerLength);
  let child;
  try {
    child = spawnSync(powerShell, ['-NoLogo', '-NoProfile', '-NonInteractive', '-File', script], {
      input: frame,
      cwd: path.dirname(script),
      timeout: 10000,
      maxBuffer: 8192,
      windowsHide: true,
      env: {
        SystemRoot: process.env.SystemRoot,
        WINDIR: process.env.WINDIR,
        USERPROFILE: process.env.USERPROFILE,
        LOCALAPPDATA: process.env.LOCALAPPDATA,
        APPDATA: process.env.APPDATA,
        POWERSHELL_TELEMETRY_OPTOUT: '1',
      },
    });
  } finally {
    frame.fill(0);
  }
  const diagnostic = child.stderr?.toString('utf8').trim();
  child.stderr?.fill(0);
  if (child.error || child.status !== 0 || diagnostic) {
    child.stdout?.fill(0);
    const nativeCode = child.error?.code ?? (/\bUnauthorizedAccess\b/.test(diagnostic ?? '') ? 'UnauthorizedAccess' : null);
    throw Object.assign(new Error(scriptErrors.has(diagnostic) ? diagnostic : 'DPAPI_CHILD_FAILED'), {
      stage: 'PINNED_POWERSHELL_CURRENT_USER', nativeCode, exit: child.status,
    });
  }
  return child.stdout;
}

export function createDpapiProtector() {
  guardPowerShell();
  function protect(bytes, subscriptionId) {
    if (!keyLength(bytes)) throw new Error('DPAPI_SIGNING_KEY_INVALID');
    const blob = transform('P', subscriptionId, bytes);
    try {
      if (!blobLength(blob)) throw new Error('DPAPI_PROTECTED_BLOB_INVALID');
      return blob.toString('base64url');
    } finally {
      blob.fill(0);
    }
  }
  function unprotect(encoded, subscriptionId) {
    if (typeof encoded !== 'string' || encoded.length > Math.ceil(maxBlob * 4 / 3) || !/^[A-Za-z0-9_-]+$/.test(encoded)) {
      throw new Error('DPAPI_PROTECTED_BLOB_INVALID');
    }
    const blob = Buffer.from(encoded, 'base64url');
    if (!blobLength(blob) || blob.toString('base64url') !== encoded) throw new Error('DPAPI_PROTECTED_BLOB_INVALID');
    const result = transform('U', subscriptionId, blob);
    if (!keyLength(result)) {
      result.fill(0);
      throw new Error('DPAPI_SIGNING_KEY_INVALID');
    }
    return result;
  }
  function preflight() {
    const key = Buffer.alloc(32, 171);
    const exact = 'sub_' + 'a'.repeat(64);
    const other = 'sub_' + 'b'.repeat(64);
    let result;
    try {
      const protectedKey = protect(key, exact);
      result = unprotect(protectedKey, exact);
      if (!result.equals(key)) throw new Error('DPAPI_PREFLIGHT_MISMATCH');
      try {
        const unexpected = unprotect(protectedKey, other);
        unexpected.fill(0);
        throw new Error('DPAPI_CROSS_SUBSCRIPTION_UNPROTECT');
      } catch (error) {
        if (error.message !== 'DPAPI_UNPROTECT_FAILED') throw error;
      }
      return {
        status: 'PASS_TEST_ONLY_DPAPI', scope: 'CurrentUser', computer, ownerSid,
        powerShellVersion, powerShellHash, cross_subscription: 'DENIED',
      };
    } finally {
      key.fill(0);
      result?.fill(0);
    }
  }
  return { protect, unprotect, preflight };
}
