import { execFile, spawn } from 'node:child_process';
import { createServer } from 'node:https';
import { mkdtemp, readFile, readdir, rmdir, unlink } from 'node:fs/promises';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { canary, dispatchReadOnly, inspectBearer } from './readonly.mjs';
import { makeAudit, supervise } from './supervisor.mjs';
import { startNativeUnderGate } from './native-start-gate.mjs';

const root = path.dirname(fileURLToPath(import.meta.url));
const exec = promisify(execFile);
const protectedResource = '/.well-known/oauth-protected-resource';
const keyVariable = 'ExampleBridge_B_WAKE_RUNTIME_KEY';

function baseEnvironment(temporaryDir) {
  const system = process.env.SystemRoot;
  return { SystemRoot: system, WINDIR: system, PATH: path.join(system, 'System32'),
    TEMP: temporaryDir, TMP: temporaryDir };
}

async function boundedJson(body, maximum) {
  const chunks = [];
  let size = 0;
  for await (const chunk of body) {
    size += chunk.length;
    if (size > maximum) throw Error('BODY_LIMIT');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

async function fetchLocal(origin, suffix, needBody) {
  try {
    const response = await fetch(origin + suffix, { redirect: 'error', signal: AbortSignal.timeout(1500) });
    if (needBody && response.ok) return { status: response.status, doc: await boundedJson(response.body, 131072) };
    await response.body?.cancel();
    return { status: response.status };
  } catch {
    return { status: null };
  }
}

function makeJwks(profile) {
  let jwks = { keys: [] };
  let loadedAt = 0;
  let attemptedAt = -Infinity;
  let pending;
  async function refresh(force = false) {
    if (pending) return pending;
    const now = performance.now();
    if ((!force && now - loadedAt < 900000 && jwks.keys.length) || now - attemptedAt < 60000) return;
    attemptedAt = now;
    pending = (async () => {
      try {
        const response = await fetch(new URL('.well-known/jwks.json', profile.issuer), {
          redirect: 'error', signal: AbortSignal.timeout(7000),
        });
        if (!response.ok) { await response.body?.cancel(); return; }
        const doc = await boundedJson(response.body, 65536);
        if (Array.isArray(doc?.keys) && doc.keys.some(key => key?.kty === 'RSA')) {
          jwks = doc;
          loadedAt = performance.now();
        }
      } catch {
        // Preserve the last set briefly on a transient refresh error.
      }
    })();
    try { await pending; } finally { pending = null; }
  }
  return {
    refresh,
    async inspect(header) {
      if (header === undefined) return 'DENIED';
      await refresh();
      if (!jwks.keys.length || performance.now() - loadedAt >= 3600000) return 'DENIED';
      let verdict = inspectBearer(header, profile, jwks);
      if (verdict === 'KEY_UNAVAILABLE') {
        await refresh(true);
        verdict = inspectBearer(header, profile, jwks);
      }
      return verdict;
    },
  };
}

async function openReadOnly(cert, privateKey, profile, jwks, audit) {
  let origin;
  const server = createServer({ cert, key: privateKey, requestTimeout: 15000, headersTimeout: 10000 }, async (req, res) => {
    const noCache = { 'Cache-Control': 'no-store' };
    try {
      if (req.method === 'GET' && [protectedResource, `${protectedResource}/mcp`].includes(req.url)) {
        res.writeHead(200, { ...noCache, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ resource: profile.audience, authorization_servers: [profile.issuer],
          scopes_supported: [profile.scope], bearer_methods_supported: ['header'] }));
        return;
      }
      if (req.url !== '/mcp') { res.writeHead(404, noCache).end(); return; }
      if (await jwks.inspect(req.headers.authorization) !== 'ACCEPTED') {
        res.writeHead(401, { ...noCache,
          'WWW-Authenticate': `Bearer resource_metadata="${origin}${protectedResource}/mcp", scope="${profile.scope}"` }).end();
        return;
      }
      if (req.method !== 'POST') { res.writeHead(405, { ...noCache, Allow: 'POST' }).end(); return; }
      const request = await boundedJson(req, 65536);
      const reply = dispatchReadOnly(request, req.headers['mcp-protocol-version'], profile.scope);
      if (reply.acceptedMethod === 'tools/call') {
        res.once('finish', () => audit('AUTHENTICATED_MCP_RESPONSE', { http: 200, method: 'tools/call', canary }, false));
      }
      res.writeHead(reply.status, { ...noCache, 'Content-Type': 'application/json' });
      res.end(reply.body === undefined ? undefined : JSON.stringify(reply.body));
    } catch {
      if (!res.headersSent) res.writeHead(400, noCache).end();
      else res.destroy();
    }
  });
  server.setTimeout(15000, socket => socket.destroy());
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  origin = `https://127.0.0.1:${server.address().port}`;
  return { server, origin };
}

function closeServer(server) {
  if (!server) return Promise.resolve();
  return new Promise(resolve => {
    server.close(resolve);
    server.closeAllConnections();
  });
}

async function removeRuntimeDir(dir) {
  for (const name of ['tls.pem', 'tls.key', 'health.url']) {
    await unlink(path.join(dir, name)).catch(() => {});
  }
  await rmdir(dir).catch(() => {});
}

export function isNativePollAuthRejection(line) {
  try {
    const record = JSON.parse(line);
    return record?.component === 'controlplane' && record?.msg === 'poll failed; backing off'
      && (record.status_code === 401 || record.status_code === 403);
  } catch {
    return false;
  }
}

function watchNativeAuth(stream, handle) {
  let line = '';
  let overflow = false;
  stream.setEncoding('utf8');
  stream.on('data', text => {
    for (const ch of text) {
      if (ch === '\n') {
        if (!overflow && isNativePollAuthRejection(line)) handle.authenticationRejected = true;
        line = '';
        overflow = false;
      } else if (line.length < 8192) {
        line += ch;
      } else {
        overflow = true;
      }
    }
  });
}

async function spawnNative(stateDir, profile, key, jwks, audit, attempt) {
  const dir = await mkdtemp(path.join(stateDir, 'runtime-'));
  const certPath = path.join(dir, 'tls.pem');
  const privatePath = path.join(dir, 'tls.key');
  const healthFile = path.join(dir, 'health.url');
  let server;
  const dispose = async () => { await closeServer(server); await removeRuntimeDir(dir); };
  try {
    await exec(profile.openSslPath, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30',
      '-config', path.join(root, 'runtime', 'openssl.cnf'), '-addext', 'subjectAltName=IP:127.0.0.1',
      '-out', certPath, '-keyout', privatePath], { env: baseEnvironment(dir), windowsHide: true, cwd: dir, timeout: 12000 });
    const [cert, privateKey] = await Promise.all([readFile(certPath), readFile(privatePath)]);
    try {
      const bound = await openReadOnly(cert, privateKey, profile, jwks, audit);
      server = bound.server;
      const args = ['run', '--config', path.join(root, 'runtime', 'tunnel-client.yaml'), '--profile-dir', dir,
        '--ca-bundle', certPath, '--mcp.server-url', `${bound.origin}/mcp`, '--mcp.oauth-discovery', 'auto',
        '--mcp.oauth-trusted-origin', new URL(profile.issuer).origin, '--health.listen-addr', '127.0.0.1:0',
        '--health.url-file', healthFile, '--control-plane.base-url', profile.controlPlane, '--control-plane.tunnel-id',
        profile.tunnelId, '--control-plane.initial-poll-timeout', '5s', '--control-plane.api-key', `env:${keyVariable}`,
        '--cloudflared.managed=false', '--log.format', 'json'];
      return await startNativeUnderGate(stateDir, attempt, () => {
        let child;
        const env = { ...baseEnvironment(dir), [keyVariable]: key };
        try {
          child = spawn(path.join(root, profile.clientPath), args, { env, cwd: dir, windowsHide: true,
            stdio: ['ignore', 'pipe', 'pipe'] });
        } finally { delete env[keyVariable]; }
        const handle = { process: child, healthFile, dispose,
          oauthConfirmed: false, authenticationRejected: false };
        child.on('error', () => {});
        watchNativeAuth(child.stdout, handle);
        watchNativeAuth(child.stderr, handle);
        const closed = new Promise(resolve => child.once('close', resolve));
        handle.finalAuthRejected = async () => {
          await Promise.race([closed, sleep(500)]);
          return handle.authenticationRejected;
        };
        handle.connectingPublished = !!child.pid && audit('CONNECTING', {attempt, child_pid: child.pid});
        return handle;
      });
    } finally { privateKey.fill(0); }
  } catch (error) {
    await dispose();
    throw error;
  }
}

async function probe(handle) {
  if (handle.authenticationRejected) return 'AUTH_REJECTED';
  let origin;
  try {
    const text = (await readFile(handle.healthFile, 'utf8')).trim();
    if (!/^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/.test(text)) return 'CONNECTING';
    origin = new URL(text).origin;
  } catch { return 'CONNECTING'; }
  const [ready, control, oauth] = await Promise.all([fetchLocal(origin, '/readyz', false),
    fetchLocal(origin, '/health/control-plane', true), fetchLocal(origin, '/health/oauth', true)]);
  if (handle.authenticationRejected || [401, 403].includes(control.doc?.details?.http_status)) return 'AUTH_REJECTED';

  const oauthHealth = oauth.doc;
  const recent = oauthHealth?.details?.recent_probes;
  const accepted = type => Array.isArray(recent) && recent.some(item => item?.probe_type === type
    && item?.disposition === 'accepted' && item?.status_code === 200);
  if (oauthHealth?.status === 'ok' && oauthHealth?.state === 'complete'
    && accepted('protected_resource_metadata') && accepted('authorization_server_metadata')) {
    handle.oauthConfirmed = true;
  }
  return ready.status === 200 && control.doc?.status === 'ok' && handle.oauthConfirmed ? 'READY' : 'CONNECTING';
}

async function main() {
  const [, , flag, stateDir, extra] = process.argv;
  if (flag !== '--state-dir' || !path.isAbsolute(stateDir ?? '') || extra !== undefined) throw Error('RUN_ARGUMENTS');
  const profile = JSON.parse(await readFile(path.join(root, 'profile.json'), 'utf8'));
  const audit = makeAudit(stateDir);
  const buffer = Buffer.alloc(16384);
  let secret;
  try {
    let size = 0;
    for await (const chunk of process.stdin) {
      if (size + chunk.length > buffer.length) { chunk.fill(0); throw Error('KEY_INPUT_INVALID'); }
      chunk.copy(buffer, size);
      size += chunk.length;
      chunk.fill(0);
    }
    const bomLength = size >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf ? 3 : 0;
    secret = buffer.subarray(bomLength, size).toString('utf8');
    if (!/^[\x21-\x7e]{1,16384}$/.test(secret)) throw Error('KEY_INPUT_INVALID');
  } finally { buffer.fill(0); }

  for (const entry of await readdir(stateDir, { withFileTypes: true })) {
    if (entry.isDirectory() && /^runtime-[A-Za-z0-9]{6}$/.test(entry.name)) {
      await removeRuntimeDir(path.join(stateDir, entry.name));
    }
  }
  const jwks = makeJwks(profile);
  let stop = false;
  process.on('SIGINT', () => { stop = true; });
  process.on('SIGTERM', () => { stop = true; });
  const result = await supervise({ stateDir, audit, stopped: () => stop,
    spawnClient: async attempt => {
      await jwks.refresh();
      return spawnNative(stateDir, profile, secret, jwks, audit, attempt);
    }, health: probe });
  if (result === 'CHILD_EXIT_UNCONFIRMED') process.exitCode = 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main().catch(() => {
    process.stderr.write('B_TUNNEL_RUNTIME_STOPPED\n');
    process.exitCode = 1;
  });
}
