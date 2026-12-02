import { createHash, createPublicKey, verify } from 'node:crypto';

export const canary = 'ISOLATED_OAUTH_VERIFIED';
const serverInfo = { name: 'ExampleBridge-b-wake-auth-test', version: '1.0.3' };
const versions = ['2025-03-26', '2025-06-18', '2025-11-25'];
const modern = '2026-07-28';
const protocolMeta = 'io.modelcontextprotocol/protocolVersion';
const digest = value => typeof value === 'string' && value.length > 0
  ? createHash('sha256').update(value).digest('hex')
  : null;
const decode = value => JSON.parse(Buffer.from(value, 'base64url').toString('utf8'));

export function inspectBearer(header, profile, jwks, now = Math.floor(Date.now() / 1000)) {
  if (typeof header !== 'string' || header.length > 16384) return 'DENIED';
  try {
    const parts = /^Bearer ([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/i.exec(header);
    if (!parts) return 'DENIED';
    const [, encodedHeader, encodedBody, signature] = parts;
    const h = decode(encodedHeader);
    if (h.alg !== 'RS256' || h.crit !== undefined || typeof h.kid !== 'string' || h.kid.length > 256) {
      return 'DENIED';
    }
    const keys = jwks.keys.filter(k => k.kid === h.kid && k.kty === 'RSA'
      && (!k.use || k.use === 'sig') && (!k.alg || k.alg === 'RS256'));
    if (keys.length !== 1) return 'KEY_UNAVAILABLE';
    const key = createPublicKey({ key: keys[0], format: 'jwk' });
    if ((key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048
      || !verify('RSA-SHA256', Buffer.from(`${encodedHeader}.${encodedBody}`), key, Buffer.from(signature, 'base64url'))) {
      return 'DENIED';
    }
    const claims = decode(encodedBody);
    const audiences = typeof claims.aud === 'string' ? [claims.aud] : claims.aud;
    if (claims.iss !== profile.issuer || !Array.isArray(audiences)
      || !audiences.every(audience => typeof audience === 'string') || !audiences.includes(profile.audience)
      || digest(claims.sub) !== profile.ownerSubSha256
      || digest(claims.azp ?? claims.client_id) !== profile.oauthClientIdSha256
      || (claims.azp && claims.client_id && claims.azp !== claims.client_id)
      || !Number.isSafeInteger(claims.exp) || claims.exp <= now
      || !Number.isSafeInteger(claims.iat) || claims.iat > now + 60
      || (claims.nbf !== undefined && (!Number.isSafeInteger(claims.nbf) || claims.nbf > now))
      || typeof claims.scope !== 'string' || !claims.scope.split(/\s+/).includes(profile.scope)) {
      return 'DENIED';
    }
    return 'ACCEPTED';
  } catch {
    return 'DENIED';
  }
}

export function dispatchReadOnly(q, protocolHeader, scope = 'wake:test') {
  if (q?.jsonrpc !== '2.0' || typeof q.method !== 'string') return { status: 400 };
  if (!Object.hasOwn(q, 'id')) return { status: 202 };
  if (typeof q.id !== 'string' && !Number.isSafeInteger(q.id)) return { status: 400 };

  let result;
  switch (q.method) {
    case 'initialize': {
      const offered = q.params?.protocolVersion;
      result = { protocolVersion: versions.includes(offered) ? offered : versions.at(-1), capabilities: { tools: {} }, serverInfo };
      break;
    }
    case 'server/discover':
      result = { supportedVersions: [modern], capabilities: { tools: {} }, _meta: { 'io.modelcontextprotocol/serverInfo': serverInfo } };
      break;
    case 'ping':
      result = {};
      break;
    case 'tools/list':
      result = { tools: [{ name: 'oauth_test_status', description: 'Confirm the isolated test OAuth connection only; no events or production access.',
        inputSchema: { type: 'object', additionalProperties: false }, securitySchemes: [{ type: 'oauth2', scopes: [scope] }],
        annotations: { readOnlyHint: true, openWorldHint: false } }] };
      break;
    case 'tools/call': {
      const args = q.params?.arguments ?? {};
      if (q.params?.name === 'oauth_test_status' && typeof args === 'object' && !Array.isArray(args) && Object.keys(args).length === 0) {
        result = { content: [{ type: 'text', text: canary }] };
      }
      break;
    }
  }

  const prefix = { jsonrpc: '2.0', id: q.id };
  if (result === undefined) {
    return { status: 200, body: { ...prefix, error: { code: -32601, message: 'Method not available' } } };
  }
  if (q.method === 'server/discover' || q.params?._meta?.[protocolMeta] === modern || protocolHeader === modern) {
    result.resultType = 'complete';
  }
  return { status: 200, body: { ...prefix, result }, acceptedMethod: q.method };
}
