import {createHash, createHmac, randomBytes, randomUUID, timingSafeEqual} from 'node:crypto';

const fields = ['machine_id', 'instance_id', 'task_id', 'target_version'];
const idPattern = '^[A-Za-z0-9_-]{1,128}$';
const idRegex = new RegExp(idPattern);
const id = {type: 'string', pattern: idPattern};
const nullableId = {anyOf: [id, {type: 'null'}]};
const terminalStates = ['COMPLETED', 'FAILED', 'CANCELLED'];
const approval = 'approval.pending';
const terminal = 'task.terminal';
const scopeSchema = (name) => ({
  machine_id: id,
  instance_id: id,
  task_id: name === approval ? nullableId : id,
  target_version: name === approval ? nullableId : id,
});
const schema = (properties, required) => ({type: 'object', properties, required, additionalProperties: false});

export const eventDefinitions = [
  {
    name: approval,
    description: 'A committed native approval is pending for the specified instance and task, or at instance level when task and version are null.',
    delivery: ['webhook'],
    inputSchema: schema(scopeSchema(approval), fields),
    payloadSchema: schema({
      ...scopeSchema(approval),
      state: {const: 'PENDING'},
      server_request_id: {type: ['string', 'integer']},
      request_digest: {type: 'string', pattern: '^[0-9a-f]{64}$'},
      connection_id: {type: 'string'},
      event_seq: {type: 'integer', minimum: 1},
    }, [...fields, 'state', 'server_request_id', 'request_digest', 'connection_id']),
  },
  {
    name: terminal,
    description: 'A committed, certain task outcome for the specified instance, task, and target version.',
    delivery: ['webhook'],
    inputSchema: schema(scopeSchema(terminal), fields),
    payloadSchema: schema({
      ...scopeSchema(terminal),
      state: {enum: terminalStates},
      request_id: id,
      event_seq: {type: 'integer', minimum: 1},
    }, [...fields, 'state']),
  },
];

function invalid(reason, code = -32602) {
  return Object.assign(new Error(code === -32015 ? 'CallbackEndpointError' : 'Invalid params'), {
    code, data: {reason},
  });
}

function requireValue(condition, reason) {
  if (!condition) throw invalid(reason);
}

function exact(object, required, optional = []) {
  return object !== null && typeof object === 'object' && !Array.isArray(object)
    && required.every(key => Object.hasOwn(object, key))
    && Object.keys(object).every(key => required.includes(key) || optional.includes(key));
}

const validId = value => typeof value === 'string' && idRegex.test(value);

function validScope(name, {machine_id, instance_id, task_id, target_version}) {
  return validId(machine_id) && validId(instance_id) && (
    validId(task_id) && validId(target_version)
    || name === approval && task_id === null && target_version === null
  );
}

function callbackUrl(value) {
  requireValue(typeof value === 'string' && value === value.trim() && !/[\\#\s]/u.test(value), 'invalid_callback_url');
  const authority = /^https:\/\/([^/?#]+)/i.exec(value)?.[1];
  requireValue(authority && !authority.includes('@'), 'invalid_callback_url');
  let url;
  try {
    url = new URL(value);
  } catch {
    throw invalid('invalid_callback_url');
  }
  requireValue(url.protocol === 'https:' && url.hostname, 'invalid_callback_url');
  return url.href;
}

function decodeSecret(value) {
  requireValue(typeof value === 'string' && /^whsec_[A-Za-z0-9+/]{32,86}={0,2}$/.test(value), 'invalid_signing_secret');
  const encoded = value.slice('whsec_'.length);
  const secret = Buffer.from(encoded, 'base64');
  const canonical = secret.toString('base64');
  requireValue(secret.length >= 24 && secret.length <= 64
    && (encoded === canonical || encoded === canonical.replace(/=+$/, '')), 'invalid_signing_secret');
  return secret;
}

export function parseSubscription(params, unsubscribe = false) {
  requireValue(exact(params, ['name', 'arguments', 'delivery'], unsubscribe ? [] : ['cursor', 'ttlMs']), 'subscription_shape');
  const {name, arguments: requested, delivery, cursor = null, ttlMs} = params;
  requireValue(name === approval || name === terminal, 'event_name');
  requireValue(exact(requested, fields) && validScope(name, requested), 'subscription_filter');
  requireValue(exact(delivery, unsubscribe ? ['mode', 'url'] : ['mode', 'url', 'secret'])
    && delivery.mode === 'webhook', 'delivery_mode');
  requireValue(cursor === null || typeof cursor === 'string' && cursor.length > 0, 'cursor_shape');
  requireValue(ttlMs === null || ttlMs === undefined || Number.isSafeInteger(ttlMs) && ttlMs > 0, 'ttl_shape');
  const filter = Object.fromEntries(fields.map(key => [key, requested[key]]));
  return {name, filter, url: callbackUrl(delivery.url), secret: unsubscribe ? undefined : decodeSecret(delivery.secret), cursor, ttlMs};
}

export function subscriptionId(principal, {name, filter, url}) {
  requireValue(typeof principal === 'string' && principal.length > 0, 'authenticated_principal_required');
  const args = Object.fromEntries([...fields].sort().map(key => [key, filter[key]]));
  return 'sub_' + createHash('sha256').update(JSON.stringify([principal, url, name, args])).digest('hex');
}

export function matchesFilter(event, {name, filter}) {
  return event.name === name && fields.every(key => event.data[key] === filter[key]);
}

export function assertPayload(event) {
  requireValue(exact(event, ['eventId', 'name', 'timestamp', 'data'], ['cursor']), 'event_shape');
  const {eventId, name, timestamp, data, cursor} = event;
  requireValue(typeof eventId === 'string' && /^[A-Za-z0-9_-]+$/.test(eventId), 'event_id');
  requireValue(typeof timestamp === 'string' && /(?:Z|[+-]\d{2}:\d{2})$/u.test(timestamp)
    && Number.isFinite(Date.parse(timestamp)), 'event_timestamp');
  requireValue(cursor === undefined || cursor === null || typeof cursor === 'string' && cursor.length > 0, 'cursor_shape');
  const definition = eventDefinitions.find(eventType => eventType.name === name);
  requireValue(definition, 'event_name');
  const {required, properties} = definition.payloadSchema;
  requireValue(exact(data, required, Object.keys(properties)) && validScope(name, data), 'event_scope');
  if (name === approval) {
    requireValue(data.state === 'PENDING' && (typeof data.server_request_id === 'string' && data.server_request_id.length > 0
      || Number.isSafeInteger(data.server_request_id)), 'approval_identity');
    requireValue(typeof data.request_digest === 'string' && /^[0-9a-f]{64}$/.test(data.request_digest), 'approval_digest');
    requireValue(typeof data.connection_id === 'string' && data.connection_id.length > 0, 'approval_connection');
  } else {
    requireValue(terminalStates.includes(data.state), 'terminal_state');
    requireValue(!Object.hasOwn(data, 'request_id') || validId(data.request_id), 'terminal_request');
  }
  requireValue(!Object.hasOwn(data, 'event_seq') || Number.isSafeInteger(data.event_seq) && data.event_seq > 0, 'event_sequence');
  return event;
}

// The only transport here is supplied by the isolated harness. A real transport
// must pin a verified public DNS result to the TLS connection before posting.
export async function signedPost({id, url, secret, previousSecret, payload, deliveryId = payload.eventId, send, now = Date.now()}) {
  const destination = callbackUrl(url);
  requireValue(typeof send === 'function', 'verified_sender_required');
  requireValue(typeof id === 'string' && /^[A-Za-z0-9_-]+$/.test(id)
    && typeof deliveryId === 'string' && /^[A-Za-z0-9_-]+$/.test(deliveryId), 'webhook_identity');
  requireValue(Number.isSafeInteger(now) && now >= 0, 'signing_time');
  if (payload.type === 'verification') {
    requireValue(exact(payload, ['type', 'challenge']) && typeof payload.challenge === 'string'
      && /^[A-Za-z0-9_-]{32}$/.test(payload.challenge), 'verification_payload');
  } else {
    assertPayload(payload);
    requireValue(deliveryId === payload.eventId && Object.hasOwn(payload, 'cursor'), 'webhook_event_binding');
  }
  const keys = previousSecret === undefined ? [secret] : [secret, previousSecret];
  requireValue(keys.every(key => Buffer.isBuffer(key) && key.length >= 24 && key.length <= 64), 'invalid_signing_secret');
  const body = Buffer.from(JSON.stringify(payload));
  requireValue(body.length <= 256 * 1024, 'maximum_event_body');
  const timestamp = String(Math.floor(now / 1000));
  const signature = keys.map(key => 'v1,' + createHmac('sha256', key)
    .update(`${deliveryId}.${timestamp}.`).update(body).digest('base64')).join(' ');
  const signal = AbortSignal.timeout(10000);
  try {
    return await send(destination, {
      method: 'POST', redirect: 'error', signal, body,
      headers: {
        'Content-Type': 'application/json',
        'webhook-id': deliveryId,
        'webhook-timestamp': timestamp,
        'webhook-signature': signature,
        'X-MCP-Subscription-Id': id,
      },
    });
  } catch (error) {
    throw invalid(signal.aborted || error?.name === 'TimeoutError' ? 'timeout' : 'transport_failed', -32015);
  }
}

export async function verifyCallback({id, url, secret, send, now}) {
  const challenge = randomBytes(24).toString('base64url');
  const started = performance.now();
  const response = await signedPost({
    id, url, secret, send, now, deliveryId: `msg_verification_${randomUUID()}`,
    payload: {type: 'verification', challenge},
  });
  if (!Number.isInteger(response?.status) || response.status < 200 || response.status >= 300) {
    throw invalid('challenge_failed', -32015);
  }
  let answer;
  try {
    answer = (await response.json())?.challenge;
  } catch {
    throw invalid('challenge_failed', -32015);
  }
  if (performance.now() - started >= 10000) throw invalid('timeout', -32015);
  const expected = Buffer.from(challenge);
  const received = typeof answer === 'string' && answer.length === challenge.length ? Buffer.from(answer) : null;
  if (received?.length !== expected.length || !timingSafeEqual(received, expected)) {
    throw invalid('challenge_failed', -32015);
  }
}
