import {
  assertPayload as assertR9Payload,
  eventDefinitions as r9Definitions,
  parseSubscription,
  signedPost,
  subscriptionId,
  verifyCallback,
} from './vendor/r9-protocol.mjs';
import {
  createObservedCallback,
} from './vendor/callback-transport.mjs';
import {request as httpsRequest} from 'node:https';

export {subscriptionId};

const terminal = 'task.terminal';
const approval = 'approval.pending';
const eventsMethods = new Set(['events/list', 'events/subscribe', 'events/unsubscribe']);
const supportedScopes = Object.freeze(['machine_id', 'instance_id', 'task_id', 'target_version']);
const modernVersion = '2026-07-28';
const versionMeta = 'io.modelcontextprotocol/protocolVersion';
const publicErrors = new Map([
  [-32602, 'INVALID_EVENT_SUBSCRIPTION'],
  [-32000, 'EVENT_STATE_UNAVAILABLE'],
  [-32001, 'AUTHENTICATED_EVENT_SUBJECT_REQUIRED'],
  [-32003, 'EVENT_SCOPE_DENIED'],
  [-32015, 'CallbackEndpointError'],
]);
const challengeErrors = new Set(['transport_failed', 'timeout', 'challenge_failed']);
const noRequest = Symbol('no callback HTTP request constructed');

export const fieldEventNames = Object.freeze([terminal]);

export function cursorFor(id, seq) {
  if (!/^sub_[a-f0-9]{64}$/.test(id) || !Number.isSafeInteger(seq) || seq < 0) {
    throw new Error('INVALID_EVENT_CURSOR');
  }
  return `v1.${id}.${seq}`;
}

export function parseCursor(cursor, id) {
  if (typeof cursor !== 'string' || !/^sub_[a-f0-9]{64}$/.test(id)) {
    throw Object.assign(new Error('INVALID_EVENT_CURSOR'), {code: -32602});
  }
  const prefix = `v1.${id}.`;
  const seq = Number(cursor.slice(prefix.length));
  if (!Number.isSafeInteger(seq) || seq < 0 || cursor !== cursorFor(id, seq)) {
    throw Object.assign(new Error('INVALID_EVENT_CURSOR'), {code: -32602});
  }
  return seq;
}

export function assertPayload(payload) {
  assertR9Payload(payload);
  if (!/^[0-9a-f]{64}$/.test(payload.eventId)
      || !supportedScopes.every(field => typeof payload.data[field] === 'string')
      || payload.name === approval && (
        String(payload.data.server_request_id).length > 128
        || !/^[A-Za-z0-9_-]{1,128}$/.test(payload.data.connection_id)
      )) {
    throw Object.assign(new Error('INVALID_EVENT_PAYLOAD'), {code: -32602});
  }
  return payload;
}

function rpc(id, body) {
  return {status: 200, body: {jsonrpc: '2.0', id, ...body}};
}

function rpcError(id, code, message, data) {
  return rpc(id, {error: {code, message, ...(data && {data})}});
}

function paramsWithoutMeta(params) {
  if (params === undefined) return undefined;
  if (!params || typeof params !== 'object' || Array.isArray(params)) {
    throw Object.assign(new Error('INVALID_EVENT_PARAMS'), {code: -32602});
  }
  const {_meta, ...paramsRest} = params;
  return paramsRest;
}

function eventCatalog(names) {
  return r9Definitions.filter(definition => names.has(definition.name)).map(definition => {
    const event = structuredClone(definition);
    if (event.name === approval) {
      for (const schema of [event.inputSchema, event.payloadSchema]) {
        schema.properties.task_id = structuredClone(schema.properties.instance_id);
        schema.properties.target_version = structuredClone(schema.properties.instance_id);
      }
    }
    return event;
  });
}

// Call from the existing authenticated HTTP adapter. Transport metadata is separate
// from the JSON-RPC document and never uses owner or grant values claimed by the caller.
export function createEventProtocol({
  service, authenticate, dispatchReadOnly, enabled = () => false, eventNames = fieldEventNames, mode = 'field',
  approvalTrial = false,
}) {
  if (typeof authenticate !== 'function' || typeof dispatchReadOnly !== 'function'
      || typeof enabled !== 'function' || !Array.isArray(eventNames)
      || !['field', 'local'].includes(mode)
      || typeof approvalTrial !== 'boolean'
      || eventNames.some(name => name !== terminal && !(name === approval && (mode === 'local' || approvalTrial)))) {
    throw new Error('INVALID_EVENT_PROTOCOL_CONFIGURATION');
  }
  const names = new Set(eventNames);

  return async function dispatch(message, {authorization, protocolVersion} = {}) {
    let owner;
    try {
      owner = await authenticate(authorization);
    } catch {
      return {status: 401};
    }
    if (typeof owner !== 'string' || !owner) return {status: 401};
    if (message?.jsonrpc !== '2.0' || typeof message.method !== 'string' || Array.isArray(message)) {
      return {status: 400};
    }
    if (!Object.hasOwn(message, 'id')) return {status: 202};
    const {id, method} = message;
    if (typeof id !== 'string' && !Number.isSafeInteger(id)) return {status: 400};
    const modern = method === 'server/discover' || protocolVersion === modernVersion
      || message.params?._meta?.[versionMeta] === modernVersion;
    let active = false;
    try {
      active = names.size > 0 && typeof service?.subscribe === 'function'
        && typeof service?.unsubscribe === 'function' && await enabled(owner) === true;
    } catch {
      // Failure in the notification module leaves the upstream read-only dispatch available.
    }

    if (!eventsMethods.has(method)) {
      const reply = await dispatchReadOnly(message, protocolVersion);
      if (!active || !['initialize', 'server/discover'].includes(method) || !reply?.body?.result) return reply;
      const result = reply.body.result;
      return {...reply, body: {...reply.body, result: {
        ...result, capabilities: {...result.capabilities, events: {}},
      }}};
    }
    if (!active) return rpcError(id, -32601, 'METHOD_NOT_EXPOSED');

    try {
      const params = paramsWithoutMeta(message.params);
      let result;
      if (method === 'events/list') {
        if (params && Object.keys(params).length !== 0) return rpcError(id, -32602, 'INVALID_EVENT_CATALOG_PAGE');
        result = {events: eventCatalog(names)};
      } else {
        const unsubscribe = method === 'events/unsubscribe';
        if (!names.has(params?.name)) return rpcError(id, -32003, 'EVENT_SCOPE_DENIED');
        const parsed = parseSubscription(params, unsubscribe);
        if (!supportedScopes.every(field => typeof parsed.filter[field] === 'string')) {
          return rpcError(id, -32602, 'INVALID_EVENT_SUBSCRIPTION');
        }
        try {
          result = unsubscribe ? await service.unsubscribe(owner, parsed) ?? {} : await service.subscribe(owner, parsed);
        } finally {
          parsed.secret?.fill(0);
        }
      }
      return rpc(id, {result: modern ? {...result, resultType: 'complete'} : result});
    } catch (error) {
      const code = publicErrors.has(error?.code) ? error.code : -32603;
      let reason;
      if (code === -32015 && challengeErrors.has(error.data?.reason)) reason = error.data.reason;
      if (code === -32003 && error.message === 'FIELD_CALLBACK_HOSTNAME_MISMATCH') reason = error.message;
      return rpcError(id, code, publicErrors.get(code) ?? 'EVENT_REQUEST_FAILED', reason && {reason});
    }
  };
}

// Reuse the R9 DNS, address pinning, TLS and response guards. A reviewed
// destination must come from configuration, never from an incoming request.
function callbackNotSent() {
  return Object.assign(new Error('CALLBACK_SCOPE_DENIED'), {
    code: 'CALLBACK_SCOPE_DENIED', dispatchState: 'NOT_SENT', [noRequest]: true,
  });
}

export function createR9CallbackSender({approvedHostname, resolveAll, request = httpsRequest, report = () => {}} = {}) {
  if (typeof approvedHostname !== 'string' || !approvedHostname) {
    throw new Error('APPROVED_CALLBACK_HOST_REQUIRED');
  }
  return (url, init) => createObservedCallback({
    approvedHostname, resolveAll, report,
    request(options, response) {
      // DNS resolution awaited by the existing guard can outlive a grant,
      // a lease or native proof. Recheck prior to constructing the HTTPS request.
      if (init.beforeRequest?.() !== true) throw callbackNotSent();
      return request(options, response);
    },
  })(url, init);
}

// The ledger supplies the current authorization and decided delivery identity.
// Only the injected transport may perform HTTPS; tests can provide a recorder.
export function createVerifiedCallbackTransport({send, authorize, now = Date.now}) {
  if (typeof send !== 'function' || typeof authorize !== 'function' || typeof now !== 'function') {
    throw new Error('VERIFIED_CALLBACK_TRANSPORT_REQUIRED');
  }
  async function withAuthorization(input, purpose, sendSigned) {
    let deniedBeforeRequest = false;
    const permitted = async (url, init) => {
      const beforeRequest = () => {
        try {
          return authorize({id: input.id, url, purpose, eventId: input.payload?.eventId}) === true
            && (input.beforeRequest === undefined || input.beforeRequest() === true);
        } catch {
          return false;
        }
      };
      try {
        if (!beforeRequest()) throw callbackNotSent();
        return await send(url, {...init, beforeRequest});
      } catch (error) {
        deniedBeforeRequest = error?.[noRequest] === true;
        throw error;
      }
    };
    try {
      return await sendSigned({...input, now: now(), send: permitted});
    } catch (error) {
      if (purpose === 'event' && deniedBeforeRequest) throw callbackNotSent();
      throw error;
    }
  }
  return {
    verify(input) {
      return withAuthorization(input, 'challenge', verifyCallback);
    },
    send(input) {
      assertPayload(input.payload);
      return withAuthorization(input, 'event', signedPost);
    },
  };
}
