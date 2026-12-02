import { assertPayload, cursorFor, parseCursor, subscriptionId } from './protocol.mjs';

const MAX_SUBSCRIPTIONS = 64;
const MAX_EVENTS = 2048;
const LEASE_MS = 60 * 60_000;
const RETRY_DELAYS = [1000, 2000, 4000];
const FILTER_KEYS = ['machine_id', 'instance_id', 'task_id', 'target_version'];
const SOURCE_FAULTS = new Set(['DIRECT_SOURCE_UNAVAILABLE', 'DIRECT_STORAGE_FAILURE']);

function sameScope(left, right) {
  return left?.project_id === right?.project_id && FILTER_KEYS.every(key => left?.[key] === right?.[key]);
}

function sameAnchor(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function matching(event, sub) {
  return event.type === sub.name && sameScope(event.scope, sub.scope);
}

function payloadFor(event, cursor) {
  const fields = [...FILTER_KEYS, 'state', 'event_seq'];
  fields.push(...(event.type === 'approval.pending'
    ? ['server_request_id', 'request_digest', 'connection_id']
    : ['request_id']));
  const data = Object.fromEntries(fields.filter(key => Object.hasOwn(event.data, key))
    .map(key => [key, event.data[key]]));
  return assertPayload({ eventId: event.event_id, name: event.type, timestamp: event.timestamp, data, cursor });
}

function rpcError(code, message) {
  return Object.assign(new Error(message), { code });
}

export class NotificationService {
  constructor({ ledger, source, authorize, transport, protect, unprotect, now = Date.now,
    report = () => {}, enabled = () => true, singleBinding = false, leaseEndsAt = Infinity }) {
    Object.assign(this, { ledger, source, authorize, transport, protect, unprotect, now, report, enabled,
      singleBinding, leaseEndsAt });
    this.work = new Map();
    this.passes = new Map();
    this.timers = new Map();
    this.closed = false;
    const subscriptions = Object.values(ledger.read().subscriptions);
    if (singleBinding && subscriptions.length) throw Error('FIELD_LEDGER_ALREADY_BOUND');
    if (subscriptions.some(sub => sub.rows.some(row => row.status === 'INTENT'))) {
      ledger.change('recover', draft => {
        for (const sub of Object.values(draft.subscriptions)) {
          for (const row of sub.rows.filter(row => row.status === 'INTENT')) {
            row.status = 'ACK_UNKNOWN';
            row.history.at(-1).outcome = 'PROCESS_ENDED_WITH_INTENT';
          }
        }
      });
    }
  }

  queue(id, action) {
    if (this.closed) return Promise.reject(rpcError(-32000, 'EVENT_SERVICE_CLOSED'));
    const next = (this.work.get(id) ?? Promise.resolve()).then(action);
    const settled = next.catch(() => {});
    this.work.set(id, settled);
    settled.then(() => {
      if (this.work.get(id) === settled) this.work.delete(id);
    });
    return next;
  }

  sub(id) {
    return this.ledger.read().subscriptions[id];
  }

  update(id, stage, action) {
    return this.ledger.change(stage, draft => action(draft.subscriptions[id], draft.subscriptions));
  }

  allowed(sub) {
    return (!this.singleBinding || this.firstBinding?.id === sub.id && this.firstBinding.url === sub.url)
      && sameScope(this.authorize(sub.owner, sub), sub.scope);
  }

  active() {
    return !this.closed && this.enabled() === true;
  }

  subscribe(owner, parsed) {
    const id = subscriptionId(owner, parsed);
    return this.queue(id, async () => {
      const scope = this.authorize(owner, parsed);
      const old = this.sub(id);
      if (!scope?.project_id || !FILTER_KEYS.every(key => parsed.filter[key] === scope[key])
        || (old && !sameScope(scope, old.scope))) throw rpcError(-32003, 'EVENT_SCOPE_DENIED');
      if (this.singleBinding && this.firstBinding) throw rpcError(-32003, 'FIELD_CALLBACK_ATTEMPT_USED');
      if (old?.status === 'REVOKED') throw rpcError(-32003, 'SUBSCRIPTION_REVOKED');
      const requested = parsed.cursor == null ? null : parseCursor(parsed.cursor, id);
      if (requested !== null && (!old || requested > old.cursor)) {
        throw rpcError(-32602, 'UNCONFIRMED_EVENT_CURSOR');
      }
      if (!old && Object.keys(this.ledger.read().subscriptions).length >= MAX_SUBSCRIPTIONS) {
        throw rpcError(-32000, 'EVENT_SUBSCRIPTION_LIMIT');
      }
      const binding = { id, owner, name: parsed.name, filter: parsed.filter, scope, url: parsed.url };
      let baseline;
      if (!old) {
        const snapshot = this.source.read(scope);
        if (snapshot.attention.some(item => SOURCE_FAULTS.has(item.code))) {
          throw rpcError(-32000, 'COMMITTED_SOURCE_UNAVAILABLE');
        }
        baseline = snapshot.events.filter(event => matching(event, binding)).map(event => event.event_id);
      }
      const protectedKey = this.protect(parsed.secret, id);
      if (!this.active()) throw rpcError(-32003, 'EVENT_SCOPE_DENIED');
      // Reserve one identity across all subscription IDs before the first signed challenge may leave.
      if (this.singleBinding) this.firstBinding = binding;
      const beforeRequest = () => this.active() && this.allowed(binding);
      if (!beforeRequest()) throw rpcError(-32003, 'EVENT_SCOPE_DENIED');
      await this.transport.verify({ id, url: parsed.url, secret: parsed.secret, beforeRequest });
      if (!beforeRequest()) throw rpcError(-32003, 'EVENT_SCOPE_DENIED');
      const expires = Math.min(this.leaseEndsAt, this.now() + Math.min(parsed.ttlMs ?? LEASE_MS, LEASE_MS));
      this.update(id, 'subscribe', (current, all) => {
        if (current) {
          Object.assign(current, { status: 'ACTIVE', expires, key: protectedKey });
          return;
        }
        if (Object.keys(all).length >= MAX_SUBSCRIPTIONS) throw rpcError(-32000, 'EVENT_SUBSCRIPTION_LIMIT');
        all[id] = { ...binding, status: 'ACTIVE', expires, key: protectedKey, baseline, cursor: 0, rows: [] };
      });
      if (this.singleBinding) this.report({ code: 'FIELD_CALLBACK_BOUND', subscription_id: id, url: binding.url });
      const cursor = old?.cursor ?? 0;
      return { id, refreshBefore: new Date(expires).toISOString(), cursor: cursorFor(id, cursor),
        truncated: requested !== null && requested < cursor };
    });
  }

  unsubscribe(owner, parsed) {
    const id = subscriptionId(owner, parsed);
    return this.queue(id, () => {
      const scope = this.authorize(owner, parsed);
      if (!this.active() || !scope?.project_id || !FILTER_KEYS.every(key => parsed.filter[key] === scope[key])) {
        throw rpcError(-32003, 'EVENT_SCOPE_DENIED');
      }
      if (this.singleBinding && (this.firstBinding?.id !== id || !this.sub(id))) {
        throw rpcError(-32003, 'EVENT_SCOPE_DENIED');
      }
      if (this.sub(id)?.status === 'ACTIVE') this.revoke(id, 'UNSUBSCRIBED');
      return {};
    });
  }

  revoke(id, reason) {
    this.clearTimer(id);
    this.update(id, 'revoke', sub => {
      sub.status = 'REVOKED';
      sub.revocation = { reason, at: this.now() };
      delete sub.key;
    });
  }

  async notifyCommit() {
    if (!this.active()) return [];
    const subs = Object.values(this.ledger.read().subscriptions).filter(sub => sub.status === 'ACTIVE');
    return Promise.allSettled(subs.map(sub => this.deliveryPass(sub.id)));
  }

  deliveryPass(id) {
    const current = this.passes.get(id);
    if (current) {
      current.dirty = true;
      return current.result;
    }
    const pass = { dirty: false };
    pass.result = this.queue(id, () => this.deliver(id)).finally(() => {
      this.passes.delete(id);
      if (pass.dirty && this.active()) {
        this.deliveryPass(id).catch(() => this.report({ code: 'DELIVERY_PASS_FAILED', subscription_id: id }));
      }
    });
    this.passes.set(id, pass);
    return pass.result;
  }

  clearTimer(id) {
    clearTimeout(this.timers.get(id));
    this.timers.delete(id);
  }

  retryAt(id, at) {
    this.clearTimer(id);
    if (this.closed) return;
    const timer = setTimeout(() => {
      this.timers.delete(id);
      this.deliveryPass(id).catch(() => this.report({ code: 'DELIVERY_PASS_FAILED', subscription_id: id }));
    }, Math.max(0, at - this.now()));
    timer.unref?.();
    this.timers.set(id, timer);
  }

  capture(sub, events) {
    const known = new Set([...sub.baseline, ...sub.rows.map(row => row.eventId)]);
    const fresh = events.filter(event => matching(event, sub) && !known.has(event.event_id) && known.add(event.event_id))
      .sort((a, b) => (a.data.event_seq ?? 0) - (b.data.event_seq ?? 0) || a.event_id.localeCompare(b.event_id));
    if (!fresh.length) return;
    if (sub.rows.length + fresh.length > MAX_EVENTS) throw Error('DELIVERY_LEDGER_LIMIT');
    this.update(sub.id, 'capture', draft => {
      for (const event of fresh) {
        const seq = draft.rows.length + 1;
        payloadFor(event, cursorFor(sub.id, seq));
        const proof = event.type === 'approval.pending' ? event.data : undefined;
        draft.rows.push({ seq, eventId: event.event_id, anchor: event.anchor, proof, status: 'PENDING', history: [] });
      }
    });
  }

  finish(sub, row, outcome, status) {
    this.update(sub.id, 'confirm', draft => {
      const stored = draft.rows[row.seq - 1];
      stored.status = outcome;
      if (stored.history.length) Object.assign(stored.history.at(-1), { outcome, status: status ?? null });
      draft.cursor = row.seq;
    });
  }

  async deliver(id) {
    let sub = this.sub(id);
    if (!this.active() || sub?.status !== 'ACTIVE') return;
    if (!this.allowed(sub)) { this.revoke(id, 'GRANT_REVOKED'); return; }
    if (sub.expires <= this.now()) return;
    const snapshot = this.source.read(sub.scope);
    for (const item of snapshot.attention) this.report({ ...item, subscription_id: id });
    if (snapshot.attention.some(item => SOURCE_FAULTS.has(item.code))) return;
    this.capture(sub, snapshot.events);
    sub = this.sub(id);
    for (let row = sub.rows[sub.cursor]; row; row = sub.rows[sub.cursor]) {
      if (!this.active() || sub.expires <= this.now()) return;
      if (!this.allowed(sub)) { this.revoke(id, 'GRANT_REVOKED'); return; }
      if (row.status === 'ACK_UNKNOWN' || row.status === 'STOPPED') return;
      if (row.status === 'RETRY' && row.retryAt > this.now()) {
        this.retryAt(id, row.retryAt);
        return;
      }
      const event = this.source.lookup(sub.scope, row.eventId);
      if (!event || !matching(event, sub) || !sameAnchor(event.anchor, row.anchor)) {
        if (sub.name !== 'approval.pending'
          || this.source.disposition(sub.scope, { type: sub.name, scope: sub.scope, data: row.proof,
            event_id: row.eventId, anchor: row.anchor }) !== 'ENDED') return;
        this.finish(sub, row, 'APPROVAL_ENDED');
      } else {
        await this.attempt(sub, row, event);
      }
      sub = this.sub(id);
      if (sub.cursor < row.seq) {
        const pending = sub.rows[sub.cursor];
        if (pending.status === 'RETRY') this.retryAt(id, pending.retryAt);
        return;
      }
    }
  }

  async attempt(sub, row, event) {
    const payload = payloadFor(event, cursorFor(sub.id, row.seq));
    this.update(sub.id, 'intent', draft => {
      const stored = draft.rows[row.seq - 1];
      stored.status = 'INTENT';
      stored.history.push({ at: this.now(), outcome: 'INTENT' });
    });
    // Re-read the exact native proof and grant after the durable intent, before I/O.
    const beforeRequest = () => {
      if (!this.active() || sub.expires <= this.now() || !this.allowed(sub)) return false;
      const current = this.source.lookup(sub.scope, row.eventId);
      return !!current && matching(current, sub) && sameAnchor(current.anchor, row.anchor)
        && this.active() && sub.expires > this.now();
    };
    if (!beforeRequest()) {
      this.update(sub.id, 'pre_send_abort', draft => {
        const stored = draft.rows[row.seq - 1];
        stored.status = 'PENDING';
        stored.history.at(-1).outcome = 'NOT_SENT_PROOF_OR_SCOPE';
      });
      return;
    }
    let secret;
    try {
      secret = this.unprotect(sub.key, sub.id);
      if (!Buffer.isBuffer(secret) || secret.length < 24 || secret.length > 64) throw Error('CALLBACK_KEY_UNAVAILABLE');
    } catch {
      secret?.fill?.(0);
      this.update(sub.id, 'key_unavailable', draft => {
        const stored = draft.rows[row.seq - 1];
        stored.status = 'STOPPED';
        stored.history.at(-1).outcome = 'CALLBACK_KEY_UNAVAILABLE_NOT_SENT';
      });
      this.report({ code: 'CALLBACK_KEY_UNAVAILABLE', subscription_id: sub.id });
      return;
    }
    let response;
    try {
      response = await this.transport.send({ id: sub.id, url: sub.url, secret, payload, beforeRequest });
    }
    catch (error) {
      response = error?.code === 'CALLBACK_SCOPE_DENIED' && error.dispatchState === 'NOT_SENT'
        ? { delivery: 'NOT_SENT' } : null;
    } finally {
      secret.fill(0);
    }
    const status = Number.isInteger(response?.status) ? response.status : null;
    if (status >= 200 && status < 300) {
      this.finish(sub, row, 'WEBHOOK_RECEIVED', status);
      return;
    }
    this.update(sub.id, 'outcome', draft => {
      const stored = draft.rows[row.seq - 1];
      const history = stored.history.at(-1);
      if (response?.delivery === 'NOT_SENT' && status === null) {
        const count = stored.history.filter(attempt => attempt.outcome === 'TRANSPORT_NOT_SENT').length;
        history.outcome = 'TRANSPORT_NOT_SENT';
        stored.status = count < RETRY_DELAYS.length ? 'RETRY' : 'STOPPED';
        if (stored.status === 'RETRY') stored.retryAt = this.now() + RETRY_DELAYS[count];
        return;
      }
      history.outcome = status === null ? 'ACK_UNKNOWN' : 'HTTP_REFUSED';
      history.status = status;
      stored.status = status === null ? 'ACK_UNKNOWN' : 'STOPPED';
    });
  }

  // The caller must use transport-owned owner identity. The platform callback
  // itself conveys neither grant authority nor a Direct result.
  lookup(owner, { subscriptionId: id, eventId }) {
    const sub = this.sub(id);
    if (sub?.owner !== owner || sub.status !== 'ACTIVE' || sub.expires <= this.now() || !this.allowed(sub)) return null;
    const row = sub.rows.find(item => item.eventId === eventId);
    if (!row) return null;
    const event = this.source.lookup(sub.scope, eventId);
    if (!event || !matching(event, sub) || !sameAnchor(event.anchor, row.anchor)) return null;
    return { event, delivery: row.status, cursor: cursorFor(id, sub.cursor) };
  }

  async close() {
    this.closed = true;
    for (const id of this.timers.keys()) this.clearTimer(id);
    await Promise.all(this.work.values());
    this.ledger.close();
  }
}
