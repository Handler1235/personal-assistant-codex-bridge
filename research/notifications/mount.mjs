import fs from 'node:fs';
import path from 'node:path';
import { createSource } from './source.mjs';
import { openLedger } from './ledger.mjs';
import { createEventProtocol, createR9CallbackSender, createVerifiedCallbackTransport } from './protocol.mjs';
import { NotificationService } from './service.mjs';

const scopeKeys = ['machine_id', 'instance_id', 'task_id', 'target_version', 'project_id'];
const validId = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(value);
const identical = (left, right) => scopeKeys.every(key => left?.[key] === right?.[key]);

// Host-owned dependencies are supplied by R3 after its OAuth verification. The
// module starts no listener, tunnel, Direct client, model request, or poller.
export function createNotificationMount({
  hubRoot, ledgerFile, watchScopes, liveConnection, businessReceipt,
  authenticate, dispatchReadOnly, authorize, callbackAllowed, callbackHostname, callbackSend,
  protect, unprotect, eventNames, mode = 'field', approvalTrial = false,
  now = Date.now, report = () => {}, enabled = () => true, signal: stopSignal,
  singleBinding = false, leaseEndsAt,
}) {
  if (!path.isAbsolute(hubRoot) || !path.isAbsolute(ledgerFile)
    || !Array.isArray(watchScopes) || !watchScopes.length
    || !watchScopes.every(scope => scopeKeys.every(key => validId(scope?.[key])))
    || ![authenticate, dispatchReadOnly, authorize, callbackAllowed, protect, unprotect, enabled]
      .every(fn => typeof fn === 'function')) throw Error('NOTIFICATION_MOUNT_CONFIGURATION');
  const field = mode === 'field' && typeof callbackHostname === 'string' && callbackSend === undefined;
  const local = mode === 'local' && typeof callbackSend === 'function' && callbackHostname === undefined;
  if (!field && !local) throw Error('NOTIFICATION_CALLBACK_TRANSPORT_CONFIGURATION');
  if (field && approvalTrial && typeof liveConnection !== 'function') throw Error('NATIVE_APPROVAL_PROOF_PROVIDER_REQUIRED');
  const sender = field ? createR9CallbackSender({ approvedHostname: callbackHostname,
    report: (code, receipt) => report({ code, ...receipt }) }) : callbackSend;
  const scopes = structuredClone(watchScopes);
  const source = createSource({ hubRoot, liveConnection, businessReceipt });
  const watchers = new Map();
  let active = true;
  let timer;
  const ready = () => active && enabled() === true;
  function stopEvents() {
    active = false;
    clearTimeout(timer);
    for (const watcher of watchers.values()) watcher.close();
    watchers.clear();
  }
  const ledger = openLedger(ledgerFile, {
    onFailure(receipt) { stopEvents(); report(receipt); },
  });
  let service;
  try {
    service = new NotificationService({
      ledger, source, protect, unprotect, now, report, enabled: ready, singleBinding, leaseEndsAt,
      authorize(owner, parsed) {
        const grant = authorize(owner, parsed);
        return scopes.find(scope => identical(scope, grant)) ?? null;
      },
      transport: createVerifiedCallbackTransport({ authorize: callbackAllowed, now,
        send: stopSignal ? (url, init) => sender(url, {
          ...init, signal: AbortSignal.any([stopSignal, init.signal]),
        }) : sender }),
    });
  } catch (error) {
    ledger.close();
    throw error;
  }

  function signal() {
    if (!ready() || timer) return;
    timer = setTimeout(async () => {
      timer = undefined;
      try {
        attachInstanceWatches();
        const results = await service.notifyCommit();
        for (const result of results.filter(result => result.status === 'rejected')) {
          report({ code: result.reason?.stage ? 'DELIVERY_LEDGER_STOPPED' : 'DELIVERY_PASS_FAILED' });
        }
      } catch {
        stopEvents();
        report({ code: 'COMMIT_WATCH_STOPPED' });
      }
    }, 35);
  }

  function watch(dir, relevant) {
    if (watchers.has(dir)) return;
    const stat = fs.lstatSync(dir, { throwIfNoEntry: false });
    if (!stat) return;
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw Error('UNSAFE_COMMIT_WATCH_PATH');
    const watcher = fs.watch(dir, { persistent: false }, (_kind, filename) => {
      if (!filename || relevant.has(filename)) signal();
    });
    watcher.on('error', () => { stopEvents(); report({ code: 'COMMIT_WATCH_UNAVAILABLE' }); });
    watchers.set(dir, watcher);
  }

  function attachInstanceWatches() {
    for (const { instance_id } of scopes) {
      watch(path.join(hubRoot, instance_id), new Set(['state.json', 'state.json.next', 'failure-diagnostic.json']));
    }
  }

  try {
    if (!fs.lstatSync(hubRoot, { throwIfNoEntry: false })?.isDirectory()) throw Error('DIRECT_HUB_UNAVAILABLE');
    watch(hubRoot, new Set(['sessions.json', 'sessions.json.next', ...scopes.map(scope => scope.instance_id)]));
    attachInstanceWatches();
    const listener = createEventProtocol({ service, authenticate, dispatchReadOnly, eventNames,
      mode, approvalTrial, enabled: ready });
    signal();
    return {
      async dispatch(message, context) {
        const reply = await listener(message, context);
        if (message?.method === 'events/subscribe' && reply?.body?.result) signal();
        return reply;
      },
      lookup: service.lookup.bind(service),
      signalCommit: signal,
      ready,
      async close() {
        stopEvents();
        await service.close();
      },
    };
  } catch (error) {
    stopEvents();
    ledger.close();
    throw error;
  }
}
