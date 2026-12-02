import {lookup as systemLookup} from 'node:dns/promises';
import {request as httpsRequest} from 'node:https';
import {BlockList, isIP} from 'node:net';

const maxRequestBytes = 256 * 1024;
const maxReplyBytes = 8 * 1024;
const maxDurationMs = 10_000;
const label = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const dnsName = new RegExp(`^(?:${label}\\.)+${label}$`);

const restrictedV4 = new BlockList();
for (const [network, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
]) restrictedV4.addSubnet(network, prefix, 'ipv4');

const globalV6 = new BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');
const restrictedV6 = new BlockList();
for (const [network, prefix] of [
  ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20],
]) restrictedV6.addSubnet(network, prefix, 'ipv6');

function publicAddress(record) {
  const {address, family} = record ?? {};
  if (typeof address !== 'string' || address.includes('%') || isIP(address) !== family) return false;
  if (family === 4) return !restrictedV4.check(address, 'ipv4');
  return family === 6 && globalV6.check(address, 'ipv6') && !restrictedV6.check(address, 'ipv6');
}

function parseDestination(value, approvedHostname) {
  if (typeof value !== 'string' || /[\s\\]/u.test(value)) throw Error('CALLBACK_URL_INVALID');
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.hostname !== approvedHostname || url.port ||
      url.username || url.password || url.hash) throw Error('CALLBACK_DESTINATION_NOT_APPROVED');
  return url;
}

function resolveWithDeadline(hostname, resolveAll, signal) {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener('abort', onAbort, {once: true});
    const finish = (settle, value) => {
      signal.removeEventListener('abort', onAbort);
      settle(value);
    };
    Promise.resolve().then(() => resolveAll(hostname, {all: true})).then(
      records => finish(resolve, records),
      error => finish(reject, error),
    );
  });
}

function pinnedLookup(hostname, address, family) {
  return (name, options, callback) => {
    if (name !== hostname) return callback(Error('CALLBACK_LOOKUP_HOST_MISMATCH'));
    if (options.all) return callback(null, [{address, family}]);
    return callback(null, address, family);
  };
}

function requestHeaders(headers, length) {
  const signed = {};
  for (const name of ['webhook-id', 'webhook-timestamp', 'webhook-signature', 'X-MCP-Subscription-Id']) {
    const value = headers?.[name];
    if (typeof value !== 'string' || !value) throw Error('CALLBACK_SIGNATURE_HEADERS_REQUIRED');
    signed[name] = value;
  }
  return {...signed, 'Content-Type': 'application/json', 'Content-Length': length};
}

function collectResponse(response, resolve, reject) {
  const status = response.statusCode;
  const length = Number(response.headers['content-length']);
  if (!Number.isInteger(status) || (status >= 300 && status < 400) || length > maxReplyBytes) {
    response.destroy();
    reject(Error('CALLBACK_RESPONSE_REFUSED'));
    return;
  }
  const chunks = [];
  let bytes = 0;
  response.on('data', (chunk) => {
    bytes += chunk.length;
    if (bytes > maxReplyBytes) {
      response.destroy();
      reject(Error('CALLBACK_RESPONSE_TOO_LARGE'));
      return;
    }
    chunks.push(chunk);
  });
  response.once('aborted', () => reject(Error('CALLBACK_RESPONSE_INTERRUPTED')));
  response.once('error', reject);
  response.once('end', () => {
    const body = Buffer.concat(chunks);
    resolve({status, json: async () => JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(body))});
  });
}

export function createGuardedCallback({
  approvedHostname, resolveAll = systemLookup, request = httpsRequest,
} = {}) {
  if (typeof approvedHostname !== 'string' || approvedHostname.length > 253 ||
      !dnsName.test(approvedHostname) || isIP(approvedHostname)) throw Error('APPROVED_CALLBACK_HOST_REQUIRED');

  return async function sendCallback(destination, {method, redirect, headers, body, signal} = {}) {
    const url = parseDestination(destination, approvedHostname);
    if (method !== 'POST' || redirect !== 'error' || !Buffer.isBuffer(body) || body.length > maxRequestBytes) {
      throw Error('CALLBACK_REQUEST_INVALID');
    }
    const signedHeaders = requestHeaders(headers, body.length);
    const timeout = AbortSignal.timeout(maxDurationMs);
    const deadline = signal ? AbortSignal.any([signal, timeout]) : timeout;
    const addresses = await resolveWithDeadline(approvedHostname, resolveAll, deadline);
    if (!Array.isArray(addresses) || addresses.length === 0 || !addresses.every(publicAddress)) {
      throw Error('CALLBACK_DNS_NONPUBLIC_OR_EMPTY');
    }
    deadline.throwIfAborted();
    const {address, family} = addresses[0];
    return new Promise((resolve, reject) => {
      const req = request({
        hostname: approvedHostname,
        servername: approvedHostname,
        port: 443,
        path: url.pathname + url.search,
        method: 'POST',
        headers: signedHeaders,
        lookup: pinnedLookup(approvedHostname, address, family),
        family,
        autoSelectFamily: false,
        rejectUnauthorized: true,
        agent: false,
        signal: deadline,
        maxHeaderSize: maxReplyBytes,
      }, response => collectResponse(response, resolve, reject));
      req.once('error', reject);
      req.end(body);
    });
  };
}
