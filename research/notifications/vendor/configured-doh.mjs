import {execFile} from 'node:child_process';
import {isIP} from 'node:net';
import {join} from 'node:path';
import {promisify} from 'node:util';

const run = promisify(execFile);
const endpoint = 'https://example.invalid';
const quarantined = new Set(['192.0.2.1', '192.0.2.1']);
const dnsName = name => typeof name === 'string' ? name.toLowerCase().replace(/\.$/, '') : '';

function fail(code) { throw Object.assign(new Error(code), {code}); }

export function parseAnswers(reply, type, host) {
  const q = reply?.Question;
  if (reply?.Status !== 0 || reply.TC !== false || reply.CD === true || reply.RA !== true ||
      !Array.isArray(q) || q.length !== 1 || dnsName(q[0]?.name) !== host || q[0]?.type !== type) {
    fail('DNS_REPLY_UNCONFIRMED');
  }
  const answers = reply.Answer === undefined ? [] : reply.Answer;
  if (!Array.isArray(answers) || answers.length > 64) fail('DNS_ANSWER_INVALID');
  const aliases = new Map();
  for (const rr of answers) {
    if (!rr || ![1, 5, 28, 46].includes(rr.type)) fail('DNS_ANSWER_INVALID');
    if (rr.type !== 5) continue;
    const name = dnsName(rr.name);
    const target = dnsName(rr.data);
    if (!name || !target || (aliases.has(name) && aliases.get(name) !== target)) fail('DNS_ALIAS_INVALID');
    aliases.set(name, target);
  }
  let terminal = host;
  const chain = new Set();
  while (aliases.has(terminal)) {
    if (chain.has(terminal) || chain.size >= 16) fail('DNS_ALIAS_INVALID');
    chain.add(terminal);
    terminal = aliases.get(terminal);
  }
  if (chain.size !== aliases.size) fail('DNS_ALIAS_INVALID');
  const family = type === 1 ? 4 : 6;
  const records = [];
  for (const rr of answers) {
    if (rr.type === 5 || rr.type === 46) continue;
    if (rr.type !== type || dnsName(rr.name) !== terminal || typeof rr.data !== 'string' ||
        rr.data.includes('%') || isIP(rr.data) !== family) fail('DNS_ANSWER_INVALID');
    if (quarantined.has(rr.data)) fail('QUARANTINED_R3_ADDRESS');
    records.push({address: rr.data, family});
  }
  return records;
}

async function query(type, host) {
  const url = new URL(endpoint);
  url.searchParams.set('name', host);
  url.searchParams.set('type', type === 1 ? 'A' : 'AAAA');
  const system = process.env.SystemRoot;
  // -q is first. No curlrc, proxy credentials, redirects, retries, or alternate upstream.
  const args = ['--disable', '--silent', '--show-error', '--proto', '=https',
    '--proxy', 'http://127.0.0.1:0', '--noproxy', '', '--max-time', '8',
    '--connect-timeout', '5', '--max-filesize', '16384', '--header', 'Accept: application/dns-json',
    '--write-out', '\n%{http_code} %{ssl_verify_result} %{http_connect} %{content_type}', url.href];
  let stdout;
  try {
    ({stdout} = await run(join(system, 'System32', 'curl.exe'), args, {
      windowsHide: true, encoding: 'utf8', maxBuffer: 20000, timeout: 8500,
      env: {SystemRoot: system, WINDIR: system},
    }));
  } catch (e) {
    fail(Number.isInteger(e.code) ? 'DOH_CURL_' + e.code : 'DOH_CLIENT_FAILED');
  }
  const cut = stdout.lastIndexOf('\n');
  if (cut < 0 || !/^200 0 200 application\/dns-json(?:\s*;.*)?$/i.test(stdout.slice(cut + 1).trim())) {
    fail('DOH_HTTPS_OR_CONTENT_TYPE');
  }
  try { return JSON.parse(stdout.slice(0, cut)); } catch { fail('DOH_JSON_INVALID'); }
}

export function configuredLookup(approvedHostname, fetchReply = query) {
  return async (hostname, options) => {
    if (hostname !== approvedHostname || options?.all !== true) fail('CALLBACK_LOOKUP_HOST_MISMATCH');
    const types = [1, 28];
    const results = await Promise.allSettled(types.map(async type => parseAnswers(await fetchReply(type, hostname), type, hostname)));
    const failed = results.find(r => r.status === 'rejected');
    if (failed) throw failed.reason;
    return results.flatMap(r => r.value);
  };
}
