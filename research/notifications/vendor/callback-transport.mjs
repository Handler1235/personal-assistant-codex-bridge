import {checkServerIdentity} from 'node:tls';
import {isIP} from 'node:net';
import {configuredLookup} from './configured-doh.mjs';

const canonical = ip => isIP(ip) === 6 ? new URL('https://example.invalid' + ip + ']/').hostname : ip;
import {request as httpsRequest} from 'node:https';
import {createGuardedCallback} from './guarded-callback.mjs';

const knownCodes = new Set([
  'ENOTFOUND', 'EAI_AGAIN', 'ENETUNREACH', 'EHOSTUNREACH', 'ECONNREFUSED',
  'ECONNRESET', 'ETIMEDOUT', 'EPIPE', 'ERR_TLS_CERT_ALTNAME_INVALID',
  'CERT_HAS_EXPIRED', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'EPROTO',
  'ERR_SSL_WRONG_VERSION_NUMBER', 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION', 'HPE_HEADER_OVERFLOW',
  'APPROVED_CALLBACK_HOST_REQUIRED', 'CALLBACK_DESTINATION_NOT_APPROVED', 'CALLBACK_URL_INVALID',
  'CALLBACK_REQUEST_INVALID', 'CALLBACK_SIGNATURE_HEADERS_REQUIRED', 'CALLBACK_LOOKUP_HOST_MISMATCH',
  'CALLBACK_RESPONSE_TOO_LARGE', 'CALLBACK_RESPONSE_INTERRUPTED', 'CALLBACK_PEER_MISMATCH',
  'QUARANTINED_R3_ADDRESS', 'DNS_REPLY_UNCONFIRMED', 'DNS_ANSWER_INVALID', 'DNS_ALIAS_INVALID',
  'DOH_HTTPS_OR_CONTENT_TYPE', 'DOH_JSON_INVALID', 'DOH_CLIENT_FAILED'
]);

function failureCode(error, facts) {
  if (error?.message === 'CALLBACK_DNS_NONPUBLIC_OR_EMPTY') {
    if (facts.dns_records === 0) return 'EMPTY_DNS_ANSWER';
    return facts.benchmark_v4 > 0 ? 'BENCHMARK_RANGE_PRESENT' : 'NONPUBLIC_OR_INVALID_ANSWER';
  }
  if (error?.message === 'CALLBACK_RESPONSE_REFUSED') {
    if (facts.status >= 300 && facts.status < 400) return 'REDIRECT_REFUSED';
    if (facts.status === undefined) return 'INVALID_HTTP_STATUS';
    return 'DECLARED_LENGTH_REFUSED';
  }
  if (error?.name === 'TimeoutError' || error?.cause?.name === 'TimeoutError') return 'DEADLINE';
  if (error?.name === 'AbortError' || error?.code === 'ABORT_ERR') return 'ABORTED';
  for (const value of [error?.code, error?.message]) if (knownCodes.has(value)) return value;
  if (/^DOH_CURL_[0-9]{1,3}$/.test(error?.code ?? '')) return error.code;
  return 'UNCLASSIFIED';
}

// The original guard owns URL checks, DNS policy, pinning, TLS, the deadline and all byte limits.
// Only scalar observations leave this wrapper. The return value and errors reach the original verifier.
export function createObservedCallback({approvedHostname, report, resolveAll = configuredLookup(approvedHostname), request = httpsRequest}) {
  return async (destination, init) => {
    const started = performance.now();
    const facts = {request_created: false, tcp_connected: false, peer_matches_pin: false, hostname_verified: false, tls_verified: false};
    let stage = 'request_policy';
    const emit = (outcome, code) => report('CALLBACK_TRANSPORT', {
      stage, outcome, code, ...facts, elapsed_ms: Math.round(performance.now() - started)
    });
    try {
      const guarded = createGuardedCallback({
        approvedHostname,
        async resolveAll(hostname, opts) {
          stage = 'dns_lookup';
          const answers = await resolveAll(hostname, opts);
          stage = 'address_guard';
          if (Array.isArray(answers)) {
            facts.dns_records = answers.length;
            facts.ipv4 = answers.filter(x => x?.family === 4).length;
            facts.ipv6 = answers.filter(x => x?.family === 6).length;
            facts.benchmark_v4 = answers.filter(x => x?.family === 4 && /^198\.(18|19)\./.test(x.address)).length;
          }
          return answers;
        },
        request(options, consume) {
          stage = 'tcp_connect';
          facts.selected_family = options.family;
          facts.address_guard = 'ALL_ADDRESSES_ACCEPTED';
          let selected, peer;
          // The original guard provides a synchronous, single-address lookup.
          options.lookup(approvedHostname, {}, (error, ip, family) => {
            if (error || family !== options.family || isIP(ip) !== family) throw Error('CALLBACK_LOOKUP_HOST_MISMATCH');
            selected = ip;
          });
          if (!selected || options.hostname !== approvedHostname || options.servername !== approvedHostname ||
              options.rejectUnauthorized !== true || options.agent !== false || options.autoSelectFamily !== false) {
            throw Error('CALLBACK_LOOKUP_HOST_MISMATCH');
          }
          // Chain verification is native. Node checks the hostname and socket pin before signed HTTP bytes can flow.
          const req = request({...options, checkServerIdentity(name, certificate) {
            if (name !== approvedHostname) return Error('CALLBACK_LOOKUP_HOST_MISMATCH');
            const identityError = checkServerIdentity(name, certificate);
            if (identityError) return identityError;
            facts.hostname_verified = true;
            if (!peer || canonical(peer.remoteAddress) !== canonical(selected)) return Error('CALLBACK_PEER_MISMATCH');
            facts.peer_matches_pin = true;
          }}, response => {
            stage = 'response_headers';
            if (Number.isInteger(response.statusCode)) facts.status = response.statusCode;
            const redirect = facts.status >= 300 && facts.status < 400;
            if (facts.status !== undefined && !redirect && !(Number(response.headers['content-length']) > 8192)) {
              stage = 'response_body';
            }
            consume(response);
          });
          facts.request_created = true;
          req.once('socket', socket => {
            peer = socket;
            socket.once('connect', () => {
              facts.tcp_connected = true;
              facts.peer_matches_pin = canonical(socket.remoteAddress) === canonical(selected);
              if (!facts.peer_matches_pin) { req.destroy(Error('CALLBACK_PEER_MISMATCH')); return; }
              stage = 'tls_handshake';
            });
            socket.once('secureConnect', () => {
              facts.tls_verified = socket.authorized === true && facts.peer_matches_pin && facts.hostname_verified;
              stage = 'response_headers';
            });
          });
          return req;
        },
      });
      const response = await guarded(destination, init);
      emit('RESPONSE_COMPLETE', 'BODY_RECEIVED');
      return {
        status: response.status,
        async json() {
          stage = 'response_decode';
          let value;
          try { value = await response.json(); }
          catch (error) {
            emit('FAILED', error?.code === 'ERR_ENCODING_INVALID_ENCODED_DATA' ? 'INVALID_UTF8' : 'INVALID_JSON');
            throw error;
          }
          emit('DECODED', 'JSON_PARSED');
          return value;
        }
      };
    } catch (error) {
      emit('FAILED', failureCode(error, facts));
      throw error;
    }
  };
}
