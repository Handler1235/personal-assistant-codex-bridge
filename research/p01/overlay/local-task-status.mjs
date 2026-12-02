import fs from 'node:fs/promises';
import path from 'node:path';
import {fixedScope, WRITE_SCOPE_IDS} from './write-scopes.mjs';
import {inspectProjectDirectories, isRegisteredWriteScope} from './project-registry.mjs';

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const filename = /^rollout-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-/;
const maxFile = 64 * 1024 * 1024;
const maxLine = 8 * 1024 * 1024;
const terminalEvents = new Set(['task_complete', 'turn_complete', 'turn_aborted']);
const trackedEvents = new Set(['task_started', 'turn_started', 'item_started', 'item_completed', ...terminalEvents]);
const timestampPattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
// These are the observed creator formats, not an attestation of a later writer's binary.
const historyVersions = new Set(['0.171.0', '0.172.0']);
const utf8 = new TextDecoder('utf-8', {fatal: true});

export const LOCAL_TASK_STATUS_TOOL = {
  name: 'local_task_status',
  description: 'Read the exact independent local Codex turn in an approved project. Reports native persisted terminal evidence or UNKNOWN without starting or controlling a task.',
  inputSchema: {
    type: 'object', additionalProperties: false, required: ['machine_id', 'project_ref', 'thread_id', 'turn_id'],
    properties: {
      machine_id: {type: 'string', maxLength: 128},
      project_ref: {type: 'string', maxLength: 160, description: 'Existing active project scope reference.'},
      thread_id: {type: 'string', pattern: uuid.source},
      turn_id: {type: 'string', pattern: uuid.source},
    },
  },
  annotations: {readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false},
};

function check(ok, reason = 'NATIVE_METADATA_INVALID') {
  if (!ok) throw new Error(reason);
}

const topFields = new Map(['timestamp', 'type', 'payload'].map(key => [key, Buffer.from(key)]));
const payloadFields = new Map(['type', 'id', 'cwd', 'cli_version', 'thread_id', 'turn_id', 'error'].map(key => [key, Buffer.from(key)]));

// Walk JSON structure on raw bytes. Only the explicitly selected scalar spans
// below are decoded. Body strings and objects are never deserialized or emitted.
function metadata(line) {
  let pos = 0;
  function space() {
    while ([9, 10, 13, 32].includes(line[pos])) pos++;
  }
  function string() {
    check(line[pos++] === 34);
    while (pos < line.length) {
      const byte = line[pos++];
      if (byte === 34) return;
      check(byte >= 32);
      if (byte !== 92) continue;
      const escape = line[pos++];
      if (escape === 117) {
        for (let n = 0; n < 4; n++) {
          const c = line[pos++];
          check((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102));
        }
      } else {
        check([34, 47, 92, 98, 102, 110, 114, 116].includes(escape));
      }
    }
    throw new Error('NATIVE_METADATA_INVALID');
  }
  function value(depth) {
    check(depth <= 128);
    space();
    if (line[pos] === 34) return string();
    if (line[pos] === 123) return object(depth);
    if (line[pos] === 91) {
      pos++;
      space();
      if (line[pos] !== 93) {
        for (;;) {
          value(depth + 1);
          space();
          if (line[pos] !== 44) break;
          pos++;
        }
      }
      check(line[pos++] === 93);
      return;
    }
    const start = pos;
    while (pos < line.length && ![9, 10, 13, 32, 44, 93, 125].includes(line[pos])) {
      check(pos - start < 64);
      pos++;
    }
    const primitive = line.toString('ascii', start, pos);
    check(/^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)$/.test(primitive));
  }
  function object(depth, allowed = null) {
    check(line[pos++] === 123 && depth <= 128);
    const selected = allowed ? new Map() : null;
    space();
    if (line[pos] === 125) {
      pos++;
      return selected;
    }
    for (;;) {
      const keyStart = pos;
      string();
      let key;
      if (allowed) {
        const keyBytes = line.subarray(keyStart + 1, pos - 1);
        check(!keyBytes.includes(92));
        for (const [name, ascii] of allowed) if (keyBytes.equals(ascii)) key = name;
      }
      space();
      check(line[pos++] === 58);
      space();
      const start = pos;
      if (key === 'payload') {
        check(!selected.has(key));
        selected.set(key, object(depth + 1, payloadFields));
      } else {
        value(depth + 1);
        if (key) {
          check(!selected.has(key));
          selected.set(key, [start, pos]);
        }
      }
      space();
      if (line[pos] === 125) {
        pos++;
        return selected;
      }
      check(line[pos++] === 44);
      space();
    }
  }
  space();
  const envelope = object(0, topFields);
  space();
  check(pos === line.length);
  const stringField = (fields, key, limit = 128) => {
    const range = fields?.get(key);
    if (!range || (range[1] - range[0] === 4 && line.toString('ascii', ...range) === 'null')) return null;
    check(line[range[0]] === 34 && range[1] - range[0] <= limit);
    return JSON.parse(utf8.decode(line.subarray(...range)));
  };
  const type = stringField(envelope, 'type');
  const payload = envelope.get('payload');
  check(payload && type);
  return {type, at: stringField(envelope, 'timestamp'), read: (key, limit) => stringField(payload, key, limit),
    errorKind: () => {
      const range = payload.get('error');
      if (!range || line.toString('ascii', range[0], Math.min(range[1], range[0] + 5)) === 'null') return 'none';
      return line[range[0]] === 123 ? 'object' : 'invalid';
    }};
}

function dayLeaves(thread) {
  const ms = Number.parseInt(thread.replaceAll('-', '').slice(0, 12), 16);
  return [-1, 0, 1].map(delta => new Date(ms + delta * 86400000).toISOString().slice(0, 10).split('-'));
}

const norm = value => path.resolve(value).toLowerCase();

async function plainPath(target, isDirectory) {
  const parsed = path.parse(target);
  let walk = parsed.root;
  for (const name of target.slice(walk.length).split(path.sep)) {
    if (!name) continue;
    walk = path.join(walk, name);
    check(!(await fs.lstat(walk)).isSymbolicLink(), 'SOURCE_PATH_REDIRECTED');
  }
  const info = await fs.lstat(target, {bigint: true});
  check((isDirectory ? info.isDirectory() : info.isFile() && info.nlink === 1n) &&
    norm(await fs.realpath(target)) === norm(target), 'SOURCE_PATH_REDIRECTED');
  return info;
}

async function findRollout(home, thread) {
  const dirs = dayLeaves(thread).map(day => path.join(home, 'sessions', ...day));
  dirs.push(path.join(home, 'archived_sessions'));
  const matches = [];
  for (const dir of dirs) {
    try {
      await plainPath(dir, true);
      for (const leaf of await fs.readdir(dir)) {
        if (leaf.endsWith(`-${thread}.jsonl`) && filename.test(leaf)) matches.push(path.join(dir, leaf));
      }
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
  check(matches.length <= 1, 'NATIVE_HISTORY_AMBIGUOUS');
  return matches[0] ?? null;
}

function authorize(registry, ref) {
  if (WRITE_SCOPE_IDS.includes(ref)) {
    const {roots, exact_cwd: exactCwd} = fixedScope(ref);
    return async cwd => {
      check(typeof cwd === 'string' && path.isAbsolute(cwd), 'PROJECT_SCOPE_UNVERIFIED');
      const base = path.resolve(roots[0]);
      const selected = path.resolve(cwd);
      check(norm(selected) === norm(base) || (!exactCwd && norm(selected).startsWith(norm(base) + path.sep)), 'PROJECT_SCOPE_UNVERIFIED');
      await plainPath(base, true);
      await plainPath(selected, true);
    };
  }
  check(isRegisteredWriteScope(ref) && registry, 'PROJECT_SCOPE_UNVERIFIED');
  const entry = registry.read().projects.find(project => project.scope_id === ref);
  check(entry, 'PROJECT_SCOPE_UNVERIFIED');
  return async cwd => {
    check(typeof cwd === 'string' && path.isAbsolute(cwd) && norm(cwd) === norm(entry.cwd), 'PROJECT_SCOPE_UNVERIFIED');
    const current = registry.resolve(ref, cwd);
    const read = inspectProjectDirectories(current);
    check(JSON.stringify(read.identities) === JSON.stringify(current.path_identities), 'PROJECT_SCOPE_UNVERIFIED');
  };
}

const sameFile = (a, b) => ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'nlink'].every(key => a[key] === b[key]);

async function readTurn(home, file, identity, allowedCwd) {
  const initial = await plainPath(file, false);
  check(initial.size <= BigInt(maxFile), 'HISTORY_BYTE_LIMIT');
  const fd = await fs.open(file, 'r');
  let rows = 0, creator = null, sessionCwd = null, turnCwd = null, seenStart = false;
  let last = null, ending = null;
  async function accept(line) {
    rows++;
    const row = metadata(line);
    check(timestampPattern.test(row.at) && Number.isFinite(Date.parse(row.at)) && row.at.slice(0, 10) === new Date(row.at).toISOString().slice(0, 10));
    if (rows === 1 || row.type === 'session_meta') {
      check(rows === 1 && row.type === 'session_meta' && row.read('id') === identity.thread_id, 'NATIVE_THREAD_ID_UNVERIFIED');
      sessionCwd = row.read('cwd', 8192);
      await allowedCwd(sessionCwd);
      creator = row.read('cli_version');
      check(historyVersions.has(creator), 'NATIVE_HISTORY_VERSION_UNVERIFIED');
      return;
    }
    const event = row.type === 'event_msg' ? row.read('type') : null;
    if (event === 'thread_rolled_back' && (seenStart || ending)) throw new Error('NATIVE_HISTORY_REVISED');
    if ((row.type !== 'turn_context' && !trackedEvents.has(event)) || row.read('turn_id') !== identity.turn_id) return;
    const thread = row.read('thread_id');
    check(thread === null || thread === identity.thread_id, 'NATIVE_THREAD_ID_UNVERIFIED');
    check(!last || Date.parse(row.at) >= Date.parse(last), 'NATIVE_HISTORY_TIME_CONFLICT');
    last = row.at;
    if (row.type === 'turn_context') {
      const requested = row.read('cwd', 8192);
      check(requested && path.isAbsolute(requested) && (!turnCwd || norm(turnCwd) === norm(requested)), 'TURN_PROJECT_CONTEXT_UNVERIFIED');
      if (!turnCwd) await allowedCwd(requested);
      turnCwd = requested;
    } else if (event === 'task_started' || event === 'turn_started') {
      check(!seenStart && !ending, 'NATIVE_TERMINAL_CONFLICT');
      seenStart = true;
    } else if (terminalEvents.has(event)) {
      check(seenStart && !ending, 'NATIVE_TERMINAL_CONFLICT');
      const error = row.errorKind();
      check(error !== 'invalid');
      const state = event === 'turn_aborted' ? 'INTERRUPTED' : error === 'object' ? 'FAILED' : 'COMPLETED';
      ending = {state, event, line: rows, at_utc: row.at};
    }
  }
  try {
    check(sameFile(initial, await fd.stat({bigint: true})), 'NATIVE_HISTORY_CHANGED_DURING_READ');
    let pieces = [], length = 0, offset = 0;
    while (offset < Number(initial.size)) {
      const buf = Buffer.allocUnsafe(Math.min(64 * 1024, Number(initial.size) - offset));
      const {bytesRead} = await fd.read(buf, 0, buf.length, offset);
      check(bytesRead > 0, 'NATIVE_HISTORY_CHANGED_DURING_READ');
      const chunk = buf.subarray(0, bytesRead);
      offset += bytesRead;
      let from = 0;
      while (from < bytesRead) {
        const newline = chunk.indexOf(10, from);
        const end = newline >= 0 ? newline : bytesRead;
        const piece = chunk.subarray(from, end);
        length += piece.length;
        check(length <= maxLine, 'HISTORY_RECORD_SIZE_LIMIT');
        pieces.push(piece);
        from = end + 1;
        if (end < bytesRead) {
          await accept(pieces.length === 1 ? piece : Buffer.concat(pieces, length));
          pieces = [];
          length = 0;
        }
      }
    }
    check(!length && rows > 0, 'NATIVE_HISTORY_INCOMPLETE');
    await allowedCwd(sessionCwd);
    if (last) {
      check(turnCwd, 'TURN_PROJECT_CONTEXT_UNVERIFIED');
      await allowedCwd(turnCwd);
    }
    check(await findRollout(home, identity.thread_id) === file && sameFile(initial, await fd.stat({bigint: true})) &&
      sameFile(initial, await plainPath(file, false)), 'NATIVE_HISTORY_CHANGED_DURING_READ');
    return {creator, last, ending, seenStart, checkedAt: new Date().toISOString()};
  } finally {
    await fd.close();
  }
}

const coverageErrors = new Set(['NATIVE_HISTORY_AMBIGUOUS', 'SOURCE_PATH_REDIRECTED', 'HISTORY_BYTE_LIMIT',
  'HISTORY_RECORD_SIZE_LIMIT', 'NATIVE_HISTORY_CHANGED_DURING_READ', 'NATIVE_HISTORY_INCOMPLETE',
  'NATIVE_THREAD_ID_UNVERIFIED', 'NATIVE_HISTORY_VERSION_UNVERIFIED', 'NATIVE_HISTORY_REVISED',
  'NATIVE_TERMINAL_CONFLICT', 'NATIVE_HISTORY_TIME_CONFLICT', 'NATIVE_METADATA_INVALID', 'TURN_PROJECT_CONTEXT_UNVERIFIED']);

export function createLocalTaskStatus({machine_id, projectRegistry, historyHome}) {
  const home = path.resolve(historyHome);
  return async identity => {
    check(identity.machine_id === machine_id, 'MACHINE_MISMATCH');
    check(typeof identity.project_ref === 'string' && identity.project_ref.length <= 160 &&
      typeof identity.thread_id === 'string' && uuid.test(identity.thread_id) &&
      typeof identity.turn_id === 'string' && uuid.test(identity.turn_id), 'EXACT_LOCAL_TURN_IDENTITY_REQUIRED');
    const response = (options = {}) => ({identity: {...identity}, state: 'UNKNOWN', native_state: null,
      source: {kind: 'native_persisted_rollout', reachability: 'UNVERIFIED', owner_reachability: 'UNVERIFIED',
        checked_at_utc: new Date().toISOString(), creator_cli_version: null},
      last_event_at_utc: null, coverage: 'INCOMPLETE', reason: 'NO_RELIABLE_EVIDENCE', waiting: {type: null, native_request_id: null},
      terminal_evidence: null, control_allowed: false, ...options});
    let allowedCwd;
    try {
      allowedCwd = authorize(projectRegistry, identity.project_ref);
    } catch {
      return response({reason: 'PROJECT_SCOPE_UNVERIFIED'});
    }
    try {
      const file = await findRollout(home, identity.thread_id);
      if (!file) return response({reason: 'TARGET_NOT_FOUND_IN_BOUNDED_HISTORY'});
      const history = await readTurn(home, file, identity, allowedCwd);
      return response({state: history.ending?.state ?? 'UNKNOWN', native_state: history.ending?.event ??
          (history.seenStart ? 'IN_PROGRESS_RECORDED' : null),
        source: {kind: 'native_persisted_rollout', reachability: 'REACHED', owner_reachability: 'UNVERIFIED',
          checked_at_utc: history.checkedAt, creator_cli_version: history.creator},
        coverage: 'EXACT_STABLE_FILE', last_event_at_utc: history.last,
        reason: history.ending ? 'EXPLICIT_EXACT_TURN_TERMINAL' : history.last ? 'LIVE_OWNER_UNVERIFIED_NO_TERMINAL' : 'TARGET_TURN_NOT_FOUND',
        terminal_evidence: history.ending});
    } catch (error) {
      const reason = coverageErrors.has(error.message) ? error.message :
        error.message === 'PROJECT_SCOPE_UNVERIFIED' || /^PROJECT_/.test(error.message ?? '') ? 'PROJECT_SCOPE_UNVERIFIED' : 'NATIVE_HISTORY_SOURCE_UNAVAILABLE';
      return response({reason});
    }
  };
}
