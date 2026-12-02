import fs from 'node:fs';
import path from 'node:path';
import {createHash, randomUUID} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {fixedHelperInvocation} from './helper-policy.mjs';
import {REGISTERED_WRITE_SCOPE_PATTERN} from './write-scope-schema.mjs';
import {WRITE_SCOPE_IDS, scopeRoots} from './write-scopes.mjs';

const projectId = /^[a-z][a-z0-9-]{0,47}$/;
const revisionName = /^revision-(\d{12})$/;
const releaseDir = path.dirname(fileURLToPath(import.meta.url));
const check = (ok, reason) => { if (!ok) throw Error(reason); };
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const exact = (value, names) => object(value) && Object.keys(value).sort().join('|') === [...names].sort().join('|');
const digest = value => createHash('sha256').update(value).digest('hex');
const normalize = value => value.replaceAll('\\', '/').toLowerCase();
const contains = (root, leaf) => normalize(leaf) === normalize(root) || normalize(leaf).startsWith(normalize(root) + '/');
export const projectPathsOverlap = (a, b) => contains(a, b) || contains(b, a);
export const isRegisteredWriteScope = value => typeof value === 'string' && REGISTERED_WRITE_SCOPE_PATTERN.test(value);
const revisionNumber = value => Number.isSafeInteger(value) && value >= 0 && value <= 999999999999;

export function canonicalProjectPath(value) {
  check(typeof value === 'string' && /^[A-Za-z]:[\\/]/.test(value), 'PROJECT_PATH_ABSOLUTE_REQUIRED');
  const segments = value.slice(3).split(/[\\/]/);
  check(segments.every(segment => segment.length > 0 && !/[. ]$/.test(segment) && !/[<>:"|?*\u0000-\u001f]/.test(segment) &&
    !/^(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)/i.test(segment)), 'PROJECT_PATH_NONCANONICAL');
  return value[0].toUpperCase() + ':/' + segments.join('/');
}

function samePath(left, right) {
  return normalize(left) === normalize(right);
}

function pathList(values, required) {
  check(Array.isArray(values) && (!required || values.length > 0), 'PROJECT_PATH_LIST_REQUIRED');
  const result = values.map(canonicalProjectPath).sort((a, b) => normalize(a).localeCompare(normalize(b), 'en'));
  check(new Set(result.map(normalize)).size === result.length, 'PROJECT_PATH_DUPLICATE');
  return result;
}

function layout(cwd, roots, protections) {
  const writable = pathList(roots, true);
  const protectedDirs = pathList(protections, false);
  const canonicalCwd = canonicalProjectPath(cwd);
  check(writable.some(root => contains(root, canonicalCwd)), 'PROJECT_CWD_OUTSIDE_WRITABLE_ROOTS');
  check(writable.every((root, index) => writable.slice(index + 1).every(other => !projectPathsOverlap(root, other))), 'PROJECT_WRITABLE_ROOTS_OVERLAP');
  check(writable.every(root => protectedDirs.every(guard => !projectPathsOverlap(root, guard))), 'PROJECT_PROTECTED_DIRECTORY_OVERLAP');
  return {cwd:canonicalCwd, writable_roots:writable, protected_directories:protectedDirs};
}

function directoryIdentity(p) {
  let current = p;
  while (current) {
    const entry = fs.lstatSync(current);
    check(entry.isDirectory() && !entry.isSymbolicLink(), 'PROJECT_DIRECTORY_METADATA_MISMATCH');
    const parent = path.win32.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  const before = fs.lstatSync(p, {bigint:true});
  check(before.isDirectory() && !before.isSymbolicLink(), 'PROJECT_DIRECTORY_METADATA_MISMATCH');
  const real = canonicalProjectPath(fs.realpathSync.native(p));
  const after = fs.lstatSync(real, {bigint:true});
  check(samePath(real, p) && before.dev === after.dev && before.ino === after.ino && before.birthtimeNs === after.birthtimeNs &&
    after.ino > 0n && after.birthtimeNs > 0n, 'PROJECT_DIRECTORY_METADATA_MISMATCH');
  return {path:p, volume:after.dev.toString(), file_id:after.ino.toString(), birth_ns:after.birthtimeNs.toString()};
}

export function inspectProjectDirectories(approval) {
  const paths = [...new Map([approval.cwd, ...approval.writable_roots, ...approval.protected_directories].map(p => [normalize(p), p])).values()];
  const before = paths.map(directoryIdentity);
  const encoded = Buffer.from(JSON.stringify(paths), 'utf8').toString('base64');
  const invocation = fixedHelperInvocation(releaseDir, 'Inspect-ProjectPaths.ps1', ['-PathsBase64', encoded]);
  let result;
  try {
    result = JSON.parse(execFileSync(invocation.file, invocation.args, {windowsHide:true, encoding:'utf8', maxBuffer:8192}));
  } catch (error) {
    const failure = Error('PROJECT_DIRECTORY_ANCESTRY_CHECK_FAILED', {cause:error});
    failure.helper_exit = typeof error.status === 'number' ? error.status : null;
    failure.helper_code = typeof error.code === 'string' ? error.code : null;
    try {
      const receipt = JSON.parse(error.stdout);
      if (receipt.reason === 'PROJECT_PATH_METADATA_REJECTED' && Number.isInteger(receipt.hresult)) failure.helper_hresult = receipt.hresult;
    } catch { /* Keep the native exit when there is no structured helper result. */ }
    throw failure;
  }
  check(result.ok === true && result.reparse_points === 0 && Number.isSafeInteger(result.entries_checked), 'PROJECT_DIRECTORY_ANCESTRY_CHECK_FAILED');
  const after = paths.map(directoryIdentity);
  check(JSON.stringify(before) === JSON.stringify(after), 'PROJECT_DIRECTORY_IDENTITY_CHANGED');
  return {identities:after, windows_entries_checked:result.entries_checked, observed_at:result.observed_at};
}

function approvalBody(id, revision, paths, identities) {
  return {project_id:id, approval_revision:revision, cwd:paths.cwd, writable_roots:paths.writable_roots,
    protected_directories:paths.protected_directories, path_identities:identities};
}

function sealApproval(body) {
  const sha = digest(JSON.stringify(body));
  return {scope_id:`project-v1:${body.project_id}:${sha}`, approval_sha256:sha, ...body};
}

export function assertProjectAuthorization(scope, cwd, entry) {
  check(exact(entry, ['scope_id', 'approval_sha256', 'project_id', 'approval_revision', 'cwd', 'writable_roots', 'protected_directories', 'path_identities']), 'PROJECT_AUTHORIZATION_REQUIRED');
  const match = REGISTERED_WRITE_SCOPE_PATTERN.exec(scope?.scope_id ?? '');
  check(match && match[1] === entry.project_id && match[2] === entry.approval_sha256 && scope.scope_id === entry.scope_id &&
    revisionNumber(entry.approval_revision) && entry.approval_revision > 0, 'PROJECT_APPROVAL_BINDING_MISMATCH');
  const approved = layout(entry.cwd, entry.writable_roots, entry.protected_directories);
  const identities = entry.path_identities;
  const expected = [...new Set([approved.cwd, ...approved.writable_roots, ...approved.protected_directories].map(normalize))];
  check(Array.isArray(identities) && identities.length === expected.length && identities.every((identity, index) =>
    exact(identity, ['path', 'volume', 'file_id', 'birth_ns']) && normalize(canonicalProjectPath(identity.path)) === expected[index] &&
    [identity.volume, identity.file_id, identity.birth_ns].every(v => typeof v === 'string' && /^\d+$/.test(v))), 'PROJECT_APPROVAL_IDENTITY_INVALID');
  check(sealApproval(approvalBody(entry.project_id, entry.approval_revision, approved, identities)).approval_sha256 === entry.approval_sha256, 'PROJECT_APPROVAL_DIGEST_MISMATCH');
  check(samePath(canonicalProjectPath(cwd), approved.cwd), 'PROJECT_CWD_MISMATCH');
  return structuredClone(entry);
}

function verifyGlobalProtection(entry, guards) {
  check(entry.writable_roots.every(root => guards.every(guard => !projectPathsOverlap(root, guard))), 'PROJECT_PROTECTED_DIRECTORY_OVERLAP');
}

function leafPath(dir, revision) {
  return path.join(dir, 'revision-' + String(revision).padStart(12, '0'));
}

function readRevision(dir) {
  const directory = fs.lstatSync(dir);
  check(directory.isDirectory() && !directory.isSymbolicLink(), 'PROJECT_REGISTRY_REVISION_DIRECTORY_INVALID');
  return readRecord(path.join(dir, 'record.json'));
}

function readRecord(file) {
  const before = fs.lstatSync(file, {bigint:true});
  check(before.isFile() && !before.isSymbolicLink() && before.nlink === 1n, 'PROJECT_REGISTRY_REVISION_FILE_INVALID');
  const fd = fs.openSync(file, 'r');
  try {
    const opened = fs.fstatSync(fd, {bigint:true});
    check(opened.dev === before.dev && opened.ino === before.ino, 'PROJECT_REGISTRY_REVISION_FILE_CHANGED');
    const raw = fs.readFileSync(fd);
    return {value:JSON.parse(raw), sha:digest(raw)};
  } finally { fs.closeSync(fd); }
}

function readRegistry(dir, stopAt = null) {
  try { directoryIdentity(dir); }
  catch (error) { if (error.code === 'ENOENT') throw Error('PROJECT_REGISTRY_REQUIRED', {cause:error}); throw error; }
  const files = fs.readdirSync(dir).filter(name => name.startsWith('revision-')).sort();
  let revision = 0;
  let sha = null;
  const active = new Map();
  const last = new Map();
  const ownedRoots = new Map();
  for (const name of files) {
    const match = revisionName.exec(name);
    check(match && Number(match[1]) === revision + 1, 'PROJECT_REGISTRY_REVISION_GAP');
    if (stopAt !== null && revision === stopAt) break;
    const next = readRevision(leafPath(dir, revision + 1));
    const record = next.value;
    check(exact(record, ['format', 'revision', 'previous_sha256', 'action', 'restored_revision', 'changes']) &&
      record.format === 1 && record.revision === revision + 1 && record.previous_sha256 === sha &&
      ['register', 'revoke', 'rollback'].includes(record.action) && Array.isArray(record.changes) && record.changes.length > 0 &&
      (record.action === 'rollback' ? revisionNumber(record.restored_revision) && record.restored_revision < revision : record.restored_revision === null && record.changes.length === 1), 'PROJECT_REGISTRY_REVISION_INVALID');
    const changed = new Set();
    for (const item of record.changes) {
      check(exact(item, ['project_id', 'approval']) && typeof item.project_id === 'string' && projectId.test(item.project_id) && !changed.has(item.project_id), 'PROJECT_REGISTRY_CHANGE_INVALID');
      const id = item.project_id;
      changed.add(id);
      const entry = item.approval;
      if (entry === null) {
        check(record.action !== 'register' && active.delete(id), 'PROJECT_REGISTRY_REVOKE_INVALID');
      } else {
        check(record.action !== 'revoke' && entry.project_id === id && entry.approval_revision === record.revision, 'PROJECT_REGISTRY_CHANGE_INVALID');
        assertProjectAuthorization({scope_id:entry.scope_id}, entry.cwd, entry);
        active.set(id, entry);
        const held = ownedRoots.get(id) ?? new Set();
        for (const root of entry.writable_roots) held.add(root);
        ownedRoots.set(id, held);
      }
      last.set(id, entry);
    }
    revision++;
    sha = next.sha;
  }
  check(stopAt === null || stopAt === revision, 'PROJECT_REGISTRY_REVISION_UNKNOWN');
  return {revision, sha, active, last, ownedRoots};
}

function settings(location, protectedDirectories) {
  const dir = canonicalProjectPath(location);
  const guards = [...new Set([dir, ...pathList(protectedDirectories, false)].map(normalize))];
  return {dir, guards};
}

export function openProjectRegistry(location, {protectedDirectories = []} = {}) {
  const {dir, guards} = settings(location, protectedDirectories);
  return Object.freeze({
    read(revision = null) {
      const snapshot = readRegistry(dir, revision);
      return {revision:snapshot.revision, sha256:snapshot.sha, projects:structuredClone([...snapshot.active.values()])};
    },
    resolve(scope_id, cwd) {
      const match = REGISTERED_WRITE_SCOPE_PATTERN.exec(scope_id);
      check(match, 'PROJECT_SCOPE_IDENTIFIER_INVALID');
      const snapshot = readRegistry(dir);
      check(snapshot.revision > 0, 'PROJECT_REGISTRY_REQUIRED');
      const entry = snapshot.active.get(match[1]);
      if (!entry) throw Error(snapshot.last.has(match[1]) ? 'PROJECT_REGISTRATION_REVOKED' : 'PROJECT_NOT_REGISTERED');
      check(entry.scope_id === scope_id, 'PROJECT_APPROVAL_REVISION_STALE');
      verifyGlobalProtection(entry, guards);
      return assertProjectAuthorization({scope_id}, cwd, entry);
    }
  });
}

function verifyOwnership(id, roots, prior, guardRoots) {
  verifyGlobalProtection({writable_roots:roots}, guardRoots);
  for (const [owner, publishedRoots] of prior.ownedRoots) {
    if (owner !== id) check(roots.every(root => [...publishedRoots].every(old => !projectPathsOverlap(root, old))), 'PROJECT_WRITABLE_ROOT_OWNED_BY_OTHER_PROJECT');
  }
}

function appendRevision(dir, record) {
  const raw = JSON.stringify(record) + '\n';
  const sha256 = digest(raw);
  const pending = path.join(dir, '.pending-' + randomUUID());
  const file = path.join(pending, 'record.json');
  const target = leafPath(dir, record.revision);
  fs.mkdirSync(pending);
  try {
    const fd = fs.openSync(file, 'wx');
    try { fs.writeFileSync(fd, raw); fs.fsyncSync(fd); }
    finally { fs.closeSync(fd); }
    // The same-volume rename publishes the whole revision. The destination
    // is a nonempty directory for every committed revision, so it cannot be replaced.
    try { fs.renameSync(pending, target); }
    catch (error) {
      if (fs.existsSync(pending) && fs.existsSync(target)) {
        readRevision(target);
        throw Error('PROJECT_REGISTRY_REVISION_CONFLICT', {cause:error});
      }
      throw error;
    }
    check(readRevision(target).sha === sha256, 'PROJECT_REGISTRY_COMMIT_READBACK_UNKNOWN');
  } finally {
    try { fs.unlinkSync(file); } catch { /* An absent or interrupted staging name has no grant. */ }
    try { fs.rmdirSync(pending); } catch { /* Only this operation's staging directory can be removed. */ }
  }
  return {revision:record.revision, sha256, changes:structuredClone(record.changes)};
}

export function maintainProjectRegistry(location, request, {protectedDirectories = []} = {}) {
  const {dir, guards} = settings(location, protectedDirectories);
  const action = request?.action;
  const required = action === 'register' ? ['project_id', 'cwd', 'writable_roots', 'protected_directories'] :
    action === 'revoke' ? ['project_id'] : action === 'rollback' ? ['restore_revision'] : null;
  check(required && exact(request, ['action', 'expected_revision', ...required]) && revisionNumber(request.expected_revision), 'PROJECT_REGISTRY_MAINTENANCE_REQUEST_INVALID');
  if (action !== 'rollback') check(typeof request.project_id === 'string' && projectId.test(request.project_id), 'PROJECT_ID_INVALID');
  const prior = readRegistry(dir);
  check(request.expected_revision === prior.revision && revisionNumber(prior.revision + 1), 'PROJECT_REGISTRY_REVISION_CONFLICT');
  const revision = prior.revision + 1;
  const approve = (id, paths, restore = null) => {
    verifyOwnership(id, paths.writable_roots, prior, guards);
    const {identities} = inspectProjectDirectories(paths);
    if (restore) check(JSON.stringify(identities) === JSON.stringify(restore.path_identities), 'PROJECT_ROLLBACK_DIRECTORY_IDENTITY_CHANGED');
    return {project_id:id, approval:sealApproval(approvalBody(id, revision, paths, identities))};
  };
  let changes;
  if (action === 'register') {
    const paths = layout(request.cwd, request.writable_roots, request.protected_directories);
    changes = [approve(request.project_id, paths)];
  } else if (action === 'revoke') {
    check(prior.active.has(request.project_id), 'PROJECT_NOT_REGISTERED');
    changes = [{project_id:request.project_id, approval:null}];
  } else {
    check(revisionNumber(request.restore_revision) && request.restore_revision < prior.revision, 'PROJECT_ROLLBACK_REVISION_INVALID');
    const target = readRegistry(dir, request.restore_revision);
    changes = [...new Set([...prior.active.keys(), ...target.active.keys()])].sort().flatMap(id => {
      const old = target.active.get(id);
      if (old?.scope_id === prior.active.get(id)?.scope_id) return [];
      if (!old) return [{project_id:id, approval:null}];
      return [approve(id, layout(old.cwd, old.writable_roots, old.protected_directories), old)];
    });
    check(changes.length > 0, 'PROJECT_ROLLBACK_NO_CHANGES');
  }
  return appendRevision(dir, {format:1, revision, previous_sha256:prior.sha, action,
    restored_revision:action === 'rollback' ? request.restore_revision : null, changes});
}

// The protected publisher provisions this inherited directory once.
export const PRODUCTION_PROJECT_REGISTRY = 'C:/ProgramData/ExampleBridge Direct Codex/Startup/ProjectScopeRegistry';
const builtinProtection = [
  'C:/ProgramData/ExampleBridge Direct Codex', 'C:/Program Files/ExampleBridge Direct Codex',
  'C:/Users/ExampleUser/.codex', ...WRITE_SCOPE_IDS.flatMap(scopeRoots)
];

function productionOptions() {
  let policy;
  try {
    directoryIdentity(PRODUCTION_PROJECT_REGISTRY);
    policy = readRecord(path.join(PRODUCTION_PROJECT_REGISTRY, 'protected-directories.json')).value;
  } catch (error) {
    if (error.code === 'ENOENT') throw Error('PROJECT_REGISTRY_PRODUCTION_PROTECTIONS_REQUIRED', {cause:error});
    throw error;
  }
  check(exact(policy, ['schema', 'protected_directories']) && policy.schema === 'r131-project-protected-directories/1', 'PROJECT_REGISTRY_PRODUCTION_PROTECTIONS_INVALID');
  const protectedDirectories = [...new Map([...builtinProtection, ...pathList(policy.protected_directories, true)]
    .map(p => [normalize(p), p])).values()];
  return {protectedDirectories};
}

export function productionProjectRegistry() {
  const reader = () => openProjectRegistry(PRODUCTION_PROJECT_REGISTRY, productionOptions());
  return Object.freeze({read:revision=>reader().read(revision),resolve:(scopeId,cwd)=>reader().resolve(scopeId,cwd)});
}

export function maintainProductionProjectRegistry(request) {
  return maintainProjectRegistry(PRODUCTION_PROJECT_REGISTRY, request, productionOptions());
}
