import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {PassThrough, Writable} from 'node:stream';
import {fileURLToPath} from 'node:url';
import {HostMcp} from './isolated-runtime-01/host-mcp.mjs';
import {SessionHub} from './isolated-runtime-01/sessions.mjs';
import {StdioTransport} from './isolated-runtime-01/transport.mjs';
import {CLI_DEFAULTS, BRIDGE_VERSION} from './isolated-runtime-01/config.mjs';
import {DIRECT_CONNECTOR_ID} from './isolated-runtime-01/connector-guard.mjs';
import {maintainProjectRegistry, openProjectRegistry} from './isolated-runtime-01/project-registry.mjs';
import {WRITE_SCOPE_IDS, fixedScope} from './isolated-runtime-01/write-scopes.mjs';
import {verifyWritePolicy, writeThreadParams} from './isolated-runtime-01/write-policy.mjs';
import {readGeneralHubState} from './isolated-runtime-01/hub-authorization.mjs';
import {digest} from './isolated-runtime-01/controller.mjs';
import {captureFirstHandoffOwner, validateOwnerObservation} from './isolated-runtime-01/first-handoff.mjs';
import {bootEndedProven, settleBootEnded} from './isolated-runtime-01/boot-ended-resource.mjs';

const leaf = 'project-scope-registry-20261130-r1';
const evidence = fileURLToPath(new URL('./', import.meta.url));
const runId = process.argv[2];
assert(process.argv.length === 3 && /^host-lifecycle-[A-Za-z0-9-]{1,64}$/.test(runId ?? ''), 'Fresh host-lifecycle run id required');
const evidenceRoot = fs.realpathSync.native(evidence);
assert.equal(path.resolve(evidenceRoot).toLowerCase(), path.resolve(evidence).toLowerCase());
const run = path.join(evidenceRoot, runId);
fs.mkdirSync(run);
const report = {schema:1, evidence_class:'HOST_MCP_AND_STDIO_TRANSPORT_WITH_SYNTHETIC_APP_SERVER', software_version:BRIDGE_VERSION,
  original_connector_calls:0, official_cli_calls:0, model_calls:0, production_calls:0, stages:[], mcp:[]};
let stage = 'SETUP';
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const mkdir = name => {const full = path.join(run, name); fs.mkdirSync(full, {recursive:true}); return full;};
const record = (id, facts = {}) => report.stages.push({id, state:'PASS', ...facts});

const peers = new Map();
const nativeHistory = new Map();
let processId = 71000;
function factory({instance_id, cwd, write_authorization}) {
  const output = new PassThrough();
  const stderr = new PassThrough();
  const requests = [];
  const identity = {pid:++processId, started_ticks:String(processId), started_at:'2026-11-30T00:00:00Z',
    transport_kind:'task_scoped_stdio', source:'SYNTHETIC'};
  let thread = {id:instance_id+'-thread', sessionId:instance_id+'-session', cwd, status:{type:'idle'}, turns:[]};
  let turnsStarted = 0;
  let exit, threadReply;
  const peer = {requests, get thread(){return thread;}, io:null, beforeTurn:async () => {}, badPolicy:false, loseTurnReply:false};
  const send = message => output.write(JSON.stringify(message) + '\n');
  function reply(message) {
    const {id, method, params} = message;
    let result;
    switch (method) {
      case 'initialize': result = {}; break;
      case 'config/read':
        result = {config:{apps:{[DIRECT_CONNECTOR_ID]:{enabled:false}}, web_search:'disabled'}, origins:{}, layers:[]};
        break;
      case 'configRequirements/read': result = {requirements:null}; break;
      case 'model/list':
        result = {nextCursor:null, data:[{id:'synthetic-catalog-entry', model:CLI_DEFAULTS.model,
          supportedReasoningEfforts:[{reasoningEffort:CLI_DEFAULTS.model_reasoning_effort}],
          serviceTiers:[{id:'priority'}, {id:CLI_DEFAULTS.service_tier}], additionalSpeedTiers:['fast']}]};
        if (CLI_DEFAULTS.service_tier === 'priority') result.data[0].serviceTiers.pop();
        break;
      case 'thread/resume':
      case 'thread/start': {
        if(method==='thread/resume'){
          assert(nativeHistory.has(params.threadId));
          thread=nativeHistory.get(params.threadId);
          assert.equal(thread.cwd,cwd);
        }
        nativeHistory.set(thread.id,thread);
        const config = params.config?.sandbox_workspace_write;
        const nativeRoots = config?.writable_roots.filter(root => path.resolve(root).toLowerCase() !== path.resolve(cwd).toLowerCase());
        const sandbox = config ? {type:'workspaceWrite', writableRoots:peer.badPolicy ? [...nativeRoots, run] : nativeRoots,
          networkAccess:config.network_access, excludeTmpdirEnvVar:config.exclude_tmpdir_env_var, excludeSlashTmp:config.exclude_slash_tmp}
          : {type:'readOnly', networkAccess:false};
        threadReply = {thread:structuredClone(thread), cwd, sandbox, approvalPolicy:params.approvalPolicy,
          model:params.model??CLI_DEFAULTS.model, reasoningEffort:params.config?.model_reasoning_effort??CLI_DEFAULTS.model_reasoning_effort,
          serviceTier:params.serviceTier??(CLI_DEFAULTS.service_tier==='fast'?'priority':CLI_DEFAULTS.service_tier)};
        result = threadReply;
        break;
      }
      case 'turn/start':
        assert.equal(params.threadId, thread.id);
        thread.status.type = 'active';
        thread.turns.push({id:instance_id+'-turn-'+(++turnsStarted), status:'inProgress', items:[]});
        if(peer.loseTurnReply)return;
        result = {turn:{id:thread.turns.at(-1).id}};
        break;
      case 'thread/read': assert(nativeHistory.has(params.threadId)); result = {thread:structuredClone(nativeHistory.get(params.threadId))}; break;
      case 'thread/unsubscribe': assert.equal(params.threadId, thread.id); result = {}; break;
      default: throw Error('UNEXPECTED_SYNTHETIC_RPC_' + method);
    }
    send({id, result});
  }
  const stdin = new Writable({
    write(bytes, _encoding, done) {
      const message = JSON.parse(bytes);
      requests.push(message);
      if (message.id && message.method) queueMicrotask(() => reply(message));
      done();
    },
    final(done) {
      queueMicrotask(() => {exit({code:0, signal:null, at:new Date().toISOString(), process:identity}); output.end(); stderr.end();});
      done();
    }
  });
  const io = new StdioTransport({cwd, channelFactory:() => ({stdin, stdout:output, stderr,
    lifecycle:{identity:() => identity, onExit(observer) {exit = observer; return () => {};}}})});
  io.afterInitialize = async () => {};
  io.scopedAdmission = {
    async admit() {return {fixture:'SYNTHETIC_SCOPED_ADMISSION_STUB'};},
    async beforeTurn(result) {assert.deepEqual(result, threadReply); await peer.beforeTurn(); return {fixture:'SYNTHETIC_SCOPED_ADMISSION_STUB'};}
  };
  peer.io = io;
  peer.complete = (destination, content) => {
    assert.equal(thread.status.type, 'active');
    const root = fs.realpathSync.native(run).toLowerCase();
    const dir = fs.realpathSync.native(path.dirname(destination)).toLowerCase();
    assert(dir.startsWith(root + path.sep));
    assert(write_authorization.writable_roots.some(approved => path.resolve(approved).toLowerCase() === dir));
    fs.writeFileSync(destination, content, {flag:'wx'});
    thread.status.type = 'idle';
    thread.turns.at(-1).status = 'completed';
    thread.turns.at(-1).items = [{id:'fixture-message', type:'agentMessage', text:'Synthetic local fixture output'}];
    send({method:'turn/completed', params:{threadId:thread.id, turn:structuredClone(thread.turns.at(-1))}});
  };
  peers.set(instance_id, peer);
  return io;
}
factory.preflightCreate = a => {
  if (a.write_authorization) return {kind:'PROJECT_SCOPE_PREFLIGHT'};
  return {kind:'APPROVED_AUXILIARY_IDENTITY_PREFLIGHT', files_verified:1, normal_stdio_cleanup_only:true, desktop_operations_authorized:false};
};
factory.maintenanceSnapshot = () => ({entries:[...peers].map(([instance_id,{io}])=>({instance_id,fully_exited:io.exit?.code===0}))});

function createApi(hub) {
  const host = new HostMcp(hub, hub.hostIdentity);
  let id = 0;
  async function rpc(method, params) {
    return host.handle({jsonrpc:'2.0', id:++id, method, params});
  }
  return {
    async init() {assert.equal((await rpc('initialize',{protocolVersion:'2025-06-18'})).result.serverInfo.version, BRIDGE_VERSION);},
    async list() {return (await rpc('tools/list',{})).result.tools;},
    async call(name, args, error = null) {
      const response = await rpc('tools/call', {name, arguments:args});
      report.mcp.push({name, args, response});
      if (error) {
        assert.equal(response.result?.isError, true, JSON.stringify(response));
        assert.equal(response.result.content[0].text, error);
        return response;
      }
      assert(!response.error&&!response.result?.isError, JSON.stringify(response));
      const value = response.result.structuredContent ?? JSON.parse(response.result.content[0].text);
      return value.payload ?? value;
    }
  };
}

const ar = (scope, label, target_version = 'SYNTHETIC_V1') => {
  const instance_id = label;
  const task_id = label + '-task';
  const ids = {machine_id:'example-host', instance_id};
  const write_scope = {scope_id:scope.scope_id, task_id, target_version};
  return {
    create:{...ids, request_id:'create-' + label, cwd:scope.cwd, write_scope},
    submit:{...ids, request_id:'submit-' + label, task_id, target_version, cwd:scope.cwd, write_scope, prompt:'SYNTHETIC. No model.'},
    query:{...ids, task_id},
    result:{...ids, task_id, target_version},
    close:{...ids, request_id:'close-' + label}
  };
};
const attempts = (pair, method) => peers.get(pair.create.instance_id)?.requests.filter(request => request.method === method).length ?? 0;
async function waitTurn(hub, pair) {
  const controller = hub.live.get(pair.create.instance_id);
  await controller.idle();
  assert.equal(controller.task(pair.query.task_id).state,'RUNNING');
  assert.equal(attempts(pair,'turn/start'),1);
}
function independentRead(file, expected) {
  const actual = execFileSync(process.execPath, [path.join(path.dirname(fileURLToPath(import.meta.url)), 'readback.cjs'), file],
    {windowsHide:true, encoding:'utf8', maxBuffer:2048});
  const observed = JSON.parse(actual);
  assert.equal(observed.bytes, Buffer.byteLength(expected));
  assert.equal(observed.sha256, sha256(expected));
  return observed;
}

try {
  const registryDir = mkdir('registry');
  const syntheticProduction = mkdir('synthetic-production-no-writes');
  const options = {protectedDirectories:[syntheticProduction]};
  const registry = openProjectRegistry(registryDir, options);
  const state = mkdir('host-state');
  const host = {pid:70001, started_ticks:'70001', user_sid:'SYNTHETIC', session_id:1};
  const hub = new SessionHub({root:state, host_identity:host, factory, projectRegistry:registry});
  const api = createApi(hub);
  await api.init();
  const toolsBefore = await api.list();
  const schemaFingerprint = digest(toolsBefore);

  stage = 'THREE_FIXED_CONTRACTS';
  for (const scope_id of WRITE_SCOPE_IDS) {
    const scope = {scope_id, task_id:'legacy-fixture', target_version:'LEGACY_V1'};
    const grant = fixedScope(scope_id);
    const cwd = grant.roots[0];
    const params = writeThreadParams(cwd, scope);
    assert.deepEqual(params.config.sandbox_workspace_write.writable_roots, grant.roots);
    assert.equal(params.approvalPolicy, 'on-request');
    const effective = verifyWritePolicy({cwd, approvalPolicy:'on-request', sandbox:{type:'workspaceWrite',
      writableRoots:grant.roots.slice(1), networkAccess:false, excludeTmpdirEnvVar:true, excludeSlashTmp:true}}, cwd, scope);
    assert.deepEqual(effective.effective_writable_roots, grant.roots);
  }
  record(stage,{fixed_scope_ids:WRITE_SCOPE_IDS, scope:'schema and native policy projection only'});

  const layout = id => ({project_id:id, cwd:mkdir(id+'/cwd'), writable_roots:[path.join(run,id,'cwd'), mkdir(id+'/output'), mkdir(id+'/metadata')],
    protected_directories:[mkdir(id+'/protected')]});
  const register = paths => maintainProjectRegistry(registryDir, {action:'register', expected_revision:registry.read().revision, ...paths}, options).changes[0].approval;
  const revoke = id => maintainProjectRegistry(registryDir, {action:'revoke', expected_revision:registry.read().revision, project_id:id}, options);
  const unknown = ar({scope_id:'project-v1:unregistered:'+'a'.repeat(64), cwd:mkdir('unregistered')}, 'unregistered');

  stage = 'MISSING_REGISTRY';
  await api.call('instance_create', unknown.create, 'PROJECT_REGISTRY_REQUIRED');
  assert.equal(peers.size,0);
  record(stage,{factory_calls:0});

  stage = 'PRODUCTION_LIBRARY_CONTRACT';
  assert.throws(() => register({project_id:'synthetic-production', cwd:syntheticProduction, writable_roots:[syntheticProduction], protected_directories:[]}),
    /PROJECT_PROTECTED_DIRECTORY_OVERLAP/);
  assert.deepEqual(fs.readdirSync(syntheticProduction), []);
  record(stage,{scope:'synthetic protected library', writes:0});

  stage = 'PARALLEL_FILM_NOVEL';
  const filmLayout = layout('film');
  const film = register(filmLayout);
  const novel = register(layout('novel'));
  const f = ar(film, 'film-first');
  const n = ar(novel, 'novel-first');
  await api.call('instance_create', unknown.create, 'PROJECT_NOT_REGISTERED');
  await api.call('instance_create', {...f.create, request_id:'create-cross', instance_id:'cross', cwd:novel.cwd}, 'PROJECT_CWD_MISMATCH');
  await Promise.all([f,n].map(pair => api.call('instance_create',pair.create)));
  await api.call('task_submit', {...f.submit, request_id:'cross-scope', write_scope:{...f.submit.write_scope, scope_id:novel.scope_id}},
    'WRITE_INSTANCE_TASK_VERSION_BINDING_REQUIRED');
  await api.call('task_submit', {...f.submit, request_id:'different-target', target_version:'OTHER'},'WRITE_SCOPE_BINDING_MISMATCH');
  await api.call('task_submit', {...f.submit, request_id:'different-cwd', cwd:novel.cwd}, 'PROJECT_CWD_MISMATCH');
  await Promise.all([f,n].map(pair => api.call('task_submit',pair.submit)));
  await Promise.all([f,n].map(pair => waitTurn(hub,pair)));
  const movie = path.join(run,'film','output','film.txt');
  const chapter = path.join(run,'novel','metadata','chapter.txt');
  await Promise.all([Promise.resolve().then(() => peers.get(f.create.instance_id).complete(movie,'film-r1')),
    Promise.resolve().then(() => peers.get(n.create.instance_id).complete(chapter,'novel-r1'))]);
  record(stage,{native_peer:'SYNTHETIC', precompletion_states:['RUNNING','RUNNING'],
    independent_readbacks:[independentRead(movie,'film-r1'), independentRead(chapter,'novel-r1')]});

  stage = 'PROJECT_SAME_THREAD_THREE_ROUNDS';
  const originalThread = peers.get(f.create.instance_id).thread;
  const identity={thread_id:originalThread.id,session_id:originalThread.sessionId};
  const secondTask='film-second-task';
  const secondScope={scope_id:film.scope_id,task_id:secondTask,target_version:'SYNTHETIC_V2'};
  const secondSubmit={...f.submit,...identity,request_id:'submit-film-second',task_id:secondTask,
    target_version:secondScope.target_version,write_scope:secondScope};
  await api.call('task_submit', {...secondSubmit,request_id:'wrong-identity',session_id:'different-session'},'EXACT_PROJECT_RESUME_BINDING_REQUIRED');
  const successor=ar(film,'film-successor','SYNTHETIC_V3');
  const resume={machine_id:successor.create.machine_id,instance_id:successor.create.instance_id,
    request_id:'resume-film-successor',...identity};
  await api.call('instance_create',successor.create);
  await api.call('session_resume',resume,'PROJECT_THREAD_OLD_OWNER_NOT_RELEASED');
  await api.call('session_resume',{machine_id:n.create.machine_id,instance_id:n.create.instance_id,request_id:'wrong-project-resume',...identity},
    'PROJECT_THREAD_AUTHORIZATION_MISMATCH');
  await api.call('task_submit',secondSubmit);
  await hub.live.get(f.create.instance_id).idle();
  assert.equal(hub.live.get(f.create.instance_id).task(secondTask).state,'RUNNING');
  assert.equal(attempts(f,'turn/start'),2);
  const newPath=path.join(run,'film','output','film-round-two.txt');
  peers.get(f.create.instance_id).complete(newPath,'film-round-two');
  const q2=await api.call('task_query',{...f.query,task_id:secondTask});
  assert.equal(q2.state,'COMPLETED');
  assert.equal(q2.thread_id,identity.thread_id);
  assert.equal(q2.session_id,identity.session_id);
  assert.deepEqual(q2.policy_receipt.scope,secondScope);
  const r2=await api.call('request_query',{machine_id:f.create.machine_id,instance_id:f.create.instance_id,request_id:secondSubmit.request_id});
  assert.equal(r2.no_replay,true);
  assert.equal((await api.call('instance_close',f.close)).state,'CLOSED');
  await api.call('session_resume',resume);
  await api.call('task_submit',{...successor.submit,...identity});
  await waitTurn(hub,successor);
  assert.equal(peers.get(successor.create.instance_id).thread.turns.length,3);
  const thirdPath=path.join(run,'film','output','film-round-three.txt');
  peers.get(successor.create.instance_id).complete(thirdPath,'film-round-three');
  const q3=await api.call('task_query',successor.query);
  assert.equal(q3.state,'COMPLETED');
  assert.equal(q3.thread_id,identity.thread_id);
  assert.equal(q3.session_id,identity.session_id);
  assert.equal(q3.policy_receipt.scope.task_id,successor.submit.task_id);
  assert.equal(new Set(originalThread.turns.map(turn=>turn.id)).size,3);
  assert.equal((await api.call('instance_close',successor.close)).state,'CLOSED');
  record(stage,{exact_thread:identity.thread_id,distinct_native_turns:3,normal_exit:0,
    readbacks:[independentRead(newPath,'film-round-two'),independentRead(thirdPath,'film-round-three')],request_query:r2});

  stage = 'FOURTH_PROJECT_WITHOUT_RESTART';
  register(layout('third-unrelated'));
  const fourth = register(layout('fourth-arbitrary'));
  assert.equal(digest(await api.list()), schemaFingerprint);
  const x = ar(fourth,'fourth-first');
  const xCreate = await api.call('instance_create',x.create);
  assert.deepEqual(xCreate.write_authorization,fourth);
  await api.call('task_submit',x.submit);
  await waitTurn(hub,x);
  const arbitrary = path.join(run,'fourth-arbitrary','output','generic.txt');
  peers.get(x.create.instance_id).complete(arbitrary,'fourth-r1');
  const fourthReadback = independentRead(arbitrary,'fourth-r1');
  assert.equal((await api.call('instance_close',x.close)).state,'CLOSED');
  record(stage,{approval:fourth.scope_id, unchanged_tools_schema_sha256:schemaFingerprint, independent_readback:fourthReadback});

  stage = 'REVOKE_BEFORE_AND_AFTER_DISPATCH';
  const inFlight = ar(film, 'film-inflight');
  const preDispatch = ar(film, 'film-predispatch');
  const unsubmitted = ar(film, 'film-unsubmitted');
  for (const pair of [inFlight, preDispatch, unsubmitted]) await api.call('instance_create',pair.create);
  await api.call('task_submit',inFlight.submit);
  await waitTurn(hub,inFlight);
  let reachGate, releaseGate;
  const atGate = new Promise(resolve => {reachGate = resolve;});
  const gate = new Promise(resolve => {releaseGate = resolve;});
  peers.get(preDispatch.create.instance_id).beforeTurn = async () => {reachGate(); await gate;};
  await api.call('task_submit',preDispatch.submit);
  await Promise.race([atGate, hub.live.get(preDispatch.create.instance_id).idle().then(() => {throw Error('FIXTURE_TURN_GATE_NOT_REACHED');})]);
  const revokeFilm = revoke('film');
  releaseGate();
  await hub.live.get(preDispatch.create.instance_id).idle();
  assert.equal(attempts(preDispatch,'turn/start'),0);
  const denied = await api.call('task_query',preDispatch.query);
  assert.equal(denied.state,'FAILED');
  assert.equal(denied.policy_receipt.reason,'PROJECT_REGISTRATION_REVOKED');
  await api.call('task_submit',unsubmitted.submit,'PROJECT_REGISTRATION_REVOKED');
  await api.call('instance_create',ar(film,'film-revoked').create,'PROJECT_REGISTRATION_REVOKED');
  const running = await api.call('task_query', inFlight.query);
  assert.equal(running.state,'RUNNING');
  await api.call('task_steer',{machine_id:inFlight.create.machine_id,instance_id:inFlight.create.instance_id,
    request_id:'steer-different-version',task_id:inFlight.query.task_id,expected_version:inFlight.submit.target_version,
    target_version:'OTHER',prompt:'SYNTHETIC VERSION CONTRACT'},'PROJECT_SCOPE_TARGET_VERSION_IMMUTABLE');
  const late = path.join(run,'film','output','started-before-revoke.txt');
  peers.get(inFlight.create.instance_id).complete(late,'started-before-revoke');
  const terminal = await api.call('task_query',inFlight.query);
  assert.equal(terminal.state,'COMPLETED');
  assert.deepEqual(terminal.write_authorization,film);
  for (const pair of [n,inFlight,preDispatch,unsubmitted]) assert.equal((await api.call('instance_close',pair.close)).state,'CLOSED');
  record(stage,{revocation_revision:revokeFilm.revision, pending_native_turns:0, inflight_native_turns:1,
    immutable_approval:terminal.write_authorization_sha256, independent_readback:independentRead(late,'started-before-revoke')});

  stage = 'REGISTRY_ROLLBACK_AND_HISTORY';
  const filmV2 = register(filmLayout);
  assert.notEqual(filmV2.scope_id,film.scope_id);
  await api.call('instance_create',ar(film,'film-stale').create,'PROJECT_APPROVAL_REVISION_STALE');
  const action = maintainProjectRegistry(registryDir, {action:'rollback', expected_revision:registry.read().revision, restore_revision:revokeFilm.revision}, options);
  await api.call('instance_create',ar(filmV2,'film-rollback-revoked').create,'PROJECT_REGISTRATION_REVOKED');
  assert.deepEqual(registry.read(film.approval_revision).projects.find(p => p.project_id==='film'),film);
  const filmAgain = register(filmLayout);
  assert.notEqual(filmAgain.scope_id,filmV2.scope_id);
  record(stage,{rollback_revision:action.revision, restored_revision:revokeFilm.revision, current_revision:filmAgain.approval_revision});

  stage = 'PHYSICAL_DIRECTORY_REPLACEMENT';
  const swap = layout('replace-shape');
  const approved = register(swap);
  fs.renameSync(swap.cwd,path.join(run,'replace-shape','cwd-preimage'));
  fs.mkdirSync(swap.cwd);
  await api.call('instance_create',ar(approved,'replace-check').create,'PROJECT_DIRECTORY_IDENTITY_CHANGED');
  assert.equal(peers.has('replace-check'),false);
  record(stage,{factory_calls:0, original_directory_preserved:true});

  stage = 'NATIVE_POLICY_MISMATCH';
  const bad = ar(filmAgain,'bad-native-policy');
  await api.call('instance_create',bad.create);
  peers.get(bad.create.instance_id).badPolicy = true;
  await api.call('task_submit',bad.submit);
  await hub.live.get(bad.create.instance_id).idle();
  assert.equal(attempts(bad,'turn/start'),0);
  const badTask = await api.call('task_query',bad.query);
  assert.equal(badTask.policy_receipt.reason,'WRITE_EFFECTIVE_ROOTS_MISMATCH');
  assert.equal((await api.call('instance_close',bad.close)).state,'CLOSED');
  record(stage,{native_thread_start:1,native_turn_start:0});

  stage = 'CLEAN_HOST_RESTART_AND_HISTORICAL_READBACK';
  const original = await api.call('task_result',f.result);
  assert.equal(original.state,'COMPLETED');
  await hub.close();
  const loaded = readGeneralHubState(state,host.machine_id??'example-host');
  assert.equal(loaded.inventoryProofs.get(f.create.instance_id).state,'COMPLETE');
  const restarted = new SessionHub({root:state, host_identity:{...host,pid:70002,started_ticks:'70002'}, factory});
  const after = createApi(restarted);
  await after.init();
  const result = await after.call('task_result',f.result);
  assert.equal(result.result_id,original.result_id);
  assert.equal(result.write_authorization_sha256,original.write_authorization_sha256);
  const receipt = await after.call('instance_close',f.close);
  assert.equal(receipt.replayed,true);
  assert.equal(receipt.receipt.result.state,'CLOSED');
  await after.call('instance_create',ar(fourth,'after-restart-no-registry').create,'PROJECT_REGISTRY_REQUIRED');
  await restarted.close();
  assert.deepEqual(fs.readdirSync(syntheticProduction),[]);
  record(stage,{current_registry_required_for_new_only:true, historical_close_replay:true, result_id:result.result_id});

  stage = 'FIRST_HANDOFF_APPROVAL_BINDING';
  const handoffHub = new SessionHub({root:state, host_identity:{...host,pid:70003,started_ticks:'70003'},
    factory:Object.assign(()=>{throw Error('UNEXPECTED_SYNTHETIC_RESOURCE_CREATION');},{maintenanceSnapshot:()=>({entries:[]})})});
  const handoff = captureFirstHandoffOwner({hub:handoffHub,identity:handoffHub.hostIdentity,release:{protocol:1,release_id:'synthetic-handoff',
    version:BRIDGE_VERSION,manifest_sha256:'a'.repeat(64),scoped_threads:true},handoff_id:'synthetic-observation',content_sha256:'b'.repeat(64),
    sequence:1,channel:{state:'ONLINE',pending_requests:0,pending_writes:0,shutdown_ack_delivered:false,cli_state_not_inferred_from_channel:true}});
  const observed = validateOwnerObservation(handoff);
  const row = observed.occupancy.inventory.find(i=>i.instance_id===f.create.instance_id);
  assert.equal(row.write_authorization_sha256,original.write_authorization_sha256);
  assert.equal(row.tasks[0].write_authorization_sha256,original.write_authorization_sha256);
  await handoffHub.close();
  record(stage,{type:'SYNTHETIC_OWNER_OBSERVATION', approval_snapshot_sha256:row.write_authorization_sha256,
    handoff_snapshot_sha256:handoff.snapshot_sha256, publication_attempts:0});

  stage = 'BOOT_ENDED_REGISTERED_INSTANCE';
  const bootState = mkdir('boot-hub-state');
  const bootHub = new SessionHub({root:bootState, host_identity:{...host,pid:process.pid,started_ticks:'70004'}, factory, projectRegistry:registry});
  const bootApi = createApi(bootHub);
  await bootApi.init();
  const priorInstance = ar(fourth,'synthetic-prior-boot');
  await bootApi.call('instance_create',priorInstance.create);
  const prior = bootHub.live.get(priorInstance.create.instance_id);
  // Only fixture handles exist. Retain the previous writer proof while simulating process loss.
  await prior.io.close();
  fs.closeSync(prior.fd);
  fs.closeSync(bootHub.fd);
  fs.renameSync(bootHub.lock,path.join(run,'synthetic-previous-hub.lock'));
  const nextBoot = new SessionHub({root:bootState,host_identity:{...host,pid:70005,started_ticks:'70005'}});
  const proof = settleBootEnded(nextBoot, priorInstance.close, (_root, resources) => ({
    schema:1,source:'NT_KERNEL_BOOT_PROCESS_TIMES',boot_ticks:'639313399999999999',observed_ticks:'639313400000000000',
    processes:[...new Set(resources.map(resource=>resource.pid))].map(pid=>({pid,state:'ABSENT'}))
  }));
  assert.equal(proof.state,'BOOT_ENDED');
  assert.equal(proof.resource_end.snapshot.write_authorization_sha256,digest(fourth));
  assert.equal(proof.resource_end.exit_code,null);
  assert.equal(proof.resource_end.signal_sent,false);
  assert(bootEndedProven(nextBoot,nextBoot.s.instances[priorInstance.create.instance_id]));
  await nextBoot.close();
  const bootRead = new SessionHub({root:bootState,host_identity:{...host,pid:70006,started_ticks:'70006'}});
  assert(bootEndedProven(bootRead,bootRead.s.instances[priorInstance.create.instance_id]));
  await bootRead.close();
  record(stage,{type:'SYNTHETIC_BOOT_AND_PID_INPUTS',proof_snapshot_sha256:proof.resource_end.snapshot_sha256,
    approval_snapshot_sha256:proof.resource_end.snapshot.write_authorization_sha256, historical_proof_readback:true, model_calls:0});

  stage = 'LOST_TURN_ACK_READBACK_NO_REPLAY';
  const uncertainState = mkdir('uncertain-hub-state');
  const uncertainHub = new SessionHub({root:uncertainState,host_identity:{...host,pid:process.pid,started_ticks:'70007'},factory,projectRegistry:registry});
  const uncertainApi = createApi(uncertainHub);
  await uncertainApi.init();
  const uncertain = ar(fourth,'lost-turn-ack');
  await uncertainApi.call('instance_create',uncertain.create);
  const source = uncertainHub.live.get(uncertain.create.instance_id);
  source.timeoutMs=180;
  const peer = peers.get(uncertain.create.instance_id);
  peer.loseTurnReply=true;
  await uncertainApi.call('task_submit',uncertain.submit);
  await source.idle();
  assert.equal(source.task(uncertain.submit.task_id).state,'UNKNOWN');
  const readArgs={machine_id:uncertain.create.machine_id,instance_id:uncertain.create.instance_id,request_id:uncertain.submit.request_id};
  const direct = await uncertainApi.call('request_query',readArgs);
  assert.equal(direct.state,'UNKNOWN_NO_REPLAY');
  assert.equal(attempts(uncertain,'turn/start'),1);
  await source.io.close();
  fs.closeSync(source.fd);
  fs.closeSync(uncertainHub.fd);
  fs.renameSync(uncertainHub.lock,path.join(run,'synthetic-uncertain-previous-hub.lock'));
  const restartedUnknown = new SessionHub({root:uncertainState,host_identity:{...host,pid:70008,started_ticks:'70008'}});
  const uncertainReadApi = createApi(restartedUnknown);
  await uncertainReadApi.init();
  const cold = await uncertainReadApi.call('request_query',readArgs);
  assert.equal(cold.state,'UNKNOWN_NO_REPLAY');
  assert.equal(attempts(uncertain,'turn/start'),1);
  await restartedUnknown.close();
  record(stage,{turn_start_frames:1,same_request_id:readArgs.request_id,before_restart:direct.state,after_restart:cold.state});

  report.status = 'PASS_CONTINUITY_SYNTHETIC_HOST_MCP';
} catch (error) {
  report.status = 'FAILED_FIRST_UNEXPECTED_STAGE';
  report.first_error = {stage, message:error.message, code:error.code??null,
    cause:error.cause ? {code:error.cause.code??null, status:error.cause.status??null} : null};
  process.exitCode = 1;
} finally {
  report.synthetic_peer_count = peers.size;
  fs.writeFileSync(path.join(run,'HOST_LIFECYCLE.json'),JSON.stringify(report,null,2)+'\n',{flag:'wx'});
  console.log(JSON.stringify({status:report.status, stages:report.stages.length, first_error:report.first_error??null, run}));
}
