import {BRIDGE_VERSION} from './config.mjs';
import {hostMaintenance} from './release-files.mjs';
import {captureFirstHandoffOwner} from './first-handoff.mjs';
import {bindHandoffObservation} from './handoff-evidence.mjs';
import {SessionMcp,checkEnvelope,toolCallParams} from './session-mcp.mjs';
import {exact} from './controller.mjs';
import {CLI_DEFAULTS} from './config.mjs';
const names=['host_status','host_handoff_snapshot','host_shutdown','instance_wake','window_settle'];
const reads=new Set(['host_status','host_handoff_snapshot','instance_list','request_query','local_task_status','session_list','session_read','status','guard_status','task_query','task_events','task_result','task_output_read']);
const hostTools=names.map(name=>({name,description:'User-session host control; no arbitrary command execution.',inputSchema:{type:'object',properties:name==='window_settle'?Object.fromEntries(['request_id','machine_id','instance_id','window_id'].map(k=>[k,{type:'string',pattern:'^[A-Za-z0-9_-]{1,128}$'}])):name==='host_handoff_snapshot'?{handoff_id:{type:'string',pattern:'^[A-Za-z0-9_-]{1,96}$'},content_sha256:{type:'string',pattern:'^[a-f0-9]{64}$'}}:name==='instance_wake'?{machine_id:{type:'string',pattern:'^[A-Za-z0-9_-]{1,128}$'},instance_id:{type:'string',pattern:'^[A-Za-z0-9_-]{1,128}$'}}:name==='host_shutdown'?{maintenance_id:{type:'string',pattern:'^[A-Za-z0-9_-]{1,96}$'}}:{},required:name==='window_settle'?['request_id','machine_id','instance_id','window_id']:name==='host_handoff_snapshot'?['handoff_id','content_sha256']:name==='instance_wake'?['machine_id','instance_id']:[],additionalProperties:false}}));
export class HostMcp extends SessionMcp {
 constructor(hub,identity,lifecycle=null,localTaskStatus=null){super(hub,localTaskStatus);this.identity=identity;this.lifecycle=lifecycle;this.maintenanceTicket=null;this.shutdownRequested=false;this.activeMutations=0;this.handoffObservationSequence=0;}
 async handle(m){
  const envelope=checkEnvelope(m);if(envelope.error)return envelope.error;if(envelope.notification)return null;
  const error=message=>({jsonrpc:'2.0',id:m.id,result:{isError:true,content:[{type:'text',text:message}]}});
  const isCall=this.ready&&m.method==='tools/call';
  // Synchronous admission occurs before any await, including calls from one stdin chunk.
  const mutation=isCall&&!reads.has(m.params?.name)&&m.params?.name!=='host_shutdown';
  if(isCall&&this.shutdownRequested&&!reads.has(m.params?.name))return error('HOST_SHUTTING_DOWN');
  if(mutation)this.activeMutations++;
  try{
   if(isCall&&names.includes(m.params?.name)){
    const reply=x=>({jsonrpc:'2.0',id:m.id,result:{content:[{type:'text',text:JSON.stringify(x)}]}});
    const {name,arguments:a}=toolCallParams(m.params);
    if(name==='host_status'){exact(a,[]);return reply({server_version:BRIDGE_VERSION,identity:this.identity,channel:this.channelSnapshot?.()??null,shutdown_requested:this.shutdownRequested,maintenance:this.maintenanceTicket,active_mutations:this.activeMutations,cli_defaults:CLI_DEFAULTS,instances:this.hub.listInstances({machine_id:this.hub.machine}),session_capabilities:this.hub.capabilities?.()??{state:'UNREPORTED'},orphan_disposition:this.hub.orphanDisposition?.status()??null,create_retirement:this.hub.createRetirement??null,real_connection_proven:false});}
    if(name==='host_handoff_snapshot'){
     exact(a,['handoff_id','content_sha256']);
     if(!this.lifecycle?.release)throw Error('HANDOFF_RUNTIME_CONTEXT_UNAVAILABLE');
     const observed=captureFirstHandoffOwner({hub:this.hub,identity:this.identity,release:this.lifecycle.release,channel:this.channelSnapshot?.(),handoff_id:a.handoff_id,content_sha256:a.content_sha256,sequence:++this.handoffObservationSequence,active_mutations:this.activeMutations});
     bindHandoffObservation(this,a,observed);return reply(observed);
    }
    if(name==='window_settle')return reply(await this.hub.settleWindow(a,{channel:()=>this.channelSnapshot?.(),timeoutMs:this.windowSettlementTimeoutMs}));
    if(name==='host_shutdown'){
     exact(a,[],['maintenance_id']);
     if(Object.hasOwn(a,'maintenance_id')){
      if(this.activeMutations||!this.lifecycle)throw Error('MAINTENANCE_CONTEXT_UNAVAILABLE');
      this.hub.maintenancePreconditions();
      const ticket=hostMaintenance(this.lifecycle.root,a.maintenance_id,{pid:this.identity.pid,started_ticks:this.identity.started_ticks},this.lifecycle.release);
      this.maintenanceTicket={maintenance_id:a.maintenance_id,intent_sha256:ticket.intent_sha256};
      this.shutdownRequested=true;return reply({state:'IDLE_SHUTDOWN_ACCEPTED',host_identity:this.identity,lifecycle_protocol:1,...this.maintenanceTicket});
     }
     if(this.activeMutations)throw Error('HOST_MUTATION_IN_PROGRESS');this.hub.maintenancePreconditions();
     this.shutdownRequested=true;return reply({state:'IDLE_SHUTDOWN_ACCEPTED',host_identity:this.identity});
    }
    exact(a,['machine_id','instance_id']);for(const v of [a.machine_id,a.instance_id])if(typeof v!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(v)||['constructor','prototype','__proto__'].includes(v))throw new Error('INVALID_ID');
    const i=this.hub.instance(a),c=this.hub.live.get(a.instance_id);
    if(!c)throw new Error('NO_OWNED_STDIO_CHANNEL_RESTART_REQUIRES_EXACT_OFFLINE_RECOVERY');
    if(i.state==='READY'&&c.ready)return reply({state:'ALREADY_READY',instance:i});
    if(i.text_only)throw new Error('TEXT_ONLY_WAKE_FORBIDDEN');
    const r=await this.hub.task({...a,tool:'handshake',arguments:{}});return {...r,id:m.id};
   }
   const r=await super.handle(m);
   if(m.method==='initialize'&&r?.result){r.result.serverInfo.version=BRIDGE_VERSION;r.result._meta={...r.result._meta,ExampleBridge_host_identity:this.identity,...(this.lifecycle?{ExampleBridge_lifecycle:{protocol:1,version:BRIDGE_VERSION,source_manifest_sha256:this.lifecycle.release.manifest_sha256}}:{})};}
   if(m.method==='tools/list'&&r?.result)r.result={...r.result,tools:[...structuredClone(r.result.tools),...structuredClone(hostTools)]};
   return r;
  }catch(e){return error(e.message);}finally{if(mutation)this.activeMutations--;}
 }
}

export const noticeAApproved = Object.freeze({"case_id":"r131-notice-a-20261124-c1a17bacf5a2","machine_id":"example-host","instance_id":"r131-notice-a-20261124-c1a17bacf5a2-instance","task_id":"r131-notice-a-20261124-c1a17bacf5a2-task","target_version":"R131_DOTS_NOTICE_A_20261124_C1A17BACF5A2","host_version":"0.12.49-r131-cli-selection-isolated.6-text.2","manifest_sha256":"c51088f89a6a5d205a3ae7c696a5841f6d9f187b9c344830c3655568a1e60f17","synthetic_filler_bytes":1100000,"scope":"isolated only until the original connector can use exact case routing safely"});

const noticeARouteReadTools = new Set(['task_events', 'task_query', 'task_result', 'task_output_read']);
const noticeARouteVersionedTools = new Set(['task_result', 'task_output_read']);

// This adapter is loaded only by the isolated acceptance harness.
export function createScopedRoute({normal, fixture, binding}) {
  const {machine_id, instance_id, task_id, target_version} = binding;
  let open = true;

  return {
    handle(message) {
      const params = message?.method === 'tools/call' ? message.params : null;
      const args = params?.arguments;
      const synthetic = args && (args.instance_id === instance_id || args.task_id === task_id || args.target_version === target_version);
      if (!synthetic) return normal.handle(message);

      const envelope = checkEnvelope(message);
      if (envelope.error) return envelope.error;
      if (envelope.notification) return null;
      const reject = text => ({jsonrpc: '2.0', id: message.id, result: {isError: true, content: [{type: 'text', text}]}});
      if (!open) return reject('SYNTHETIC_ACCEPTANCE_WINDOW_CLOSED');
      if (!normal.ready) return reject('INITIALIZE_REQUIRED');
      if (!noticeARouteReadTools.has(params.name)) return reject('SYNTHETIC_READ_ONLY');
      if (args.machine_id !== machine_id || args.instance_id !== instance_id || args.task_id !== task_id ||
          (noticeARouteVersionedTools.has(params.name) && args.target_version !== target_version)) {
        return reject('SYNTHETIC_BINDING_MISMATCH');
      }

      fixture.ready = true;
      return fixture.handle(message);
    },
    close() {
      open = false;
    },
  };
}

import assert from 'node:assert/strict';
import {Controller} from './controller.mjs';
import {SessionHub} from './sessions.mjs';
const noticeAFixtureReadTools = new Set(['task_events', 'task_query', 'task_result', 'task_output_read']);

export function createFixtureHost({stateDir, binding, onClaim = () => {}}) {
  for (const field of ['case_id', 'machine_id', 'instance_id', 'task_id', 'target_version']) {
    assert.equal(binding[field], noticeAApproved[field], field);
  }
  const run = path.resolve(stateDir);
  fs.mkdirSync(run);
  onClaim();

  const {case_id, machine_id, instance_id, task_id, target_version, synthetic_filler_bytes} = noticeAApproved;
  const thread = case_id + '-thread';
  const turn = case_id + '-turn';
  const identity = {machine_id, instance_id, synthetic_fixture: true};
  const trace = path.join(run, 'wait-and-commit.ndjson');
  const record = value => fs.appendFileSync(trace, JSON.stringify({at: new Date().toISOString(), ...value}) + '\n');
  const io = {connectionId: case_id + '-native', closed: false, rpc: () => assert.fail('Fixture has no native RPC')};
  const controller = new Controller({root: run, transport: io, identity});
  try {
    const task = {
      task_id, target_version, cwd: run, state: 'RUNNING', thread_id: thread,
      session_id: case_id + '-session', turn_id: turn, events: [], approvals: {}, operations: [],
    };
    controller.s.tasks[task_id] = task;
    controller.beginOutputCapture(task);
    controller.persist();
    controller.ready = true;

    const hub = Object.assign(Object.create(SessionHub.prototype), {
      root: run,
      machine: machine_id,
      s: {instances: {[instance_id]: {machine_id, instance_id, state: 'READY'}}},
      live: new Map([[instance_id, controller]]),
      readers: new Map(),
      facades: new Map(),
    });
    const host = new HostMcp(hub, {pid: process.pid, synthetic_fixture: true});
    const handle = host.handle.bind(host);
    const frames = [
      () => ({jsonrpc: '2.0', id: 531, method: 'item/commandExecution/requestApproval', params: {
        threadId: thread, turnId: turn, itemId: 'fixture-approval',
        reason: 'A'.repeat(synthetic_filler_bytes), availableDecisions: ['accept', 'decline'],
      }}),
      () => ({jsonrpc: '2.0', method: 'turn/completed', params: {
        threadId: thread, turn: {id: turn, status: 'completed', error: null, items: [
          {type: 'agentMessage', id: 'fixture-terminal', text: 'T'.repeat(synthetic_filler_bytes)},
        ]},
      }}),
    ];
    let injections = 0;
    let closed = false;
    host.handle = async message => {
      const tool = message.params?.name;
      const fields = message.params?.arguments;
      assert.ok(!closed && message.method === 'tools/call' && noticeAFixtureReadTools.has(tool), 'Fixture only accepts scoped reads');
      assert.equal(fields?.machine_id, machine_id);
      assert.equal(fields?.instance_id, instance_id);
      assert.equal(fields?.task_id, task_id);
      if (tool === 'task_result' || tool === 'task_output_read') assert.equal(fields?.target_version, target_version);

      const waitersBefore = controller.waiters.size;
      const pending = handle(message);
      const seq = controller.committedSeq;
      const correctEpoch = fields.expected_epoch === controller.s.event_epoch || (seq === 0 && fields.expected_epoch === undefined);
      if (tool === 'task_events' && fields.wait_ms > 0 && controller.waiters.size === waitersBefore + 1 &&
          seq === injections && fields.after === seq && correctEpoch && seq < frames.length) {
        record({phase: 'WAITER_REGISTERED', after: fields.after, waiters: controller.waiters.size, committed_seq: seq, wait_ms: fields.wait_ms});
        const frame = frames[seq]();
        io.onMessage(frame, Buffer.from(JSON.stringify(frame)));
        assert.equal(controller.committedSeq, seq + 1);
        const journal = JSON.parse(fs.readFileSync(path.join(run, 'state.json'), 'utf8'));
        const event = journal.tasks[task_id].events.at(-1);
        assert.equal(event.seq, seq + 1);
        assert.equal(journal.seq, seq + 1);
        injections += 1;
        record({phase: 'DURABLY_COMMITTED', seq: event.seq, event_id: event.event_id, event_epoch: event.event_epoch,
          state: journal.tasks[task_id].state, waiters_after_commit: controller.waiters.size});
      }
      return pending;
    };

    return {host, controller, close() {
      if (closed) return;
      closed = true;
      io.closed = true;
      controller.close();
      record({phase: 'FIXTURE_CLOSED', waits: injections, task_state: task.state,
        output_state: task.output_capture.state, actual_cli_started: false});
    }};
  } catch (error) {
    controller.close();
    throw error;
  }
}

import fs from 'node:fs';
import path from 'node:path';
import {readJson, safePath} from './release-files.mjs';

const noticeACaseSha = 'd6ac0c7786ace959f7ef28b48d5806c62f9b76d19954b1dd46102262dfb1ecd1';
const noticeATicketKeys = ['protocol', 'scope', 'operation_id', 'boot_ticks', 'host_pid', 'host_started_ticks',
  'release_id', 'manifest_sha256', 'case_sha256', 'case_id', 'start_utc', 'end_utc'];

export function readNoticeATicket({startupRoot, boot, identity, release, binding, now = Date.now()}) {
  if (!/^[1-9][0-9]{16,18}$/.test(boot ?? '')) return null;
  const file = path.join(startupRoot, 'runs', boot, 'NOTICE_A_WINDOW.json');
  const {value, sha256} = readJson(file);
  if (!value || Object.keys(value).sort().join('|') !== [...noticeATicketKeys].sort().join('|') ||
      value.protocol !== 1 || value.scope !== 'ORIGINAL_DIRECT_CASE_A_READ_ONLY' ||
      typeof value.operation_id !== 'string' || !/^[a-zA-Z0-9_-]{1,96}$/.test(value.operation_id) ||
      value.boot_ticks !== boot || value.host_pid !== identity.pid || value.host_started_ticks !== identity.started_ticks ||
      value.release_id !== release.release_id || value.manifest_sha256 !== release.manifest_sha256 ||
      value.case_id !== binding.case_id || value.case_sha256 !== noticeACaseSha) return null;
  const start = Date.parse(value.start_utc);
  const expiresAt = Date.parse(value.end_utc);
  if (!Number.isFinite(start) || !Number.isFinite(expiresAt) || start > now || now >= expiresAt ||
      new Date(start).toISOString() !== value.start_utc || new Date(expiresAt).toISOString() !== value.end_utc) return null;
  return {...value, expiresAt, ticketSha256: sha256};
}

function firstWait(message, binding) {
  if (message?.method !== 'tools/call') return false;
  const envelope = checkEnvelope(message);
  if (envelope.error || envelope.notification) return false;
  let a;
  try {
    const {name, arguments: args} = toolCallParams(message.params);
    if (name !== 'task_events') return false;
    a = args;
  } catch { return false; }
  return a.machine_id === binding.machine_id && a.instance_id === binding.instance_id && a.task_id === binding.task_id &&
    a.after === 0 && a.limit === 1 && a.wait_ms === 1000 && !Object.hasOwn(a, 'expected_epoch') &&
    Object.keys(a).sort().join('|') === 'after|instance_id|limit|machine_id|task_id|wait_ms';
}

function writeNoticeReceipt(dir, value) {
  const file = path.join(safePath(dir), 'maintenance-window.ndjson');
  let previous;
  if (fs.existsSync(file)) {
    safePath(file);
    previous = fs.lstatSync(file);
    if (!previous.isFile() || previous.nlink !== 1) throw Error('NOTICE_A_RECEIPT_PATH_UNSAFE');
  }
  const fd = fs.openSync(file, previous ? 'r+' : 'wx');
  try {
    const opened = fs.fstatSync(fd);
    const named = fs.lstatSync(safePath(file));
    if (!opened.isFile() || opened.nlink !== 1 || opened.ino !== named.ino || opened.dev !== named.dev ||
        (previous && (opened.ino !== previous.ino || opened.dev !== previous.dev || opened.size !== previous.size))) {
      throw Error('NOTICE_A_RECEIPT_IDENTITY_CHANGED');
    }
    const row = Buffer.from(JSON.stringify(value) + '\n');
    if (fs.writeSync(fd, row, 0, row.length, opened.size) !== row.length) throw Error('NOTICE_A_RECEIPT_INCOMPLETE');
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
}

export function attachNoticeA(host, {startup, startupRoot, identity, release, binding, runParent,
    installNoticeAWindow, createScopedRoute, createFixtureHost}) {
  const run = path.join(runParent, binding.case_id);
  let activeTicket;
  const window = installNoticeAWindow(host, {
    binding, createScopedRoute, terminalBytes: 1_100_250,
    openFixture: ticket => {
      if (safePath(runParent).toLowerCase() !== path.resolve(runParent).toLowerCase()) throw Error('NOTICE_A_ROOT_CHANGED');
      return createFixtureHost({stateDir: run, binding, onClaim: () => { activeTicket = ticket; }});
    },
    report: entry => {
      if (!activeTicket) return;
      writeNoticeReceipt(run, {...entry, case_id: binding.case_id, operation_id: activeTicket.operation_id,
        ticket_sha256: activeTicket.ticketSha256, boot_ticks: activeTicket.boot_ticks, host_pid: identity.pid,
        host_started_ticks: identity.started_ticks, manifest_sha256: release.manifest_sha256});
    },
  });
  const delegate = host.handle.bind(host);
  let activationAttempted = false;
  host.handle = message => {
    if (!activationAttempted && host.ready && firstWait(message, binding)) {
      let ticket;
      try { ticket = readNoticeATicket({startupRoot, boot: startup.noticeABootTicks(), identity, release, binding}); }
      catch { /* A unavailable. Leave the normal host and its state alone. */ }
      if (ticket) {
        activationAttempted = true;
        window.activate(ticket);
      }
    }
    return delegate(message);
  };
  return window;
}

import {createHash as noticeAHash} from 'node:crypto';
import {checkEnvelope as noticeACheckEnvelope} from './session-mcp.mjs';

const noticeAOwners = new WeakSet();

export function installNoticeAWindow(host, {
  binding, createScopedRoute, openFixture, now = Date.now,
  schedule = (notify, delay) => setTimeout(notify, delay), unschedule = clearTimeout,
  report = () => {}, terminalBytes = 1_100_250, pageBytes = 262_144,
}) {
  if (noticeAOwners.has(host)) throw new Error('SYNTHETIC_ACCEPTANCE_ALREADY_INSTALLED');
  noticeAOwners.add(host);
  const {case_id, machine_id, instance_id, task_id, target_version} = binding;
  const normal = {get ready() { return host.ready; }, handle: host.handle.bind(host)};
  const pending = new WeakMap();
  let attempted = false;
  let fixture, route, deadline, timer, stopReason;
  let closing = false;
  let work = 0;
  let pageInFlight = false;
  let terminalHash;
  let pages = 0;
  let offset = 0;
  let cumulative = noticeAHash('sha256');

  function emit(state, reason) {
    try {
      const receipt = {case_id, state, reason, at_utc: new Date(now()).toISOString(),
        expires_at_utc: deadline === undefined ? null : new Date(deadline).toISOString(),
        pages_written: pages, terminal_bytes_written: offset, terminal_sha256: terminalHash ?? null,
        response_confirmation: 'LOCAL_WRITE_ONLY'};
      Promise.resolve(report(receipt)).catch(() => {});
    } catch {}
  }

  function finish() {
    if (!stopReason || !fixture || work || closing) return;
    closing = true;
    try {
      Promise.resolve(fixture.close()).then(() => emit('CLOSED', stopReason), () => emit('CLOSE_FAILED', stopReason));
    } catch { emit('CLOSE_FAILED', stopReason); }
  }

  function stop(reason) {
    if (stopReason) return;
    stopReason = reason;
    if (timer !== undefined) {
      try { unschedule(timer); } catch {}
      timer = undefined;
    }
    try { route?.close(); } catch {}
    finish();
  }

  function arm() {
    const remaining = deadline - now();
    if (remaining <= 0) return stop('DEADLINE');
    timer = schedule(() => { timer = undefined; if (!stopReason) arm(); }, Math.min(remaining, 2_147_483_647));
    timer?.unref?.();
  }

  function activate(ticket) {
    if (attempted || stopReason || !Number.isSafeInteger(ticket?.expiresAt) || ticket.expiresAt <= now()) return false;
    attempted = true;
    deadline = ticket.expiresAt;
    try {
      fixture = openFixture(ticket);
      route = createScopedRoute({normal, fixture: fixture.host, binding});
      arm();
      if (stopReason) return false;
      emit('OPEN', 'AUTHORIZED_WINDOW');
      return true;
    } catch {
      stop('ACTIVATION_FAILED');
      if (!fixture) emit('ACTIVATION_FAILED', 'FIXTURE_NOT_OPENED');
      return false;
    }
  }

  const reject = (message, text) => ({jsonrpc: '2.0', id: message.id,
    result: {isError: true, content: [{type: 'text', text}]}});
  host.handle = function handleNoticeA(message) {
    const params = message?.method === 'tools/call' ? message.params : null;
    const args = params?.arguments;
    if (!args || (args.instance_id !== instance_id && args.task_id !== task_id && args.target_version !== target_version)) {
      return normal.handle(message);
    }
    const envelope = noticeACheckEnvelope(message);
    if (envelope.error) return envelope.error;
    if (envelope.notification) return null;
    if (deadline !== undefined && now() >= deadline) stop('DEADLINE');
    if (!route || stopReason) return reject(message, 'SYNTHETIC_ACCEPTANCE_WINDOW_CLOSED');
    const isPage = params.name === 'task_output_read' && normal.ready && args.machine_id === machine_id &&
      args.instance_id === instance_id && args.task_id === task_id && args.target_version === target_version;
    if (isPage && (pageInFlight || !terminalHash || args.expected_sha256 !== terminalHash ||
        args.artifact !== 'terminal' || args.offset_bytes !== offset || args.limit_bytes !== pageBytes)) {
      return reject(message, 'SYNTHETIC_TERMINAL_PAGE_ORDER');
    }
    if (isPage) pageInFlight = true;
    const entry = {tool: params.name, isPage};
    pending.set(message, entry);
    work++;
    return (async () => {
      try {
        entry.response = await route.handle(message);
        return entry.response;
      } catch {
        stop('FIXTURE_FAILED');
        entry.response = reject(message, 'SYNTHETIC_ACCEPTANCE_FIXTURE_FAILED');
        return entry.response;
      } finally {
        work--;
        finish();
      }
    })();
  };

  function verifyResult(response) {
    const text = response.result?.content?.[0]?.text;
    if (typeof text !== 'string') return;
    const wrapper = JSON.parse(text);
    const payload = wrapper?.payload;
    const terminal = payload?.artifacts?.terminal;
    if (wrapper?.machine_id !== machine_id || wrapper.instance_id !== instance_id || payload?.task_id !== task_id ||
        payload.target_version !== target_version || payload.state !== 'COMPLETED' || payload.output_capture?.state !== 'COMPLETE' ||
        terminal?.bytes !== terminalBytes || !/^[a-f0-9]{64}$/.test(terminal.sha256 ?? '')) return;
    if (terminalHash && terminalHash !== terminal.sha256) return stop('TERMINAL_PROOF_CHANGED');
    terminalHash = terminal.sha256;
  }

  function verifyPage(response) {
    const wrapper = response.result?.structuredContent;
    const page = wrapper?.payload;
    const size = Math.min(pageBytes, terminalBytes - offset);
    const next = offset + size;
    const eof = next === terminalBytes;
    if (wrapper?.machine_id !== machine_id || wrapper.instance_id !== instance_id || page?.task_id !== task_id ||
        page.target_version !== target_version || page.artifact !== 'terminal' || page.offset_bytes !== offset ||
        page.total_bytes !== terminalBytes || page.sha256 !== terminalHash || page.chunk_bytes !== size ||
        page.eof !== eof || page.next_offset_bytes !== (eof ? null : next) || typeof page.content_base64 !== 'string') return;
    const bytes = Buffer.from(page.content_base64, 'base64');
    if (size <= 0 || bytes.length !== size || bytes.toString('base64') !== page.content_base64 ||
        noticeAHash('sha256').update(bytes).digest('hex') !== page.chunk_sha256) return;
    const nextHash = cumulative.copy().update(bytes);
    if (eof && (pages + 1 !== Math.ceil(terminalBytes / pageBytes) || nextHash.copy().digest('hex') !== terminalHash)) return;
    cumulative = nextHash;
    offset = next;
    pages++;
    if (eof) stop('TERMINAL_EOF_WRITTEN');
  }

  function afterWrite(message, response, sent) {
    const entry = pending.get(message);
    if (!entry) return;
    pending.delete(message);
    if (entry.isPage) pageInFlight = false;
    if (stopReason || sent !== true || response !== entry.response || !response?.result ||
        response.result.isError || response.error || response.id !== message.id) return;
    if (now() >= deadline) return stop('DEADLINE');
    try {
      if (entry.tool === 'task_result') verifyResult(response);
      if (entry.isPage) verifyPage(response);
    } catch { stop('RESPONSE_PROOF_INVALID'); }
  }

  return {activate, afterWrite, stop};
}

