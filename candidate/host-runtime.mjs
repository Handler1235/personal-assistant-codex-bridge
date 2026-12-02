import {MAX_WIRE_MESSAGE_BYTES} from './limits.mjs';
import {produceHandoffDrain} from './handoff-evidence.mjs';
import fs from 'node:fs';
import path from 'node:path';
import {toolCallShape} from './session-mcp.mjs';
import {writeDiagnostic} from './diagnostic-files.mjs';
import {readJson} from './release-files.mjs';
import {checkEnvelope} from './session-mcp.mjs';
import {PROTECTED_LOGIN_OPERATION} from './config.mjs';

// go-sdk IOTransport writes one UTF-8 JSON message followed by a literal LF.
// The paired Native rejects an oversized request by ID before writing to stdin.
export const DIRECT_STDIN_FRAME_BYTES = 64 * 1024;

function createInputReader(onLine, onReject) {
 const storage = Buffer.alloc(DIRECT_STDIN_FRAME_BYTES);
 const utf8 = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
 let length = 0;
 let early = false;

 function reset() {
  storage.fill(0, 0, Math.min(length, storage.length));
  length = 0;
  early = false;
 }

 return {
  feed(chunk, beforeReady) {
   const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
   let offset = 0;
   while (offset < bytes.length) {
    const lf = bytes.indexOf(0x0a, offset);
    const end = lf < 0 ? bytes.length : lf;
    const prior = length;
    length = Math.min(Number.MAX_SAFE_INTEGER, prior + (end - offset));
    early ||= beforeReady;
    if (length <= storage.length) {
     bytes.copy(storage, prior, offset, end);
    } else if (prior <= storage.length) {
     // A suffix of this line can never become a new request.
     storage.fill(0, 0, prior);
    }
    if (lf < 0) return;
    let text;
    if (length > storage.length) {
     onReject('MCP_INPUT_FRAME_LIMIT', length);
    } else if (length) {
     try { text = utf8.decode(storage.subarray(0, length)); }
     catch { onReject('MCP_INPUT_INVALID_UTF8', length); }
    }
    const startedEarly = early;
    reset();
    if (text?.trim()) onLine(text, startedEarly);
    offset = lf + 1;
   }
  },
  finish() {
   const partial = length > 0;
   if (partial) onReject('MCP_TRUNCATED_INPUT_UNKNOWN', length);
   reset();
   return partial;
  }
 };
}

// Only the protected login owner publishes these files. A path from an MCP frame
// never participates in either lookup. Test roots are supplied by the fixture entry.
export function logonReceipts(startupRoot, identity, release, nativePid) {
 const valid=role=>Number.isSafeInteger(role?.pid)&&role.pid>0&&typeof role.started_ticks==='string'&&/^[1-9][0-9]{15,18}$/.test(role.started_ticks);
 const member=(role,who)=>valid(role)&&valid(who)&&role.pid===who.pid&&role.started_ticks===who.started_ticks&&role.user_sid===who.user_sid&&role.session_id===who.session_id;
 const account=role=>valid(role)&&role.user_sid===identity.user_sid&&role.session_id===identity.session_id;
 const read=file=>{try{return readJson(file).value;}catch{return null;}};
 const stopped=dir=>{
  try{fs.lstatSync(path.join(dir,'START_OBSERVATION_STOP.json'));return true;}
  catch(error){return error.code!=='ENOENT';}
 };
 let selected=null, operation=null, cancelled=false;
 const deadline=performance.now()+180000;
 async function waitUntil(check){
  for(;;){
   if(cancelled || (operation && stopped(operation)) || performance.now()>=deadline)
    throw Error('HOST_LOGIN_STOPPED_BEFORE_READY');
   const value=check();if(value)return value;
   await new Promise(resolve=>setTimeout(resolve,75));
  }
 }
 const state={
  cancel(){cancelled=true;},
  selected(){
   if(cancelled)return false;
   if(selected)return !stopped(operation);
   const candidate=read(path.join(startupRoot,'writer-selection.json'))?.selection;
   if(!candidate || !/^[1-9][0-9]{16,18}$/.test(candidate.boot_ticks) ||
      candidate.version!==release.version || candidate.manifest_sha256!==release.manifest_sha256 ||
      !member(candidate.host,identity) || !account(candidate.native) || candidate.native.pid!==nativePid ||
      !account(candidate.pipe_owner) || new Set([candidate.host.pid,candidate.native.pid,candidate.pipe_owner.pid]).size!==3 ||
      !/^[0-9a-f]{64}$/.test(candidate.file_generation_sha256))return false;
   const dir=path.join(startupRoot,'runs',candidate.boot_ticks);
   const original=read(path.join(dir,'WRITER_SELECTED.json'));
   if(!original || JSON.stringify(original.selection)!==JSON.stringify(candidate))return false;
   selected=candidate;operation=dir;return !stopped(dir);
  },
  waitSelected(){return waitUntil(()=>state.selected());},
  waitInventory(){return waitUntil(()=>{
   const proof=read(path.join(operation,'WRITER_VERIFIED.json'));
   if(!proof || JSON.stringify(proof.selection)!==JSON.stringify(selected))return false;
   const v=proof.inventory;
   if(!v || selected.maintenance_operation!==selected.ingress_operation ||
      !/^[0-9a-f]{64}$/.test(selected.fresh_prepared_sha256) || v.fresh_prepared_sha256!==selected.fresh_prepared_sha256 ||
      v.fresh_registration_sha256!==selected.fresh_registration_sha256 || v.fresh_admission_nonce!==selected.fresh_admission_nonce ||
      selected.ingress_operation!==PROTECTED_LOGIN_OPERATION || v.operation!==selected.ingress_operation ||
      v.package_sha256!==selected.package_sha256 || !/^[a-f0-9]{64}$/.test(v.package_sha256) ||
      v.case_sha256!==selected.case_sha256 || !/^[a-f0-9]{64}$/.test(v.case_sha256) || !/^[a-f0-9]{64}$/.test(v.root) ||
      !v.members || typeof v.members!=='object' || Array.isArray(v.members))throw Error('CASE_CONSUMER_PROOF_MISSING');
   return v;
  });},
  noticeABootTicks(){return state.ready()?selected.boot_ticks:null;},
  ready(){
   if(cancelled||!selected)return false;
   const matches=proof=>!!proof && proof.version===release.version && proof.manifest_sha256===release.manifest_sha256 &&
    proof.maintenance_operation===selected.maintenance_operation && proof.fresh_prepared_sha256===selected.fresh_prepared_sha256 &&
      proof.fresh_registration_sha256===selected.fresh_registration_sha256 && proof.fresh_admission_nonce===selected.fresh_admission_nonce &&
      proof.ingress_operation===selected.ingress_operation && proof.ingress_package_sha256===selected.package_sha256 &&
    proof.ingress_case_sha256===selected.case_sha256 && proof.boot_ticks===selected.boot_ticks && member(proof.host,identity) && member(proof.native,selected.native) &&
    member(proof.pipe_owner,selected.pipe_owner) && proof.file_generation_sha256===selected.file_generation_sha256;
   if(!matches(read(path.join(operation,'READY.json'))?.identity)||
      !matches(read(path.join(startupRoot,'last-ready.json'))))return false;
   return !stopped(operation);
  }
 };
 return state;
}

export function serveHostMcp({mcp,hub,identity,stateDir,input,output,startup=null,onDetached=()=>{},onPlannedExit=()=>{},onResponse=()=>{},drainTimeoutMs=20000}){
 let mode=startup?'STARTING':'ONLINE',stopPromise=null,shutdownAckDelivered=false;const diagnostics={};
 const pending=new Set(),writes=new Set();
 const snapshot=()=>({state:mode,host_identity:identity,pending_requests:pending.size,pending_writes:writes.size,shutdown_ack_delivered:shutdownAckDelivered,at:new Date().toISOString(),cli_state_not_inferred_from_channel:true,diagnostics:structuredClone(diagnostics)});
 const record=reason=>{if(hub)diagnostics.channel=writeDiagnostic(stateDir,'mcp-channel.json',{...snapshot(),reason});};
 let timer=null;
 const detach=reason=>{if(!['STARTING','ONLINE','DRAINING'].includes(mode))return;clearInterval(timer);startup?.cancel();mode='OFFLINE_UNKNOWN';input.pause();try{record(reason);}catch{}onDetached(snapshot());};
 if(mcp)mcp.channelSnapshot=snapshot;
 const checkReady=()=>{
  if(mode==='STARTING' && hub && mcp && startup.ready()){
   try{hub.verifyLoginWriter();}catch{detach('HOST_WRITER_CHANGED_BEFORE_READY');return false;}
   mode='ONLINE';clearInterval(timer);record('MCP_CHANNEL_OPEN');
  }
  return mode==='ONLINE';
 };
 const write=(r,drainReceipt=false)=>{
  if(!r||!(['STARTING','ONLINE','DRAINING'].includes(mode)||(drainReceipt&&mode==='PLANNED_EXIT_READY')))return Promise.resolve(false);
  let frame=JSON.stringify(r)+'\n',oversize=Buffer.byteLength(frame)>MAX_WIRE_MESSAGE_BYTES;
  if(oversize){
   try{diagnostics.response_limit=writeDiagnostic(stateDir,'mcp-metadata.ndjson',{at:new Date().toISOString(),diagnostic:'MCP_OUTPUT_RESPONSE_LIMIT',bytes:Buffer.byteLength(frame),limit:MAX_WIRE_MESSAGE_BYTES,result_omitted:true},{append:true});}catch{}
   frame=JSON.stringify({jsonrpc:'2.0',id:r.id??null,result:{isError:true,content:[{type:'text',text:'MCP_RESPONSE_TOO_LARGE_USE_BOUNDED_READ'}]}})+'\n';
  }
  const p=new Promise(resolve=>{try{output.write(frame,e=>{if(e)detach('MCP_OUTPUT_WRITE_FAILED');resolve(!e&&!oversize);});}catch{detach('MCP_OUTPUT_UNAVAILABLE');resolve(false);}});
  writes.add(p);p.finally(()=>writes.delete(p));return p;
 };
 const bounded=async promise=>{let timer;try{return await Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('DRAIN_TIMEOUT_UNKNOWN')),drainTimeoutMs);})]);}finally{clearTimeout(timer);}};
 const plannedStop=()=>{
  if(stopPromise)return stopPromise;
  if(!mcp.shutdownRequested||!shutdownAckDelivered||mode!=='ONLINE')return Promise.resolve(false);
  mode='DRAINING';input.pause();
  stopPromise=(async()=>{
   try{
    await bounded((async()=>{while(pending.size||writes.size)await Promise.allSettled([...pending,...writes]);})());
    if(mode!=='DRAINING')throw Error('CHANNEL_CHANGED_DURING_DRAIN');
    if(mcp.maintenanceTicket)await hub.closeForMaintenance();else await hub.close();
    if(mode!=='DRAINING')throw Error('CHANNEL_CHANGED_DURING_CLOSE');
    mode='PLANNED_EXIT_READY';record('HOST_SHUTDOWN_ACK_AND_WRITER_DRAINED');
    const handoff=produceHandoffDrain({mcp,hub,identity,channel:snapshot()});
    if(handoff&&!(await bounded(write(handoff,true))))throw Error('HANDOFF_DRAIN_DELIVERY_UNKNOWN');
    if(mode!=='PLANNED_EXIT_READY')throw Error('HANDOFF_CHANNEL_CHANGED');
    record('HOST_SHUTDOWN_ACK_AND_WRITER_DRAINED');input.destroy();
    await bounded(new Promise((resolve,reject)=>{const error=e=>{output.off('finish',finish);reject(e);};const finish=()=>{output.off('error',error);resolve();};output.once('error',error);output.once('finish',finish);output.end();}));
    onPlannedExit(snapshot());return true;
   }catch(e){mode='OFFLINE_UNKNOWN';try{record(e.message==='DRAIN_TIMEOUT_UNKNOWN'?e.message:'PLANNED_CLOSE_UNKNOWN_NO_FORCE');}catch{}return false;}
  })();return stopPromise;
 };
 const run=(line,early=false)=>{
  const p=(async()=>{
   let m;try{m=JSON.parse(line);}catch{await write({jsonrpc:'2.0',id:null,error:{code:-32700,message:'PARSE_ERROR'}});return;}
   if(early){
    const envelope=checkEnvelope(m);
    if(!envelope.notification)await write(envelope.error??{jsonrpc:'2.0',id:m.id,error:{code:-32002,message:'HOST_STARTING_NOT_DISPATCHED'}});
    return;
   }
   let r;try{r=await mcp.handle(m);}catch{detach('MCP_HANDLER_FAILURE_UNKNOWN');return;}
   try{diagnostics.metadata=writeDiagnostic(stateDir,'mcp-metadata.ndjson',({at:new Date().toISOString(),method:['initialize','ping','tools/list','tools/call'].includes(m.method)?m.method:'OTHER',tool:m.method==='tools/call'&&['host_status','instance_list','task_events','host_shutdown'].includes(m.params?.name)?m.params.name:undefined,input_shape:m.method==='tools/call'?toolCallShape(m):undefined,tool_is_error:r?.result?.isError===true,response_protocol:r?.result?.protocolVersion,tool_count:r?.result?.tools?.length}),{append:true});}catch{}
   const sent=await write(r);try{onResponse(m,r,sent);}catch{}if(sent&&m.method==='tools/call'&&m.params?.name==='host_shutdown'&&mcp.shutdownRequested&&!r?.result?.isError)shutdownAckDelivered=true;
  })();
  pending.add(p);p.finally(()=>{pending.delete(p);if(shutdownAckDelivered&&mode==='ONLINE')void plannedStop();}).catch(()=>detach('MCP_REQUEST_UNCERTAIN'));
 };
 const rejected = new Map();
 function reportRejectedInput(classification, frameBytes) {
  const sample = rejected.get(classification) ?? {count: 0, next: 1};
  const count = sample.count = Math.min(Number.MAX_SAFE_INTEGER, sample.count + 1);
  rejected.set(classification, sample);
  const fact = {diagnostic: classification, frame_bytes: frameBytes, limit_bytes: DIRECT_STDIN_FRAME_BYTES, count};
  diagnostics.last_input_rejection = fact;
  // Keep the first observation of each class and bounded-rate subsequent samples.
  if (count === sample.next) {
   sample.next *= 2;
   writeDiagnostic(stateDir, 'mcp-metadata.ndjson', {at: new Date().toISOString(), ...fact}, {append: true});
  }
 }
 const reader = createInputReader((line, early) => {
  if (mode === 'STARTING' || mode === 'ONLINE') run(line, early);
 }, reportRejectedInput);
 input.on('data', chunk => {
  if (mode !== 'STARTING' && mode !== 'ONLINE') return;
  reader.feed(chunk, !checkReady());
 });
 function endInput(reason) {
  if (reader.finish()) reason = 'MCP_TRUNCATED_INPUT_UNKNOWN';
  detach(reason);
 }
 input.once('end', () => endInput('MCP_INPUT_EOF_UNKNOWN'));
 input.once('close', () => endInput('MCP_INPUT_CLOSED_UNKNOWN'));
 input.on('error',()=>{reader.finish();detach('MCP_INPUT_ERROR_UNKNOWN');});output.on('error',()=>detach('MCP_OUTPUT_ERROR_UNKNOWN'));
 if(startup){timer=setInterval(checkReady,100);timer.unref();}else record('MCP_CHANNEL_OPEN');
 function attach(opened,handler){
  if(!startup||mode!=='STARTING'||hub||mcp)throw Error('HOST_STARTUP_ATTACH_INVALID');
  hub=opened;mcp=handler;mcp.channelSnapshot=snapshot;record('HOST_AWAITING_PROTECTED_READY');checkReady();
 }
 return{snapshot,detach,attach,plannedStop,settled:()=>Promise.allSettled([...pending,...writes])};
}

