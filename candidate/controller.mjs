import {nativeInputMethods,nativeInputKey,nativeIdEqual,elicitationMode,validateElicitationResponse,inputProjection} from './native-input.mjs';
import {ApprovalPreview} from './approval-preview.mjs';
import {BRIDGE_VERSION} from './config.mjs';
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomUUID} from 'node:crypto';
import {writeBinding,inspectWritePaths,recheckWritePaths,writeThreadParams,requirementProjection,verifyWriteEffective,isRegisteredWriteScope,assertProjectAuthorization,projectAdmission} from './write-policy.mjs';

import {searchBinding,sameSearchBinding,verifySearchSubmit,verifyTextOnlySubmit,searchThreadParams} from './search-policy.mjs';
import {createModelBinding,verifyModelTask,readModelSelection,modelThreadParams,modelTurnParams,verifyEffectiveModel} from './model-policy.mjs';
import {readConnectorGuard,requireConnectorDisabled,bindDirectThreadConfig} from './connector-guard.mjs';
import {restoreScopedAdmission} from './task-turn-policy.mjs';
import {fileIdentity,safeStat,verifyStoredBytes} from './output-integrity.mjs';
import {MAX_EVENT_RECORD_BYTES,MAX_READ_CHUNK_BYTES,MAX_RAW_ARCHIVE_BYTES,MAX_EVENT_ARCHIVE_BYTES,enforceArchiveLimit} from './limits.mjs';
export const canonical = x => JSON.stringify(sort(x));
function sort(x) { return Array.isArray(x) ? x.map(sort) : x && typeof x==='object' ? Object.fromEntries(Object.keys(x).sort().map(k=>[k,sort(x[k])])) : x; }
export const digest = x => createHash('sha256').update(canonical(x)).digest('hex');
const copy=x=>structuredClone(x);
const projectReceipt=t=>t.write_authorization?{write_authorization:copy(t.write_authorization),write_authorization_sha256:digest(t.write_authorization)}:{};
// Keep internal stages out of untrusted Error messages and retain the first
// failing operation if cleanup also fails. No body, stack, or filesystem path.
const failureStages=new WeakMap();
function staged(stage,fn){try{return fn();}catch(e){if(e&&typeof e==='object'&&!failureStages.has(e))failureStages.set(e,stage);throw e;}}
function appendDurable(file,parts,stage){
  let fd,failed=false;
  try{fd=staged(stage+'_OPEN',()=>fs.openSync(file,'a'));for(let i=0;i<parts.length;i++)staged(stage+(i?'_DELIMITER':'_WRITE'),()=>fs.writeFileSync(fd,parts[i]));staged(stage+'_FSYNC',()=>fs.fsyncSync(fd));}
  catch(e){failed=true;throw e;}
  finally{if(fd!==undefined){if(failed){try{fs.closeSync(fd);}catch{}}else staged(stage+'_CLOSE',()=>fs.closeSync(fd));}}
}

const renameWait=new Int32Array(new SharedArrayBuffer(4));
function verifyJournalPreimage(file,previous){
  if(previous){verifyStoredBytes({path:file,...previous});return;}
  try{fs.lstatSync(file);}catch(e){if(e.code==='ENOENT')return;throw e;}
  throw Error('JOURNAL_COMMITTED_BYTES_CHANGED');
}
function replaceJournal(tmp,file,next,previous){
  try{fs.renameSync(tmp,file);return;}catch(first){
    if(process.platform!=='win32'||first.code!=='EPERM'||first.syscall!=='rename')throw first;
    // Windows can refuse replacement while another process has the old file open.
    // Retry the same fsynced bytes only while both file identities still match.
    for(const delay of [20,40,80]){
      Atomics.wait(renameWait,0,0,delay);
      try{verifyStoredBytes({path:tmp,...next});verifyJournalPreimage(file,previous);}catch{throw first;}
      try{fs.renameSync(tmp,file);return;}catch(e){if(e.code!=='EPERM'||e.syscall!=='rename')throw first;}
    }
    throw first;
  }
}

const terminal=new Set(['COMPLETED','FAILED','CANCELLED']);
const active=new Set(['DISPATCHING','RUNNING','WAITING_APPROVAL','STEERING','CANCEL_PENDING','UNKNOWN']);
function check(ok,msg){if(!ok)throw new Error(msg);}
export function exact(a, required, optional=[]) {
  check(a && typeof a==='object' && !Array.isArray(a),'OBJECT_REQUIRED');
  check(required.every(k=>Object.hasOwn(a,k)) && Object.keys(a).every(k=>required.includes(k)||optional.includes(k)),'EXACT_ARGUMENTS_REQUIRED');
}
function id(x){check(typeof x==='string'&&/^[A-Za-z0-9_-]{1,96}$/.test(x)&&!['__proto__','constructor','prototype'].includes(x),'INVALID_ID');return x;}
function text(x){check(typeof x==='string'&&x.length>0&&Buffer.byteLength(x)<=16384,'TEXT_LIMIT');return x;}

// Resource-only observation. Never use systemError as execution/resume admission.
export function resourceThreadInactive(thread,knownTurns=[]){
 if(['idle','notLoaded'].includes(thread?.status?.type))return true;
 if(thread?.status?.type!=='systemError'||!Array.isArray(thread.turns)||!thread.turns.length)return false;
 const ids=thread.turns.map(t=>t?.id);
 return ids.every(x=>typeof x==='string'&&x.length>0)&&new Set(ids).size===ids.length&&thread.turns.every(t=>['completed','failed','interrupted'].includes(t.status))&&knownTurns.every(id=>typeof id==='string'&&ids.includes(id));
}
export class Controller {
  constructor({root, transport, maxParallel=2, timeoutMs=10000,canDispatch=()=>true,onCapacity=null,onThread=null,identity=null,writeScope=null,writeAuthorization=null,projectRegistry=null,projectResumeAllowed=()=>false,searchBinding:search=null,textOnly=false,readOnly=false}) {
    check(fs.lstatSync(root).isDirectory()&&!fs.lstatSync(root).isSymbolicLink(),'UNSAFE_STATE_ROOT');
    this.root=root;this.io=transport;this.maxParallel=maxParallel;this.timeoutMs=timeoutMs;this.canDispatch=canDispatch;this.onCapacity=onCapacity;this.onThread=onThread;this.identity=copy(identity);this.textOnly=textOnly;this.writeScope=writeScope?writeBinding(writeScope):null;this.searchBinding=search?searchBinding(search):null;if(this.searchBinding)check(this.searchBinding.instance_id===identity?.instance_id,'SEARCH_INSTANCE_IDENTITY_MISMATCH');
    this.projectRegistry=projectRegistry;
    this.projectResumeAllowed=projectResumeAllowed;
    this.writeAuthorization=writeAuthorization?copy(writeAuthorization):null;
    if(isRegisteredWriteScope(this.writeScope?.scope_id))assertProjectAuthorization(this.writeScope,transport?.cwd,this.writeAuthorization);
    else check(this.writeAuthorization===null,'PROJECT_SCOPE_AUTHORIZATION_UNEXPECTED');
    this.ready=false;this.halted=false;this.jobs=new Set();this.controlJobs=new Set();this.waiters=new Set();this.lastCommitAt=null;this.committedSeq=0;this.continuationHashes=new Map();
    this.readOnly=readOnly;this.nativeObservations=new Map();this.lock=path.join(root,'writer.lock');if(!readOnly)this.fd=fs.openSync(this.lock,'wx');
    if(!readOnly){fs.writeSync(this.fd,JSON.stringify({pid:process.pid,at:new Date().toISOString()}));fs.fsyncSync(this.fd);}
    this.file=path.join(root,'state.json');
    try {
      if(fs.existsSync(this.file))check(!fs.lstatSync(this.file).isSymbolicLink(),'UNSAFE_STATE_FILE');
      const journal=fs.existsSync(this.file)?fs.readFileSync(this.file):null;
      this.s=journal?JSON.parse(journal):{format:3,seq:0,tasks:{},requests:{}};
      if(journal)this.journalSha256=createHash('sha256').update(journal).digest('hex');
      check(this.s.format===3,'STATE_VERSION_REQUIRES_EXPLICIT_MIGRATION');
      this.s.event_epoch??=randomUUID();this.s.observations??={};this.s.pending_inputs??={};
      for(const t of Object.values(this.s.tasks)){
        if(isRegisteredWriteScope(t.write_scope?.scope_id)||t.write_authorization){
          writeBinding(t.write_scope,t.task_id,t.target_version);
          assertProjectAuthorization(t.write_scope,t.cwd,t.write_authorization);
        }
      }
      for(const ap of [...Object.values(this.s.pending_inputs),...Object.values(this.s.tasks).flatMap(t=>Object.values(t.approvals??{}))])if(['PENDING','SENDING'].includes(ap.state))ap.state='UNKNOWN';
      if(readOnly){this.halted=true;this.controllerClosed=true;this.committedSeq=this.s.seq;for(const t of Object.values(this.s.tasks)){const g=path.join(this.root,'output-gaps',t.task_id+'.json');if(fs.existsSync(g)){const saved=JSON.parse(fs.readFileSync(g));check(saved.task_id===t.task_id,'OUTPUT_GAP_BINDING_CHANGED');this.mergeOutputGap(t,saved.gap);}}return;}
      for(const o of Object.values(this.s.observations))o.state='UNKNOWN_NO_AUTO_RESUBSCRIBE';
      for(const t of Object.values(this.s.tasks)) {
        const gap=path.join(this.root,'output-gaps',t.task_id+'.json');
        if(fs.existsSync(gap)){const st=safeStat(gap);check(st.size<=65536,'OUTPUT_GAP_RECORD_LIMIT');const saved=JSON.parse(fs.readFileSync(gap,'utf8'));check(saved.task_id===t.task_id&&saved.format===1,'OUTPUT_GAP_BINDING_CHANGED');this.mergeOutputGap(t,saved.gap);}
        if(active.has(t.state)){this.markOutputGap(t,'PROCESS_RESTART_NO_REPLAY');t.state='UNKNOWN';t.reason='PROCESS_RESTART_NO_REPLAY';}
      }
      for(const t of Object.values(this.s.tasks)){
        if(t.write_authorization&&!terminal.has(t.state)){t.state='UNKNOWN';t.reason='PROJECT_SCOPE_RESTART_NO_REPLAY';}
        if(t.model_binding&&!terminal.has(t.state)){t.state='UNKNOWN';t.reason='MODEL_BOUND_RESTART_NO_REPLAY';}
        let ordinal=0,pruned=0;const first=t.events[0]?.seq??Infinity,retained=new Map();
        for(const suffix of ['','.late'])for(const e of this.records(t,suffix)){ordinal++;this.s.seq=Math.max(this.s.seq,e.seq);if(e.seq<first)pruned=Math.max(pruned,e.seq);else retained.set(e.seq,{task_seq:e.task_seq??ordinal,event_id:e.event_id??digest({epoch:this.s.event_epoch,task_id:t.task_id,seq:e.seq}),received_at:e.received_at??null});}
        t.event_seq=Math.max(t.event_seq??0,ordinal);t.pruned_through=Math.max(t.pruned_through??0,pruned);for(const e of t.events)Object.assign(e,retained.get(e.seq)??{});
      }
      this.persist();
      this.bindTransport();
    }catch(e){this.close();throw e;}
  }
  assertJournalIntegrity(){
    check(!this.halted,'JOURNAL_HALTED');
    check(typeof this.journalSha256==='string','JOURNAL_COMMIT_UNPROVEN');
    check(!fs.existsSync(this.file+'.next'),'JOURNAL_UPDATE_UNCOMMITTED');
    const st=safeStat(this.file);check(st.size<=8*1024*1024,'JOURNAL_LIMIT');
    check(createHash('sha256').update(fs.readFileSync(this.file)).digest('hex')===this.journalSha256,'JOURNAL_COMMITTED_BYTES_CHANGED');
  }
  persist(){
    check(!this.halted,'JOURNAL_HALTED');
    const tmp=this.file+'.next';let fd;
    try {
      const raw=staged('STATE_SERIALIZE',()=>{const value=JSON.stringify(this.s);check(Buffer.byteLength(value)<=8*1024*1024,'JOURNAL_LIMIT');return value;});
      const sha256=createHash('sha256').update(raw).digest('hex');
      const previous=staged('STATE_VERIFY',()=>{
        if(!this.journalSha256)return null;
        const st=safeStat(this.file);check(st.size<=8*1024*1024,'JOURNAL_LIMIT');
        const proof={bytes:st.size,sha256:this.journalSha256,file_identity:fileIdentity(st)};
        verifyJournalPreimage(this.file,proof);return proof;
      });
      fd=staged('STATE_OPEN',()=>fs.openSync(tmp,'wx'));
      staged('STATE_WRITE',()=>fs.writeFileSync(fd,raw));staged('STATE_FSYNC',()=>fs.fsyncSync(fd));
      const next=staged('STATE_VERIFY',()=>{const st=fs.fstatSync(fd);check(st.size===Buffer.byteLength(raw)&&st.nlink===1,'JOURNAL_STAGED_FILE_CHANGED');return {bytes:st.size,sha256,file_identity:fileIdentity(st)};});
      const closing=fd;fd=undefined;staged('STATE_CLOSE',()=>fs.closeSync(closing));
      staged('STATE_RENAME',()=>replaceJournal(tmp,this.file,next,previous));
      this.journalSha256=sha256;this.committedSeq=this.s.seq;this.lastCommitAt=new Date().toISOString();this.wakeWaiters();
    }catch(e){if(fd!==undefined)try{fs.closeSync(fd);}catch{}this.halted=true;this.ready=false;try{this.wakeWaiters();}catch{}throw e;}
  }
  track(p,{lifecycle=false}={}){const jobs=lifecycle?this.controlJobs:this.jobs;jobs.add(p);p.finally(()=>jobs.delete(p)).catch(()=>{});return p;}
  async idle({includeLifecycle=true}={}){while(this.jobs.size||includeLifecycle&&this.controlJobs.size)await Promise.allSettled([...this.jobs,...(includeLifecycle?this.controlJobs:[])]);}
  bindTransport(){const source=this.io,sourceConnection=source.connectionId;this.previewReview=new ApprovalPreview(this.root,sourceConnection);this.io.onOutcome=record=>{
    // Catalog previews are not execution receipts. Retain outcome identity and
    // counts, never unrelated conversation preview bodies in the RPC journal.
    let audit=record;if(record.method==='thread/list'){const {response,late_response,observed_response,...rest}=record;const r=response??late_response??observed_response;audit={...rest,catalog_response_not_retained:true,...(r?{catalog_response_summary:{data_count:Array.isArray(r.result?.data)?r.result.data.length:null,has_next_cursor:!!r.result?.nextCursor,rpc_error_code:Number.isInteger(r.error?.code)?r.error.code:null}}:{})};}
    if(['config/read','configRequirements/read','hooks/list','mcpServerStatus/list'].includes(record.method)){const{response,late_response,observed_response,...rest}=record;const r=response??late_response??observed_response;audit={...rest,config_response_not_retained:true,...(r?{config_response_summary:{rpc_error_code:Number.isInteger(r.error?.code)?r.error.code:null}}:{})};}
    const newWork=record.state==='CLAIMED'&&['thread/start','thread/resume','turn/start','turn/steer'].includes(record.method);
    if(newWork&&this.rpcAuditFailed)throw Object.assign(Error('RPC_AUDIT_UNAVAILABLE_NOT_SENT'),{dispatch_state:'NOT_SENT'});
    try{const fd=fs.openSync(path.join(this.root,'rpc-outcomes.ndjson'),'a');try{fs.writeFileSync(fd,JSON.stringify(audit)+'\n');fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
    catch(e){this.rpcAuditFailed=true;this.noteFailure('RPC_AUDIT',e);if(newWork)throw Object.assign(Error('RPC_AUDIT_UNAVAILABLE_NOT_SENT'),{dispatch_state:'NOT_SENT'});}
   };this.io.onMessage=(m,raw)=>{if(this.io!==source||this.io.connectionId!==sourceConnection)return;this.observeNativeMessage(m);if(this.halted)return;try{staged('MESSAGE_DISPATCH',()=>this.message(m,raw??null,sourceConnection));}catch(e){this.haltMessageFailure(e,m,raw);}};
   this.io.onDiagnostic=diagnostic=>{const fd=fs.openSync(path.join(this.root,'transport-diagnostics.ndjson'),'a');try{fs.writeFileSync(fd,JSON.stringify({at:new Date().toISOString(),...diagnostic})+'\n');fs.fsyncSync(fd);}finally{fs.closeSync(fd);}};
   this.io.onLost=reason=>{if(this.io!==source||this.io.connectionId!==sourceConnection)return;this.reconnectable=true;this.failClosed(reason);};}
  async handshake(){
    check(!this.controllerClosed,'CONTROLLER_CLOSED');
    if(this.handshakeJob)return this.handshakeJob;
    const job=this.performHandshake();this.handshakeJob=job;
    try{return await job;}finally{if(this.handshakeJob===job)this.handshakeJob=null;}
  }
  async performHandshake(){
    if(this.ready)return {state:'CONTROL_ONLY_READY'};
    check(!this.halted,'JOURNAL_HALTED');
    if(this.textOnly)check(!this.initClaim&&typeof this.io.afterInitialize==='function','TEXT_ONLY_POLICY_UNCONFIRMED');
    if(this.initClaim&&this.reconnectable){check(!this.writeAuthorization,'PROJECT_SCOPE_RESTART_NO_REPLAY');check(typeof this.io.fresh==='function','NO_SAFE_RECONNECT_FACTORY');await this.idle({includeLifecycle:false});check(!this.io.channel||this.io.exit,'OWNED_PROCESS_EXIT_NOT_CONFIRMED');await this.io.close();const old=this.io,next=await old.fresh();
      this.retiredTaskResources??=new Set();for(const t of Object.values(this.s.tasks)){const p=t.execution_identity?.process,x=old.exit?.process;if(p&&x&&p.pid===x.pid&&p.started_ticks===x.started_ticks)this.retiredTaskResources.add(t.task_id);}
      for(const [thread,f]of this.resourceActivity??[])if(f.connection_id===old.connectionId)this.resourceActivity.delete(thread);
      this.io=next;this.bindTransport();this.initClaim=false;this.reconnectable=false;}
    check(!this.initClaim,'INITIALIZE_ALREADY_CLAIMED');this.initClaim=true;
    let startupStage='INITIALIZE_RPC';try{
    if(this.io.prepareInitialize)await this.io.prepareInitialize();
    const result=await this.io.rpc('initialize',{clientInfo:{name:'ExampleBridge_direct_codex_mcp',version:BRIDGE_VERSION},capabilities:{experimentalApi:!!(this.writeScope||this.searchBinding)}},this.timeoutMs);
    startupStage='INITIALIZED_NOTIFY';this.io.notify('initialized',{});
    startupStage='POST_INITIALIZE_ADMISSION';
    if((this.writeScope||this.searchBinding)&&!this.io.afterInitialize)restoreScopedAdmission(this.io,this.io.cwd,this.writeScope,this.searchBinding,this.writeAuthorization);
    await this.io.afterInitialize?.();
    if(this.textOnly)check(this.io.textOnlyPolicy?.sandbox_mode==='read-only'&&this.io.textOnlyPolicy.web_search==='disabled','TEXT_ONLY_POLICY_UNCONFIRMED');
    check(!this.io.closed&&!this.halted,'INITIALIZATION_CONNECTION_LOST');
    startupStage='POST_INITIALIZE_IDENTITY';
    if(this.identity){const facts=this.io.identity?.();check(Number.isInteger(facts?.pid)&&facts.pid>0&&typeof facts.started_ticks==='string'&&facts.started_ticks.length>0&&typeof facts.started_at==='string'&&Number.isFinite(Date.parse(facts.started_at)),'PROCESS_IDENTITY_NOT_PROVEN');this.identity.process=copy(facts);}
    this.ready=true;this.schedule();
    return {state:'CONTROL_ONLY_READY',initialize:result};
    }catch(error){try{this.io.recordStartupFailure?.(startupStage,error);}catch{}throw error;}
  }
  task(key){id(key);check(Object.hasOwn(this.s.tasks,key),'TASK_NOT_FOUND');return this.s.tasks[key];}
  view(t){const reviewReads=new Map(),observation=t.observation_id?this.s.observations[t.observation_id]:null;const uncertain=observation&&!t.binding_confirmed;return copy({identity:t.execution_identity??this.identity,task_id:t.task_id,cwd:t.cwd,target_version:t.target_version,origin:t.origin??'mcp_submit',observation_id:t.observation_id??null,control_allowed:t.origin!=='observed_external',storage_halted:this.halted||t.storage_halted===true,native_observation:this.nativeObservations.get(t.task_id)??null,state:uncertain?'UNKNOWN':t.state,reason:uncertain?(observation?.state??'JOURNAL_HALTED'):t.reason??null,wait_kind:t.state==='UNKNOWN'?null:t.wait_kind??null,thread_id:t.thread_id,session_id:t.session_id??null,turn_id:t.turn_id,result_id:t.result_ref?.sha256??null,result_ref:t.result_ref??null,event_cursor:this.s.seq,event_epoch:this.s.event_epoch,last_commit_at:this.lastCommitAt,event_file:path.join(this.root,'event-continuations',t.task_id+'.ndjson'),approvals:Object.values(t.approvals).filter(a=>!['ANSWERED','RESOLVED'].includes(a.state)).map(a=>inputProjection(a,{task:t,connection:this.io?.connectionId,closed:!this.ready||this.io?.closed||this.halted||this.observationInputOnly(a,t),reviewContext:this.previewReview?.review(a,t,{connection:this.io?.connectionId,ready:this.ready&&!this.halted&&!this.io?.closed,event_epoch:this.s.event_epoch,reads:reviewReads})})),effective:t.effective??null,write_scope:t.write_scope??null,...projectReceipt(t),model_binding:t.model_binding??null,search_mode:t.search_binding?.search_mode??(t.policy_receipt?.task_turn?.config?.web_search==='disabled'?'disabled':null),search_binding:t.search_binding??null,policy_receipt:t.policy_receipt??null});}
  status(){return {ready:this.ready,halted:this.halted,...(this.textOnly?{text_only_policy:this.ready?copy(this.io.textOnlyPolicy):null}:{}),approvals:Object.values(this.s.pending_inputs).filter(a=>!['ANSWERED','RESOLVED'].includes(a.state)).map(a=>inputProjection(a,{connection:this.io?.connectionId,closed:!this.ready||this.io?.closed||this.halted||this.observationInputOnly(a,null),reviewContext:this.previewReview?.review(a,null,{connection:this.io?.connectionId,ready:this.ready&&!this.halted&&!this.io?.closed,event_epoch:this.s.event_epoch})})),tasks:Object.values(this.s.tasks).map(t=>({task_id:t.task_id,target_version:t.target_version,state:t.observation_id&&this.s.observations[t.observation_id]&&!t.binding_confirmed?'UNKNOWN':t.state,origin:t.origin??'mcp_submit'})),observations:Object.values(this.s.observations).map(o=>this.observationView(o)),event_epoch:this.s.event_epoch,observed_at:new Date().toISOString(),transport_diagnostic:this.io?.diagnostics?.()??null,intermediateInferenceAgents:0};}
  async guardStatus(a){exact(a,[]);check(this.ready&&!this.halted,'DIRECT_CONNECTION_UNAVAILABLE');return readConnectorGuard(this.io,this.io.cwd,this.identity?.process);}
  query(a){exact(a,['task_id']);return this.view(this.task(a.task_id));}
  *records(t,suffix='',onChunk=null){
    const file=path.join(this.root,'event-continuations',t.task_id+suffix+'.ndjson');
    if(!fs.existsSync(file))return;
    check(!fs.lstatSync(file).isSymbolicLink(),'UNSAFE_EVENT_FILE');
    const fd=fs.openSync(file,'r'),buf=Buffer.alloc(65536);let parts=[],pending=0;
    try{let n;while((n=fs.readSync(fd,buf,0,buf.length,null))>0){const chunk=buf.subarray(0,n);onChunk?.(chunk);let pos=0;
      while(pos<n){const at=chunk.indexOf(10,pos),end=at<0?n:at,part=chunk.subarray(pos,end);pending+=part.length;check(pending<=MAX_EVENT_RECORD_BYTES,'EVENT_FRAME_LIMIT');if(part.length)parts.push(Buffer.from(part));
       if(at>=0){if(pending){const line=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(parts,pending));yield JSON.parse(line);}parts=[];pending=0;}pos=at<0?n:at+1;}}
     check(pending===0,'TRUNCATED_EVENT_CONTINUATION_UNKNOWN');}finally{fs.closeSync(fd);}
  }
  events(a){
    exact(a,['task_id','after'],['limit','wait_ms','expected_epoch']);this.task(a.task_id);check(Number.isSafeInteger(a.after)&&a.after>=0,'CURSOR_INVALID');check(Number.isInteger(a.limit??50)&&(a.limit??50)>0&&(a.limit??50)<=100,'PAGE_LIMIT');check(Number.isInteger(a.wait_ms??0)&&(a.wait_ms??0)>=0&&(a.wait_ms??0)<=1000,'WAIT_LIMIT');if(a.expected_epoch!==undefined)check(typeof a.expected_epoch==='string'&&a.expected_epoch.length<=128,'EPOCH_INVALID');
    const first=this.eventSnapshot(a);if(!a.wait_ms||this.returnEventsNow(first))return first;
    return new Promise((resolve,reject)=>{let timer,done=false;const cleanup=()=>{done=true;clearTimeout(timer);this.waiters.delete(wake);};const finish=force=>{if(done)return;try{const r=this.eventSnapshot(a);if(!force&&!this.returnEventsNow(r))return;cleanup();resolve(r);}catch(e){cleanup();reject(e);}};const wake=()=>finish(false);this.waiters.add(wake);timer=setTimeout(()=>finish(true),a.wait_ms);wake();});
  }
  eventContext(t){
    return copy({execution_identity:t.execution_identity??this.identity,thread_id:t.thread_id??null,session_id:t.session_id??null,turn_id:t.turn_id??null,source_connection_id:this.io?.connectionId??null,target_version:t.target_version,origin:t.origin??'mcp_submit'});
  }
  appendHash(t,suffix,file,proofField='event_integrity'){
    let current=this.continuationHashes.get(file);
    if(!current){
      current={hash:createHash('sha256'),bytes:0};
      if(fs.existsSync(file)){
        const proof=t[proofField]?.[suffix||'main'];check(proof,'LEGACY_CONTINUATION_REQUIRES_EXPLICIT_VALIDATION');
        if(proof.file_identity)check(canonical(fileIdentity(safeStat(file)))===canonical(proof.file_identity),'OUTPUT_FILE_REPLACED');
        const fd=fs.openSync(file,'r'),buf=Buffer.alloc(65536);try{let n;while((n=fs.readSync(fd,buf,0,buf.length,null))>0){current.hash.update(buf.subarray(0,n));current.bytes+=n;}}finally{fs.closeSync(fd);}
        check(current.bytes===proof.bytes&&current.hash.copy().digest('hex')===proof.sha256,'CONTINUATION_CHANGED_NO_APPEND');
      }
      this.continuationHashes.set(file,current);
    }
    if(fs.existsSync(file)&&current.file_identity)check(canonical(fileIdentity(safeStat(file)))===canonical(current.file_identity),'OUTPUT_FILE_REPLACED');
    check(!fs.existsSync(file)||fs.statSync(file).size===current.bytes,'CONTINUATION_SIZE_CHANGED_NO_APPEND');
    return current;
  }
  durableEventPage(t,after,limit){
    // Bind to trusted phase ranges committed by event(), not identities copied
    // from the file being inspected. Early queued phases may explicitly be null.
    const bindings=t.event_bindings;
    check(Array.isArray(bindings)&&bindings.length&&bindings[0].from_task_seq===1,'DURABLE_PHASE_LEDGER_UNAVAILABLE');
    for(let i=0;i<bindings.length;i++)check(Number.isSafeInteger(bindings[i].from_task_seq)&&Number.isSafeInteger(bindings[i].from_seq)&&(!i||bindings[i].from_task_seq>bindings[i-1].from_task_seq&&bindings[i].from_seq>bindings[i-1].from_seq),'DURABLE_PHASE_LEDGER_INVALID');
    check(bindings.at(-1).from_task_seq<=(t.event_seq??0),'DURABLE_PHASE_LEDGER_INCOMPLETE');
    let manifest=null;
    if(t.result_ref){
      const raw=fs.readFileSync(t.result_ref.path);check(raw.length===t.result_ref.bytes&&createHash('sha256').update(raw).digest('hex')===t.result_ref.sha256,'RESULT_ANCHOR_CHANGED');
      manifest=JSON.parse(raw);check(manifest.task_id===t.task_id&&manifest.target_version===t.target_version&&manifest.thread_id===t.thread_id&&manifest.session_id===(t.session_id??null)&&manifest.turn_id===t.turn_id,'RESULT_BINDING_CHANGED');
      if(t.write_authorization)check(manifest.write_authorization_sha256===digest(t.write_authorization),'RESULT_PROJECT_AUTHORIZATION_CHANGED');
    }
    const rows=[];let ordinal=0,previous=-1,bindingIndex=0,more=false;
    for(const suffix of ['','.late']){
      const file=path.join(this.root,'event-continuations',t.task_id+suffix+'.ndjson'),proof=t.event_integrity?.[suffix||'main'];
      if(!fs.existsSync(file)){check(!proof,'DURABLE_CONTINUATION_MISSING');continue;}
      check(proof,'DURABLE_INTEGRITY_ANCHOR_UNAVAILABLE');const h=createHash('sha256');let bytes=0;
      for(const e of this.records(t,suffix,chunk=>{h.update(chunk);bytes+=chunk.length;})){
        check(Number.isSafeInteger(e.seq)&&e.seq>previous&&e.seq<=this.committedSeq,'DURABLE_EVENT_ORDER_OR_UNCOMMITTED_TAIL');previous=e.seq;ordinal++;
        check(e.task_id===t.task_id&&e.event_epoch===this.s.event_epoch&&e.task_seq===ordinal&&e.event_id===digest({epoch:this.s.event_epoch,task_id:t.task_id,seq:e.seq}),'DURABLE_EVENT_IDENTITY_OR_GAP_UNKNOWN');
        while(bindingIndex+1<bindings.length&&bindings[bindingIndex+1].from_task_seq<=ordinal)bindingIndex++;
        const binding=bindings[bindingIndex];
        if(binding.from_task_seq===ordinal)check(binding.from_seq===e.seq,'DURABLE_PHASE_BOUNDARY_CHANGED');
        const context={execution_identity:e.execution_identity,thread_id:e.thread_id??null,session_id:e.session_id??null,turn_id:e.turn_id??null,source_connection_id:e.source_connection_id??null,target_version:e.target_version,origin:e.origin??'mcp_submit'};
        check(canonical(context)===canonical(binding.context),'DURABLE_EXECUTION_OR_SESSION_BINDING_CHANGED');
        if(!e.method.startsWith('bridge/')){
          if(e.params?.threadId!=null)check(e.params.threadId===context.thread_id,'DURABLE_PAYLOAD_THREAD_CHANGED');
          const payloadTurn=e.params?.turnId??e.params?.turn?.id;if(payloadTurn!=null)check(payloadTurn===context.turn_id,'DURABLE_PAYLOAD_TURN_CHANGED');
        }
        if(e.seq>after){if(rows.length<limit)rows.push({seq:e.seq,task_seq:e.task_seq,event_id:e.event_id,received_at:e.received_at,event_epoch:e.event_epoch,...copy(context),method:e.method,artifact_path:file});else more=true;}
      }
      const actual=h.digest('hex');check(bytes===proof.bytes&&actual===proof.sha256,'DURABLE_CONTINUATION_CONTENT_CHANGED');
      if(!suffix&&manifest)check(path.resolve(manifest.events.path)===path.resolve(file)&&manifest.events.bytes===bytes&&manifest.events.sha256===actual,'TERMINAL_EVENT_MANIFEST_CHANGED');
    }
    check(ordinal===(t.event_seq??0),'DURABLE_EVENT_TAIL_INCOMPLETE_UNKNOWN');
    return {rows,more};
  }
  eventSnapshot(a){
    const t=this.task(a.task_id),view=this.view(t),mismatch=a.expected_epoch!==undefined&&a.expected_epoch!==this.s.event_epoch,cacheGap=!mismatch&&a.after<(t.pruned_through??0);
    let rows=mismatch?[]:t.events.filter(e=>e.seq>a.after&&e.seq<=this.committedSeq).slice(0,a.limit??50),gap=cacheGap,recovered=false,durableMore=null,recoveryError=null;
    if(cacheGap){try{const page=this.durableEventPage(t,a.after,a.limit??50);rows=page.rows;durableMore=page.more;gap=false;recovered=true;}catch{rows=[];recoveryError='DURABLE_CONTINUATION_UNVERIFIED';}}
    const kind=mismatch?'EPOCH_MISMATCH':view.state==='UNKNOWN'||recoveryError?'UNKNOWN':rows.length?'EVENTS':terminal.has(view.state)?'TERMINAL':view.state==='WAITING_APPROVAL'?'WAITING':'HEARTBEAT';
    return {task_id:t.task_id,identity:view.identity,origin:view.origin,observation_id:view.observation_id,target_version:t.target_version,thread_id:t.thread_id,session_id:t.session_id??null,turn_id:t.turn_id,state:mismatch||recoveryError?'UNKNOWN':view.state,reason:mismatch?'CURSOR_EPOCH_MISMATCH':recoveryError??view.reason,wait_kind:view.wait_kind,events:copy(rows),next:rows.at(-1)?.seq??a.after,more:!mismatch&&(durableMore??t.events.some(e=>e.seq>(rows.at(-1)?.seq??a.after)&&e.seq<=this.committedSeq)),cursor_gap:gap||mismatch,cache_gap_detected:cacheGap,continuation_recovered:recovered,pruned_through:t.pruned_through??0,event_epoch:this.s.event_epoch,epoch_checked:a.expected_epoch!==undefined,result_ref:view.result_ref,delivery:{id:randomUUID(),kind,observed_at:new Date().toISOString(),last_fsync_commit_at:this.lastCommitAt,source_connection_id:this.io?.connectionId??null,cli_event_received:rows.some(e=>!e.method.startsWith('bridge/'))},complete_event_file:path.join(this.root,'event-continuations',t.task_id+'.ndjson'),late_event_file:path.join(this.root,'event-continuations',t.task_id+'.late.ndjson'),reader:'existing readonly File MCP'};
  }
  returnEventsNow(r){return r.events.length>0||r.cursor_gap||['UNKNOWN','EPOCH_MISMATCH','TERMINAL'].includes(r.delivery.kind);}
  wakeWaiters(){for(const fn of [...this.waiters])fn();}
  observationView(o){return copy({observation_id:o.observation_id,thread_id:o.thread_id,session_id:o.session_id,cwd:o.cwd,state:o.state,coverage_complete:o.state==='SUBSCRIBED'&&!o.coverage_gap,thread_status:o.thread_status??null,task_ids:o.task_ids??[],identity:o.identity,source_connection_id:o.source_connection_id,observed_at:o.observed_at,control_allowed:false});}
  async observeSession(b,{rejoin=false}={}){
    check(this.ready,'OBSERVATION_REQUIRES_CONNECTED_INSTANCE');id(b.thread_id);id(b.session_id);
    const expected=b.process??this.identity?.process,verify=()=>{const actual=this.io.identity?.();check(Number.isInteger(expected?.pid)&&typeof expected.started_ticks==='string'&&expected.started_ticks.length>0&&actual?.pid===expected.pid&&actual.started_ticks===expected.started_ticks,'OBSERVATION_BACKEND_GENERATION_UNPROVEN');};verify();
    const observation_id=digest({identity:this.identity,thread_id:b.thread_id,session_id:b.session_id});const old=this.s.observations[observation_id];if(old?.state==='SUBSCRIBED')return this.observationView(old);if(old)check(rejoin&&old.state==='PAUSED_FOR_NATIVE_WINDOW','OBSERVATION_UNKNOWN_NO_AUTO_RETRY');
    const o=old??{observation_id,thread_id:b.thread_id,session_id:b.session_id,cwd:b.cwd,identity:copy(this.identity),source_connection_id:this.io?.connectionId??null,task_ids:[],coverage_gap:false,gap_revision:0};o.state='REGISTERING';o.observed_at=new Date().toISOString();this.s.observations[observation_id]=o;this.persist();
    try{const r=await this.io.rpc('thread/resume',{threadId:b.thread_id,excludeTurns:true},this.timeoutMs);check(r.thread?.id===b.thread_id&&r.thread.sessionId===b.session_id,'OBSERVATION_SESSION_MISMATCH');check(path.resolve(r.cwd??r.thread.cwd??b.cwd)===path.resolve(b.cwd),'OBSERVATION_CWD_MISMATCH');check(this.ready&&!this.io.closed,'OBSERVATION_CONNECTION_LOST');verify();o.state='SUBSCRIBED';o.thread_status=copy(r.thread.status??null);if(r.thread.status?.type==='active'&&!o.task_ids.length)this.observationGap(o,'ACTIVE_ON_SUBSCRIBE');for(const key of o.task_ids)this.s.tasks[key].binding_confirmed=true;o.observed_at=new Date().toISOString();this.persist();return this.observationView(o);}
    catch{ o.state='UNKNOWN_NO_REPLAY';o.observed_at=new Date().toISOString();this.persist();throw new Error('OBSERVATION_SUBSCRIPTION_UNKNOWN_NO_REPLAY'); }
  }
  observationFor(thread){return Object.values(this.s.observations).find(o=>o.thread_id===thread&&['REGISTERING','SUBSCRIBED'].includes(o.state));}
  observationGap(o,reason){o.coverage_gap=true;o.gap_revision=(o.gap_revision??0)+1;o.last_gap_reason=reason;}
  pauseObservation(thread){for(const o of Object.values(this.s.observations))if(o.thread_id===thread&&o.state==='SUBSCRIBED'){o.state='PAUSED_FOR_NATIVE_WINDOW';this.observationGap(o,'OWNED_WINDOW_PAUSE');o.observed_at=new Date().toISOString();}this.persist();}
  observedTurn(o,turn){id(turn);const task_id='obs-'+digest({observation_id:o.observation_id,turn_id:turn}).slice(0,48);let t=this.s.tasks[task_id];if(t)return t;t={task_id,cwd:o.cwd,domain:fs.realpathSync(o.cwd).replaceAll('\\','/').toLowerCase().replace(/\/$/,''),target_version:null,origin:'observed_external',observation_id:o.observation_id,binding_confirmed:o.state==='SUBSCRIBED',execution_identity:copy(o.identity),state:'RUNNING',thread_id:o.thread_id,session_id:o.session_id,turn_id:turn,events:[],approvals:{},operations:[],result:null};this.s.tasks[task_id]=t;o.task_ids.push(task_id);return t;}
  captureAnchor(t){return {connection_id:this.io?.connectionId??null,event_epoch:this.s.event_epoch,event_seq:this.s.seq,task_seq:t.event_seq??0,thread_id:t.thread_id??null,session_id:t.session_id??null,turn_id:t.turn_id??null};}
  beginOutputCapture(t){
    check(!t.output_capture,'OUTPUT_CAPTURE_ALREADY_STARTED');
    t.output_capture={format:1,state:'COLLECTING',start:this.captureAnchor(t),gaps:[],end:null};
  }
  mergeOutputGap(t,gap){
    t.output_capture??={format:1,state:'UNKNOWN',start:null,gaps:[],end:null};
    const c=t.output_capture;c.gaps??=[];
    if(!c.gaps.some(g=>g.reason===gap.reason&&g.anchor?.connection_id===gap.anchor?.connection_id)&&c.gaps.length<16)c.gaps.push(copy(gap));
    c.state='INCOMPLETE';
  }
  markOutputGap(t,reason){
    const gap={reason:/^[A-Z0-9_]+$/.test(reason)?reason:'OUTPUT_CAPTURE_FAILURE',anchor:this.captureAnchor(t),events:copy(t.event_integrity?.main??null),raw_events:copy(t.raw_integrity?.main??null)};
    this.mergeOutputGap(t,gap);
    // A separate first-gap fact survives a failed main journal commit. Never
    // replace it. If both writes fail, restart still treats active work as gapped.
    let fd;try{const dir=path.join(this.root,'output-gaps');fs.mkdirSync(dir,{recursive:true});const st=fs.lstatSync(dir);check(st.isDirectory()&&!st.isSymbolicLink()&&path.resolve(fs.realpathSync.native(dir)).toLowerCase()===path.resolve(dir).toLowerCase(),'OUTPUT_GAP_DIRECTORY_REDIRECTED');fd=fs.openSync(path.join(dir,t.task_id+'.json'),'wx');fs.writeFileSync(fd,JSON.stringify({format:1,task_id:t.task_id,target_version:t.target_version,gap})+'\n');fs.fsyncSync(fd);}catch(e){if(e.code!=='EEXIST')t.output_capture.gap_record_error=['EACCES','EPERM','ENOSPC','EIO'].includes(e.code)?e.code:'GAP_RECORD_WRITE_FAILED';}finally{if(fd!==undefined)try{fs.closeSync(fd);}catch{t.output_capture.gap_record_error='GAP_RECORD_CLOSE_FAILED';}}
  }
  captureView(t){return copy(t.output_capture??{format:1,state:'UNKNOWN',start:null,end:null,gaps:[{reason:'LEGACY_CONTINUITY_NOT_RECORDED',anchor:null}]});}
  preThreadRawAbsence(t,artifacts){
    if(t.dispatch?.model_turn!=='NOT_SENT'||!artifacts.terminal||!artifacts.events)return null;
    return {reason:'RECORDED_MODEL_TURN_NOT_SENT',native_turn_submitted:false,task_id:t.task_id,target_version:t.target_version,no_empty_artifact_created:true};
  }
  artifactInspection(t){
    const artifacts={},errors={},not_expected={};
    for(const kind of ['terminal','events','raw_events']){
      try{const a=(t.result_ref?this.resultArtifacts(t,kind):this.partialArtifacts(t,kind))[kind];if(!a){errors[kind]='OUTPUT_ARTIFACT_NOT_RECORDED';continue;}verifyStoredBytes(a);artifacts[kind]=a;}
      catch(e){errors[kind]=/^[A-Z0-9_]+$/.test(e.code??e.message)?(e.code??e.message):'OUTPUT_ARTIFACT_UNREADABLE';}
    }
    if(errors.raw_events==='OUTPUT_ARTIFACT_NOT_RECORDED'&&Object.keys(errors).length===1){
      try{const proof=this.preThreadRawAbsence(t,artifacts);if(proof){delete errors.raw_events;not_expected.raw_events=proof;}}catch(e){errors.raw_events=/^[A-Z0-9_]+$/.test(e.code??e.message)?(e.code??e.message):'RAW_ABSENCE_UNVERIFIED';}
    }
    return {artifacts,errors,not_expected};
  }
  outputFacts(t,inspection){
    const capture=this.captureView(t),complete=!this.halted&&terminal.has(t.state)&&!!t.result_ref&&capture.state==='COMPLETE'&&capture.gaps.length===0&&['terminal','events','raw_events'].every(k=>inspection.artifacts[k]);
    return {terminal_known:terminal.has(t.state),terminal_observation:t.terminal_observation??null,native_observation:copy(this.nativeObservations.get(t.task_id)??null),output_complete:!!complete,output_capture:capture};
  }
  resultArtifacts(t,onlyKind=null){
    check(t.result_ref&&typeof t.result_ref.path==='string','RESULT_NOT_AVAILABLE');
    const norm=p=>path.resolve(p).replaceAll('\\','/').replace(/^\/\/\?\//,'').toLowerCase();
    const safeFile=(file,dir)=>{
      check(typeof file==='string'&&norm(path.dirname(file))===norm(dir),'OUTPUT_PATH_OUTSIDE_BOUND_DIRECTORY');
      const st=fs.lstatSync(file);check(st.isFile()&&!st.isSymbolicLink()&&st.nlink===1,'OUTPUT_FILE_UNSAFE');
      check(norm(fs.realpathSync.native(file))===norm(file),'OUTPUT_PATH_REDIRECTED');return st;
    };
    const receiptDir=path.join(this.root,'terminal-receipts'),prefix=t.task_id+'-'+t.target_version+'-';
    const resultName=path.basename(t.result_ref.path);
    check(resultName.startsWith(prefix+'result-')&&/^\d+\.json$/.test(resultName.slice((prefix+'result-').length)),'RESULT_NAME_MISMATCH');
    const rs=safeFile(t.result_ref.path,receiptDir);check(rs.size<=1048576&&rs.size===t.result_ref.bytes,'RESULT_MANIFEST_CHANGED');verifyStoredBytes(t.result_ref);
    const raw=fs.readFileSync(t.result_ref.path);check(createHash('sha256').update(raw).digest('hex')===t.result_ref.sha256,'RESULT_MANIFEST_CHANGED');
    const m=JSON.parse(raw);check(m.task_id===t.task_id&&m.target_version===t.target_version&&m.thread_id===t.thread_id&&m.session_id===(t.session_id??null)&&m.turn_id===t.turn_id&&canonical(m.identity)===canonical(t.execution_identity??this.identity),'RESULT_BINDING_CHANGED');
    if(t.write_authorization)check(m.write_authorization_sha256===digest(t.write_authorization),'RESULT_PROJECT_AUTHORIZATION_CHANGED');
    if(t.output_capture?.state==='COMPLETE')check(canonical(m.output_capture)===canonical(t.output_capture),'OUTPUT_CAPTURE_SEAL_MISMATCH');
    const terminalName=path.basename(m.terminal?.path??'');check(terminalName.startsWith(prefix)&&/^\d+\.json$/.test(terminalName.slice(prefix.length)),'TERMINAL_NAME_MISMATCH');
    const expected={terminal:path.join(receiptDir,terminalName),events:path.join(this.root,'event-continuations',t.task_id+'.ndjson'),raw_events:path.join(this.root,'raw-events',t.task_id+'.ndjson')};
    const artifacts={};
    for(const kind of ['terminal','events','raw_events']){
      if(onlyKind&&kind!==onlyKind)continue;
      const v=m[kind];if(!v){check(kind==='raw_events','RESULT_ARTIFACT_MISSING');continue;}
      check(typeof v.sha256==='string'&&/^[0-9a-f]{64}$/.test(v.sha256)&&norm(v.path)===norm(expected[kind]),'RESULT_ARTIFACT_BINDING_CHANGED');
      const st=safeFile(v.path,path.dirname(expected[kind]));const bytes=v.bytes??st.size;
      check(Number.isSafeInteger(bytes)&&bytes>=0&&st.size===bytes,'RESULT_ARTIFACT_SIZE_CHANGED');
      artifacts[kind]={path:v.path,bytes,sha256:v.sha256,...(v.file_identity?{file_identity:v.file_identity}:{})};
    }
    return artifacts;
  }
  partialArtifacts(t,onlyKind=null){
    check(!t.result_ref,'PARTIAL_OUTPUT_NOT_AVAILABLE');const result={};
    const norm=p=>path.resolve(p).replaceAll('\\','/').replace(/^\/\/\?\//,'').toLowerCase();
    for(const [kind,dir,proof] of [['events','event-continuations',t.event_integrity?.main],['raw_events','raw-events',t.raw_integrity?.main]]){
      if(onlyKind&&kind!==onlyKind)continue;
      if(!proof)continue;check(Number.isSafeInteger(proof.bytes)&&proof.bytes>=0&&/^[0-9a-f]{64}$/.test(proof.sha256??''),'PARTIAL_OUTPUT_ANCHOR_INVALID');
      const file=path.join(this.root,dir,t.task_id+'.ndjson'),st=fs.lstatSync(file);check(st.isFile()&&!st.isSymbolicLink()&&st.nlink===1&&st.size>=proof.bytes,'PARTIAL_OUTPUT_FILE_UNSAFE');
      check(norm(fs.realpathSync.native(file))===norm(file),'OUTPUT_PATH_REDIRECTED');result[kind]={path:file,bytes:proof.bytes,sha256:proof.sha256,prefix:true,uncommitted_tail_bytes:st.size-proof.bytes,...(proof.file_identity?{file_identity:proof.file_identity}:{})};
    }
    return result;
  }
  result(a){exact(a,['task_id','target_version']);const t=this.task(a.task_id);check(t.target_version===a.target_version,'VERSION_MISMATCH');const inspected=this.artifactInspection(t);return {task_id:t.task_id,target_version:t.target_version,state:terminal.has(t.state)?t.state:t.state,result_id:t.result_ref?.sha256??null,result:t.result_ref??null,...projectReceipt(t),artifact_available:Object.keys(inspected.artifacts).length>0&&(!t.result_ref||Object.keys(inspected.errors).length===0),...this.outputFacts(t,inspected),artifact_errors:inspected.errors,artifact_not_expected:inspected.not_expected,artifacts:Object.fromEntries(Object.entries(inspected.artifacts).map(([k,v])=>[k,{bytes:v.bytes,sha256:v.sha256,stored_bytes_verified:true,uncommitted_tail_bytes:v.uncommitted_tail_bytes??0}])),reader:'task_output_read or existing readonly File MCP',protocolCompletionOnly:true};}
  readOutput(a){
    exact(a,['task_id','target_version','artifact','offset_bytes','limit_bytes'],['expected_sha256']);
    const t=this.task(a.task_id);check(t.target_version===a.target_version,'VERSION_MISMATCH');
    check(['terminal','events','raw_events'].includes(a.artifact),'OUTPUT_ARTIFACT_KIND_INVALID');
    check(Number.isSafeInteger(a.offset_bytes)&&a.offset_bytes>=0&&Number.isInteger(a.limit_bytes)&&a.limit_bytes>0&&a.limit_bytes<=MAX_READ_CHUNK_BYTES,'OUTPUT_RANGE_INVALID');
    if(a.expected_sha256!==undefined)check(typeof a.expected_sha256==='string'&&/^[0-9a-f]{64}$/.test(a.expected_sha256),'OUTPUT_EXPECTED_HASH_REQUIRED');
    const artifact=(t.result_ref?this.resultArtifacts(t,a.artifact):this.partialArtifacts(t,a.artifact))[a.artifact];check(artifact&&(a.expected_sha256===undefined||artifact.sha256===a.expected_sha256),'OUTPUT_ARTIFACT_HASH_BINDING_MISMATCH');
    check(a.offset_bytes<=artifact.bytes,'OUTPUT_OFFSET_OUT_OF_RANGE');
    const chunk=verifyStoredBytes(artifact,{offset:a.offset_bytes,limit:a.limit_bytes}),size=chunk.length,inspected=this.artifactInspection(t);
    const end=a.offset_bytes+size;return {task_id:t.task_id,target_version:t.target_version,thread_id:t.thread_id,session_id:t.session_id??null,turn_id:t.turn_id,...this.outputFacts(t,inspected),artifact_complete:true,uncommitted_tail_bytes:artifact.uncommitted_tail_bytes??0,artifact_errors:inspected.errors,artifact_not_expected:inspected.not_expected,artifact:a.artifact,total_bytes:artifact.bytes,sha256:artifact.sha256,offset_bytes:a.offset_bytes,chunk_bytes:size,chunk_sha256:createHash('sha256').update(chunk).digest('hex'),content_base64:chunk.toString('base64'),next_offset_bytes:end<artifact.bytes?end:null,eof:end===artifact.bytes,eof_scope:'SELECTED_STORED_ARTIFACT_ONLY'};
  }
  event(t,method,params,rawFrame=null,sourceConnection=this.io?.connectionId){
    check(!this.halted,'JOURNAL_HALTED');check(!t.storage_halted,'TASK_OUTPUT_HALTED');
    try{return this.appendEvent(t,method,params,rawFrame,sourceConnection);}catch(error){this.haltMessageFailure(error,null,rawFrame,t,'EVENT_APPEND');throw error;}
  }
  appendEvent(t,method,params,rawFrame=null,sourceConnection=this.io?.connectionId){
    if(!method.startsWith('bridge/')&&rawFrame===null&&!terminal.has(t.state))this.markOutputGap(t,'OUTPUT_RAW_FRAME_NOT_RECORDED');
    // Prepare both append plans before writing either stream. Identical native
    // frames remain distinct events; their bodies are not deduplication keys.
    const plan=staged('EVENT_PREPARE',()=>{
      const seq=this.s.seq+1,received_at=new Date().toISOString(),context={...this.eventContext(t),source_connection_id:sourceConnection},suffix=terminal.has(t.state)?'.late':'';
      const e={seq,task_seq:(t.event_seq??0)+1,event_id:digest({epoch:this.s.event_epoch,task_id:t.task_id,seq}),event_epoch:this.s.event_epoch,received_at,task_id:t.task_id,...context,method,params:copy(params)};
      let native=null;
      if(rawFrame!==null){
        check(Buffer.isBuffer(rawFrame),'RAW_FRAME_TYPE_INVALID');
        const dir=path.join(this.root,'raw-events');fs.mkdirSync(dir,{recursive:true});const file=path.join(dir,t.task_id+suffix+'.ndjson');
        if(fs.existsSync(file))check(!fs.lstatSync(file).isSymbolicLink(),'UNSAFE_RAW_EVENT_FILE');
        const stream=this.appendHash(t,suffix,file,'raw_integrity');enforceArchiveLimit(stream.bytes,rawFrame.length+1,MAX_RAW_ARCHIVE_BYTES,'RAW_ARCHIVE_LIMIT');
        e.raw_ref={offset:stream.bytes,bytes:rawFrame.length+1,sha256:createHash('sha256').update(rawFrame).update('\n').digest('hex')};native={file,stream};
      }
      const raw=JSON.stringify(e)+'\n';check(Buffer.byteLength(raw)<=MAX_EVENT_RECORD_BYTES,'EVENT_FRAME_LIMIT');
      const dir=path.join(this.root,'event-continuations');fs.mkdirSync(dir,{recursive:true});const file=path.join(dir,t.task_id+suffix+'.ndjson');
      if(fs.existsSync(file))check(!fs.lstatSync(file).isSymbolicLink(),'UNSAFE_EVENT_FILE');
      const continuation=this.appendHash(t,suffix,file);enforceArchiveLimit(continuation.bytes,Buffer.byteLength(raw),MAX_EVENT_ARCHIVE_BYTES,'EVENT_ARCHIVE_LIMIT');
      return {e,context,suffix,native,raw,file,continuation};
    });
    const {e,context,suffix,native,raw,file,continuation}=plan;
    let rawProof=null;
    if(native){
      appendDurable(native.file,[rawFrame,'\n'],'RAW');
      rawProof=staged('RAW_VERIFY_APPEND',()=>{const st=safeStat(native.file);check(st.size===native.stream.bytes+rawFrame.length+1,'CONTINUATION_SIZE_CHANGED_NO_APPEND');return {bytes:st.size,sha256:native.stream.hash.copy().update(rawFrame).update('\n').digest('hex'),file_identity:fileIdentity(st)};});
    }
    appendDurable(file,[raw],'EVENT');
    const eventProof=staged('EVENT_VERIFY_APPEND',()=>{const st=safeStat(file);check(st.size===continuation.bytes+Buffer.byteLength(raw),'CONTINUATION_SIZE_CHANGED_NO_APPEND');return {bytes:st.size,sha256:continuation.hash.copy().update(raw).digest('hex'),file_identity:fileIdentity(st)};});
    // Publish the pair only after both durable appends. Any earlier failure
    // leaves the real bytes untouched and the prior committed proof unchanged.
    if(native){native.stream.hash.update(rawFrame).update('\n');native.stream.bytes=rawProof.bytes;native.stream.file_identity=rawProof.file_identity;t.raw_integrity??={};t.raw_integrity[suffix||'main']=rawProof;}
    continuation.hash.update(raw);continuation.bytes=eventProof.bytes;continuation.file_identity=eventProof.file_identity;t.event_integrity??={};t.event_integrity[suffix||'main']=eventProof;
    this.s.seq=e.seq;t.event_seq=e.task_seq;t.event_bindings??=[];
    if(!t.event_bindings.length||canonical(t.event_bindings.at(-1).context)!==canonical(context))t.event_bindings.push({from_seq:e.seq,from_task_seq:e.task_seq,context:copy(context)});
    t.events.push({seq:e.seq,task_seq:e.task_seq,event_id:e.event_id,received_at:e.received_at,event_epoch:e.event_epoch,...copy(context),method:e.method,artifact_path:file});if(t.events.length>50)t.pruned_through=t.events.shift().seq;
    return e;
  }
  terminalReceipt(t,turn){
    check(!this.halted,'JOURNAL_HALTED');
    const dir=path.join(this.root,'terminal-receipts');fs.mkdirSync(dir,{recursive:true});
    const file=path.join(dir,t.task_id+'-'+t.target_version+'-'+(this.s.seq+1)+'.json');
    const raw=JSON.stringify({target_version:t.target_version,turn:copy(turn),latest_goal_uncertain:Boolean(t.steer_pending)});enforceArchiveLimit(0,Buffer.byteLength(raw),MAX_EVENT_RECORD_BYTES,'TERMINAL_RECEIPT_LIMIT');
    const fd=fs.openSync(file,'wx');try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
    return {path:file,bytes:Buffer.byteLength(raw),sha256:createHash('sha256').update(raw).digest('hex'),file_identity:fileIdentity(safeStat(file))};
  }
  claim(a,kind){id(a.request_id);const key=a.request_id, hash=digest({kind,args:a});const old=this.s.requests[key];if(old){check(old.hash===hash,'IDEMPOTENCY_CONFLICT');return {old};}this.s.requests[key]={hash,kind,state:'CLAIMED',...(a.task_id==null?{}:{task_id:a.task_id}),...(a.target_version==null?{}:{target_version:a.target_version})};return {key};}
  finish(key,result){this.s.requests[key].state='RETURNED';this.s.requests[key].result=copy(result);this.persist();return result;}
  replay(old,key){
    if(!this.halted)return {replayed:true,receipt:copy(old),task:old.kind==='native_input'&&old.task_id===undefined?null:this.view(this.task(old.task_id))};
    let committed;
    try{
      const st=safeStat(this.file);check(st.size<=8*1024*1024,'JOURNAL_LIMIT');
      const bytes=fs.readFileSync(this.file);
      if(bytes.length===st.size&&createHash('sha256').update(bytes).digest('hex')===this.journalSha256)committed=JSON.parse(bytes);
    }catch{}
    const saved=committed?.requests[key];
    const savedTask=saved?.hash===old.hash?committed.tasks[old.task_id]:null;
    const receipt=saved?.hash===old.hash&&saved.state==='RETURNED'?copy(saved):{
      hash:old.hash,kind:old.kind,state:'UNKNOWN_NO_REPLAY',...(old.task_id===undefined?{}:{task_id:old.task_id}),
    };
    const task=savedTask&&terminal.has(savedTask.state)?{
      ...this.view(savedTask),event_cursor:committed.seq,event_epoch:committed.event_epoch,
    }:old.task_id===undefined?null:{
      task_id:old.task_id,state:'UNKNOWN',reason:'JOURNAL_HALTED',storage_halted:true,
    };
    return {replayed:true,receipt,task};
  }
  activeProjectAuthorization(scope,cwd,prior){
    assertProjectAuthorization(scope,cwd,prior);
    check(scope.scope_id===this.writeScope?.scope_id&&canonical(prior)===canonical(this.writeAuthorization),'PROJECT_SCOPE_INSTANCE_BINDING_MISMATCH');
    const current=projectAdmission(this.projectRegistry,scope,cwd);
    check(canonical(current)===canonical(prior),'PROJECT_APPROVAL_CHANGED');
    return copy(prior);
  }
  validateSubmit(a){
    exact(a,['request_id','task_id','cwd','target_version','prompt'],['thread_id','session_id','write_scope','search_mode','model','reasoning_effort','service_tier']);id(a.request_id);id(a.task_id);id(a.target_version);text(a.prompt);check(Boolean(a.thread_id)===Boolean(a.session_id),'THREAD_SESSION_PAIR_REQUIRED');if(a.thread_id){id(a.thread_id);id(a.session_id);}
    if(this.writeScope||Object.hasOwn(a,'write_scope')){check(this.writeScope&&a.write_scope&&writeBinding(a.write_scope,a.task_id,a.target_version).scope_id===this.writeScope.scope_id,'WRITE_INSTANCE_SCOPE_BINDING_REQUIRED');}
    let write_authorization=null;
    if(this.writeAuthorization){
      if(a.thread_id)check(this.projectResumeAllowed(a)===true,'PROJECT_RESUME_BINDING_UNPROVEN');
      write_authorization=this.activeProjectAuthorization(a.write_scope,a.cwd,this.writeAuthorization);
    }
    if(this.textOnly)verifyTextOnlySubmit(this.searchBinding,a);
    verifySearchSubmit(this.searchBinding,a,this.identity?.instance_id);
    check(typeof a.cwd==='string'&&path.isAbsolute(a.cwd),'ABSOLUTE_CWD_REQUIRED');const stat=fs.lstatSync(a.cwd);check(stat.isDirectory()&&!stat.isSymbolicLink(),'CWD_NOT_A_REAL_DIRECTORY');
    check(!Object.hasOwn(this.s.tasks,a.task_id),'TASK_ID_CONFLICT');check(Object.values(this.s.tasks).filter(t=>!terminal.has(t.state)).length<100,'ACTIVE_TASK_CAPACITY');
    const model_binding=createModelBinding(a,this.identity);
    const write_path_snapshot=a.write_scope?inspectWritePaths(a.cwd,a.write_scope,write_authorization):null;
    return {model_binding,write_path_snapshot,write_authorization};
  }
  submit(a){
    const prior=this.s.requests[a.request_id];if(prior){const c=this.claim(a,'submit');return this.replay(c.old,a.request_id);}
    const {model_binding,write_path_snapshot,write_authorization}=this.validateSubmit(a);
    const c=this.claim(a,'submit');const t={...copy(a),...(model_binding?{model:model_binding.model,reasoning_effort:model_binding.reasoning_effort,service_tier:model_binding.service_tier,model_binding,model_request_source:Object.hasOwn(a,'model')?'EXPLICIT_REQUEST_FIELDS':'BOUND_LAUNCH_DEFAULTS'}:{}),...(this.searchBinding?{search_binding:copy(this.searchBinding)}:{}),...(write_path_snapshot?{write_path_snapshot}:{}),...(write_authorization?{write_authorization}:{}),resume_thread_id:a.thread_id??null,resume_session_id:a.session_id??null,domain:fs.realpathSync(a.cwd).replaceAll('\\','/').toLowerCase().replace(/\/$/,''),state:'QUEUED',thread_id:null,turn_id:null,events:[],approvals:{},operations:[],dispatch:{model_turn:'NOT_SENT'},result:null};
    this.s.tasks[a.task_id]=t;this.event(t,'bridge/queued',{request_id:a.request_id});this.persist();
    const r=this.finish(c.key,{task_id:t.task_id,state:t.state});this.schedule();return r;
  }
  schedule(){
    if(!this.ready||this.halted)return;
    // Directory overlap is not a task mutex. Known native sessions remain single-writer.
    const occupied=new Set(Object.values(this.s.tasks).filter(t=>active.has(t.state)&&!this.retiredTaskResources?.has(t.task_id)).map(t=>t.thread_id??t.resume_thread_id).filter(Boolean));
    let count=Object.values(this.s.tasks).filter(t=>active.has(t.state)&&!this.retiredTaskResources?.has(t.task_id)).length;
    for(const t of Object.values(this.s.tasks)) if(t.state==='QUEUED'&&count<this.maxParallel&&(!(t.thread_id??t.resume_thread_id)||!occupied.has(t.thread_id??t.resume_thread_id))&&this.canDispatch(t)){
      t.state='DISPATCHING';t.execution_identity=copy(this.identity);if(t.thread_id??t.resume_thread_id)occupied.add(t.thread_id??t.resume_thread_id);count++;this.persist();this.track(this.run(t));
    }
  }
  async mutate(t,method,params){
    check(!this.halted,'JOURNAL_HALTED');
    if(['thread/start','thread/resume','turn/start'].includes(method))check(this.canDispatch(t),'OCCUPANCY_RESPONSIBILITY_UNKNOWN');
    const op={method,params:copy(params),state:'CLAIMED',dispatch_state:'NOT_SENT',at:new Date().toISOString()};t.operations.push(op);this.persist();
    let request;
    try{
      if(t.write_authorization&&['thread/start','thread/resume','turn/start','turn/steer'].includes(method)){
        try{
          if(method==='thread/resume')t.policy_receipt.direct_guard=await requireConnectorDisabled(this.io,t.cwd,this.identity?.process);
          if(t.resume_thread_id)check(this.projectResumeAllowed(t)===true,'PROJECT_RESUME_BINDING_UNPROVEN');
          this.activeProjectAuthorization(t.write_scope,t.cwd,t.write_authorization);
          recheckWritePaths(t.cwd,t.write_path_snapshot,t.write_scope,t.write_authorization);
        }catch(e){e.dispatch_state='NOT_SENT';throw e;}
      }
      request=this.io.rpc(method,params,this.timeoutMs);request.catch(()=>{});op.rpc_id=request.requestId??null;op.dispatch_state=this.io.outcome?.(op.rpc_id)?.dispatch_state??'SENT_UNKNOWN';if(method==='turn/start')t.dispatch={model_turn:op.dispatch_state};this.persist();const r=await request;op.state='ACKNOWLEDGED';op.dispatch_state='REPLIED';if(method==='turn/start')t.dispatch={model_turn:'REPLIED'};this.persist();return r;}
    catch(e){const phase=e.dispatch_state??this.io.outcome?.(op.rpc_id)?.dispatch_state;op.dispatch_state=phase??'SENT_UNKNOWN';op.state=phase==='NOT_SENT'?'NOT_SENT':phase==='REPLIED_ERROR'?'REJECTED':'UNKNOWN';if(method==='turn/start')t.dispatch={model_turn:phase==='NOT_SENT'?'NOT_SENT':phase??'SENT_UNKNOWN'};
      if(op.state==='UNKNOWN'){this.markOutputGap(t,'RPC_OUTCOME_UNKNOWN');t.state='UNKNOWN';t.reason='RPC_OUTCOME_UNKNOWN';}if(!this.halted)this.persist();throw e;}
  }
  async run(t){
    try{
      t.policy_receipt??={};t.policy_receipt.direct_guard=await requireConnectorDisabled(this.io,t.cwd,this.identity?.process);this.persist();
      const model=verifyModelTask(t,this.identity);
      check(sameSearchBinding(this.searchBinding,t.search_binding??null),'SEARCH_DISPATCH_BINDING_CHANGED');
      if(this.textOnly){
        verifyTextOnlySubmit(this.searchBinding,{task_id:t.task_id,target_version:t.target_version});
        check(!t.resume_thread_id&&!t.resume_session_id,'TEXT_ONLY_FRESH_THREAD_REQUIRED');
      }
      if(t.write_scope||t.search_binding){
        if(t.write_scope){
          writeBinding(t.write_scope,t.task_id,t.target_version);
          check(t.write_scope.scope_id===this.writeScope?.scope_id,'WRITE_SCOPE_OWNER_CHANGED');
          if(t.write_authorization)this.activeProjectAuthorization(t.write_scope,t.cwd,t.write_authorization);
        }
        verifySearchSubmit(this.searchBinding,t,this.identity?.instance_id);
        const req=await this.io.rpc('configRequirements/read',{},this.timeoutMs);
        t.policy_receipt={...t.policy_receipt,scope:t.write_scope?copy(t.write_scope):null,search_binding:t.search_binding??null,requirements:requirementProjection(req,!!t.write_scope,t.write_authorization),paths:t.write_scope?recheckWritePaths(t.cwd,t.write_path_snapshot,t.write_scope,t.write_authorization):null,auxiliary_tools:copy(this.io.scopedAuxiliaryPolicy??null),model_turn_sent:false};
        this.persist();
        check(typeof this.io.scopedAdmission?.admit==='function','TASK_TURN_ADMISSION_NOT_CONFIGURED');
        t.policy_receipt.task_turn=await this.io.scopedAdmission.admit(req,t.write_scope??null);this.persist();
      }
      if(model){t.policy_receipt.model_selection={...await readModelSelection(this.io,model,this.timeoutMs),requested_source:t.model_request_source??'NOT_RECORDED'};this.persist();check(digest(verifyModelTask(t,this.identity))===digest(model),'MODEL_SELECTION_CHANGED_AFTER_CATALOG');}
      if(t.resume_thread_id){const before=await this.io.rpc('thread/read',{threadId:t.resume_thread_id,includeTurns:false},this.timeoutMs);check(before.thread?.id===t.resume_thread_id&&before.thread.sessionId===t.resume_session_id&&['idle','notLoaded'].includes(before.thread.status?.type),'EXISTING_THREAD_NOT_IDLE_OR_IDENTITY_CHANGED');}
      const threadParams=modelThreadParams(model,searchThreadParams(t.search_binding,{...(t.write_scope?writeThreadParams(t.cwd,t.write_scope,t.write_authorization):{cwd:t.cwd,ephemeral:false,sandbox:'read-only',approvalPolicy:'on-request'}),...(t.resume_thread_id?{threadId:t.resume_thread_id,excludeTurns:true}:{})}));
      const threadMethod=t.resume_thread_id?'thread/resume':'thread/start';
      const r=await this.mutate(t,threadMethod,bindDirectThreadConfig(threadParams));
      if(t.resume_thread_id)check(r.thread?.id===t.resume_thread_id&&r.thread.sessionId===t.resume_session_id&&['idle','notLoaded'].includes(r.thread.status?.type),'RESUME_BINDING_CHANGED');
      check(typeof r.thread?.id==='string','THREAD_RESPONSE_INVALID');t.thread_id=r.thread.id;t.session_id=r.thread.sessionId??null;this.persist();
      const norm=p=>path.resolve(p).replaceAll('\\','/').toLowerCase();
      check(typeof r.cwd==='string'&&norm(r.cwd)===norm(t.cwd),'EFFECTIVE_CWD_NOT_CONFIRMED');
      check(r.approvalPolicy===(t.write_authorization?'never':'on-request'),'DIRECT_APPROVAL_POLICY_NOT_CONFIRMED');
      if(model){t.policy_receipt.model_selection.effective=verifyEffectiveModel(r,model,undefined,null,threadMethod);this.persist();}
      const resume=!model&&t.resume_thread_id?{thread_id:t.resume_thread_id,session_id:t.resume_session_id}:null;
      t.effective={cwd:r.cwd,sandbox:copy(r.sandbox),approvalPolicy:copy(r.approvalPolicy??null)};
      if(resume)t.effective.inherited_model=verifyEffectiveModel(r,null,undefined,resume);
      this.persist();
      if(t.write_scope){t.policy_receipt.effective=verifyWriteEffective(r,t.cwd,t.write_scope,model,resume,t.write_authorization);t.policy_receipt.task_turn=await this.io.scopedAdmission.beforeTurn(r,t.policy_receipt.task_turn,model,resume,t.write_scope);t.policy_receipt.paths=recheckWritePaths(t.cwd,t.write_path_snapshot,t.write_scope,t.write_authorization);t.policy_receipt.stage='VERIFIED_BEFORE_MODEL_TURN';this.persist();}
      else {check(r.sandbox?.type==='readOnly'&&r.sandbox.networkAccess!==true,'DEFAULT_READONLY_POLICY_NOT_EFFECTIVE');if(t.search_binding){t.policy_receipt.task_turn=await this.io.scopedAdmission.beforeTurn(r,t.policy_receipt.task_turn,model,resume,null);t.policy_receipt.stage='VERIFIED_BEFORE_MODEL_TURN';this.persist();}}
      this.onThread?.(t);
      check(digest(verifyModelTask(t,this.identity))===digest(model),'MODEL_SELECTION_CHANGED_BEFORE_TURN');
      t.policy_receipt.direct_guard=await requireConnectorDisabled(this.io,t.cwd,this.identity?.process);this.persist();
      this.beginOutputCapture(t);
      if(t.policy_receipt.model_selection)t.policy_receipt.model_selection.model_turn_sent=null;
      t.policy_receipt.model_turn_sent=null;this.persist();
      const u=await this.mutate(t,'turn/start',modelTurnParams(model,{threadId:t.thread_id,input:[{type:'text',text:t.prompt}],clientUserMessageId:t.request_id}));
      check(typeof u?.turn?.id==='string'&&u.turn.id.trim().length>0,'TURN_RESPONSE_INVALID');
      if(t.turn_id)check(t.turn_id===u.turn.id,'TURN_ID_CONFLICT');t.turn_id=u.turn.id;
      t.policy_receipt.model_turn_sent=true;
      if(t.policy_receipt.model_selection)t.policy_receipt.model_selection.model_turn_sent=true;
      if(t.state==='DISPATCHING')t.state='RUNNING';this.persist();
    }catch(e){if(this.halted||t.storage_halted)return;if(!terminal.has(t.state)){if(!t.operations.some(o=>o.state==='UNKNOWN'||o.method==='turn/start'&&o.state!=='NOT_SENT'&&o.state!=='REJECTED')){const reason=/^[A-Z0-9_]+$/.test(e.message)?e.message:'WRITE_POLICY_ADMISSION_FAILED';t.policy_receipt??={scope:copy(t.write_scope)};if(e.policy_projection)t.policy_receipt.task_turn=e.policy_projection;Object.assign(t.policy_receipt,{stage:'REJECTED_BEFORE_MODEL_TURN',model_turn_sent:false,reason});if(t.policy_receipt.model_selection)t.policy_receipt.model_selection.model_turn_sent=false;this.event(t,'bridge/writePolicyRejected',{reason,model_turn_sent:false});this.complete(t,{id:null,status:'failed',items:[],error:{code:reason,source:'bridge_policy_admission',native_turn_submitted:false}});this.persist();this.schedule();this.onCapacity?.();}else{t.state='UNKNOWN';t.reason='DISPATCH_OR_RESPONSE_UNCERTAIN';this.persist();}}}
  }
  find(params){const thread=params?.threadId,turn=params?.turnId??params?.turn?.id;const rows=Object.values(this.s.tasks).filter(t=>t.thread_id&&t.thread_id===thread);return turn?rows.find(t=>t.turn_id===turn)??rows.find(t=>t.state==='DISPATCHING'&&!t.turn_id):rows.find(t=>active.has(t.state))??rows.at(-1);}
  inputRows(){return [...Object.values(this.s.pending_inputs).map(ap=>({ap,task:null})),...Object.values(this.s.tasks).flatMap(task=>Object.values(task.approvals).map(ap=>({ap,task})))];}
  observationInputOnly(ap,t){
    if(ap.control_allowed===false||t?.origin==='observed_external')return true;
    if(t)return false;
    const thread=ap.request.params?.threadId;
    return Object.values(this.s.observations).some(o=>o.source_connection_id===ap.connection_id&&
      (thread?o.thread_id===thread:['REGISTERING','SUBSCRIBED'].includes(o.state)));
  }
  inputTaskState(t){
    if(!t||terminal.has(t.state)||t.state==='UNKNOWN')return;
    const waiting=Object.values(t.approvals).filter(ap=>['PENDING','SENDING','UNSUPPORTED'].includes(ap.state)&&ap.connection_id===this.io.connectionId);
    if(waiting.length){t.state='WAITING_APPROVAL';t.wait_kind=waiting.some(ap=>['mcpServer/elicitation/request','item/tool/requestUserInput'].includes(ap.request.method))?'INPUT':'APPROVAL';}
    else if(t.state==='WAITING_APPROVAL'){t.state=t.turn_id?'RUNNING':'DISPATCHING';t.wait_kind=null;}
  }
  receiveInput(m,rawFrame,sourceConnection=this.io?.connectionId){
    const thread=m.params?.threadId,turn=m.params?.turnId;
    const matches=Object.values(this.s.tasks).filter(t=>t.thread_id===thread&&!terminal.has(t.state)&&t.state!=='UNKNOWN'&&(!turn||!t.turn_id||t.turn_id===turn));
    const t=matches.length===1?matches[0]:null,key=nativeInputKey(this.io.connectionId,m.id),store=t?t.approvals:this.s.pending_inputs;
    const old=this.inputRows().find(({ap})=>ap.connection_id===this.io.connectionId&&nativeIdEqual(ap.request.id,m.id)&&['PENDING','SENDING','UNSUPPORTED'].includes(ap.state));
    check(!old,'DUPLICATE_SERVER_REQUEST_ID');
    let supported=nativeInputMethods.has(m.method),reason=null;
    if(m.method==='mcpServer/elicitation/request')try{elicitationMode(m.params);}catch(e){supported=false;reason=e.message;}
    const dir=path.join(this.root,'approval-requests');fs.mkdirSync(dir,{recursive:true});
    const file=path.join(dir,(t?.task_id??'native-input')+'-'+digest({connection:this.io.connectionId,request:m})+'.json'),raw=JSON.stringify(m);
    if(!fs.existsSync(file)){const fd=fs.openSync(file,'wx');try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
    const ap={request:copy(m),connection_id:this.io.connectionId,digest:digest(m),file:{path:file,sha256:createHash('sha256').update(raw).digest('hex'),bytes:Buffer.byteLength(raw)},target_version:t?.target_version??null,state:supported?'PENDING':'UNSUPPORTED',reason};
    if(this.observationInputOnly(ap,t))ap.control_allowed=false;
    if(m.method==='item/fileChange/requestApproval')ap.preview_anchor=this.previewReview?.bind(t,m,sourceConnection,this.s.event_epoch,this.s.seq,onChunk=>this.records(t,'',onChunk))??{state:'UNAVAILABLE',reason:'PREVIEW_NOT_COLLECTED'};
    store[key]=ap;this.inputTaskState(t);if(t)this.event(t,'bridge/approval',ap,rawFrame);this.persist();
  }
  resolveInput(m,rawFrame){
    const rows=this.inputRows().filter(({ap})=>ap.connection_id===this.io.connectionId&&nativeIdEqual(ap.request.id,m.params?.requestId)&&typeof m.params.threadId==='string'&&ap.request.params?.threadId===m.params.threadId);
    for(const {ap,task}of rows){ap.state='RESOLVED';ap.resolved_at=new Date().toISOString();this.inputTaskState(task);if(task)this.event(task,m.method,m.params??{},rawFrame);}
    if(rows.length)this.persist();
  }
  message(m,rawFrame=null,sourceConnection=this.io?.connectionId){
    if(this.halted||sourceConnection!==this.io?.connectionId)return;
    if(!m.method)return;
    // Never export auth/account/attestation payloads through MCP or the journal.
    if(/^(account\/|attestation\/)/.test(m.method)){if(m.id!==undefined)this.unknownAll('UNSUPPORTED_SENSITIVE_SERVER_REQUEST');return;}
    if(m.method==='serverRequest/resolved'){this.resolveInput(m,rawFrame);return;}
    if(Object.hasOwn(m,'id')){this.receiveInput(m,rawFrame,sourceConnection);return;}
    const observed=this.observationFor(m.params?.threadId),incomingTurn=m.params?.turnId??m.params?.turn?.id;let t;
    if(observed){
      if(m.method==='thread/status/changed'){observed.thread_status=copy(m.params.status??null);observed.observed_at=new Date().toISOString();}
      t=Object.values(this.s.tasks).find(x=>x.thread_id===observed.thread_id&&(x.turn_id===incomingTurn||(!x.turn_id&&x.origin!=='observed_external'&&active.has(x.state))));
      if(incomingTurn&&!t){if(m.method==='turn/started'&&m.id===undefined)t=this.observedTurn(observed,incomingTurn);else{this.observationGap(observed,'UNMATCHED_NATIVE_TURN');this.persist();return;}}
      if(!incomingTurn&&!t)t=this.find(m.params);
      if(m.method==='thread/status/changed'&&t?.origin==='observed_external'&&!terminal.has(t.state)){const flags=m.params.status?.activeFlags??[];t.wait_kind=flags.includes('waitingOnUserInput')?'INPUT':flags.includes('waitingOnApproval')?'APPROVAL':null;if(t.wait_kind)t.state='WAITING_APPROVAL';else if(m.params.status?.type==='active')t.state='RUNNING';}
      if(!t){this.persist();return;}
    }else t=this.find(m.params);if(!t||t.storage_halted)return;
    const turn=m.params?.turnId??m.params?.turn?.id;
    if(m.method==='turn/started'&&t.state==='DISPATCHING'&&!t.turn_id)t.turn_id=turn;
    if(turn&&turn!==t.turn_id){this.event(t,'bridge/staleEvent',{method:m.method,turnId:turn});this.persist();return;}
    if(m.method==='turn/completed'&&turn===t.turn_id&&!terminal.has(t.state))t.pending_terminal_ref=this.terminalReceipt(t,m.params.turn);
    const recorded=this.event(t,m.method,m.params??{},rawFrame,sourceConnection);
    this.previewReview?.record(t,m,recorded,sourceConnection,this.s.tasks);
    if(m.method==='turn/completed'){
      if(t.steer_pending){t.state='UNKNOWN';t.reason='COMPLETION_RACED_STEER';t.raced_completion=true;}
       else if(!terminal.has(t.state)&&turn&&turn===t.turn_id)this.complete(t,m.params.turn,'stream');
    }
    this.persist();this.schedule();this.onCapacity?.();
  }
  complete(t,turn,source='bridge'){
    check(!this.halted,'JOURNAL_HALTED');
    check(['completed','failed','interrupted'].includes(turn.status),'NONTERMINAL_TURN');
    const terminal_ref=t.pending_terminal_ref??this.terminalReceipt(t,turn);delete t.pending_terminal_ref;
    const capture=t.output_capture;
    if(source==='stream'&&capture?.state==='COLLECTING'&&capture.gaps.length===0&&capture.start.connection_id===this.io.connectionId&&capture.start.event_epoch===this.s.event_epoch)capture.state='COMPLETE';
    else this.markOutputGap(t,source==='reconcile'?'TERMINAL_READBACK_NOT_CONTINUOUS_STREAM':'CONTINUITY_NOT_PROVEN_AT_TERMINAL');
    t.output_capture.end={...this.captureAnchor(t),terminal_source:source};
    t.terminal_observation={source,status:turn.status,thread_id:t.thread_id,session_id:t.session_id??null,turn_id:turn.id,connection_id:this.io?.connectionId??null};
    const eventFile=path.join(this.root,'event-continuations',t.task_id+'.ndjson');const h=createHash('sha256'),buf=Buffer.alloc(65536),fd=fs.openSync(eventFile,'r');try{let n;while((n=fs.readSync(fd,buf,0,buf.length,null))>0)h.update(buf.subarray(0,n));}finally{fs.closeSync(fd);}
    const result={identity:t.execution_identity??this.identity,task_id:t.task_id,target_version:t.target_version,thread_id:t.thread_id,session_id:t.session_id??null,turn_id:t.turn_id,...(t.write_authorization?{write_authorization_sha256:digest(t.write_authorization)}:{}),output_capture:copy(t.output_capture),terminal_observation:copy(t.terminal_observation),terminal:terminal_ref,events:{path:eventFile,bytes:fs.statSync(eventFile).size,sha256:h.digest('hex'),file_identity:fileIdentity(safeStat(eventFile))},...(t.raw_integrity?.main?{raw_events:{path:path.join(this.root,'raw-events',t.task_id+'.ndjson'),...t.raw_integrity.main}}:{})};
    const resultPath=path.join(this.root,'terminal-receipts',t.task_id+'-'+t.target_version+'-result-'+this.s.seq+'.json');const raw=JSON.stringify(result);const out=fs.openSync(resultPath,'wx');try{fs.writeFileSync(out,raw);fs.fsyncSync(out);}finally{fs.closeSync(out);}
    t.result_ref={path:resultPath,sha256:createHash('sha256').update(raw).digest('hex'),bytes:Buffer.byteLength(raw),file_identity:fileIdentity(safeStat(resultPath))};
     t.state=turn.status==='completed'?'COMPLETED':turn.status==='interrupted'?'CANCELLED':'FAILED';t.wait_kind=null;
    for(const ap of Object.values(t.approvals))if(ap.request.method!=='mcpServer/elicitation/request'&&ap.state!=='UNKNOWN')ap.state='RESOLVED';
  }
  async steer(a){
    if(this.textOnly)check(a.target_version===this.searchBinding.target_version,'TEXT_ONLY_TASK_BINDING_MISMATCH');
    exact(a,['request_id','task_id','expected_version','target_version','prompt']);id(a.target_version);text(a.prompt);
    if(this.s.requests[a.request_id])return this.replay(this.claim(a,'steer').old,a.request_id);
     const t=this.task(a.task_id);check(t.origin!=='observed_external','OBSERVATION_ONLY_TASK');check(t.state==='RUNNING'&&t.target_version===a.expected_version,'STEER_PRECONDITION');
    if(t.write_authorization)check(a.target_version===t.target_version,'PROJECT_SCOPE_TARGET_VERSION_IMMUTABLE');

     await requireConnectorDisabled(this.io,t.cwd,this.identity?.process);
    check(t.state==='RUNNING'&&t.target_version===a.expected_version&&!t.storage_halted,'STEER_PRECONDITION_CHANGED');
    const c=this.claim(a,'steer');t.steer_pending={old:t.target_version,next:a.target_version};t.state='STEERING';this.persist();
    try {
      const r=await this.mutate(t,'turn/steer',{threadId:t.thread_id,expectedTurnId:t.turn_id,input:[{type:'text',text:a.prompt}],clientUserMessageId:a.request_id});
      check(r.turnId===t.turn_id&&!t.raced_completion&&t.state==='STEERING','STEER_ACK_OR_TERMINAL_RACE');
      t.target_version=a.target_version;if(t.write_scope&&!t.write_authorization)t.write_scope.target_version=a.target_version;if(t.model_binding)t.model_binding.target_version=a.target_version;t.prompt=a.prompt;t.state='RUNNING';t.steer_pending=null;this.event(t,'bridge/steerAcknowledged',{target_version:t.target_version});
      return this.finish(c.key,{task_id:t.task_id,state:t.state,target_version:t.target_version,dispatch_state:'REPLIED'});
    }catch(e){
      if(['NOT_SENT','REPLIED_ERROR'].includes(e.dispatch_state)){
        if(t.state==='STEERING'){t.state='RUNNING';t.steer_pending=null;}
        return this.finish(c.key,{task_id:t.task_id,state:t.state,control_state:e.dispatch_state==='NOT_SENT'?'NOT_SENT':'REJECTED',dispatch_state:e.dispatch_state});
      }
      t.state='UNKNOWN';t.reason='STEER_OUTCOME_UNCERTAIN';this.persist();return this.finish(c.key,{task_id:t.task_id,state:'UNKNOWN'});
    }
  }
  async cancel(a){
    exact(a,['request_id','task_id','target_version']);if(this.s.requests[a.request_id])return this.replay(this.claim(a,'cancel').old,a.request_id);
     const t=this.task(a.task_id);check(t.origin!=='observed_external','OBSERVATION_ONLY_TASK');check(t.target_version===a.target_version,'VERSION_MISMATCH');
    check(t.state==='QUEUED'||['RUNNING','WAITING_APPROVAL'].includes(t.state),'CANCEL_REQUIRES_KNOWN_ACTIVE_OR_QUEUED');
    const c=this.claim(a,'cancel');
     if(t.state==='QUEUED'){t.state='CANCELLED';this.event(t,'bridge/cancelledQueued',{});return this.finish(c.key,{task_id:t.task_id,state:t.state,dispatch_state:'NOT_SENT'});}
    const previous=t.state;t.state='CANCEL_PENDING';this.persist();
    try{await this.mutate(t,'turn/interrupt',{threadId:t.thread_id,turnId:t.turn_id});return this.finish(c.key,{task_id:t.task_id,state:t.state,dispatch_state:'REPLIED'});}
    catch(e){if(['NOT_SENT','REPLIED_ERROR'].includes(e.dispatch_state)){if(t.state==='CANCEL_PENDING')t.state=previous;return this.finish(c.key,{task_id:t.task_id,state:t.state,control_state:e.dispatch_state==='NOT_SENT'?'NOT_SENT':'REJECTED',dispatch_state:e.dispatch_state});}}
    return this.finish(c.key,{task_id:t.task_id,state:t.state});
  }
  async approval(a){
    exact(a,['request_id','task_id','target_version','server_request_id','request_digest','response']);
    if(this.s.requests[a.request_id])return this.replay(this.claim(a,a.task_id===null?'native_input':'approval').old,a.request_id);
    const t=a.task_id===null?null:this.task(a.task_id);
    check(t?.origin!=='observed_external','OBSERVATION_ONLY_TASK');
    const matches=Object.values(t?t.approvals:this.s.pending_inputs).filter(ap=>nativeIdEqual(ap.request.id,a.server_request_id)&&ap.digest===a.request_digest&&ap.connection_id===this.io?.connectionId&&ap.state==='PENDING');
    check(matches.length===1&&this.ready&&!this.halted&&!this.io.closed&&(!t||t.state==='WAITING_APPROVAL'||matches[0]?.request.method==='mcpServer/elicitation/request')&&(t?.target_version??null)===a.target_version,'STALE_OR_UNSUPPORTED_APPROVAL');
    const ap=matches[0];check(ap.target_version===a.target_version&&this.io.serverRequests.has(ap.request.id),'STALE_OR_UNSUPPORTED_APPROVAL');
    check(!this.observationInputOnly(ap,t),'OBSERVATION_ONLY_INPUT');
    if(this.writeAuthorization){
      if(ap.request.method==='item/permissions/requestApproval')check(canonical(a.response)===canonical({permissions:{}}),'PROJECT_SCOPE_PERMISSION_EXPANSION_FORBIDDEN');
      if(['item/fileChange/requestApproval','item/commandExecution/requestApproval'].includes(ap.request.method))check(['decline','cancel'].includes(a.response?.decision),'PROJECT_SCOPE_PERMISSION_EXPANSION_FORBIDDEN');
    }
    if(ap.request.method==='mcpServer/elicitation/request'){validateElicitationResponse(ap.request,a.response);}
    else if(ap.request.method==='item/tool/requestUserInput'){
      exact(a.response,['answers']);const qs=ap.request.params.questions;check(qs?.length>0,'UNKNOWN_QUESTION_SCHEMA');
      exact(a.response.answers,qs.map(q=>q.id));for(const v of Object.values(a.response.answers)){exact(v,['answers']);check(Array.isArray(v.answers)&&v.answers.every(x=>typeof x==='string'&&x.length<=16384),'ANSWER_SCHEMA');}
    }else if(ap.request.method==='item/permissions/requestApproval'){
      exact(a.response,['permissions'],['scope','strictAutoReview']);exact(a.response.permissions,[],['fileSystem','network']);
      check(a.response.scope===undefined||['turn','session'].includes(a.response.scope),'PERMISSION_SCOPE_INVALID');check(a.response.strictAutoReview==null||typeof a.response.strictAutoReview==='boolean','PERMISSION_REVIEW_INVALID');
      // Forward only the user's explicit subset of the native request. The
      // bridge neither grants automatically nor invents a wider permission.
      const subset=(v,requested)=>v===null||typeof v!=='object'?canonical(v)===canonical(requested):Array.isArray(v)?Array.isArray(requested)&&v.every(x=>requested.some(y=>canonical(x)===canonical(y))):requested&&typeof requested==='object'&&!Array.isArray(requested)&&Object.entries(v).every(([k,x])=>Object.hasOwn(requested,k)&&subset(x,requested[k]));
      check(subset(a.response.permissions,ap.request.params.permissions),'PERMISSIONS_NOT_REQUESTED');
    }else{
      exact(a.response,['decision']);const decision=a.response.decision,choices=ap.request.params.availableDecisions;
      if(typeof decision==='string')check(['accept','acceptForSession','decline','cancel'].includes(decision),'DECISION_NOT_SUPPORTED');
      else{
        check(ap.request.method==='item/commandExecution/requestApproval','DECISION_NOT_SUPPORTED');
        if(decision?.acceptWithExecpolicyAmendment){exact(decision,['acceptWithExecpolicyAmendment']);exact(decision.acceptWithExecpolicyAmendment,['execpolicy_amendment']);check(canonical(decision.acceptWithExecpolicyAmendment.execpolicy_amendment)===canonical(ap.request.params.proposedExecpolicyAmendment),'DECISION_NOT_PROPOSED');}
        else if(decision?.applyNetworkPolicyAmendment){exact(decision,['applyNetworkPolicyAmendment']);exact(decision.applyNetworkPolicyAmendment,['network_policy_amendment']);check(ap.request.params.proposedNetworkPolicyAmendments?.some(x=>canonical(x)===canonical(decision.applyNetworkPolicyAmendment.network_policy_amendment)),'DECISION_NOT_PROPOSED');}
        else throw Error('DECISION_NOT_SUPPORTED');
      }
      if(choices)check(choices.some(x=>canonical(x)===canonical(decision)),'DECISION_NOT_OFFERED');
    }
    const continuesWork=ap.request.method==='item/tool/requestUserInput'||
      (ap.request.method==='mcpServer/elicitation/request'&&a.response.action==='accept');
    if(this.writeAuthorization&&continuesWork){
      check(t?.write_authorization&&t.thread_id===ap.request.params?.threadId,'PROJECT_INPUT_OWNER_UNPROVEN');
      this.activeProjectAuthorization(t.write_scope,t.cwd,t.write_authorization);
      recheckWritePaths(t.cwd,t.write_path_snapshot,t.write_scope,t.write_authorization);
    }
    const c=this.claim(a,a.task_id===null?'native_input':'approval');ap.state='SENDING';this.persist();
    try{
      await this.io.respond(ap.request.id,a.response);
      if(this.io.connectionId!==ap.connection_id||this.io.closed||ap.state==='UNKNOWN')throw Object.assign(Error('NATIVE_INPUT_RESPONSE_OUTCOME_UNCERTAIN'),{dispatch_state:'SENT_UNKNOWN'});
      if(ap.state!=='RESOLVED')ap.state='ANSWERED';this.inputTaskState(t);
      if(t)this.event(t,'bridge/inputOrApprovalAnswered',{server_request_id:a.server_request_id,connection_id:ap.connection_id});
      return this.finish(c.key,{task_id:t?.task_id??null,state:t?.state??'NATIVE_INPUT_ANSWERED',approval_state:ap.state,dispatch_state:'SENT'});
    }catch(e){
      if(e.dispatch_state==='NOT_SENT'){if(ap.state==='SENDING')ap.state=this.io.serverRequests.has(ap.request.id)&&!this.io.closed?'PENDING':'RESOLVED';this.inputTaskState(t);}
      else {ap.state='UNKNOWN';if(t&&!terminal.has(t.state)){t.state='UNKNOWN';t.reason='NATIVE_INPUT_RESPONSE_OUTCOME_UNCERTAIN';this.markOutputGap(t,'NATIVE_INPUT_RESPONSE_OUTCOME_UNCERTAIN');}}
      return this.finish(c.key,{task_id:t?.task_id??null,state:t?.state??ap.state,approval_state:ap.state,dispatch_state:e.dispatch_state??'SENT_UNKNOWN'});
    }
  }

  observeNativeMessage(m){
    this.resourceActivity??=new Map();const p=m.params??{},thread=p.threadId??p.thread?.id;
    if(thread&&m.method==='turn/started')this.resourceActivity.set(thread,{thread_id:thread,turn_id:p.turn?.id??null,active:true,connection_id:this.io.connectionId});
    if(thread&&m.method==='thread/status/changed'&&!['idle','notLoaded'].includes(p.status?.type))this.resourceActivity.set(thread,{thread_id:thread,turn_id:this.resourceActivity.get(thread)?.turn_id??null,active:true,connection_id:this.io.connectionId});
    if(thread&&m.method==='thread/status/changed'&&['idle','notLoaded'].includes(p.status?.type))this.resourceActivity.delete(thread);
    const activity=this.resourceActivity.get(thread);
    if(activity&&m.method==='turn/completed'&&activity.turn_id===p.turn?.id&&['completed','failed','interrupted'].includes(p.turn?.status))this.resourceActivity.delete(thread);
    if(m.method==='turn/started'&&m.params?.threadId){for(const t of Object.values(this.s.tasks))if(t.thread_id===m.params.threadId)this.nativeObservations.delete(t.task_id);}
    if(m.method==='turn/completed'&&m.params?.threadId&&m.params?.turn?.id){const t=this.find(m.params);if(t?.turn_id===m.params.turn.id)this.nativeObservations.set(t.task_id,{thread_id:t.thread_id,session_id:t.session_id??null,turn_id:t.turn_id,status:m.params.turn.status,connection_id:this.io.connectionId,source:'stream',at:new Date().toISOString()});}
  }
  async observeResourceTasks(){
    if(this.io.exit)return {exit:copy(this.io.exit)};
    const io=this.io,observed=[];
    for(const [thread,fact]of this.resourceActivity??[]){
      check(fact.connection_id===io.connectionId,'NATIVE_RESOURCE_CONNECTION_CHANGED');
      const r=await io.rpc('thread/read',{threadId:thread,includeTurns:true},this.timeoutMs);
      check(this.io===io&&r.thread?.id===thread&&resourceThreadInactive(r.thread,fact.turn_id?[fact.turn_id]:[]),'NATIVE_WORK_ACTIVE_OR_UNOBSERVED');
      if(fact.turn_id)check(r.thread.turns?.some(t=>t.id===fact.turn_id&&['completed','failed','interrupted'].includes(t.status)),'NATIVE_WORK_ACTIVE_OR_UNOBSERVED');
      check(this.resourceActivity.get(thread)===fact,'NATIVE_RESOURCE_ACTIVITY_CHANGED');this.resourceActivity.delete(thread);
    }
    for(const t of Object.values(this.s.tasks)){
      if(this.retiredTaskResources?.has(t.task_id)||terminal.has(t.state)||t.state==='QUEUED'||t.origin!=='observed_external'&&t.dispatch?.model_turn==='NOT_SENT'&&!t.operations.some(o=>o.state==='UNKNOWN'))continue;
      check(t.thread_id&&t.turn_id,'NATIVE_WORK_ACTIVE_OR_UNOBSERVED');
      const r=await io.rpc('thread/read',{threadId:t.thread_id,includeTurns:true},this.timeoutMs);
      check(this.io===io&&r.thread?.id===t.thread_id&&(r.thread.sessionId??null)===(t.session_id??null),'NATIVE_IDENTITY_CHANGED');
      const turns=r.thread.turns?.filter(x=>x.id===t.turn_id);check(turns?.length===1&&['completed','failed','interrupted'].includes(turns[0].status)&&resourceThreadInactive(r.thread,[t.turn_id]),'NATIVE_WORK_ACTIVE_OR_UNOBSERVED');
      const fact={thread_id:t.thread_id,session_id:t.session_id??null,turn_id:t.turn_id,status:turns[0].status,connection_id:io.connectionId,source:'native_thread_read',at:new Date().toISOString()};this.nativeObservations.set(t.task_id,fact);observed.push(copy(fact));
    }return {observed};
  }
  resourceCloseReady(){
    if(this.io.exit)return true;
    check(!this.resourceActivity?.size,'NATIVE_WORK_ACTIVE_OR_UNOBSERVED');
    for(const t of Object.values(this.s.tasks)){
      if(this.retiredTaskResources?.has(t.task_id)||terminal.has(t.state)||t.state==='QUEUED'||t.origin!=='observed_external'&&t.dispatch?.model_turn==='NOT_SENT'&&!t.operations.some(o=>o.state==='UNKNOWN'))continue;
      const f=this.nativeObservations.get(t.task_id);check(f&&f.thread_id===t.thread_id&&f.turn_id===t.turn_id&&f.connection_id===this.io.connectionId&&['completed','failed','interrupted'].includes(f.status),'NATIVE_WORK_ACTIVE_OR_UNOBSERVED');
    }return true;
  }
  async reconcile(a){
    exact(a,['task_id']);const t=this.task(a.task_id);check(t.thread_id&&t.turn_id,'NO_KNOWN_TURN_TO_RECONCILE');
    const io=this.io,r=await io.rpc('thread/read',{threadId:t.thread_id,includeTurns:true},this.timeoutMs);
    check(this.io===io&&r.thread?.id===t.thread_id&&(r.thread.sessionId??null)===(t.session_id??null)&&Array.isArray(r.thread.turns),'RECONCILE_THREAD_SESSION_BINDING_CHANGED');
    const matches=r.thread.turns.filter(u=>u.id===t.turn_id);check(matches.length===1,'RECONCILE_TURN_IDENTITY_AMBIGUOUS');
    const fact={source:'native_thread_read',status:matches[0].status,thread_id:t.thread_id,session_id:t.session_id??null,turn_id:t.turn_id,connection_id:io.connectionId,at:new Date().toISOString()};this.nativeObservations.set(t.task_id,fact);
    return {...this.view(t),native_observation:copy(fact),business_result_unchanged:true,output_capture:this.captureView(t)};
  }
  haltMessageFailure(error,message,raw,task=null,phase='MESSAGE_CALLBACK'){
    const affected=task??this.find(message?.params);
    if(affected?.storage_halted)return;
    const stage=failureStages.get(error)??phase;
    // A task's event/raw file is independent of other task files. If the shared
    // state commit itself fails, the Controller must stop new execution; the
    // other owned Controllers remain independent. No failed append is retried.
    const taskOnly=!!affected&&!this.halted&&!stage.startsWith('STATE_')&&phase!=='RPC_AUDIT';
    if(!taskOnly&&this.messageFailureLatched)return;
    if(!taskOnly)this.messageFailureLatched=true;
    this.noteFailure(phase,error,{frame_bytes:Buffer.isBuffer(raw)?raw.length:null});
    for(const t of Object.values(this.s.tasks))if(t===affected||!taskOnly&&active.has(t.state)){
      t.storage_halted=true;
      try{this.markOutputGap(t,'EVENT_OR_JOURNAL_FAILURE');}catch{this.mergeOutputGap(t,{reason:'EVENT_OR_JOURNAL_FAILURE',anchor:this.captureAnchor(t)});}
      if(!terminal.has(t.state)){
        const notSent=t.origin!=='observed_external'&&!t.thread_id&&t.dispatch?.model_turn==='NOT_SENT'&&t.operations.length===0;
        t.state=notSent?'FAILED':'UNKNOWN';t.reason=notSent?'OUTPUT_FAILURE_BEFORE_DISPATCH':'EVENT_OR_JOURNAL_FAILURE';
        const request=this.s.requests[t.request_id];if(notSent&&request?.state==='CLAIMED'){request.state='RETURNED';request.result={task_id:t.task_id,state:'FAILED',dispatch_state:'NOT_SENT'};}
      }
    }
    if(!taskOnly)for(const o of Object.values(this.s.observations))if(['REGISTERING','SUBSCRIBED'].includes(o.state))o.state='UNKNOWN_CONNECTION_LOST';
    try{if(!this.halted)this.persist();}catch{}
    if(!taskOnly||this.halted){this.halted=true;this.ready=false;}
    try{this.wakeWaiters();}catch{}

  }
   noteFailure(phase,error,context={}){
    if(this.failure)return;
    const allowed=new Set(['EACCES','EPERM','ENOSPC','EIO','EBUSY','EINVAL','EROFS','ENOTDIR','EISDIR','EFBIG','EMFILE','ENFILE','EBADF','EEXIST','ENOENT','JOURNAL_LIMIT','JOURNAL_HALTED','CONTINUATION_CHANGED_NO_APPEND','CONTINUATION_SIZE_CHANGED_NO_APPEND','DUPLICATE_SERVER_REQUEST_ID','RESULT_ANCHOR_CHANGED','RAW_ARCHIVE_LIMIT','EVENT_ARCHIVE_LIMIT','TERMINAL_RECEIPT_LIMIT','EVENT_FRAME_LIMIT','OUTPUT_FILE_REPLACED','OUTPUT_FILE_UNSAFE','OUTPUT_PATH_REDIRECTED','JOURNAL_COMMITTED_BYTES_CHANGED','JOURNAL_UPDATE_UNCOMMITTED','RAW_FRAME_TYPE_INVALID']);
    const raw=error?.code??error?.message,measured=['RAW_ARCHIVE_LIMIT','EVENT_ARCHIVE_LIMIT','TERMINAL_RECEIPT_LIMIT'].includes(raw)?{direction:'incoming_persistence',current_bytes:error.current_bytes,additional_bytes:error.additional_bytes,limit_bytes:error.limit_bytes}:null,record={format:1,version:BRIDGE_VERSION,at:new Date().toISOString(),host_pid:process.pid,instance_id:this.identity?.instance_id??null,phase,code:allowed.has(raw)?raw:'UNCLASSIFIED',diagnostic_schema:2,stage:failureStages.get(error)??'UNCLASSIFIED_STAGE',error_type:['Error','TypeError','RangeError','SyntaxError','AggregateError','DataCloneError'].includes(error?.name)?error.name:'OtherThrownValue',errno:Number.isSafeInteger(error?.errno)?error.errno:null,syscall:['open','write','fsync','close','rename','stat','lstat','read','mkdir'].includes(error?.syscall)?error.syscall:null,sequence:this.s.seq,committed_sequence:this.committedSeq,frame_bytes:Number.isSafeInteger(context.frame_bytes)?context.frame_bytes:null,process_exit_fact:'NOT_OBSERVED_BY_THIS_CALLBACK',...(measured?{measured}: {})};
    this.failure={...record,persisted:false};let fd;
    try{const bytes=JSON.stringify(record)+'\n';if(Buffer.byteLength(bytes)>4096)return;fd=fs.openSync(path.join(this.root,'failure-diagnostic.json'),'wx');fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);fs.closeSync(fd);fd=undefined;this.failure.persisted=true;}catch{}finally{if(fd!==undefined)try{fs.closeSync(fd);}catch{}}
   }
   failClosed(reason,cause=null){
    if(cause)this.noteFailure('MESSAGE_CALLBACK',cause);
    try{this.unknownAll(reason);}catch(e){
     this.noteFailure('FAILURE_CALLBACK',e);this.ready=false;this.halted=true;
     for(const o of Object.values(this.s.observations))if(['REGISTERING','SUBSCRIBED'].includes(o.state))o.state='UNKNOWN_CONNECTION_LOST';
     for(const t of Object.values(this.s.tasks))if(active.has(t.state)){t.state='UNKNOWN';t.reason='FAILURE_HANDLER_PERSISTENCE_UNKNOWN';}
     // No second persistence attempt or process control after failed bookkeeping.
     try{this.wakeWaiters();}catch{}
    }
   }
   unknownAll(reason){this.ready=false;for(const {ap}of this.inputRows())if(['PENDING','SENDING'].includes(ap.state)&&ap.connection_id===this.io?.connectionId)ap.state='UNKNOWN';for(const o of Object.values(this.s.observations))if(['REGISTERING','SUBSCRIBED'].includes(o.state))o.state='UNKNOWN_CONNECTION_LOST';for(const t of Object.values(this.s.tasks))if(active.has(t.state)){this.markOutputGap(t,reason);t.state='UNKNOWN';t.reason=reason;if(!this.halted&&!t.storage_halted)this.event(t,'bridge/connectionLost',{reason});}if(!this.halted)this.persist();else this.wakeWaiters();}
  close(){check(!this.handshakeJob,'HANDSHAKE_IN_PROGRESS_NO_CLOSE');this.controllerClosed=true;this.ready=false;if(this.fd!==undefined){fs.closeSync(this.fd);this.fd=undefined;fs.unlinkSync(this.lock);}}
}
