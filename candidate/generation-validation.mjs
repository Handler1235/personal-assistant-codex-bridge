// One typed rule set for JS and all three fixed PowerShell control boundaries.
// Pure validation only: no filesystem, process, credentials or authorization creation.
import path from 'node:path';import {createHash} from 'node:crypto';
import {BRIDGE_VERSION,INSTALL_ROOT,CLI,OWNER} from './config.mjs';
const check=(v,c)=>{if(!v)throw Error(c);};
const object=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const string=x=>typeof x==='string';
const uuid=x=>string(x)&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(x);
export const validGeneration=x=>string(x)&&x.startsWith('g-')&&uuid(x.slice(2));
export const validId=x=>string(x)&&/^[A-Za-z0-9_-]{1,128}$/.test(x)&&!['constructor','prototype','__proto__'].includes(x);
export const windowsPath=x=>{
 check(string(x)&&/^[A-Za-z]:[\\/]/.test(x)&&!x.includes('\0')&&!x.slice(2).includes(':')&&!x.split(/[\\/]/).some(p=>p==='.'||p==='..'||/[. ]$/.test(p)),'GENERATION_CWD_SYNTAX');
 return path.win32.normalize(x).replaceAll('\\','/').replace(/\/$/,'').toLowerCase();
};
export const samePath=(a,b)=>windowsPath(a)===windowsPath(b);
// Canonical basename contains all 96 digest bits. The Windows directory is
// case-insensitive; the encoded identity basename is compared exactly. An
// existing filesystem alias still fails the fixed helper's exclusive preflight.
export function registeredEndpoint(machine,instance){
 check(machine===OWNER.machine_id,'MACHINE_MISMATCH');check(validId(instance),'INVALID_NATIVE_ID');
 const digest=createHash('sha256').update(machine+'/'+instance).digest().subarray(0,12).toString('base64url');
 const result=path.win32.join(INSTALL_ROOT,'ipc-r88','b-'+digest);
 check(Buffer.byteLength(result,'utf8')<108,'NATIVE_SOCKET_PATH_LIMIT');return result;
}
const endpoint=t=>registeredEndpoint(t.machine_id,t.instance_id);
export const FIELDS=['schema_version','layout','bridge_version','machine_id','instance_id','generation_id','previous_generation_id','request_id','connection_id','cwd','endpoint','cli_pin'];
export function validateTicket(t){
 check(object(t)&&t.schema_version===2&&t.layout==='r131-shared-generation-v2','GENERATION_SCHEMA_REQUIRED');
 check(t.bridge_version===BRIDGE_VERSION,'GENERATION_VERSION_MISMATCH');
 check(t.machine_id===OWNER.machine_id&&['backend','tui'].includes(t.kind),'GENERATION_MACHINE_OR_KIND');
 check(validId(t.instance_id)&&validId(t.request_id),'INVALID_NATIVE_ID');check(validGeneration(t.generation_id),'GENERATION_SCHEMA_REQUIRED');
 check(Object.hasOwn(t,'previous_generation_id')&&(t.previous_generation_id===null||validGeneration(t.previous_generation_id)&&t.previous_generation_id!==t.generation_id),'GENERATION_PREDECESSOR_MISMATCH');
 check(uuid(t.connection_id),'GENERATION_CONNECTION_REQUIRED');windowsPath(t.cwd);
 check(samePath(t.endpoint,endpoint(t))&&path.win32.basename(t.endpoint)===path.win32.basename(endpoint(t)),'REGISTERED_ENDPOINT_REQUIRED');
 check(object(t.cli_pin)&&t.cli_pin.version===CLI.version&&t.cli_pin.sha256===CLI.sha256&&samePath(t.cli_pin.path,CLI.path),'GENERATION_CLI_PIN_MISMATCH');
 if(t.kind==='backend')check(t.request_id==='native-backend-'+t.generation_id,'GENERATION_REQUEST_MISMATCH');
 else{check(validId(t.thread_id)&&validId(t.session_id),'INVALID_NATIVE_ID');check(object(t.backend)&&t.backend.generation_id===t.generation_id&&t.backend.connection_id===t.connection_id,'WINDOW_GENERATION_MISMATCH');validateProcess(t.backend);}
 return t;
}
export function sameBinding(a,b,{request=true}={}){
 return FIELDS.filter(k=>request||k!=='request_id').every(k=>k==='cwd'||k==='endpoint'?samePath(a[k],b[k]):k==='cli_pin'?a[k]?.sha256===b[k]?.sha256&&a[k]?.version===b[k]?.version&&samePath(a[k]?.path,b[k]?.path):a[k]===b[k]);
}
// A Windows logon is selected by the current writer, never by a tool argument.
export function validateWriter(lock, identity){
 const writer=lock?.owner;
 check(lock?.format===1 && object(writer) && object(identity),'SHARED_WRITER_IDENTITY_REQUIRED');
 validateProcess(writer);
 check(Number.isSafeInteger(writer.session_id) && writer.session_id>0 && writer.session_id<0xffffffff &&
       writer.user_sid===OWNER.user_sid,'SHARED_WRITER_LOGON_REQUIRED');
 check(['pid','started_ticks','started_at','user_sid','session_id'].every(k=>writer[k]===identity[k]),
       'SHARED_WRITER_IDENTITY_MISMATCH');
 return {pid:writer.pid,started_ticks:writer.started_ticks,started_at:writer.started_at,
         user_sid:writer.user_sid,session_id:writer.session_id};
}
export function validateProcess(p,{native=false,writerSession}={}){
 check(object(p)&&Number.isSafeInteger(p.pid)&&p.pid>0&&p.pid<=2147483647&&string(p.started_ticks)&&/^[0-9]{1,24}$/.test(p.started_ticks)&&string(p.started_at)&&Number.isFinite(Date.parse(p.started_at)),'GENERATION_PROCESS_IDENTITY_REQUIRED');
 if(native)check(p.user_sid===OWNER.user_sid&&Number.isSafeInteger(writerSession)&&writerSession>0&&p.session_id===writerSession&&p.sha256===CLI.sha256&&samePath(p.executable,CLI.path),'GENERATION_NATIVE_PROCESS_PIN');return p;
}
const sameProcess=(a,b)=>a?.pid===b?.pid&&a?.started_ticks===b?.started_ticks;
export function validateExit(e,p,{normal=false}={}){
 validateProcess(p);check(object(e)&&Object.hasOwn(e,'code')&&(e.code===null||Number.isInteger(e.code))&&e.forced===false&&string(e.at)&&Number.isFinite(Date.parse(e.at)),'GENERATION_EXIT_SHAPE');validateProcess(e.process);check(sameProcess(e.process,p),'GENERATION_EXIT_PROCESS_MISMATCH');
 if(normal)check(e.code===0&&e.spawn_error!==true,'GENERATION_NORMAL_EXIT_REQUIRED');return e;
}
export function validateRuntime(r,t,{control=false,claim=false,writerSession}={}){
 validateTicket(r);check(r.kind===t.kind&&sameBinding(r,t),'GENERATION_RUNTIME_BINDING');
 if(t.kind==='tui')check(r.thread_id===t.thread_id&&r.session_id===t.session_id&&sameProcess(r.backend,t.backend),'WINDOW_RUNTIME_BINDING');
 if(claim)check(r.state==='CLAIMED','GENERATION_NATIVE_CLAIM_STATE');
 if(control){validateProcess(r.supervisor);check(r.supervisor.user_sid===OWNER.user_sid&&Number.isSafeInteger(writerSession)&&writerSession>0&&r.supervisor.session_id===writerSession,'GENERATION_SUPERVISOR_OWNER');if(!claim){validateProcess(r.child,{native:true,writerSession});check(r.child.pid!==r.supervisor.pid,'SUPERVISOR_NOT_BACKEND');check(['RUNNING_OWNED','EXITED','IDENTITY_UNKNOWN_NO_FORCE'].includes(r.state),'GENERATION_RUNTIME_STATE');}}
 else if(r.child)validateProcess(r.child);
 if(r.exit){check(r.child,'GENERATION_EXIT_PROCESS_MISMATCH');validateExit(r.exit,r.child);}return r;
}
export function validateControlBundle(b,action){
 check(['Start','Inspect','RequestNormalExit','ConfirmClosedWindow'].includes(action),'GENERATION_CONTROL_ACTION');check(object(b),'GENERATION_CONTROL_BUNDLE');const writer=validateWriter(b.writer_lock,b.writer_identity),writerSession=writer.session_id;
 const t=validateTicket(b.ticket),base=validateTicket(b.backend_ticket),claim=validateTicket(b.creation_claim);
 check(base.kind==='backend'&&sameBinding(base,t,{request:t.kind==='backend'})&&claim.kind==='backend'&&sameBinding(claim,base)&&b.creation_claim.phase==='CLAIMED'&&b.creation_claim.no_replay===true,'GENERATION_CREATION_BINDING');
 validateWriter(b.writer_lock,b.creation_claim.writer);
 check(samePath(b.cwd_real,t.cwd),'GENERATION_CWD_BINDING');
 const current=generationEvidence(base,b.backend_evidence);check(current.faults.length===0,'GENERATION_DURABLE_STATE_UNCERTAIN');
 if(action==='Start')check(!current.exit_seen&&(t.kind==='backend'?['CLAIMED','LAUNCH_REQUESTED'].includes(current.phase):current.phase==='READY'),'GENERATION_NOT_ADMISSIBLE');
 if(t.previous_generation_id!==null){const prev=validateTicket(b.predecessor_ticket),c=b.predecessor_connection;check(prev.kind==='backend'&&prev.generation_id===t.previous_generation_id&&prev.instance_id===t.instance_id&&prev.machine_id===t.machine_id&&samePath(prev.cwd,t.cwd)&&prev.connection_id!==t.connection_id,'GENERATION_PREDECESSOR_MISMATCH');check(object(c)&&sameBinding(c,prev)&&c.phase==='EXITED'&&!c.persistence_failure&&!c.exit_invalid,'GENERATION_PREDECESSOR_CONNECTION');for(const kind of ['backend','proxy']){validateExit(c[kind+'_exit'],c[kind]);check(c[kind+'_exit'].generation_id===prev.generation_id&&c[kind+'_exit'].connection_id===prev.connection_id,'GENERATION_PREDECESSOR_EXIT_BINDING');}
  validateRuntime(b.predecessor_runtime,prev,{control:true,writerSession});validateRuntime(b.predecessor_claim,prev,{control:true,claim:true,writerSession});validateExit(b.predecessor_runtime.exit,b.predecessor_runtime.child);check(sameProcess(b.predecessor_runtime.child,c.backend)&&sameProcess(b.predecessor_runtime.supervisor,b.predecessor_claim.supervisor),'GENERATION_PREDECESSOR_NATIVE_BINDING');
  const pc=validateTicket(b.predecessor_creation_claim);check(pc.kind==='backend'&&sameBinding(pc,prev)&&pc.phase==='CLAIMED'&&pc.no_replay===true,'GENERATION_PREDECESSOR_CREATION_BINDING');
  validateWriter(b.writer_lock,b.predecessor_creation_claim.writer);
  const old=generationEvidence(prev,b.predecessor_evidence);check(old.phase==='EXITED'&&old.faults.length===0,'GENERATION_PREDECESSOR_DURABLE_STATE_UNCERTAIN');
 }
 else check(b.predecessor_ticket===null&&b.predecessor_connection===null,'GENERATION_PREDECESSOR_MISMATCH');
 if(t.kind==='tui'){
  validateRuntime(b.backend_runtime,base,{control:true,writerSession});validateRuntime(b.backend_claim,base,{control:true,claim:true,writerSession});const c=b.backend_connection;check(object(c)&&sameBinding(c,base)&&sameProcess(b.backend_runtime.supervisor,b.backend_claim.supervisor)&&sameProcess(c.backend,b.backend_runtime.child)&&sameProcess(t.backend,b.backend_runtime.child),'WINDOW_BACKEND_RECEIPT_MISMATCH');
  if(action==='Start')check(!b.backend_runtime.exit&&c.phase==='READY','WINDOW_BACKEND_NOT_LIVE');
 }
 if(action!=='Start'){
  validateRuntime(b.runtime,t,{control:true,writerSession});validateRuntime(b.runtime_claim,t,{control:true,claim:true,writerSession});check(sameProcess(b.runtime.supervisor,b.runtime_claim.supervisor),'GENERATION_SUPERVISOR_BINDING');
  if(action==='RequestNormalExit')check(!b.runtime.exit,'EXIT_RECEIPT_ALREADY_PRESENT_NO_SIGNAL');
 }
 if(action==='ConfirmClosedWindow'){
  check(t.kind==='tui'&&current.phase==='READY'&&!current.exit_seen&&!b.backend_runtime.exit,'WINDOW_SETTLEMENT_BACKEND_NOT_LIVE');validateExit(b.runtime.exit,b.runtime.child,{normal:true});check(b.runtime.state==='EXITED','WINDOW_SETTLEMENT_EXIT_REQUIRED');
  return {writer,ticket:t,runtime:b.runtime,control_sha256:createHash('sha256').update(JSON.stringify({writer,ticket:t,runtime:b.runtime,claim:b.runtime_claim,backend_runtime:b.backend_runtime,backend_claim:b.backend_claim,proxy:b.backend_evidence.proxy_identity,creation_claim:b.creation_claim})).digest('hex')};
 }
 return {writer,ticket:t,runtime:action==='Start'?null:b.runtime};
}

// One conservative interpretation of all same-generation durable facts. Pure: no repair or replay.
export function generationEvidence(ticket,input){
 validateTicket(ticket);const faults=[],add=c=>{if(!faults.includes(c))faults.push(c);};
 if(!object(input))return {phase:'UNKNOWN_NO_REPLAY',faults:['GENERATION_EVIDENCE_MISSING'],exit_seen:false};
 const c=input.connection,r=input.runtime,pi=input.proxy_identity,o=input.exit_observations??{};
 const bound=(v,code)=>{try{check(object(v)&&sameBinding(v,ticket),code);return true;}catch{add(code);return false;}};
 const proc=(v,code)=>{try{validateProcess(v);return true;}catch{add(code);return false;}};
 const equal=(a,b)=>a?.pid===b?.pid&&a?.started_ticks===b?.started_ticks;
 const exitsEqual=(a,b)=>object(a)&&object(b)&&equal(a.process,b.process)&&['code','forced','at'].every(k=>a[k]===b[k])&&(a.signal??null)===(b.signal??null)&&(a.spawn_error??false)===(b.spawn_error??false);
 if(!bound(c,'GENERATION_CONNECTION_BINDING'))return {phase:'UNKNOWN_NO_REPLAY',faults,exit_seen:!!(r?.exit||Object.keys(o).length)};
 if(!['CLAIMED','LAUNCH_REQUESTED','PROCESS_BOUND','INITIALIZING','READY','EXITED','UNKNOWN_NO_REPLAY'].includes(c.phase))add('GENERATION_PHASE_INVALID');
 if(input.failure!==null&&input.failure!==undefined){bound(input.failure,'GENERATION_FAILURE_BINDING');add('GENERATION_PERSISTENCE_FAILURE_RECORDED');}
 if(c.persistence_failure!=null)add('GENERATION_PERSISTENCE_FAILURE_RECORDED');if(c.exit_invalid!=null)add('GENERATION_EXIT_IDENTITY_UNPROVEN');
 if(c.failure!=null&&c.phase!=='UNKNOWN_NO_REPLAY')add('GENERATION_FAILURE_PHASE_INCONSISTENT');
 if(!Array.isArray(input.pending_updates)||input.pending_updates.length)add('GENERATION_UPDATE_UNCOMMITTED');
 // Legacy producer records may precede a native claim; they do not prove a
 // process start/exit. Presence means uncertainty, never an exit receipt.
 if(!Array.isArray(input.native_failures))add('GENERATION_NATIVE_FAILURE_EVIDENCE_MISSING');
 else for(const item of input.native_failures){
  add('GENERATION_NATIVE_SUPERVISOR_FAILURE_RECORDED');
  try{
   const f=item?.record;check(object(f)&&sameBinding(f,ticket,{request:false})&&validId(f.request_id),'GENERATION_NATIVE_FAILURE_BINDING');
   check(Number.isSafeInteger(f.pid)&&f.pid>0&&f.pid<=2147483647&&item.name==='native-entry-'+f.pid+'.failure.json','GENERATION_NATIVE_FAILURE_IDENTITY');
   check(string(f.at)&&Number.isFinite(Date.parse(f.at))&&string(f.stage)&&/^[A-Z0-9_]{1,100}$/.test(f.stage)&&string(f.error_code)&&/^[A-Z0-9_]{1,100}$/.test(f.error_code)&&typeof f.native_spawn_attempted==='boolean'&&f.raw_error_not_saved===true,'GENERATION_NATIVE_FAILURE_SHAPE');
  }catch{add('GENERATION_NATIVE_FAILURE_INVALID_OR_UNBOUND');}
 }
 if(r){bound(r,'GENERATION_RUNTIME_BINDING');if(r.kind!=='backend')add('GENERATION_RUNTIME_KIND');if(r.child)proc(r.child,'GENERATION_BACKEND_IDENTITY_INVALID');}
 if(c.backend){proc(c.backend,'GENERATION_BACKEND_IDENTITY_INVALID');if(!r?.child||!equal(c.backend,r.child))add('GENERATION_BACKEND_INDEPENDENT_BINDING');}
 if(pi){bound(pi,'GENERATION_PROXY_IDENTITY_BINDING');if(pi.phase!=='PROXY_BOUND'||pi.source!=='OWNED_SPAWN_PROCESS_METADATA')add('GENERATION_PROXY_IDENTITY_FORMAT');proc(pi.proxy,'GENERATION_PROXY_IDENTITY_INVALID');}
 if(c.proxy||c.phase==='READY'||c.phase==='EXITED'||o.proxy||c.proxy_exit){if(!pi)add('GENERATION_PROXY_IDENTITY_MISSING');if(!proc(c.proxy,'GENERATION_PROXY_IDENTITY_INVALID')||!equal(c.proxy,pi?.proxy))add('GENERATION_PROXY_INDEPENDENT_BINDING');}
 if(c.phase==='READY'&&(!c.backend||!r?.child))add('GENERATION_BACKEND_INDEPENDENT_BINDING');
 let exitSeen=!!r?.exit,observedExits=0;
 for(const kind of ['backend','proxy']){
  const observation=o[kind],proof=c[kind+'_exit'],expected=kind==='backend'?r?.child:pi?.proxy;
  if(!observation&&!proof)continue;exitSeen=true;
  if(!observation)add('GENERATION_EXIT_OBSERVATION_MISSING');
  else{
   bound(observation,'GENERATION_EXIT_OBSERVATION_BINDING');
   if(observation.kind!==kind||observation.identity_valid!==true)add('GENERATION_EXIT_OBSERVATION_INVALID');
   proc(observation.expected_process,'GENERATION_EXIT_EXPECTED_PROCESS_INVALID');if(!equal(observation.expected_process,expected))add('GENERATION_EXIT_INDEPENDENT_BINDING');
   try{validateExit(observation.exit,expected);check(observation.exit.generation_id===ticket.generation_id&&observation.exit.connection_id===ticket.connection_id,'GENERATION_EXIT_CONNECTION_MISMATCH');}catch{add('GENERATION_EXIT_OBSERVATION_INVALID');}
   if(!proof||!exitsEqual(observation.exit,proof))add('GENERATION_EXIT_OBSERVATION_UNCOMMITTED');
  }
  if(proof){try{validateExit(proof,expected);check(Number.isInteger(proof.code)&&proof.spawn_error!==true,'GENERATION_EXIT_PROCESS_UNPROVEN');check(proof.generation_id===ticket.generation_id&&proof.connection_id===ticket.connection_id,'GENERATION_EXIT_CONNECTION_MISMATCH');observedExits++;}catch{add('GENERATION_EXIT_UNBOUND');}}
 }
 if(r?.exit){try{validateExit(r.exit,r.child);}catch{add('GENERATION_RUNTIME_EXIT_INVALID');}if(!exitsEqual(r.exit,c.backend_exit))add('GENERATION_RUNTIME_EXIT_UNCOMMITTED');}
 if(c.backend_exit&&!r?.exit)add('GENERATION_RUNTIME_EXIT_MISSING');
 if(observedExits===2&&c.phase!=='EXITED')add('GENERATION_EXIT_PHASE_UNCOMMITTED');
 if(c.phase==='EXITED'&&observedExits!==2)add('GENERATION_DOUBLE_EXIT_UNPROVEN');
 const phase=faults.length?'UNKNOWN_NO_REPLAY':exitSeen?(observedExits===2&&c.phase==='EXITED'?'EXITED':'UNKNOWN_NO_REPLAY'):c.phase;
 return {phase,faults,exit_seen:exitSeen,no_replay:true};
}
