import {effectiveGenerationPhase,exactGenerationExit,generationMaintenanceEntry} from './generation-exit.mjs';
import {validateExit} from './generation-validation.mjs';
import {readControlBundle} from './generation-preflight.mjs';
import {fixedHelperInvocation} from './helper-policy.mjs';
import {startOrdinaryConsoleHelper} from './workload-launch.mjs';
// Thin official backend/proxy/window adaptation. No semantic task routing or inference.
import {createHash,randomUUID} from 'node:crypto';
import fs from'node:fs';import path from'node:path';import{execFile}from'node:child_process';
import {nativeFactory} from './native-channel.mjs';
import {StartupDiagnostics,observeStartupChild} from './startup-diagnostics.mjs';
import {makeTaskTurnAdmission,verifyApprovedAuxiliaryPins} from './task-turn-policy.mjs';
import {writeBinding,inspectWritePaths,verifyScopedAuxiliaryTools,isRegisteredWriteScope,projectAdmission} from './write-policy.mjs';
import{CLI,CLI_DEFAULTS,matchesLaunchDefaults,OWNER,validateUser}from'./config.mjs';import{StdioTransport}from'./transport.mjs';import{proxyWebSocketChannel}from'./proxy-websocket-channel.mjs';import{check,safeId,endpointFor,ticketPaths,nativeArgs}from'./shared-protocol.mjs';
import {searchBinding} from './search-policy.mjs';
import {requireConnectorDisabled} from './connector-guard.mjs';
import {GenerationStore,generationUpdate,generationCreate,requireExit} from './generation-store.mjs';
import {generationBinding,sameGeneration} from './shared-protocol.mjs';
const delay=ms=>new Promise(r=>setTimeout(r,ms));
const until=async(fn,ms,code)=>{const end=Date.now()+ms;do{const v=await fn();if(v)return v;if(Date.now()>=end)throw Error(code);await delay(50);}while(true);};
 const failure=error=>({code:/^[A-Z0-9_]{1,100}$/.test(error?.message??'')?error.message:/^[A-Z0-9_]{1,40}$/.test(error?.code??'')?error.code:'GENERATION_FAILURE_NO_CONTENT',at:new Date().toISOString(),outcome:'UNKNOWN_NO_REPLAY'});
const write=(p,v)=>{const fd=fs.openSync(p,'wx');try{fs.writeFileSync(fd,JSON.stringify(v,null,2));fs.fsyncSync(fd);}finally{fs.closeSync(fd);}};
export function consoleHelperDiagnostic(error,stdout='',stderr=''){
 const bytes=x=>Buffer.isBuffer(x)?x:Buffer.from(x??'');const out=bytes(stdout),err=bytes(stderr);let metadata=null;
 try{const v=JSON.parse(out.toString('utf8'));if(v&&typeof v==='object'&&!Array.isArray(v))metadata=v;}catch{}
 const token=x=>typeof x==='string'&&/^[A-Z0-9_]{1,100}$/.test(x)?x:null;
 return{native_exit_code:typeof error?.code==='number'?error.code:error?null:0,transport_error_code:token(error?.code),signal:token(error?.signal),helper_process_kill_reported:error?.killed===true,operation_cancelled:false,outcome:error?'UNKNOWN_NO_REPLAY':'HELPER_RETURNED',stage:token(metadata?.stage),fixed_code:token(metadata?.fixed_code),control_attempted:typeof metadata?.control_attempted==='boolean'?metadata.control_attempted:null,stdout_bytes:out.length,stderr_bytes:err.length,stdout_sha256:createHash('sha256').update(out).digest('hex'),stderr_sha256:createHash('sha256').update(err).digest('hex'),confirmation_reply:metadata?.action==='ConfirmClosedWindow'&&typeof metadata.accepted==='boolean'?{action:'ConfirmClosedWindow',accepted:metadata.accepted,no_signal:metadata.no_signal===true}:null,raw_output_retained:false};
}
export function productionConsoleOps(root){
 const run=(t,file,args,{beforeDispatch}={})=>{
  const h=fixedHelperInvocation(root,file,args),p=ticketPaths(root,t.instance_id,t.kind,t.request_id,t.generation_id),id=randomUUID();
  generationCreate(path.join(p.dir,'helper-'+id+'.dispatch.json'),{...generationBinding(t),helper:file,action:args.at(-1),at:new Date().toISOString(),state:'DISPATCH_CLAIMED_NO_REPLAY'});
  return new Promise((resolve,reject)=>{
   let process;
   const done=(error,stdout,stderr)=>{
    const diagnostic={...consoleHelperDiagnostic(error,stdout,stderr),helper:file,at:new Date().toISOString(),helper_pid:process?.pid??null};
    try{generationCreate(path.join(p.dir,'helper-'+id+'.result.json'),{...generationBinding(t),diagnostic});}
    catch{const failure=Error('FIXED_HELPER_RECEIPT_PERSISTENCE_UNKNOWN_NO_REPLAY');failure.helper_diagnostic=diagnostic;reject(failure);return;}
    if(error){const failure=Error('FIXED_CONSOLE_HELPER_FAILED_NO_CONTENT');failure.helper_diagnostic=diagnostic;reject(failure);return;}
    try{resolve(JSON.parse(stdout));}catch{const failure=Error('CONSOLE_METADATA_NOT_JSON');failure.helper_diagnostic=diagnostic;reject(failure);}
   };
   try{
    beforeDispatch?.();
    if(file==='Start-NativeConsole.ps1')process=startOrdinaryConsoleHelper(root,t,done);
    else process=execFile(h.file,h.args,{encoding:'utf8',windowsHide:true,maxBuffer:65536,timeout:args.at(-1)==='ConfirmClosedWindow'?0:30000},done);
   }catch(error){done(error,'','');}
  });
 };
 return{launch:t=>run(t,'Start-NativeConsole.ps1',['-Kind',t.kind,'-InstanceId',t.instance_id,'-RequestId',t.request_id,'-GenerationId',t.generation_id]),inspect:(t,action='Inspect',context)=>run(t,'Inspect-NativeConsole.ps1',['-Kind',t.kind,'-InstanceId',t.instance_id,'-RequestId',t.request_id,'-GenerationId',t.generation_id,'-Action',action],context)};
}
export function sharedRuntime({root,settings,ops,consoleOps=productionConsoleOps(root),projectRegistry=null}){
 const entries=new Map(),windows=new Map(),pending=new Map(),history=new Map(),store=new GenerationStore(root);
 const readRuntime=t=>store.runtime(t);
 const durable=e=>store.snapshot(e.ticket);
 const identity=e=>{const d=durable(e);check(d.faults.length===0&&!d.exit_seen&&d.phase!=='UNKNOWN_NO_REPLAY','GENERATION_DURABLE_STATE_UNCERTAIN');const r=readRuntime(e.ticket);check(r.child&&!r.exit,'BACKEND_NOT_LIVE');const f=validateUser(ops.inspect(r.child.pid),settings);check(f.started_ticks===r.child.started_ticks,'BACKEND_GENERATION_CHANGED');return{...r.child,generation_id:e.ticket.generation_id,connection_id:e.ticket.connection_id,transport_kind:'registered_unix_websocket',endpoint:e.ticket.endpoint,supervisor:r.supervisor,native_configuration:e.configuration??null,source:'Windows_process_metadata'};};
 const projection=e=>({...generationBinding(e.ticket),at:new Date().toISOString(),phase:e.phase,failure:e.failure??null,persistence_failure:e.persistenceFailure??null,exit_invalid:e.exitInvalid??null,backend:e.backend??null,configuration:e.configuration??null,proxy:e.proxyIdentity??null,proxy_exit:e.proxyExit??null,backend_exit:e.backendExit??null,wire:e.wire??null,normal_close:e.close??null});
 const save=(e,critical=true)=>{
  if(e.frozen)return true;
  try{generationUpdate(path.join(e.paths.dir,'connection.json'),projection(e),e.ticket);e.persistedPhase=e.phase;return true;}
  catch(error){e.persistenceFailure??=failure(error);e.phase='UNKNOWN_NO_REPLAY';e.failure=e.persistenceFailure;
   try{generationCreate(path.join(e.paths.dir,'connection.failure.json'),projection(e));e.failureRecordWritten=true;}catch{e.failureRecordWritten=false;}
   e.io?.lost('GENERATION_PERSISTENCE_UNKNOWN','storage');if(critical)throw error;return false;
  }
 };
 const observeExit=(e,kind,raw)=>{
  if(e.frozen)return false;
  const key=kind==='backend'?'backendExit':'proxyExit',expected=kind==='backend'?e.backend:e.proxyIdentity;
  const proof={...structuredClone(raw),generation_id:raw?.generation_id??e.ticket.generation_id,connection_id:raw?.connection_id??e.ticket.connection_id};
  // An exact owned callback is one-shot. A duplicate cannot replace any known fact.
  if(e[key])return false;
  e[key]=proof;
  let exact=true;try{validateExit(proof,expected);check(proof.generation_id===e.ticket.generation_id&&proof.connection_id===e.ticket.connection_id,'GENERATION_EXIT_CONNECTION_MISMATCH');}catch(error){exact=false;e.exitInvalid=failure(error);}
  try{generationCreate(path.join(e.paths.dir,kind+'.exit.observed.json'),{...generationBinding(e.ticket),kind,expected_process:expected??null,exit:proof,identity_valid:exact});}catch(error){e.persistenceFailure??=failure(error);}
  e.phase=effectiveGenerationPhase(projection(e));save(e,false);
  if(kind==='backend'&&exact){clearInterval(e.poll);for(const cb of [...e.listeners])cb(proof);}
  else e.io.lost(kind==='proxy'?'OWNED_PROXY_EXIT_UNKNOWN':'BACKEND_EXIT_IDENTITY_UNPROVEN','process');
  return true;
 };
 const windowState=w=>{try{const e=history.get(w.ticket.generation_id);check(e&&e.ticket.connection_id===w.ticket.connection_id,'WINDOW_GENERATION_UNPROVEN');const d=durable(e);check(d.faults.length===0&&d.phase!=='UNKNOWN_NO_REPLAY','WINDOW_DURABLE_STATE_UNCERTAIN');return readRuntime(w.ticket);}catch{return null;}};
 const beforeClose=async instance=>{for(const w of windows.values())if(w.ticket.instance_id===instance){const r=windowState(w);check(r?.exit,'INSTANCE_HAS_WINDOW_OR_UNKNOWN_UNSAVED_CLOSE_LOCALLY_FIRST');}};
  const factory=async({machine_id,instance_id,cwd,write_scope,write_authorization=null,search_binding=null,text_only=false})=>{
   if(text_only)check(!write_scope&&search_binding?.search_mode==='disabled','TEXT_ONLY_REQUIRES_EXPLICIT_DISABLED_READONLY');
   if(write_scope||search_binding){
    if(write_scope){writeBinding(write_scope);inspectWritePaths(cwd,write_scope,write_authorization);}
    if(search_binding){searchBinding(search_binding);check(search_binding.instance_id===instance_id,'SEARCH_INSTANCE_IDENTITY_MISMATCH');}
    const mode=search_binding?.search_mode??'disabled';
    const registeredProject=isRegisteredWriteScope(write_scope?.scope_id);
    if(registeredProject)check(!text_only&&mode==='disabled','PROJECT_SCOPE_SEARCH_MUST_BE_DISABLED');
    const verifyProjectBeforeSpawn=registeredProject?()=>{
     const current=projectAdmission(projectRegistry,write_scope,cwd);
     check(current.approval_sha256===write_authorization.approval_sha256,'PROJECT_APPROVAL_CHANGED_BEFORE_CREATE');
     inspectWritePaths(cwd,write_scope,write_authorization);
    }:null;
    check(machine_id===settings.machine_id,'MACHINE_MISMATCH');
    const hostFacts=validateUser(ops.inspect(process.pid),settings);
    const io=nativeFactory({root,settings,ops,hostPid:process.pid,hostFacts,taskScoped:true,scopedMxc:true,searchMode:mode,textOnly:text_only,registeredProject,verifyProjectBeforeSpawn})({cwd});
    io.scopedAdmission=makeTaskTurnAdmission(io,cwd,write_scope,search_binding,text_only,write_authorization);
    io.afterInitialize=async()=>{
     const r=await io.rpc('config/read',{includeLayers:true,cwd},15000),c=r.config??{},norm=s=>s.replaceAll('\\','/').toLowerCase();
     check(c.sandbox_mode==='read-only'&&Object.entries(c.projects??{}).some(([k,v])=>norm(k)===norm(cwd)&&v.trust_level==='untrusted')&&matchesLaunchDefaults(c.model,c.model_reasoning_effort,c.service_tier),'NATIVE_RESTRICTED_DEFAULTS_NOT_CONFIRMED');
     io.scopedAuxiliaryMetadata={web_search:c.web_search??null,servers:Object.entries(c.mcp_servers??{}).map(([name,s])=>({name,enabled:s?.enabled!==false}))};
     io.scopedAuxiliaryPolicy=verifyScopedAuxiliaryTools(c,mode);
     const policy=await io.scopedAdmission.initialize();
     if(text_only)io.textOnlyPolicy=policy.text_only_policy;
    };
    return io;
   }
   safeId(instance_id);check(machine_id===settings.machine_id&&!entries.has(instance_id)&&!pending.has(instance_id),'EXACT_NEW_INSTANCE_REQUIRED');
   return build({machine_id,instance_id,cwd});
  };
  const build=async({machine_id,instance_id,cwd},previous=null)=>{
   check(!pending.has(instance_id),'GENERATION_CREATE_ALREADY_PENDING_NO_REPLAY');check(ops.hash(CLI.path)===CLI.sha256,'CLI_PIN_REQUIRED');
   if(previous){check(entries.get(instance_id)===previous,'GENERATION_PREDECESSOR_NOT_ACTIVE');await beforeClose(instance_id);check(previous.phase==='EXITED'&&!previous.persistenceFailure,'PREDECESSOR_DOUBLE_EXIT_NOT_COMMITTED');requireExit(previous.backendExit,previous.backend,'BACKEND');requireExit(previous.proxyExit,previous.proxyIdentity,'PROXY');}
   // Construct the connection identity before claiming; no channel is started here.
   let e;const io=new StdioTransport({cwd,pin:CLI,closeMs:10000,channelFactory:()=>openProxy(e),reconnectFactory:()=>build({machine_id,instance_id,cwd},e)});
   io.startupDiagnostics=new StartupDiagnostics('SHARED_PROXY',()=>io.emitDiagnostic());io.recordStartupFailure=(stage,error)=>io.startupDiagnostics.record(stage,error);
   const host=validateUser(ops.inspect(process.pid),settings);
   check(host.pid===process.pid,'SHARED_WRITER_PROCESS_REQUIRED');
   const writer={pid:host.pid,started_at:host.started_at,started_ticks:host.started_ticks,user_sid:host.target_owner_sid,session_id:host.session_id};
   const owned=store.claim({writer,machine_id,instance_id,cwd,connection_id:io.connectionId,previous:previous?{ticket:previous.ticket,backend:previous.backend,proxy:previous.proxyIdentity,backendExit:previous.backendExit,proxyExit:previous.proxyExit}:null});
   if(previous)previous.frozen=true;
   const {ticket,paths:p}=owned;e={...owned,io,phase:'CLAIMED',listeners:new Set(),backendExit:null,proxyExit:null};pending.set(instance_id,e);history.set(ticket.generation_id,e);save(e);
   try{
   e.phase='LAUNCH_REQUESTED';save(e);await consoleOps.launch(ticket);
  const r=await until(()=>{try{const v=readRuntime(ticket);if(v.exit)throw Error('BACKEND_EXIT_BEFORE_READY');return v.child?v:false;}catch(x){if(x.code==='ENOENT')return false;throw x;}},10000,'BACKEND_START_UNKNOWN_NO_REPLAY');
   e.backend=identity(e);check(r.supervisor.pid!==e.backend.pid,'SUPERVISOR_NOT_BACKEND');e.phase='PROCESS_BOUND';save(e);
   const poll=e.poll=setInterval(()=>{try{const v=readRuntime(ticket);if(v.exit)observeExit(e,'backend',v.exit);}catch(error){e.phase='UNKNOWN_NO_REPLAY';e.exitInvalid=failure(error);e.failure=e.exitInvalid;clearInterval(poll);save(e,false);e.io.lost('BACKEND_IDENTITY_UNPROVEN','process');}},200);poll.unref();
  const close=async({beforeControl=null}={})=>{
   await beforeClose(instance_id);
   await until(()=>e.proxyExit,7000,'PROXY_EXIT_UNKNOWN_BACKEND_RETAINED');
   requireExit(e.proxyExit,e.proxyIdentity,'PROXY');
   const checked=beforeControl?.('BEFORE_BACKEND_NORMAL_EXIT');check(!checked||typeof checked.then!=='function','CLOSE_GUARD_MUST_BE_SYNCHRONOUS');
   const observed=await consoleOps.inspect(ticket,'RequestNormalExit');e.close={observed,forced:false};save(e);
   check(observed.normal_ctrl_c_sent||observed.state==='NOT_FOUND','BACKEND_NORMAL_EXIT_NOT_SENT');
   await until(()=>{const v=readRuntime(ticket);if(v.exit){observeExit(e,'backend',v.exit);check(e.phase==='EXITED'&&!e.persistenceFailure,'GENERATION_NORMAL_CLOSE_UNCONFIRMED');return true;}return false;},7000,'BACKEND_EXIT_UNKNOWN_NO_FORCE');
  };
   e.closeOwned=close;
   e.io.afterInitialize=async()=>{
    try{
    e.phase='INITIALIZING';save(e);
    const r=await e.io.rpc('config/read',{includeLayers:true,cwd},15000),c=r.config??{},norm=s=>s.replaceAll('\\','/').toLowerCase();
    const projects=Object.entries(c.projects??{}).filter(([k])=>norm(k)===norm(cwd)).map(([k,v])=>({path:k,trust_level:v.trust_level}));
    check(c.sandbox_mode==='read-only'&&projects.some(p=>p.trust_level==='untrusted')&&matchesLaunchDefaults(c.model,c.model_reasoning_effort,c.service_tier),'NATIVE_RESTRICTED_DEFAULTS_NOT_CONFIRMED');
    const requirements=await e.io.rpc('configRequirements/read',{},15000);check(Object.hasOwn(requirements??{},'requirements'),'NATIVE_REQUIREMENTS_UNKNOWN');const req=requirements.requirements;
    check(req===null||typeof req==='object'&&!Array.isArray(req),'NATIVE_REQUIREMENTS_UNKNOWN');
    check(!req?.allowedApprovalPolicies||req.allowedApprovalPolicies.includes('on-request'),'MANAGED_APPROVAL_POLICY_NOT_ALLOWED');
    check(!req?.allowedSandboxModes||req.allowedSandboxModes.includes('read-only'),'MANAGED_SANDBOX_POLICY_NOT_ALLOWED');
    const guard=await requireConnectorDisabled(e.io,cwd,e.backend),user=(r.layers??[]).find(l=>l.name?.type==='user');
    e.configuration={observed_at:new Date().toISOString(),sandbox_mode:c.sandbox_mode,web_search:c.web_search,projects,cli_defaults:CLI_DEFAULTS,user_layer_version:user?.version??null,direct_guard:guard,requirements_checked:true,raw_config_retained:false};
    check(e.io.connectionId===ticket.connection_id,'GENERATION_CONNECTION_CHANGED');identity(e);check(!e.backendExit&&!e.proxyExit&&!e.persistenceFailure&&!e.exitInvalid&&!e.io.closed&&e.phase!=='UNKNOWN_NO_REPLAY','INITIALIZATION_CONNECTION_LOST');e.phase='READY';save(e);entries.set(instance_id,e);pending.delete(instance_id);
    }catch(error){e.phase='UNKNOWN_NO_REPLAY';e.failure=failure(error);save(e);throw error;}
   };
   return e.io;
   }catch(error){e.phase='UNKNOWN_NO_REPLAY';e.failure=failure(error);save(e);throw error;}
  };
  const openProxy=e=>{const {ticket}=e,cwd=ticket.cwd;let startupStage='SPAWN_CALL';
   check(!e.proxy,'PROXY_ALREADY_CREATED_NO_REPLAY');
   try{
   const child=e.proxy=ops.spawn(CLI.path,['app-server','proxy','--sock',ticket.endpoint],{cwd,stdio:['pipe','pipe','pipe'],windowsHide:true});observeStartupChild(child,e.io.startupDiagnostics);
    child.once('exit',(code,signal)=>{observeExit(e,'proxy',{code,signal,process:e.proxyIdentity??null,at:new Date().toISOString(),forced:false});});
    child.once('error',error=>{
     if(child.whenOwned&&child.workloadOutcome!=='BEFORE_CLI_CREATE'){
      e.phase='UNKNOWN_NO_REPLAY';e.failure=failure(error);save(e,false);return;
     }
     observeExit(e,'proxy',{code:null,spawn_error:true,process:e.proxyIdentity??null,at:new Date().toISOString(),forced:false});
    });
   startupStage='VERIFY_OWNED_IDENTITY';
   const bindProxy=()=>{
    const f=validateUser(ops.inspect(child.pid),settings);
    if(child.whenOwned)check(f.started_ticks===child.startedTicks,'WORKLOAD_PROXY_GENERATION_CHANGED');
    e.proxyIdentity={pid:child.pid,started_at:f.started_at,started_ticks:f.started_ticks,user_sid:f.target_owner_sid,session_id:f.session_id};
    generationCreate(path.join(e.paths.dir,'proxy.identity.json'),{...generationBinding(ticket),phase:'PROXY_BOUND',proxy:e.proxyIdentity,source:'OWNED_SPAWN_PROCESS_METADATA'});save(e);
   };
   if(child.whenOwned)child.whenOwned(bindProxy);else bindProxy();
    const finishOwnedExit=async({beforeControl=null}={})=>{
    requireExit(e.backendExit,e.backend,'BACKEND');
    if(!e.proxyExit){
     const checked=beforeControl?.('BEFORE_EXITED_BACKEND_PROXY_EOF');check(!checked||typeof checked.then!=='function','CLOSE_GUARD_MUST_BE_SYNCHRONOUS');
     check(!e.proxyEndClaimed,'PROXY_EOF_ALREADY_CLAIMED_NO_REPLAY');e.proxyEndClaimed=true;
     if(!e.proxy.stdin.writableEnded)e.proxy.stdin.end();
     await until(()=>e.proxyExit,7000,'PROXY_EXIT_UNKNOWN_NO_RECONNECT');
    }
    requireExit(e.proxyExit,e.proxyIdentity,'PROXY');check(e.phase==='EXITED'&&!e.persistenceFailure,'GENERATION_DOUBLE_EXIT_UNCONFIRMED');
   };
   const lifecycle={identity:()=>e.backendExit?null:identity(e),onExit:cb=>{e.listeners.add(cb);if(e.backendExit)cb(e.backendExit);return()=>e.listeners.delete(cb);},requestNormalExit:e.closeOwned,finishOwnedExit};
   return proxyWebSocketChannel({stdin:child.stdin,stdout:child.stdout,stderr:child.stderr,lifecycle},{onWire:w=>{if(!e.frozen){e.wire=w;if(e.phase!=='EXITED'&&(w.error_code||w.close_received||w.peer_close_deadline_elapsed))e.phase='UNKNOWN_NO_REPLAY';save(e,false);}}});
   }catch(error){e.io.recordStartupFailure(startupStage,error);e.phase='UNKNOWN_NO_REPLAY';e.failure=failure(error);save(e,false);throw error;}
  };
 const provider=async b=>{
  const e=entries.get(b.instance_id);check(e&&e.phase==='READY'&&b.machine_id===settings.machine_id,'STDIO_OR_UNREGISTERED_INSTANCE_HAS_NO_SHARED_ENDPOINT');const current=identity(e);
  check(current.pid===b.process.pid&&current.started_ticks===b.process.started_ticks&&current.endpoint===b.process.endpoint,'WINDOW_BACKEND_BINDING_MISMATCH');
  await requireConnectorDisabled(e.io,b.cwd,b.process);
  for(const w of windows.values())if(w.ticket.instance_id===b.instance_id&&w.ticket.thread_id===b.thread_id)check(windowState(w)?.exit,'EXISTING_WINDOW_OR_UNKNOWN_NO_DUPLICATE');
  // Release only this idle controller subscription; the official TUI must be the
  // actor that loads the exact persisted thread. No model turn is sent.
  const unsub=await e.io.rpc('thread/unsubscribe',{threadId:b.thread_id},15000);
  check(['unsubscribed','notSubscribed','notLoaded'].includes(unsub.status),'OFFICIAL_UNSUBSCRIBE_RESPONSE_REQUIRED');
  const read=async()=>{const r=await e.io.rpc('thread/read',{threadId:b.thread_id,includeTurns:false},15000);check(r.thread?.id===b.thread_id&&r.thread.sessionId===b.session_id,'EXACT_WINDOW_SESSION_REQUIRED');return{id:r.thread.id,session_id:r.thread.sessionId,status:r.thread.status,observed_at:new Date().toISOString()};};
  const before=await until(async()=>{const v=await read();return v.status?.type==='notLoaded'?v:false;},8000,'NO_UNIQUE_NATIVE_TUI_LOAD_PROOF_NO_WINDOW_LAUNCHED');
   const ticket={...generationBinding(e.ticket),kind:'tui',request_id:b.request_id,backend:current,thread_id:b.thread_id,session_id:b.session_id};
   nativeArgs(ticket);const p=ticketPaths(root,b.instance_id,'tui',b.request_id,ticket.generation_id);generationCreate(p.ticket,ticket);
  const w={ticket};windows.set(b.request_id,w);await consoleOps.launch(ticket);
  const runtime=await until(()=>{try{const r=readRuntime(ticket);if(r.exit)throw Error('NATIVE_TUI_EXIT_BEFORE_BINDING');return r.child?r:false;}catch(x){if(x.code==='ENOENT')return false;throw x;}},10000,'TUI_START_UNKNOWN_NO_REPLAY');
  const after=await until(async()=>{const r=readRuntime(ticket);check(!r.exit,'NATIVE_TUI_EXIT_BEFORE_SESSION_LOAD');const v=await read();return v.status?.type==='idle'?v:false;},10000,'TUI_SESSION_LOAD_UNKNOWN');
  const console=await consoleOps.inspect(ticket);
  check(console.visible&&console.child.pid===runtime.child.pid&&console.child.started_ticks===runtime.child.started_ticks&&console.supervisor.pid===runtime.supervisor.pid,'VISIBLE_NATIVE_CONSOLE_GENERATION_UNPROVEN');
  const now=identity(e);check(now.pid===current.pid&&now.started_ticks===current.started_ticks,'BACKEND_CHANGED_DURING_WINDOW_OPEN');
  const result={machine_id:b.machine_id,instance_id:b.instance_id,thread_id:b.thread_id,session_id:b.session_id,pid:runtime.child.pid,started_at:runtime.child.started_at,started_ticks:runtime.child.started_ticks,window_id:console.window_id,backend_pid:current.pid,backend_started_at:current.started_at,backend_started_ticks:current.started_ticks,endpoint:current.endpoint,binding_source:'official_session_observation',observed_at:console.at,state:'BOUND_AT_OBSERVATION',liveness:'NOT_RECHECKED_SNAPSHOT',no_model_turn_submitted:true,unsaved_state:'UNKNOWN_NO_UI_AUTOMATION',evidence:{unsubscribe:unsub,before,after,console}};
  w.result=result;write(p.runtime.replace('.runtime.json','.window.json'),result);return result;
 };
 provider.prepareSettlement=w=>{
  const owned=[...windows.values()].find(x=>x.result?.window_id===w.window_id);
  check(owned&&JSON.stringify(owned.result)===JSON.stringify(w)&&!owned.settlementClaimed,'WINDOW_SETTLEMENT_CURRENT_OWNERSHIP_REQUIRED');
  const e=entries.get(w.instance_id),ticket=owned.ticket;
  check(e&&e.ticket.generation_id===ticket.generation_id&&e.ticket.connection_id===ticket.connection_id&&e.phase==='READY','WINDOW_SETTLEMENT_CURRENT_GENERATION_REQUIRED');
  const read=()=>{
   check(entries.get(w.instance_id)===e&&e.phase==='READY'&&!e.backendExit&&!e.proxyExit,'WINDOW_SETTLEMENT_GENERATION_CHANGED');const now=identity(e);
   check(now.pid===w.backend_pid&&now.started_ticks===w.backend_started_ticks,'WINDOW_SETTLEMENT_BACKEND_CHANGED');
   const b=readControlBundle(root,'tui',ticket.instance_id,ticket.request_id,ticket.generation_id,'Inspect');
   check(b.runtime.child.pid===w.pid&&b.runtime.child.started_ticks===w.started_ticks,'WINDOW_SETTLEMENT_TUI_CHANGED');validateExit(b.runtime.exit,b.runtime.child);check(b.runtime.state==='EXITED'&&Number.isInteger(b.runtime.exit.code),'WINDOW_EXIT_NOT_OBSERVED');return {...b,control_sha256:createHash('sha256').update(JSON.stringify(b)).digest('hex')};
  };
  const initial=read(),verify=()=>{const b=read();check(b.control_sha256===initial.control_sha256,'WINDOW_SETTLEMENT_EVIDENCE_CHANGED');return b;};
  let recorded=false;
  return {
   verify,
   record(request){verify();check(!recorded&&!owned.settlementClaimed,'WINDOW_SETTLEMENT_ALREADY_RECORDED');safeId(request);recorded=true;owned.settlementClaimed=true;
    const receipt={...generationBinding(ticket),kind:'WINDOW_SETTLEMENT',settlement_request_id:request,window:structuredClone(w),native_exit:structuredClone(initial.runtime.exit),resource_state:'EXITED',unsaved_state:'NOT_INFERRED_FROM_EXIT',scope:'CURRENT_OWNED_WINDOW_EXIT',at:new Date().toISOString(),backend_kept_alive:true,no_control_sent:true};
    const paths=ticketPaths(root,ticket.instance_id,'tui',ticket.request_id,ticket.generation_id);generationCreate(paths.runtime.replace('.runtime.json','.settlement.json'),receipt);return receipt;
   }
  };
 };
 provider.beforeInstanceClose=beforeClose;
 provider.hasLive=()=>[...windows.values()].some(w=>!windowState(w)?.exit);
 provider.snapshot=w=>{const live=[...windows.values()].find(x=>x.result?.window_id===w.window_id);if(!live)return{...w,liveness:'NOT_RECHECKED_SNAPSHOT'};const r=windowState(live);return{...w,...(r?.exit?{state:'EXITED_REPORTED',exit:r.exit}:{}),liveness:r?.exit?'OWNED_NATIVE_EXIT_RECEIPT':'NOT_RECHECKED_SNAPSHOT'};};
  // This is an internal synchronous preclaim check, not a control/RPC entry.
  // native-channel retains its independent check immediately before CLI spawn.
  factory.preflightCreate=({machine_id,cwd,write_scope,write_authorization=null,search_binding=null,text_only=false})=>{
   check(machine_id===settings.machine_id,'MACHINE_MISMATCH');if(write_scope)writeBinding(write_scope);if(search_binding)searchBinding(search_binding);check(write_scope||search_binding,'TASK_BOUND_PREFLIGHT_REQUIRED');
   if(isRegisteredWriteScope(write_scope?.scope_id)){
    check(!text_only&&(!search_binding||search_binding.search_mode==='disabled'),'PROJECT_SCOPE_SEARCH_MUST_BE_DISABLED');
    const current=projectAdmission(projectRegistry,write_scope,cwd);
    check(current.approval_sha256===write_authorization?.approval_sha256,'PROJECT_SCOPE_AUTHORIZATION_REQUIRED');
    return {kind:'PROJECT_SCOPE_PREFLIGHT'};
   }
   if(text_only){
    check(!write_scope&&search_binding?.search_mode==='disabled','TEXT_ONLY_REQUIRES_EXPLICIT_DISABLED_READONLY');
    return {kind:'TEXT_ONLY_PREFLIGHT'};
   }
   return{kind:'APPROVED_AUXILIARY_IDENTITY_PREFLIGHT',...verifyApprovedAuxiliaryPins(ops.hash,ops.verifyGeneratedAuxiliary)};
  };
  const state=e=>{try{return durable(e);}catch(error){return{phase:'UNKNOWN_NO_REPLAY',faults:['GENERATION_EVIDENCE_UNREADABLE'],diagnostic:failure(error)};}};
  factory.maintenanceSnapshot=()=>({entries:[...history.values()].map(e=>generationMaintenanceEntry(e.ticket,state(e),projection(e)))});
  factory.generationSnapshot=()=>({generations:[...history.values()].map(e=>{const d=state(e);return{...projection(e),phase:d.phase,durable_faults:d.faults,active:entries.get(e.ticket.instance_id)===e&&d.phase==='READY'&&e.phase==='READY'&&!e.io.closed,persisted_phase:d.connection?.phase??null,persistence_failure_record_written:e.failureRecordWritten??null,no_replay:true};})});
 return{factory,windowProvider:provider};
}
