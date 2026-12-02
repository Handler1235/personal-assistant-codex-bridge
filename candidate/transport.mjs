import {createHash,randomUUID} from 'node:crypto';
import {MAX_WIRE_MESSAGE_BYTES} from './limits.mjs';

import {CLI} from './config.mjs';
export const PIN=Object.freeze({...CLI});
const METHODS=new Set(['initialize','config/read','configRequirements/read','hooks/list','model/list','thread/start','thread/list','thread/read','thread/resume','thread/unsubscribe','thread/archive','thread/unarchive','turn/start','turn/steer','turn/interrupt','mcpServerStatus/list']);
const own=(x,k)=>Object.hasOwn(x,k);
const idValid=x=>typeof x==='string'||typeof x==='number'&&Number.isSafeInteger(x);
const error=(code,dispatch_state=null)=>Object.assign(new Error(code),{code,...(dispatch_state?{dispatch_state}:{})});
export function blockedFactory(){throw error('REAL_CLI_LAUNCH_BLOCKED_MANAGED_ENTRY_NOT_ESTABLISHED');}

export class StdioTransport {
 constructor({cwd,pin=PIN,channelFactory=blockedFactory,maxFrameBytes=MAX_WIRE_MESSAGE_BYTES,maxPending=128,closeMs=3000,reconnectFactory=null}={}){
  this.cwd=cwd;this.pin=pin;this.factory=channelFactory;this.maxFrame=maxFrameBytes;this.maxPending=maxPending;this.closeMs=closeMs;this.reconnectFactory=reconnectFactory;
  this.connectionId=randomUUID();this.next=0;this.pending=new Map();this.outcomes=new Map();this.serverRequests=new Map();this.responseWrites=new Set();this.frameParts=[];this.frameBuffered=0;
  this.state='NEW';this.started=false;this.closed=false;this.stderrBytes=0;this.stdoutBytes=0;this.stdinAttemptedBytes=0;this.lateResponses=0;this.unmatchedResponses=0;this.subscriptions=[];this.discardCatalog=null;
  this.scopedStatusEnabled=false;this.scopedStartedThreads=new Set();
  this.registeredHookCatalogEnabled=false;
 }
 record(id,patch,response){const old=this.outcomes.get(id)??{};const row={...old,...patch,id,connection_id:this.connectionId,at:new Date().toISOString()};this.outcomes.set(id,row);this.onOutcome?.({...structuredClone(row),...(response===undefined?{}:{response:structuredClone(response)})});return row;}
 outcome(id){const x=this.outcomes.get(id);return x?structuredClone(x):null;}
 start(){
  if(this.started){if(this.closed)throw error('TRANSPORT_CLOSED_UNKNOWN');return;}
  this.started=true;this.state='OPENING';
  try{
   this.channel=this.factory({cwd:this.cwd,pin:this.pin,args:['app-server','--listen','stdio://']});
   const c=this.channel;if(!c?.stdin?.write||!c.stdout?.on||!c.stdout?.removeListener)throw error('INVALID_CHANNEL_ADAPTER');
   this.exited=new Promise(resolve=>{this.resolveExit=resolve;});
   const listen=(stream,name,fn)=>{stream.on(name,fn);this.subscriptions.push(()=>stream.removeListener(name,fn));};
   listen(c.stdout,'data',chunk=>this.receive(chunk));
   listen(c.stdout,'end',()=>this.lost(this.frameBuffered||this.discardCatalog?'TRUNCATED_JSONL_UNKNOWN':'STDOUT_EOF_UNKNOWN','incoming_stdout'));
   listen(c.stdout,'close',()=>this.lost('STDOUT_CLOSED_UNKNOWN','incoming_stdout'));
   listen(c.stdout,'error',()=>this.lost('STDOUT_ERROR_UNKNOWN','incoming_stdout'));
   listen(c.stdin,'error',()=>this.lost('STDIN_ERROR_UNKNOWN','outgoing_stdin'));
   if(c.stderr?.on)listen(c.stderr,'data',b=>{this.stderrBytes+=Buffer.byteLength(b);});
   if(c.lifecycle?.onExit){const off=c.lifecycle.onExit(facts=>{this.exit=structuredClone(facts);this.resolveExit();if(this.closed)this.emitDiagnostic();else this.lost('OWNED_PROCESS_EXIT_UNKNOWN','process');});if(typeof off==='function')this.subscriptions.push(off);}
   if(!this.closed)this.state='OPEN';
  }catch(e){this.state='BLOCKED_OR_NOT_STARTED';this.closed=true;this.startError=e;throw e;}
 }
 receive(chunk){
  if(this.closed)return;
  let frameBytes=null,frameComplete=false;
  try{
   chunk=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk,'utf8');
   this.stdoutBytes+=chunk.length;
   let pos=0;
   while(pos<chunk.length){
    const at=chunk.indexOf(10,pos),end=at<0?chunk.length:at,part=chunk.subarray(pos,end);frameComplete=at>=0;
    if(this.discardCatalog){
     this.discardCatalog.bytes+=part.length;
     if(at>=0){const {id,bytes}=this.discardCatalog;this.discardCatalog=null;this.rejectCatalogLimit(id,bytes);}
    }else{
     const size=this.frameBuffered+part.length;frameBytes=size;
     if(size>this.maxFrame){
      const prefix=Buffer.concat([...this.frameParts,part],Math.min(size,256)),id=this.catalogResponseId(prefix);
      if(!id)throw error('JSONL_FRAME_LIMIT_UNKNOWN');
      this.frameParts=[];this.frameBuffered=0;this.discardCatalog={id,bytes:size};
      if(at>=0){this.discardCatalog=null;this.rejectCatalogLimit(id,size);}
     }else{
      if(part.length)this.frameParts.push(part);this.frameBuffered=size;
      if(at>=0){const frame=Buffer.concat(this.frameParts,this.frameBuffered);this.frameParts=[];this.frameBuffered=0;
       const line=new TextDecoder('utf-8',{fatal:true}).decode(frame);if(line.trim())this.message(JSON.parse(line),frame);if(this.closed)return;
      }
     }
    }
    pos=at<0?chunk.length:at+1;
   }
  }catch(e){
   const known=new Set(['JSONL_FRAME_LIMIT_UNKNOWN','INVALID_ENVELOPE','INVALID_METHOD','INVALID_SERVER_REQUEST_ID','INVALID_RESPONSE','INVALID_ERROR_RESPONSE']);
   const reason=known.has(e?.code)?e.code:e?.code==='ERR_ENCODING_INVALID_ENCODED_DATA'?'INVALID_UTF8_JSONL_UNKNOWN':e instanceof SyntaxError?'INVALID_JSONL_UNKNOWN':'RECEIVE_CALLBACK_FAILED_UNKNOWN';
   this.receiveFailure={direction:'incoming_stdout',reason,frame_bytes:frameBytes,frame_bytes_is_complete:frameComplete,buffered_bytes:this.frameBuffered,max_frame_bytes:this.maxFrame};
   this.lost(reason,'incoming_stdout');
  }
 }
 catalogResponseId(frame){
  // Only the pinned app-server's root response header and an exact pending
  // read-only catalog RPC qualify. No oversized data is parsed or accepted.
  const match=/^\s*\{\s*"id"\s*:\s*"([0-9a-f-]{36}:[1-9][0-9]*)"\s*,\s*"result"\s*:/.exec(frame.subarray(0,256).toString('utf8'));
  return match&&this.pending.get(match[1])?.method==='thread/list'?match[1]:null;
 }
 rejectCatalogLimit(id,bytes){
  const p=this.pending.get(id);if(!p||p.method!=='thread/list')throw error('CATALOG_REQUEST_NOT_PENDING_UNKNOWN');
  this.pending.delete(id);clearTimeout(p.timer);
  try{this.record(id,{state:'UNKNOWN',reason:'CATALOG_RESPONSE_LIMIT_NO_REPLAY',received:false,oversize_response_drained:true,frame_bytes:bytes,max_frame_bytes:this.maxFrame});}
  catch(e){p.reject(error('OUTCOME_JOURNAL_FAILED_UNKNOWN'));throw e;}
  p.reject(error('CATALOG_RESPONSE_TOO_LARGE'));
 }
 message(m,rawFrame=null){
  if(!m||typeof m!=='object'||Array.isArray(m))throw error('INVALID_ENVELOPE');
  if(own(m,'method')){
   if(typeof m.method!=='string'||!m.method)throw error('INVALID_METHOD');
   if(own(m,'id')){if(!idValid(m.id)||this.serverRequests.has(m.id)||this.serverRequests.size>=this.maxPending)throw error('INVALID_SERVER_REQUEST_ID');this.serverRequests.set(m.id,{method:m.method,request:structuredClone(m),connection_id:this.connectionId});}
   if(m.method==='serverRequest/resolved'){
    const p=this.serverRequests.get(m.params?.requestId);
    if(p&&typeof m.params.threadId==='string'&&p.request.params?.threadId===m.params.threadId)this.serverRequests.delete(m.params.requestId);
   }
   this.onMessage?.(structuredClone(m),rawFrame);return;
  }
  if(!own(m,'id')||!idValid(m.id)||own(m,'result')===own(m,'error'))throw error('INVALID_RESPONSE');
  if(own(m,'error')&&(!m.error||typeof m.error!=='object'||!Number.isInteger(m.error.code)||typeof m.error.message!=='string'))throw error('INVALID_ERROR_RESPONSE');
  const p=this.pending.get(m.id);
  if(!p){const old=this.outcomes.get(m.id);if(old?.state==='UNKNOWN'){this.lateResponses++;this.record(m.id,{late_response:structuredClone(m),late_received:true},m);}else this.unmatchedResponses++;return;}
  this.pending.delete(m.id);clearTimeout(p.timer);
  if(!m.error&&['thread/start','thread/resume'].includes(p.method)&&(this.scopedStatusEnabled||this.registeredHookCatalogEnabled)&&typeof m.result?.thread?.id==='string')this.scopedStartedThreads.add(m.result.thread.id);
  try{this.record(m.id,{state:m.error?'RPC_ERROR':'RESULT',received:true},m);}catch(e){this.outcomes.set(m.id,{...this.outcomes.get(m.id),state:'UNKNOWN',reason:'OUTCOME_JOURNAL_FAILED',observed_response:structuredClone(m)});p.reject(error('OUTCOME_JOURNAL_FAILED_UNKNOWN'));throw e;}
  if(m.error)p.reject(Object.assign(error('APP_SERVER_RPC_ERROR','REPLIED_ERROR'),{rpcCode:m.error.code,rpcMessage:m.error.message,rpcId:m.id,connection_id:this.connectionId}));else p.resolve(m.result);
 }
 rejectOutgoing(bytes){this.sendFailure={direction:'outgoing_stdin',reason:'OUTGOING_FRAME_LIMIT_NOT_SENT',frame_bytes:bytes,max_frame_bytes:this.maxFrame};this.emitDiagnostic();throw error('OUTGOING_FRAME_LIMIT_NOT_SENT');}
 write(m,serialized=null){if(this.closed||this.state!=='OPEN')throw error('TRANSPORT_CLOSED_UNKNOWN');const raw=serialized??Buffer.from(JSON.stringify(m)+'\n');if(raw.length>this.maxFrame)this.rejectOutgoing(raw.length);this.stdinAttemptedBytes+=raw.length;this.channel.stdin.write(raw,err=>{if(err)this.lost('WRITE_CALLBACK_ERROR_UNKNOWN','outgoing_stdin');});}
 rpc(method,params,timeoutMs=10000){
  if(!METHODS.has(method))return Promise.reject(error('METHOD_NOT_ALLOWED_NOT_SENT','NOT_SENT'));
  if(method==='hooks/list'){
   const shape=params&&typeof params==='object'&&!Array.isArray(params)?Object.keys(params).join('|'):'';
   const scopedCwd=shape==='cwds'&&Array.isArray(params.cwds)&&params.cwds.length===1&&params.cwds[0]===this.cwd;
   const ownedThread=shape==='threadId'&&this.scopedStartedThreads.has(params.threadId);
   if(!this.registeredHookCatalogEnabled||!(scopedCwd||ownedThread))return Promise.reject(error('EXACT_OWNED_PROJECT_HOOK_CATALOG_REQUIRED_NOT_SENT','NOT_SENT'));
  }
  // R129 model selection reads this exact native catalog; no general RPC is exposed.
  if(method==='model/list'&&(!params||typeof params!=='object'||Array.isArray(params)||!['includeHidden|limit','cursor|includeHidden|limit'].includes(Object.keys(params).sort().join('|'))||params.limit!==100||params.includeHidden!==true||own(params,'cursor')&&(typeof params.cursor!=='string'||params.cursor.length===0)))return Promise.reject(error('EXACT_MODEL_CATALOG_REQUIRED_NOT_SENT','NOT_SENT'));
  if(method==='mcpServerStatus/list'&&(!this.scopedStatusEnabled||!params||Object.keys(params).sort().join('|')!=='detail|limit|serverName|threadId'||!this.scopedStartedThreads.has(params.threadId)||params.serverName!=='cua_repl'||params.detail!=='toolsAndAuthOnly'||params.limit!==1))return Promise.reject(error('EXACT_OWNED_CLEANUP_CATALOG_REQUIRED_NOT_SENT','NOT_SENT'));
  if(this.pending.size>=this.maxPending)return Promise.reject(error('RPC_CAPACITY_NOT_SENT','NOT_SENT'));
  const id=this.connectionId+':'+(++this.next);let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});promise.requestId=id;
  try{
   this.start();const raw=Buffer.from(JSON.stringify({id,method,params})+'\n');if(raw.length>this.maxFrame)this.rejectOutgoing(raw.length);
   this.record(id,{method,params_sha256:createHash('sha256').update(JSON.stringify(params??null)).digest('hex'),state:'CLAIMED',dispatch_state:'NOT_SENT'});
   const timer=setTimeout(()=>{const p=this.pending.get(id);if(!p)return;if(this.discardCatalog?.id===id){this.receiveFailure={direction:'incoming_stdout',reason:'CATALOG_FRAME_DRAIN_TIMEOUT_UNKNOWN',frame_bytes:null,buffered_bytes:0,discarded_bytes:this.discardCatalog.bytes,max_frame_bytes:this.maxFrame};this.lost('CATALOG_FRAME_DRAIN_TIMEOUT_UNKNOWN','incoming_stdout');return;}this.pending.delete(id);try{this.record(id,{state:'UNKNOWN',reason:'RPC_TIMEOUT_NO_REPLAY'});}catch{}p.reject(error('RPC_TIMEOUT_UNKNOWN'));},timeoutMs);
   this.pending.set(id,{resolve,reject,timer,method});
   const attempted=this.stdinAttemptedBytes;
   try{this.write(null,raw);const row=this.outcomes.get(id);if(row)row.dispatch_state='SENT';}catch(e){const sent=this.stdinAttemptedBytes!==attempted;this.pending.delete(id);clearTimeout(timer);e.dispatch_state=sent?'SENT_UNKNOWN':'NOT_SENT';try{this.record(id,{state:sent?'UNKNOWN':'NOT_SENT',dispatch_state:e.dispatch_state,reason:sent?'WRITE_OUTCOME_UNKNOWN':'WRITE_NOT_SENT'});}catch{}reject(e);}
  }catch(e){e.dispatch_state='NOT_SENT';try{this.record(id,{method,state:'NOT_SENT',dispatch_state:'NOT_SENT',reason:e.code??e.message});}catch{}reject(e);}
  return promise;
 }
 notify(method,params){if(method!=='initialized')throw error('NOTIFICATION_NOT_ALLOWED');this.write({method,params});}
 respond(id,result){
  const request=this.serverRequests.get(id);
  if(!request||request.responding)return Promise.reject(error('SERVER_REQUEST_NOT_PENDING','NOT_SENT'));
  if(this.closed||this.state!=='OPEN')return Promise.reject(error('TRANSPORT_CLOSED_NOT_SENT','NOT_SENT'));
  let raw;try{raw=Buffer.from(JSON.stringify({id,result})+'\n');if(raw.length>this.maxFrame)this.rejectOutgoing(raw.length);}catch(e){e.dispatch_state='NOT_SENT';return Promise.reject(e);}
  request.responding=true;
  return new Promise((resolve,reject)=>{
   let settled=false;const fail=()=>{if(settled)return;settled=true;this.responseWrites.delete(fail);reject(error('SERVER_RESPONSE_WRITE_UNKNOWN','SENT_UNKNOWN'));};this.responseWrites.add(fail);
   this.stdinAttemptedBytes+=raw.length;
   const done=err=>{
    if(settled)return;
    if(err||this.closed){if(err)this.lost('SERVER_RESPONSE_WRITE_UNKNOWN','outgoing_stdin');fail();return;}
    settled=true;this.responseWrites.delete(fail);
    if(this.serverRequests.get(id)===request)this.serverRequests.delete(id);resolve({dispatch_state:'SENT'});
   };
   try{this.channel.stdin.write(raw,done);}catch(e){done(e);}
  });
 }
 identity(){return this.channel?.lifecycle?.identity?.()??null;}
 diagnostics(){const x=this.exit;return{state:this.state,connection_id:this.connectionId,...(this.startupDiagnostics?{startup_diagnostic:this.startupDiagnostics.snapshot()}:{}),direction:this.loss?.direction??this.sendFailure?.direction??null,reason:this.loss?.reason??this.sendFailure?.reason??null,incoming_bytes:this.stdoutBytes,outgoing_attempted_bytes:this.stdinAttemptedBytes,stderr_bytes:this.stderrBytes,buffered_frame_bytes:this.discardCatalog?.bytes??this.frameBuffered,frame_failure:this.receiveFailure??this.sendFailure??null,wire:this.channel?.wireStatus?.()??null,process_exit_observed:!!x,process_exit:x?{code:Number.isInteger(x.code)?x.code:null,signal:typeof x.signal==='string'?x.signal:null,spawn_error:x.spawn_error===true,at:typeof x.at==='string'?x.at:null}:null,raw_body_retained:false};}
 emitDiagnostic(){try{if(!this.onDiagnostic)return null;this.onDiagnostic(this.diagnostics());return true;}catch{this.callbackFailure??={phase:'onDiagnostic',code:'DIAGNOSTIC_CALLBACK_FAILED_UNKNOWN',at:new Date().toISOString()};return false;}}
 lost(reason,direction='control'){
  if(this.closed)return;this.closed=true;this.state='LOST';this.loss={reason,direction};this.emitDiagnostic();
  for(const fail of [...this.responseWrites])fail();
  for(const [id,p]of this.pending){clearTimeout(p.timer);try{this.record(id,{state:'UNKNOWN',reason,...(this.receiveFailure?{receive_failure:structuredClone(this.receiveFailure)}:{})});}catch{}p.reject(error('TRANSPORT_LOST_UNKNOWN'));}this.pending.clear();try{this.onLost?.(reason);}catch{this.callbackFailure??={phase:'onLost',code:'LOST_CALLBACK_FAILED_UNKNOWN',at:new Date().toISOString()};}
 }
 async waitExit(ms){if(this.exit)return true;let timer;await Promise.race([this.exited,new Promise(r=>{timer=setTimeout(r,ms);})]);clearTimeout(timer);return Boolean(this.exit);}
 close({beforeControl=null}={}){
  if(this.closePromise)return this.closePromise;
  if(!this.channel){this.closed=true;return Promise.resolve({spawned:false,state:this.state});}
  if(!this.exit&&(this.pending.size||this.serverRequests.size))return Promise.reject(error('NORMAL_CLOSE_PENDING_CONTROL_NO_EOF','NOT_SENT'));
  this.closePromise=(async()=>{
   if(!this.exit){
    const checked=beforeControl?.('BEFORE_STDIN_EOF');if(checked&&typeof checked.then==='function')throw error('CLOSE_GUARD_MUST_BE_SYNCHRONOUS');
    this.closing=true;this.channel.stdin.end();
    if(this.channel.lifecycle?.requestNormalExit){try{await this.channel.lifecycle.requestNormalExit({beforeControl});}catch{this.lost('NORMAL_CLOSE_OUTCOME_UNKNOWN_NO_FORCE');throw error('NORMAL_CLOSE_OUTCOME_UNKNOWN_NO_FORCE');}}
    if(this.channel.lifecycle?.onExit){if(!await this.waitExit(this.closeMs)){this.lost('OWNED_PROCESS_EXIT_UNCONFIRMED_UNKNOWN');throw error('OWNED_PROCESS_EXIT_UNKNOWN_NO_RECONNECT');}}
    else{this.exit={kind:'STREAM_ONLY_NO_PROCESS',at:new Date().toISOString()};this.resolveExit();}
   }
   // A shared backend can exit before its independently owned relay. Explicit
   // close/handshake still must finish that relay before claiming a successor.
   if(this.exit&&this.channel.lifecycle?.finishOwnedExit)await this.channel.lifecycle.finishOwnedExit({beforeControl});
   this.lost('OWNED_CONNECTION_CLOSED_UNKNOWN');for(const off of this.subscriptions)off();this.subscriptions=[];
   return {identity:structuredClone(this.exit?.process??this.identity()),exit:structuredClone(this.exit),forced:false,stderrBytes:this.stderrBytes,stderrBodyRetained:false,pendingUnknown:[...this.outcomes.values()].filter(x=>x.state==='UNKNOWN').map(x=>x.id)};
  })();
  return this.closePromise;
 }
 fresh(){
  if(!this.closed||this.channel&&!this.exit)throw error('OLD_OWNED_PROCESS_EXIT_NOT_CONFIRMED');
  if(this.reconnectFactory){
   // A factory may launch before resolving. A rejected/invalid replacement is
   // never permission to invoke that old connection's factory again.
   if(this.freshClaimed)throw error('FRESH_ALREADY_CLAIMED_NO_REPLAY');
   this.freshClaimed=true;
   const validate=next=>{
    if(!(next instanceof StdioTransport)||next===this||next.started||next.closed||next.connectionId===this.connectionId||next.cwd!==this.cwd||next.pin.path!==this.pin.path||next.pin.sha256!==this.pin.sha256||next.scopedStatusEnabled!==this.scopedStatusEnabled)throw error('INVALID_FRESH_TRANSPORT_BINDING');
    return next;
   };
   const next=this.reconnectFactory();
   return next&&typeof next.then==='function'?Promise.resolve(next).then(validate):validate(next);
  }
  if(this.scopedAdmission||this.scopedStatusEnabled||this.afterInitialize)throw error('SCOPED_RECONNECT_FACTORY_REQUIRED');
  return new StdioTransport({cwd:this.cwd,pin:this.pin,channelFactory:this.factory,maxFrameBytes:this.maxFrame,maxPending:this.maxPending,closeMs:this.closeMs});
 }
}
