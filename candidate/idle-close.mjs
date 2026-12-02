// Shared owned-stdio close gate. Internal modes do not expose CLI execution or relax task checks.
export function createIdleCloseGate({controller,transport,expectedIdentity,mode='task',initializedSent=()=>true,onState=()=>{},onClosed=()=>{},validateClose=null}){
 if(!['task','initialize_only','session'].includes(mode))throw Error('CLOSE_MODE_INVALID');
 let requested=false,claimed=false,closed=false,queued=false,fault=false,lastBlock=null,revokedReason=null;
 const watched=new WeakSet();
 const status={mode,state:'IDLE',requested:false,eof_claims:0};
 const emit=(state,details={})=>{status.state=state;Object.assign(status,details);onState({...status});};
 const block=reason=>{if(lastBlock!==reason){lastBlock=reason;emit('BLOCKED',{reason});}return false;};
 const notify=()=>{if(queued||claimed||closed||fault)return;queued=true;queueMicrotask(()=>{queued=false;evaluate().catch(()=>{fault=true;status.state='GATE_FAILURE_UNKNOWN_NO_FORCE';try{onState({...status});}catch{}});});};
 async function evaluate(){
  if(!requested||claimed||closed||fault)return false;
  const c=controller(),io=transport;if(!c)return block('CONTROLLER_NOT_READY');
  for(const job of [...c.jobs,...(c.controlJobs??[])])if(!watched.has(job)){watched.add(job);job.then(notify,notify);}
  if(c.jobs.size)return block('DISPATCH_JOB_PENDING');
  if(c.controlJobs?.size)return block('LIFECYCLE_JOB_PENDING');
  const tasks=Object.values(c.s.tasks);
  if(io.pending.size)return block('RPC_PENDING');
  if(io.serverRequests.size&&!io.exit)return block('SERVER_REQUEST_PENDING');
  if(!validateClose&&!io.exit&&typeof c.resourceCloseReady==='function')try{c.resourceCloseReady();}catch(e){return block(e.message);}
  let actual;try{actual=io.exit?.process??io.identity();}catch{return block('PROCESS_IDENTITY_UNPROVEN');}
  const expected=expectedIdentity();
  if(!actual||actual.pid!==expected?.pid||typeof actual.started_ticks!=='string'||actual.started_ticks!==expected.started_ticks)return block('PROCESS_GENERATION_CHANGED');
  const verify=stage=>{
   // Claiming EOF does not grant an unbounded right to issue later controls.
   // The same synchronous guard reaches stdin EOF and shared backend signal.
   // Revocation does not cancel or rewrite observations of actions already sent.
   if(revokedReason!==null)throw Error('CLOSE_CONTROL_REVOKED:'+revokedReason);
   const result=validateClose?.(stage);
   if(result&&typeof result.then==='function')throw Error('CLOSE_GUARD_MUST_BE_SYNCHRONOUS');
  };
  let receipt;
  claimed=true;status.requested=true;status.eof_claims=1;
  try{
   verify('BEFORE_CLOSE_CLAIM');
   emit('CLOSING',{reason:null,pending:0,jobs:0,tasks:tasks.length,server_requests:0,identity:actual});
   receipt=await io.close({beforeControl:verify});
   verify('AFTER_OWNED_EXIT');
   // Transport exit is a fact; the Hub commits CLOSED after a fresh inventory
   // check. Retain the writer and Controller until that commit.
   emit('EXIT_OBSERVED',{receipt});closed=true;onClosed(receipt);return true;
  }catch(error){emit('CLOSE_UNKNOWN_NO_FORCE',{reason:error.message,receipt:receipt??null,transport_exit:io.exit??null});return false;}
 }
 return{request(reason='CLOSE_WHEN_IDLE'){requested=true;status.requested=true;status.request_reason=reason;notify();return evaluate();},notify,watch(p){p.then(notify,notify);return p;},abandon(reason='CLOSE_WAIT_UNKNOWN'){if(closed||revokedReason!==null)return false;revokedReason=reason;fault=true;status.requested=false;emit('CLOSE_ABORTED_UNKNOWN_NO_FORCE',{reason});return true;},snapshot(){return structuredClone(status);}};
}
