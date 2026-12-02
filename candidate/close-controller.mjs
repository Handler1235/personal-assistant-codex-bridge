import {createIdleCloseGate} from './idle-close.mjs';

// SessionHub owns admission; this adapter only waits for exact RPC/jobs/result
// evidence and delegates a single normal close to the smoke-tested gate.
export function closeOwnedController(c,{expectedIdentity,onState=()=>{},validateClose=null,timeoutMs=20000}={}){
 const io=c.io;
 if(!(io.pending instanceof Map&&io.outcomes instanceof Map&&io.serverRequests instanceof Map))return Promise.reject(Error('CLOSE_TRANSPORT_FACTS_UNAVAILABLE'));
 const hooks={onOutcome:io.onOutcome,onMessage:io.onMessage,onLost:io.onLost};
 let settled=false,timer,gate;
 return new Promise((resolve,reject)=>{
  const finish=(error,receipt)=>{if(settled)return;settled=true;clearTimeout(timer);for(const key of Object.keys(hooks))io[key]=hooks[key];if(error){try{gate?.abandon(error.message);}catch{}reject(error);}else resolve(receipt);};
  const blocked=new Set(['JOURNAL_HALTED','RPC_ERROR_OR_UNKNOWN','TASK_ACTIVE_OR_UNKNOWN','MUTATION_ACK_PENDING_OR_UNKNOWN','RESULT_UNVERIFIED','DURABLE_RESULT_OR_BINDING_UNVERIFIED','PROCESS_IDENTITY_UNPROVEN','PROCESS_GENERATION_CHANGED','SESSION_NOT_READY','NATIVE_WORK_ACTIVE_OR_UNOBSERVED','NATIVE_IDENTITY_CHANGED']);
  gate=createIdleCloseGate({controller:()=>c,transport:io,expectedIdentity,mode:'session',validateClose,onClosed:r=>finish(null,r),onState:s=>{
   // Once the public request has settled UNKNOWN, only transport/generation
   // observation may continue. A late gate callback cannot rewrite its journal.
   if(settled)return;
   try{onState(s);}catch{const error=Error('CLOSE_STATE_JOURNAL_UNKNOWN');finish(error);throw error;}
   if(s.state==='BLOCKED'&&blocked.has(s.reason))finish(Error(s.reason));
   if(['CLOSE_UNKNOWN_NO_FORCE','GATE_FAILURE_UNKNOWN_NO_FORCE'].includes(s.state))finish(Error(s.reason??s.state));
  }});
  for(const key of Object.keys(hooks))io[key]=function(...args){try{return hooks[key]?.apply(this,args);}finally{gate.notify();}};
  timer=setTimeout(()=>finish(Error('CLOSE_IDLE_WAIT_TIMEOUT_UNKNOWN_NO_FORCE')),timeoutMs);
  Promise.resolve(gate.request('SESSION_HUB_NORMAL_CLOSE')).catch(()=>finish(Error('CLOSE_GATE_FAILURE_UNKNOWN_NO_FORCE')));
 });
}
