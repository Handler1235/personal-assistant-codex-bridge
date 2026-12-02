// Meaningful native lifecycle snapshots; a failed commit is never retried.
import path from 'node:path';
import {startupErrorProjection} from './startup-diagnostics.mjs';
import {generationBinding} from './shared-protocol.mjs';
import {generationCreate,generationUpdate} from './generation-store.mjs';
const code=e=>/^[A-Z0-9_]{1,100}$/.test(e?.message??'')?e.message:/^[A-Z0-9_]{1,40}$/.test(e?.code??'')?e.code:'NATIVE_PERSISTENCE_FAILURE_NO_CONTENT';

// The owned process can exit before Windows releases every writer of stdout/stderr.
// Stream finalization and TUI settlement still use the child's close event.
export function observeOwnedProcessExit(child,kind,state,save){
 if(kind==='backend'){
  for(const stream of ['stdout','stderr']){
   child[stream].once('end',()=>{state[stream+'_eof_at']=new Date().toISOString();});
  }
 }
 child.once('exit',(code,signal)=>{
  const owned=state.child && state.child.pid===child.pid ? state.child : null;
  state.exit={code,signal,process:owned,at:new Date().toISOString(),forced:false};
  if(kind==='backend' && owned){
   state.state='EXITED_OUTPUT_PENDING';
   save('PERSIST_OWNED_BACKEND_EXIT');
  }
 });
}

export function nativeRuntimeRecorder({ticket,paths,state,pid,update=generationUpdate,create=generationCreate,now=()=>new Date().toISOString()}){
 let fault=null,exitRecorded=false;
 const fail=(error,stage)=>{
  if(fault)return structuredClone(fault);
  fault={...generationBinding(ticket),at:now(),pid,stage,error_code:code(error),error_details:startupErrorProjection(error),native_spawn_attempted:state.native_spawn_attempted===true,raw_error_not_saved:true,outcome:'UNKNOWN_NO_REPLAY'};
  try{create(path.join(paths.dir,'native-entry-'+pid+'.failure.json'),fault);}catch{ /* Original .next and known facts remain; no retry or deletion. */ }
  return structuredClone(fault);
 };
 return{
  fail,
  snapshot(){return fault?structuredClone(fault):null;},
  save(stage){
   if(fault)return false;
   state.at=now();
   try{update(paths.runtime,structuredClone(state),ticket);return true;}
   catch(error){fail(error,stage);return false;}
  },
  preserveExit(){
   if(!fault||exitRecorded||!state.exit)return false;
   exitRecorded=true;
   // Diagnostic only. It never overrides the failure/.next or admits successor/control.
   const receipt={...generationBinding(ticket),at:now(),pid,kind:ticket.kind,source:'OWNED_CHILD_EXIT_AND_PIPE_CLOSE',supervisor:structuredClone(state.supervisor),child:structuredClone(state.child??null),exit:structuredClone(state.exit),stdout_bytes:state.stdout_bytes,stderr_bytes:state.stderr_bytes,persistence_failure:structuredClone(fault),admission:false};
   try{create(path.join(paths.dir,'native-entry-'+pid+'.owned-exit.json'),receipt);return true;}catch{return false;}
  }
 };
}
