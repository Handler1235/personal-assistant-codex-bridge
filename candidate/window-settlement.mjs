// R15: observed resource exit, independent of historical output completeness.
// No control signal or post-exit confirmation dialog is sent by this operation.
import {digest,exact,resourceThreadInactive} from './controller.mjs';
export const WINDOW_SETTLEMENT_TIMEOUT_MS=15000;
const check=(v,c)=>{if(!v)throw Error(c);};
export async function settleOwnedWindow(hub,a,{channel,timeoutMs=WINDOW_SETTLEMENT_TIMEOUT_MS}={}){
 exact(a,['request_id','machine_id','instance_id','window_id']);
 const old=hub.prior('window_settle',a);if(old)return old;
 const c=hub.controller(a),io=c.io,w=hub.s.windows[a.window_id];
 check(w&&w.instance_id===a.instance_id&&w.machine_id===hub.machine,'WINDOW_NOT_OWNED');
 const binding=hub.s.bindings[a.instance_id+'/'+w.thread_id],wid=digest(w);
 check(binding&&binding.session_id===w.session_id,'WINDOW_SETTLEMENT_BINDING');
 check(typeof hub.windows?.prepareSettlement==='function','WINDOW_SETTLEMENT_PROVIDER_UNAVAILABLE');
 const prepared=hub.windows.prepareSettlement(structuredClone(w));
 check(prepared&&typeof prepared.verify==='function'&&typeof prepared.record==='function','WINDOW_SETTLEMENT_PROVIDER_CONTRACT');
 let claim=null,committed=false,recordAttempted=false;
 const verify=()=>{
  hub.assertHubJournal();const ch=channel?.();
  check(ch?.state==='ONLINE'&&ch.host_identity?.pid===hub.hostIdentity?.pid&&ch.host_identity?.started_ticks===hub.hostIdentity?.started_ticks,'WINDOW_SETTLEMENT_CHANNEL_UNKNOWN');
  check(hub.live.get(a.instance_id)===c&&c.io===io&&c.ready&&!io.closed&&!hub.hubClosing&&!hub.closingInstances.has(a.instance_id),'WINDOW_SETTLEMENT_CONNECTION_CHANGED');
  check(digest(hub.s.windows[a.window_id]??null)===wid&&digest(hub.s.bindings[a.instance_id+'/'+w.thread_id])===digest(binding),'WINDOW_SETTLEMENT_RECORD_CHANGED');
  hub.closePreconditions(a.instance_id,c,claim?.id??null);
  check(c.jobs.size===0&&(c.controlJobs?.size??0)===0,'WINDOW_SETTLEMENT_JOBS_PENDING');prepared.verify();
 };
 // A terminal turn may be followed by native systemError. Observe current
 // resource facts before the resource gate; verify all identities again after
 // that read. This does not change business outcome or send control.
 await c.observeResourceTasks();
 verify();claim=hub.claim('window_settle',a);hub.windowSettlements.set(a.window_id,{instance_id:a.instance_id,request_id:a.request_id,state:'OBSERVING'});
 try{
  const r=await io.rpc('thread/read',{threadId:w.thread_id,includeTurns:true},Math.min(timeoutMs,15000));
  const known=Object.values(c.s.tasks).filter(t=>t.thread_id===w.thread_id).map(t=>t.turn_id).filter(Boolean);
  verify();check(r.thread?.id===w.thread_id&&r.thread.sessionId===w.session_id&&resourceThreadInactive(r.thread,known),'WINDOW_SETTLEMENT_THREAD_ACTIVE_OR_CHANGED');
  recordAttempted=true;const receipt=prepared.record(a.request_id);verify();delete hub.s.windows[a.window_id];
  const result=hub.done(claim,{state:'WINDOW_SETTLED',window:structuredClone(w),settlement:receipt,observation_basis:{scope:'CURRENT_NATIVE_IDLE_AND_OWNED_EXIT',output_gap_preserved:true},backend_kept_alive:true,no_model_turn_submitted:true});
  committed=true;hub.windowSettlements.delete(a.window_id);return result;
 }catch(error){
  if(!committed&&!recordAttempted&&!hub.persistenceFailure){hub.refused(claim,error);hub.windowSettlements.delete(a.window_id);throw error;}
  if(!committed){hub.s.windows[a.window_id]=w;hub.windowSettlements.set(a.window_id,{instance_id:a.instance_id,request_id:a.request_id,state:'UNKNOWN_NO_REPLAY'});hub.s.requests[claim.id].state='UNKNOWN_NO_REPLAY';if(!hub.persistenceFailure)try{hub.save();}catch{}}
  throw error;
 }
}
