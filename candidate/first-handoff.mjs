// Approved R12 / D13-1. Metadata and consistency only: no control or installation authority.
import fs from 'node:fs';import path from 'node:path';
import {BRIDGE_VERSION} from './config.mjs';
import {canonical,digest} from './controller.mjs';
import {SessionHub} from './sessions.mjs';
import {safeHubPath,closedProven} from './hub-authorization.mjs';
import {taskDomains} from './write-policy.mjs';
import {exactGenerationExit} from './generation-exit.mjs';
import {validateReleaseBundle,tuple,sameTuple,hash} from './release-files.mjs';
import {trustedReleaseProfile} from './release-trust.mjs';
export const FIRST_HANDOFF_CONTRACT='r131-first-handoff-v1';
export const HANDOFF_METADATA_BYTES=256*1024;
const check=(v,c)=>{if(!v)throw Error(c);};
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const keys=(v,ks)=>check(object(v)&&Object.keys(v).sort().join('|')===[...ks].sort().join('|'),'HANDOFF_SHAPE');
const id=v=>check(typeof v==='string'&&/^[A-Za-z0-9_-]{1,96}$/.test(v)&&!['constructor','prototype','__proto__'].includes(v),'HANDOFF_ID');
const sha=v=>check(typeof v==='string'&&/^[a-f0-9]{64}$/.test(v),'HANDOFF_HASH');
const count=v=>check(Number.isSafeInteger(v)&&v>=0,'HANDOFF_COUNT');
const eq=(a,b,c)=>check(canonical(a)===canonical(b),c);
const clone=v=>structuredClone(v);
const norm=v=>{check(typeof v==='string'&&path.isAbsolute(v)&&!v.includes('\0')&&!v.split(/[\\/]/).some(p=>p==='.'||p==='..'),'HANDOFF_DOMAIN_UNKNOWN');return path.resolve(v).replaceAll('\\','/').toLowerCase();};
function processIdentity(v){keys(v,['pid','started_ticks']);check(Number.isSafeInteger(v.pid)&&v.pid>0&&typeof v.started_ticks==='string'&&/^[1-9][0-9]{0,23}$/.test(v.started_ticks),'HANDOFF_PROCESS_IDENTITY');}
function ownerIdentity(v){keys(v,['machine_id','pid','started_ticks','user_sid','session_id']);id(v.machine_id);processIdentity({pid:v.pid,started_ticks:v.started_ticks});check(typeof v.user_sid==='string'&&v.user_sid.length>0&&v.user_sid.length<=128&&Number.isSafeInteger(v.session_id)&&v.session_id>0,'HANDOFF_OWNER_IDENTITY');}
function bounded(v){check(Buffer.byteLength(JSON.stringify(v))<=HANDOFF_METADATA_BYTES,'HANDOFF_METADATA_LIMIT');return v;}
function seal(v){return bounded({...v,snapshot_sha256:digest(v)});}
function unseal(v){check(object(v),'HANDOFF_SNAPSHOT');const {snapshot_sha256,...body}=v;sha(snapshot_sha256);check(digest(body)===snapshot_sha256,'HANDOFF_SNAPSHOT_CHANGED');return body;}
const verifiedContents=new WeakMap();
// readBytes is the existing pure bundle reader. No caller-controlled trust registry.
export function verifyFirstHandoffContents(handoff_id,currentBundle,nextBundle){
 id(handoff_id);const verify=b=>validateReleaseBundle(b.releaseRaw,b.manifestRaw,b.readBytes,{mode:'maintenance',expectedRelease:b.expectedRelease});
 const current=verify(currentBundle),next=verify(nextBundle);check(!sameTuple(current.release,next.release),'HANDOFF_NO_RELEASE_CHANGE');
 const self=trustedReleaseProfile(BRIDGE_VERSION);
 const body={contract:FIRST_HANDOFF_CONTRACT,handoff_id,verifier:{version:BRIDGE_VERSION,manifest_sha256:self.manifest_sha256},current:current.release,next:next.release,current_descriptor_sha256:current.release_descriptor_sha256,next_descriptor_sha256:next.release_descriptor_sha256,kind:'VERIFIED_CONTENT_NOT_OWNER_AUTHORITY'};
 const value=bounded({...body,content_sha256:digest(body)});verifiedContents.set(value,canonical(value));return value;
}
function validateContent(value){check(verifiedContents.has(value)&&verifiedContents.get(value)===canonical(value),'HANDOFF_CONTENT_VALIDATION_REQUIRED');return value;}
const taskStates=new Set(['QUEUED','DISPATCHING','RUNNING','WAITING_APPROVAL','STEERING','CANCEL_PENDING','UNKNOWN','COMPLETED','FAILED','CANCELLED']);
const approvalDigest=r=>r.write_authorization?{write_authorization_sha256:digest(r.write_authorization)}:{};
function tasksProjection(tasks){return Object.entries(tasks).sort().map(([key,t])=>{check(object(t)&&key===t.task_id&&taskStates.has(t.state),'HANDOFF_TASK_IDENTITY');id(key);const domains=taskDomains(t).map(norm);check(domains.length>0,'HANDOFF_DOMAIN_UNKNOWN');return {task_id:key,target_version:t.target_version??null,state:t.state,thread_id:t.thread_id??null,session_id:t.session_id??null,turn_id:t.turn_id??null,domains,execution_identity_sha256:t.execution_identity?digest(t.execution_identity):null,...approvalDigest(t)};});}
function requestsProjection(requests){return Object.entries(requests).sort().map(([key,r])=>{id(key);check(object(r)&&['CLAIMED','RETURNED','UNKNOWN_NO_REPLAY'].includes(r.state),'HANDOFF_REQUEST_STATE');sha(r.hash);return {request_id:key,kind:r.kind,state:r.state,request_sha256:r.hash,instance_id:r.instance_id??null,task_id:r.task_id??null,owner_host:r.owner_host??null,affected_ids:r.affected_ids??[]};});}
function inventory(hub,blockers){return Object.entries(hub.s.instances).sort().map(([iid,i])=>{
 id(iid);const proof=hub.inventoryStatus(iid);let tasks=null,requests=null,observations_sha256=null;
 if(proof.state==='COMPLETE'){
  const file=safeHubPath(hub.root,path.join(hub.root,iid,'state.json'),{file:true}),raw=fs.readFileSync(file);check(hash(raw)===proof.sha256,'HANDOFF_LEDGER_CHANGED');
  const body=JSON.parse(raw);check(object(body.tasks)&&object(body.requests)&&object(body.observations??{}),'HANDOFF_LEDGER_SHAPE');tasks=tasksProjection(body.tasks);requests=requestsProjection(body.requests);observations_sha256=digest(body.observations??{});
 }else blockers.push('INSTANCE_INVENTORY_UNKNOWN:'+iid);
 return {instance_id:iid,cwd:norm(i.cwd),state:i.state,connection_id:i.connection_id??null,generation_id:i.process?.generation_id??null,process_sha256:i.process?digest(i.process):null,process_identity:i.process?{pid:i.process.pid,started_ticks:i.process.started_ticks}:null,proof:{state:proof.state,sha256:proof.sha256??null,reason:proof.reason??null},tasks,requests,observations_sha256,...approvalDigest(i)};
});}
// Only a real, already-assembled Hub can supply this observation. Not an OS exit proof.
// Call after a normal close to observe its result; this function never initiates it.
export function captureFirstHandoffOwner({hub,identity,release,channel,handoff_id,content_sha256,sequence,active_mutations=0}){
 check(hub instanceof SessionHub,'HANDOFF_REAL_HUB_REQUIRED');id(handoff_id);sha(content_sha256);count(sequence);check(sequence>0,'HANDOFF_SEQUENCE');count(active_mutations);tuple(release);check(release.version===BRIDGE_VERSION,'HANDOFF_RUNTIME_RELEASE_MISMATCH');
 const owner={machine_id:hub.machine,pid:identity?.pid,started_ticks:identity?.started_ticks,user_sid:identity?.user_sid,session_id:identity?.session_id};ownerIdentity(owner);
 for(const k of ['pid','started_ticks','user_sid','session_id'])check(hub.hostIdentity?.[k]===owner[k],'HANDOFF_OWNER_HUB_MISMATCH');
 hub.assertHubJournal();const start=hub.hubJournalSha256;sha(start);const blockers=[];
 const rows=inventory(hub,blockers),requests=requestsProjection(hub.s.requests),holds=[...hub.holds].sort().map(([thread_id,request_id])=>({thread_id,request_id}));
 const bindings=Object.entries(hub.s.bindings).sort().map(([key,b])=>{check(object(b)&&key===b.instance_id+'/'+b.thread_id&&b.machine_id===hub.machine&&Object.hasOwn(hub.s.instances,b.instance_id),'HANDOFF_BINDING_RESPONSIBILITY_UNKNOWN');id(b.thread_id);id(b.session_id);return {instance_id:b.instance_id,thread_id:b.thread_id,session_id:b.session_id,cwd:norm(b.cwd)};});
 for(const r of requests)if(r.state!=='RETURNED')check(typeof r.instance_id==='string'&&Object.hasOwn(hub.s.instances,r.instance_id),'HANDOFF_REQUEST_RESPONSIBILITY_UNKNOWN');
 for(const h of holds)check(bindings.some(b=>b.thread_id===h.thread_id&&requests.some(r=>r.request_id===h.request_id&&r.instance_id===b.instance_id&&r.affected_ids.includes(h.thread_id))),'HANDOFF_HOLD_RESPONSIBILITY_UNKNOWN');
 const windows=Object.entries(hub.s.windows).sort().map(([window_id,w])=>({window_id,instance_id:w.instance_id??null,thread_id:w.thread_id??null,binding_sha256:digest(w)}));
 const currentRequests=Object.entries(hub.s.requests).filter(([rid,r])=>(hub.currentClaims.has(rid)||(r.owner_host?.pid===owner.pid&&r.owner_host?.started_ticks===owner.started_ticks))&&r.state!=='RETURNED');
 if(currentRequests.length)blockers.push('CURRENT_REQUEST_UNKNOWN_OR_PENDING');
 if(hub.live.size||hub.closingInstances.size)blockers.push('CURRENT_CONTROLLER_OR_CLOSE_PENDING');
 if(active_mutations)blockers.push('CURRENT_MUTATION_PENDING');
 const maintenance=hub.factory.maintenanceSnapshot?.();let resources=null;
 if(!maintenance||!Array.isArray(maintenance.entries))blockers.push('CURRENT_RESOURCE_ENUMERATION_UNAVAILABLE');
 else{
  const generations=hub.factory.generationSnapshot?.()?.generations??[];
  resources=maintenance.entries.map(e=>{
   id(e.instance_id);let proof=null;
   if(e.generation_id){const g=generations.find(g=>g.instance_id===e.instance_id&&g.generation_id===e.generation_id);check(g,'HANDOFF_GENERATION_FACTS_REQUIRED');proof=Object.fromEntries(['machine_id','instance_id','generation_id','connection_id','phase','active','persistence_failure','exit_invalid','durable_faults','backend','proxy','backend_exit','proxy_exit'].map(k=>[k,clone(g[k]??null)]));try{check(g.phase==='EXITED'&&!g.active&&!g.persistence_failure&&!g.exit_invalid&&Array.isArray(g.durable_faults)&&g.durable_faults.length===0,'HANDOFF_RESOURCE_NOT_EXITED');exactGenerationExit(g,'backend');exactGenerationExit(g,'proxy');}catch{blockers.push('CURRENT_RESOURCE_EXIT_UNPROVEN:'+e.instance_id);}}
   else{const i=hub.s.instances[e.instance_id];proof=i?.close_state?clone(i.close_state):null;if(!proof||i.state!=='CLOSED'||proof.state!=='CLOSED'||proof.receipt?.forced!==false||proof.receipt.exit?.code!==0)blockers.push('CURRENT_RESOURCE_EXIT_UNPROVEN:'+e.instance_id);}
   if(e.fully_exited!==true)blockers.push('CURRENT_RESOURCE_NOT_EXITED:'+e.instance_id);
   return {instance_id:e.instance_id,generation_id:e.generation_id??null,fully_exited:e.fully_exited===true,proof};
  }).sort((a,b)=>canonical(a).localeCompare(canonical(b)));
 }
 const owned=new Set((resources??[]).map(r=>r.instance_id));
 for(const [rid,r]of Object.entries(hub.s.requests))if(hub.currentClaims.has(rid)||(r.owner_host?.pid===owner.pid&&r.owner_host?.started_ticks===owner.started_ticks)){if(typeof r.instance_id==='string')owned.add(r.instance_id);}
 for(const iid of [...owned].sort())if(!resources?.some(r=>r.instance_id===iid)){
  const i=hub.s.instances[iid],row=rows.find(r=>r.instance_id===iid),proof=i?.close_state?clone(i.close_state):null;
  const exited=!!i&&!i.process?.generation_id&&closedProven(i,row?.tasks);
  if(!exited)blockers.push('CURRENT_RESOURCE_EXIT_UNPROVEN:'+iid);
  if(resources)resources.push({instance_id:iid,generation_id:i?.process?.generation_id??null,fully_exited:exited,proof});
 }
 if(resources)resources.sort((a,b)=>canonical(a).localeCompare(canonical(b)));
 const owned_instance_ids=[...owned].sort();
 const windowActive=hub.windows?.hasLive?.();if(windows.length||windowActive===true||(hub.windows&&windowActive!==false))blockers.push('CURRENT_WINDOW_UNSAVED_OR_UNKNOWN');
 const c=channel&&{state:channel.state,pending_requests:channel.pending_requests,pending_writes:channel.pending_writes,shutdown_ack_delivered:channel.shutdown_ack_delivered,cli_state_not_inferred_from_channel:channel.cli_state_not_inferred_from_channel};
 if(!c||!Number.isSafeInteger(c.pending_requests)||c.pending_requests<0||!Number.isSafeInteger(c.pending_writes)||c.pending_writes<0||typeof c.shutdown_ack_delivered!=='boolean'||c.cli_state_not_inferred_from_channel!==true)blockers.push('CHANNEL_OBSERVATION_UNAVAILABLE');
 else if(c.pending_requests||c.pending_writes||!['ONLINE','PLANNED_EXIT_READY'].includes(c.state))blockers.push('CHANNEL_PENDING_OR_UNKNOWN');
 // Repeat the disk identities at the same synchronous boundary; never substitute missing ledgers.
 hub.assertHubJournal();check(start===hub.hubJournalSha256,'HANDOFF_HUB_WATERMARK_CHANGED');
 for(const row of rows){const again=hub.inventoryStatus(row.instance_id);check(again.state===row.proof.state&&(again.sha256??null)===row.proof.sha256,'HANDOFF_INVENTORY_DRIFT');}
 const occupancy={inventory:rows,requests,holds,windows,bindings,bindings_sha256:digest(hub.s.bindings)};
 const watermark={hub_sha256:start,occupancy_sha256:digest(occupancy)};
 return seal({contract:FIRST_HANDOFF_CONTRACT,handoff_id,content_sha256,owner,current:clone(release),sequence,watermark,occupancy,owned_instance_ids,resources,channel:c??null,active_mutations,blockers:[...new Set(blockers)].sort(),kind:'CURRENT_OWNER_OBSERVATION_NOT_EXIT_OR_AUTHORIZATION'});
}
function observation(v){
 const b=unseal(v);keys(b,['contract','handoff_id','content_sha256','owner','current','sequence','watermark','occupancy','owned_instance_ids','resources','channel','active_mutations','blockers','kind']);
 check(b.contract===FIRST_HANDOFF_CONTRACT&&b.kind==='CURRENT_OWNER_OBSERVATION_NOT_EXIT_OR_AUTHORIZATION','HANDOFF_CONTRACT');id(b.handoff_id);sha(b.content_sha256);ownerIdentity(b.owner);tuple(b.current);count(b.sequence);check(b.sequence>0,'HANDOFF_SEQUENCE');count(b.active_mutations);
 keys(b.watermark,['hub_sha256','occupancy_sha256']);sha(b.watermark.hub_sha256);sha(b.watermark.occupancy_sha256);check(digest(b.occupancy)===b.watermark.occupancy_sha256,'HANDOFF_OCCUPANCY_CHANGED');
 keys(b.occupancy,['inventory','requests','holds','windows','bindings','bindings_sha256']);sha(b.occupancy.bindings_sha256);
 for(const k of ['inventory','requests','holds','windows','bindings'])check(Array.isArray(b.occupancy[k]),'HANDOFF_INVENTORY_SHAPE');
 const unique=(rows,key)=>{const seen=new Set();for(const r of rows){check(object(r),'HANDOFF_ROW');id(r[key]);check(!seen.has(r[key]),'HANDOFF_DUPLICATE_IDENTITY');seen.add(r[key]);}};
 unique(b.occupancy.inventory,'instance_id');unique(b.occupancy.requests,'request_id');unique(b.occupancy.holds,'thread_id');unique(b.occupancy.windows,'window_id');check(b.occupancy.windows.length===0,'HANDOFF_TUI_EXIT_PRODUCER_REQUIRED');
 const boundKeys=new Set();for(const r of b.occupancy.bindings){keys(r,['instance_id','thread_id','session_id','cwd']);id(r.instance_id);id(r.thread_id);id(r.session_id);norm(r.cwd);const key=r.instance_id+'/'+r.thread_id;check(!boundKeys.has(key)&&b.occupancy.inventory.some(i=>i.instance_id===r.instance_id),'HANDOFF_BINDING_RESPONSIBILITY_UNKNOWN');boundKeys.add(key);}
 for(const i of b.occupancy.inventory){
  const approvalKey=Object.hasOwn(i,'write_authorization_sha256')?['write_authorization_sha256']:[];
  keys(i,['instance_id','cwd','state','connection_id','generation_id','process_sha256','process_identity','proof','tasks','requests','observations_sha256',...approvalKey]);
  if(approvalKey.length)sha(i.write_authorization_sha256);
  norm(i.cwd);if(i.process_identity!==null){processIdentity(i.process_identity);sha(i.process_sha256);}else check(i.process_sha256===null,'HANDOFF_PROCESS_IDENTITY');keys(i.proof,['state','sha256','reason']);check(i.proof.state==='COMPLETE','HANDOFF_INVENTORY_UNKNOWN');sha(i.proof.sha256);check(i.proof.reason===null,'HANDOFF_INVENTORY_UNKNOWN');sha(i.observations_sha256);check(Array.isArray(i.tasks)&&Array.isArray(i.requests),'HANDOFF_INVENTORY_UNKNOWN');unique(i.tasks,'task_id');unique(i.requests,'request_id');
  for(const t of i.tasks){
   keys(t,['task_id','target_version','state','thread_id','session_id','turn_id','domains','execution_identity_sha256',...approvalKey]);
   if(approvalKey.length)check(t.write_authorization_sha256===i.write_authorization_sha256,'HANDOFF_PROJECT_APPROVAL_CHANGED');
   check(taskStates.has(t.state),'HANDOFF_TASK_STATE');check(Array.isArray(t.domains)&&t.domains.length>0,'HANDOFF_DOMAIN_UNKNOWN');t.domains.forEach(norm);if(t.execution_identity_sha256!==null)sha(t.execution_identity_sha256);
  }
 }
 for(const r of [...b.occupancy.requests,...b.occupancy.inventory.flatMap(i=>i.requests)]){keys(r,['request_id','kind','state','request_sha256','instance_id','task_id','owner_host','affected_ids']);check(typeof r.kind==='string'&&r.kind.length>0&&['CLAIMED','RETURNED','UNKNOWN_NO_REPLAY'].includes(r.state),'HANDOFF_REQUEST_STATE');sha(r.request_sha256);check(Array.isArray(r.affected_ids),'HANDOFF_HOLD_SHAPE');r.affected_ids.forEach(id);if(r.owner_host!==null)processIdentity(r.owner_host);}
 for(const r of b.occupancy.requests)if(r.state!=='RETURNED')check(b.occupancy.inventory.some(i=>i.instance_id===r.instance_id),'HANDOFF_REQUEST_RESPONSIBILITY_UNKNOWN');
 for(const h of b.occupancy.holds){keys(h,['thread_id','request_id']);id(h.request_id);check(b.occupancy.requests.some(r=>r.request_id===h.request_id&&['CLAIMED','UNKNOWN_NO_REPLAY'].includes(r.state)&&r.affected_ids.includes(h.thread_id)&&b.occupancy.bindings.some(b=>b.instance_id===r.instance_id&&b.thread_id===h.thread_id)),'HANDOFF_HOLD_BINDING');}
 check(Array.isArray(b.resources)&&Array.isArray(b.blockers)&&b.blockers.length===0&&b.active_mutations===0,'HANDOFF_NOT_QUIESCENT');
 check(Array.isArray(b.owned_instance_ids)&&new Set(b.owned_instance_ids).size===b.owned_instance_ids.length,'HANDOFF_RESOURCE_ENUMERATION');b.owned_instance_ids.forEach(id);
 for(const r of b.occupancy.requests)if(r.owner_host?.pid===b.owner.pid&&r.owner_host?.started_ticks===b.owner.started_ticks&&typeof r.instance_id==='string')check(b.owned_instance_ids.includes(r.instance_id),'HANDOFF_OWNED_RESOURCE_OMITTED');
 eq([...new Set(b.resources.map(r=>r.instance_id))].sort(),[...b.owned_instance_ids].sort(),'HANDOFF_RESOURCE_ENUMERATION');
 for(const iid of b.owned_instance_ids){const i=b.occupancy.inventory.find(i=>i.instance_id===iid);check(i&&i.state==='CLOSED'&&i.tasks.every(t=>['COMPLETED','FAILED','CANCELLED'].includes(t.state)),'HANDOFF_OWNED_RESOURCE_UNRESOLVED');}
 const resourceKeys=new Set();for(const r of b.resources){keys(r,['instance_id','generation_id','fully_exited','proof']);id(r.instance_id);const k=r.instance_id+'/'+r.generation_id;check(!resourceKeys.has(k),'HANDOFF_DUPLICATE_RESOURCE');resourceKeys.add(k);check(r.fully_exited===true&&object(r.proof),'HANDOFF_RESOURCE_EXIT_UNPROVEN');if(r.generation_id!==null){const g=r.proof,i=b.occupancy.inventory.find(i=>i.instance_id===r.instance_id);check(i&&i.generation_id===r.generation_id&&i.connection_id===g.connection_id&&i.process_identity?.pid===g.backend?.pid&&i.process_identity?.started_ticks===g.backend?.started_ticks,'HANDOFF_RESOURCE_BINDING');check(g.instance_id===r.instance_id&&g.generation_id===r.generation_id&&g.phase==='EXITED'&&!g.active&&!g.persistence_failure&&!g.exit_invalid&&Array.isArray(g.durable_faults)&&g.durable_faults.length===0,'HANDOFF_RESOURCE_EXIT_UNPROVEN');exactGenerationExit(g,'backend');exactGenerationExit(g,'proxy');}else{const c=r.proof,p=c.receipt?.identity??c.receipt?.exit?.process;check(c.state==='CLOSED'&&c.receipt?.forced===false&&c.receipt.exit?.code===0&&Array.isArray(c.receipt.pendingUnknown)&&c.receipt.pendingUnknown.length===0,'HANDOFF_RESOURCE_EXIT_UNPROVEN');processIdentity({pid:p?.pid,started_ticks:p?.started_ticks});const i=b.occupancy.inventory.find(i=>i.instance_id===r.instance_id);check(i&&i.state==='CLOSED'&&c.connection_id===i.connection_id,'HANDOFF_RESOURCE_BINDING');eq({pid:p.pid,started_ticks:p.started_ticks},i.process_identity,'HANDOFF_RESOURCE_PROCESS');if(c.receipt.exit.process)eq({pid:c.receipt.exit.process.pid,started_ticks:c.receipt.exit.process.started_ticks},i.process_identity,'HANDOFF_RESOURCE_PROCESS');}}
 keys(b.channel,['state','pending_requests','pending_writes','shutdown_ack_delivered','cli_state_not_inferred_from_channel']);check(['ONLINE','PLANNED_EXIT_READY'].includes(b.channel.state)&&b.channel.pending_requests===0&&b.channel.pending_writes===0&&typeof b.channel.shutdown_ack_delivered==='boolean'&&b.channel.cli_state_not_inferred_from_channel===true,'HANDOFF_CHANNEL_NOT_DRAINED');
 return b;
}
// Data consistency is useful for review but cannot authenticate an old process.
// No persistence/control callback, publish ticket, implicit retry or fallback exists here.
export function validateFirstHandoffFacts({content,before,after,exit,expected}){
 validateContent(content);keys(expected,['handoff_id','content_sha256','owner','current','next','before_sha256','after_sha256']);ownerIdentity(expected.owner);tuple(expected.current);tuple(expected.next);sha(expected.before_sha256);sha(expected.after_sha256);
 check(expected.handoff_id===content.handoff_id&&expected.content_sha256===content.content_sha256&&sameTuple(expected.current,content.current)&&sameTuple(expected.next,content.next),'HANDOFF_EXPECTED_BINDING');
 const a=observation(before),b=observation(after);
 for(const v of [a,b]){check(v.handoff_id===expected.handoff_id&&v.content_sha256===expected.content_sha256&&sameTuple(v.current,expected.current),'HANDOFF_OBSERVER_BINDING');eq(v.owner,expected.owner,'HANDOFF_WRONG_OWNER');}
 check(before.snapshot_sha256===expected.before_sha256&&after.snapshot_sha256===expected.after_sha256,'HANDOFF_OBSERVATION_ANCHOR_CHANGED');check(b.sequence>a.sequence,'HANDOFF_ORDER');eq(a.watermark,b.watermark,'HANDOFF_WATERMARK_DRIFT');eq(a.occupancy,b.occupancy,'HANDOFF_OCCUPANCY_DRIFT');eq(a.resources,b.resources,'HANDOFF_RESOURCE_DRIFT');eq(a.owned_instance_ids,b.owned_instance_ids,'HANDOFF_RESOURCE_DRIFT');
 check(b.channel.state==='PLANNED_EXIT_READY'&&b.channel.shutdown_ack_delivered===true,'HANDOFF_OWNER_DRAIN_UNPROVEN');
 keys(exit,['contract','handoff_id','content_sha256','owner','current','after_sha256','process','exit_code','signal','output_drained','observer','observation_sha256']);
 check(exit.contract==='r131-first-handoff-exit-v1'&&exit.handoff_id===expected.handoff_id&&exit.content_sha256===expected.content_sha256&&sameTuple(tuple(exit.current),expected.current)&&exit.after_sha256===after.snapshot_sha256,'HANDOFF_EXIT_BINDING');ownerIdentity(exit.owner);eq(exit.owner,expected.owner,'HANDOFF_EXIT_OWNER');processIdentity(exit.process);check(exit.process.pid===expected.owner.pid&&exit.process.started_ticks===expected.owner.started_ticks,'HANDOFF_EXIT_PROCESS');check(exit.exit_code===0&&exit.signal===null&&exit.output_drained===true,'HANDOFF_EXIT_UNKNOWN');
 processIdentity(exit.observer);check(exit.observer.pid!==exit.process.pid,'HANDOFF_SELF_EXIT_NOT_PROOF');sha(exit.observation_sha256);
 return {state:'FACTS_BOUND_NOT_AUTHORIZATION',contract:FIRST_HANDOFF_CONTRACT,handoff_id:content.handoff_id,content_sha256:content.content_sha256,before_sha256:before.snapshot_sha256,after_sha256:after.snapshot_sha256,exit_sha256:digest(exit),current:clone(content.current),next:clone(content.next),occupancy_sha256:b.watermark.occupancy_sha256,unknown_and_holds_preserved:true,publication_authorized:false,required_external_facts:['AUTHENTICATED_OLD_OWNER_PRODUCER','INDEPENDENT_EXIT_OBSERVER','PRECOMMIT_FRESHNESS_AND_SINGLE_COMMIT','APPROVED_FIELD_STATE_AND_LOAD_CONDITIONS']};
}

// Validation only; does not authenticate a serialized producer.
export const validateOwnerObservation=value=>observation(value);
