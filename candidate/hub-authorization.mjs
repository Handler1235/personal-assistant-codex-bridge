import {SESSION_CONCURRENCY_POLICY} from './session-concurrency.mjs';
import {bootEndedProven} from './boot-ended-resource.mjs';
// Approved R10 general contract. No historical grants, recovery proofs or callbacks.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {taskDomains,overlap,writeBinding,isRegisteredWriteScope,assertProjectAuthorization} from './write-policy.mjs';
import {exactGenerationExit} from './generation-exit.mjs';
import {canonical,digest} from './controller.mjs';
export const HUB_AUTHORIZATION_CONTRACT='r131-general-occupancy-v1';
const check=(v,c)=>{if(!v)throw Error(c);};
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(v)&&!['constructor','prototype','__proto__'].includes(v);
const pending=r=>['CLAIMED','UNKNOWN_NO_REPLAY'].includes(r?.state);
const terminal=t=>['COMPLETED','FAILED','CANCELLED'].includes(t?.state);
const norm=p=>{check(typeof p==='string'&&path.isAbsolute(p)&&!p.includes('\0'),'HUB_DOMAIN_UNKNOWN');return path.resolve(p).replaceAll('\\','/').toLowerCase().replace(/\/$/,'');};
const domains=t=>taskDomains(t).map(norm);
const conflicts=(a,b)=>a.some(x=>b.some(y=>overlap(x,y)));
export function safeHubPath(root,p,{file=false}={}){
 const base=path.resolve(root),abs=path.resolve(p);check(abs===base||abs.startsWith(base+path.sep),'HUB_PATH_OUTSIDE_ROOT');
 let at=path.parse(abs).root;
 for(const part of abs.slice(at.length).split(path.sep).filter(Boolean)){
  at=path.join(at,part);const st=fs.lstatSync(at);check(!st.isSymbolicLink(),'HUB_PATH_REDIRECT');if(st.isFile())check(st.nlink===1,'HUB_FILE_HARDLINK');
 }
 check(fs.realpathSync(abs).toLowerCase()===abs.toLowerCase(),'HUB_PATH_REDIRECT');
 if(file)check(fs.lstatSync(abs).isFile(),'HUB_FILE_REQUIRED');return abs;
}
function read(root,p){return fs.readFileSync(safeHubPath(root,p,{file:true}));}
function readObservations(old,instance,machine){
 const rows=Object.hasOwn(old,'observations')?old.observations:{};check(object(rows),'HUB_OBSERVATION_SHAPE');
 for(const [key,o]of Object.entries(rows)){
  check(object(o)&&/^[a-f0-9]{64}$/.test(key)&&o.observation_id===key&&id(o.thread_id)&&id(o.session_id)&&object(o.identity)&&o.identity.machine_id===machine&&o.identity.instance_id===instance&&digest({identity:o.identity,thread_id:o.thread_id,session_id:o.session_id})===key,'HUB_OBSERVATION_BINDING');
  const p=o.identity.process;check(object(p)&&Number.isSafeInteger(p.pid)&&p.pid>0&&typeof p.started_ticks==='string'&&/^[0-9]+$/.test(p.started_ticks)&&typeof o.source_connection_id==='string'&&o.source_connection_id.length>0,'HUB_OBSERVATION_PROCESS_BINDING');
  norm(o.cwd);check(typeof o.coverage_gap==='boolean'&&['REGISTERING','SUBSCRIBED','PAUSED_FOR_NATIVE_WINDOW','UNKNOWN_NO_REPLAY','UNKNOWN_CONNECTION_LOST','UNKNOWN_NO_AUTO_RESUBSCRIBE'].includes(o.state)&&Array.isArray(o.task_ids)&&new Set(o.task_ids).size===o.task_ids.length&&o.task_ids.every(id),'HUB_OBSERVATION_STATE');
  for(const tid of o.task_ids)check(object(old.tasks[tid])&&old.tasks[tid].origin==='observed_external'&&old.tasks[tid].observation_id===key,'HUB_OBSERVATION_TASK_BINDING');
 }
 return rows;
}
function validateObservedTask(t,rows){
 const o=rows[t.observation_id];
 check(t.target_version===null&&o&&o.task_ids.includes(t.task_id)&&id(t.turn_id)&&t.task_id==='obs-'+digest({observation_id:o.observation_id,turn_id:t.turn_id}).slice(0,48)&&t.thread_id===o.thread_id&&t.session_id===o.session_id&&norm(t.cwd)===norm(o.cwd)&&norm(t.domain)===norm(o.cwd)&&canonical(t.execution_identity)===canonical(o.identity)&&typeof t.binding_confirmed==='boolean'&&!t.write_scope&&!t.search_binding&&!t.model_binding,'HUB_OBSERVED_TASK_BINDING');
}
// ENOENT is missing evidence, not an empty journal. Access/redirect/IO errors
// remain errors. The same check is used at load and again at admission.
function instanceLedger(root,key){
 const exists=p=>{try{fs.lstatSync(p);return true;}catch(e){if(e.code==='ENOENT')return false;throw e;}};
 const dir=path.join(root,key),file=path.join(dir,'state.json');
 if(!exists(dir))return {state:'MISSING_DIRECTORY'};
 safeHubPath(root,dir);check(fs.lstatSync(dir).isDirectory(),'HUB_INSTANCE_DIRECTORY');
 check(!exists(file+'.next'),'HUB_INSTANCE_COMMIT_UNKNOWN_NO_REPLAY');
 if(!exists(file))return {state:'MISSING_LEDGER'};
 safeHubPath(root,file,{file:true});const before=fs.statSync(file);check(before.size<=8*1024*1024,'HUB_INSTANCE_JOURNAL_LIMIT');
 const bytes=read(root,file),after=fs.statSync(file);
 check(before.dev===after.dev&&before.ino===after.ino&&before.size===after.size&&before.mtimeMs===after.mtimeMs&&bytes.length===after.size,'HUB_INSTANCE_READ_CHANGED');
 return {state:'COMPLETE',sha256:createHash('sha256').update(bytes).digest('hex'),bytes};
}
function projectInstanceDomains(i){
 const registered=isRegisteredWriteScope(i.write_scope?.scope_id);
 if(!registered){check(!Object.hasOwn(i,'write_authorization'),'HUB_UNEXPECTED_PROJECT_AUTHORIZATION');return;}
 assertProjectAuthorization(writeBinding(i.write_scope),i.cwd,i.write_authorization);
 const approved=domains(i),resource=i.resource_domains?.map(norm),cwd=norm(i.cwd);
 check(i.resource_scope_complete===true&&Array.isArray(resource)&&approved.every(r=>resource.includes(r))&&resource.every(r=>r===cwd||approved.includes(r)),'HUB_PROJECT_RESOURCE_DOMAIN_MISMATCH');
}
function projectTaskBinding(t,i,hubState){
 if(!isRegisteredWriteScope(i.write_scope?.scope_id)&&!isRegisteredWriteScope(t.write_scope?.scope_id)&&!Object.hasOwn(t,'write_authorization'))return;
 const binding=writeBinding(t.write_scope,t.task_id,t.target_version);
 assertProjectAuthorization(binding,t.cwd,t.write_authorization);
 check(t.origin!=='observed_external'&&binding.scope_id===i.write_scope?.scope_id
    &&canonical(t.write_authorization)===canonical(i.write_authorization)&&norm(t.cwd)===norm(i.cwd),'HUB_PROJECT_TASK_BINDING_MISMATCH');
 if(t.resume_thread_id||t.resume_session_id){
  check(id(t.resume_thread_id)&&id(t.resume_session_id),'HUB_PROJECT_RESUME_IDENTITY_REQUIRED');
  const b=hubState.bindings[i.instance_id+'/'+t.resume_thread_id];
  check(b?.instance_id===i.instance_id&&b.machine_id===i.machine_id
    &&b.thread_id===t.resume_thread_id&&b.session_id===t.resume_session_id
    &&['official_thread_resume','official_thread_response'].includes(b.source)&&norm(b.cwd)===norm(i.cwd)
    &&(!t.thread_id||t.thread_id===b.thread_id)&&(!t.session_id||t.session_id===b.session_id),'HUB_PROJECT_RESUME_BINDING_MISMATCH');
 }
}
function ledgerCoverage(tasks,requests,observations,instance,hubState){
 if(!Array.isArray(tasks)||!Array.isArray(requests)||!object(observations))return 'INVENTORY_SHAPE_UNKNOWN';
 const by=new Map(tasks.map(t=>[t.task_id,t]));
 for(const r of requests){
  if(!['CLAIMED','RETURNED','UNKNOWN_NO_REPLAY'].includes(r.state))return 'REQUEST_STATE_UNKNOWN';
  if((r.task_id!==undefined||['submit','steer','cancel','approval'].includes(r.kind))&&!by.has(r.task_id))return 'REQUEST_TASK_MISSING';
 }
 for(const t of tasks){
  if(!['QUEUED','DISPATCHING','RUNNING','WAITING_APPROVAL','STEERING','CANCEL_PENDING','UNKNOWN','COMPLETED','FAILED','CANCELLED'].includes(t.state))return 'TASK_STATE_UNKNOWN';
  try{domains(t);if(t.cwd!==undefined)norm(t.cwd);projectTaskBinding(t,instance,hubState);}catch{return 'TASK_DOMAIN_UNKNOWN';}
 }
 return null;
}
export function instanceInventoryStatus(hub,iid){
 const unknown=reason=>{const value={state:'UNKNOWN_NO_REPLAY',reason,instance_id:iid};hub.inventoryFaults?.set(iid,value);return value;};
 try{
  const c=hub.live.get(iid),proof=c?{state:'COMPLETE',sha256:c.journalSha256}:hub.inventoryProofs?.get(iid);
  // A current, single claimed factory may still be creating its first journal.
  // It blocks admission while pending; reading status must not poison a later
  // known successful first commit. Historical/missing inventories never use it.
  if(!c&&!proof&&hub.s.instances[iid]?.state==='CREATING'&&Object.entries(hub.s.requests).some(([rid,r])=>hub.currentClaims?.has(rid)&&r.kind==='instance_create'&&r.instance_id===iid&&r.state==='CLAIMED'))return {state:'UNKNOWN_NO_REPLAY',reason:'CURRENT_CREATION_NOT_COMMITTED',instance_id:iid};
  if(proof?.state!=='COMPLETE')return unknown(proof?.state??'INVENTORY_PROOF_MISSING');
  const current=instanceLedger(hub.root,iid);
  if(current.state!=='COMPLETE')return unknown(current.state);
  if(typeof proof.sha256!=='string'||current.sha256!==proof.sha256)return unknown('INVENTORY_COMMITTED_BYTES_CHANGED');
  const tasks=c?Object.values(c.s.tasks):hub.persistedTasks.get(iid),requests=c?Object.values(c.s.requests):hub.persistedInstanceRequests.get(iid),observations=c?c.s.observations:hub.persistedObservations.get(iid);
  const instance=hub.s.instances[iid];projectInstanceDomains(instance);
  const gap=ledgerCoverage(tasks,requests,observations,instance,hub.s);if(gap)return unknown(gap);
  hub.inventoryFaults?.delete(iid);return {state:'COMPLETE',instance_id:iid,sha256:current.sha256};
 }catch(e){return unknown(e.code??e.message);}
}
export function readGeneralHubState(root,machine){
 safeHubPath(root,root);check(fs.lstatSync(root).isDirectory()&&id(machine),'HUB_ROOT_OR_MACHINE');
 const names=fs.readdirSync(root);check(!names.includes('sessions.json.next'),'HUB_COMMIT_UNKNOWN_NO_REPLAY');
 const file=path.join(root,'sessions.json');let raw=null,s;
 if(names.includes('sessions.json')){
  raw=read(root,file);s=JSON.parse(raw);check(s?.format===2&&s.authorization_contract===HUB_AUTHORIZATION_CONTRACT,'HUB_AUTHORIZATION_CONTRACT_MIGRATION_REQUIRED');
  check(s.machine_id===machine,'HUB_MACHINE_BINDING');
 }else{
  check(names.every(n=>n==='sessions.lock'),'HUB_UNREGISTERED_STATE_NO_EMPTY_BYPASS');
  s={format:2,authorization_contract:HUB_AUTHORIZATION_CONTRACT,machine_id:machine,instances:{},requests:{},bindings:{},previews:{},windows:{}};
 }
 for(const k of ['instances','requests','bindings','previews','windows'])check(object(s[k]),'HUB_STATE_SHAPE');
 for(const [key,i]of Object.entries(s.instances)){
  check(id(key)&&object(i)&&i.instance_id===key&&i.machine_id===machine&&['CREATING','READY','BLOCKED','UNKNOWN','UNKNOWN_NO_AUTO_REATTACH','CLOSED','EXTERNALLY_SETTLED'].includes(i.state),'HUB_INSTANCE_BINDING');norm(i.cwd);
  projectInstanceDomains(i);
 }
 for(const [key,r]of Object.entries(s.requests)){
  check(id(key)&&object(r)&&typeof r.kind==='string'&&/^[a-f0-9]{64}$/.test(r.hash)&&['CLAIMED','RETURNED','UNKNOWN_NO_REPLAY','BLOCKED_BEFORE_LAUNCH'].includes(r.state),'HUB_REQUEST_BINDING');
  if(r.instance_id!==undefined)check(id(r.instance_id),'HUB_REQUEST_INSTANCE');
  if(r.affected_ids!==undefined)check(Array.isArray(r.affected_ids)&&r.affected_ids.every(id),'HUB_REQUEST_HOLD_SHAPE');
 }
 // Channel telemetry is diagnostic, not a resource-ownership journal.
  const diagnostics=new Set(['mcp-channel.json','mcp-channel.json.next','mcp-metadata.ndjson','host.identity.json']);
 for(const n of names){
  if(diagnostics.has(n))continue;
  safeHubPath(root,path.join(root,n));
  check(['sessions.json','sessions.lock','host.identity.json','core-maintenance','mcp-channel.json','mcp-metadata.ndjson'].includes(n)||Object.hasOwn(s.instances,n),'HUB_UNREGISTERED_STATE_NO_EMPTY_BYPASS');
 }
 const tasks=new Map(),instanceRequests=new Map(),observations=new Map(),inventoryProofs=new Map(),fingerprints=[raw?createHash('sha256').update(raw).digest('hex'):'ABSENT'];
 for(const [key,i]of Object.entries(s.instances)){
  let proof,list=null;try{proof=instanceLedger(root,key);}catch(e){proof={state:'UNREADABLE_LEDGER',reason:e.code??e.message};}
  try{
  inventoryProofs.set(key,{state:proof.state,...(proof.sha256?{sha256:proof.sha256}:{})});fingerprints.push(canonical({key,...inventoryProofs.get(key)}));
  if(proof.state==='COMPLETE'){
    const old=JSON.parse(proof.bytes);check(old.format===3&&object(old.tasks)&&object(old.requests),'INSTANCE_STATE_FORMAT');
    const requests=Object.entries(old.requests).map(([rid,r])=>{check(id(rid)&&object(r)&&typeof r.kind==='string'&&typeof r.state==='string'&&typeof r.hash==='string'&&/^[a-f0-9]{64}$/.test(r.hash)&&(r.task_id===undefined||id(r.task_id)),'HUB_INSTANCE_REQUEST_BINDING');return structuredClone(r);});instanceRequests.set(key,requests);
    const observed=readObservations(old,key,machine);observations.set(key,structuredClone(observed));
    list=Object.entries(old.tasks).map(([tid,t])=>{check(id(tid)&&object(t)&&t.task_id===tid&&typeof t.state==='string','HUB_TASK_BINDING');if(t.origin==='observed_external')validateObservedTask(t,observed);else check(typeof t.target_version==='string','HUB_TASK_BINDING');projectTaskBinding(t,i,s);return structuredClone(t);});
  }
  }catch(e){list=null;inventoryProofs.set(key,{state:'UNREADABLE_LEDGER',reason:e.code??e.message});}
  tasks.set(key,list);
 }
 return {state:s,tasks,instanceRequests,observations,inventoryProofs,journalSha256:raw?createHash('sha256').update(raw).digest('hex'):null,fingerprint:createHash('sha256').update(JSON.stringify(fingerprints)).digest('hex')};
}
export function closedProven(i,tasks){
 const r=i?.close_state?.receipt,p=r?.identity??r?.exit?.process;
 if(!(i?.close_state?.state==='CLOSED'&&Number.isInteger(r?.exit?.code)&&Number.isInteger(i.process?.pid)&&i.process.pid>0&&p?.pid===i.process.pid&&typeof p?.started_ticks==='string'&&/^[0-9]+$/.test(p.started_ticks)&&p.started_ticks===i.process.started_ticks&&typeof i.connection_id==='string'&&i.connection_id.length>0&&i.close_state.connection_id===i.connection_id&&(!Object.hasOwn(p,'connection_id')||p.connection_id===i.connection_id)))return false;
 if(i.process.generation_id){
  const g=i.close_state.generation_exit;
  try{check(g?.generation_id===i.process.generation_id&&g.connection_id===i.connection_id&&g.instance_id===i.instance_id&&g.backend?.pid===p.pid&&g.backend?.started_ticks===p.started_ticks,'HUB_GENERATION_EXIT_UNPROVEN');exactGenerationExit(g,'backend');exactGenerationExit(g,'proxy');}catch{return false;}
 }
 return true;
}
export function notCreatedProven(hub,i,tasks){
 const f=i?.creation_outcome,r=hub.s.requests[f?.request_id];
 return i?.state==='BLOCKED'&&i.process===null&&i.window===null&&f?.schema===1&&f.source==='nativeFactory'&&f.stage==='BEFORE_SPAWN'&&f.resource_state==='NOT_CREATED'&&typeof f.connection_id==='string'&&f.connection_id.length>0&&f.cwd===i.cwd&&f.instance_id===i.instance_id&&r?.instance_id===i.instance_id&&r.kind==='instance_create'&&r.state==='RETURNED'&&r.hash===f.request_hash&&r.result?.state==='NOT_SENT'&&r.result?.resource_state==='NOT_CREATED'&&canonical(r.result.creation_outcome)===canonical(f)&&!(tasks?.length)&&!Object.values(hub.s.windows).some(w=>w.instance_id===i.instance_id)&&!Object.values(hub.s.bindings).some(b=>b.instance_id===i.instance_id);
}
// Approved concurrency contract: directories describe scope, not exclusive ownership.
// Missing unrelated inventories remain UNKNOWN in status/close/maintenance. They
// are never treated as empty, and do not veto allocation of an independent thread.
export function occupancyDecision(hub,task,owner){
 const blocked=(reason,instance=null)=>({blocked:true,reason,instance_id:instance,contract:HUB_AUTHORIZATION_CONTRACT,concurrency_policy:SESSION_CONCURRENCY_POLICY});
 try{
  domains(task); // Keep path/scope validation; no directory overlap exclusion.
  if(hub.persistenceFailure)return blocked('HUB_PERSISTENCE_UNKNOWN');
  const thread=task.thread_id??task.resume_thread_id;
  if(!thread)return {blocked:false,reason:'INDEPENDENT_NATIVE_SESSION',contract:HUB_AUTHORIZATION_CONTRACT,concurrency_policy:SESSION_CONCURRENCY_POLICY};
  if(!id(thread))return blocked('SESSION_IDENTITY_UNKNOWN');
  hub.refreshRejectedHolds?.();
  if(hub.holds.has(thread))return blocked('SESSION_CONTROL_UNRESOLVED',hub.s.requests[hub.holds.get(thread)]?.instance_id??null);
  for(const [iid,i]of Object.entries(hub.s.instances)){
   const c=hub.live.get(iid),tasks=c?Object.values(c.s.tasks):hub.persistedTasks.get(iid);
   const ended=notCreatedProven(hub,i,tasks)||bootEndedProven(hub,i)||closedProven(i,tasks)&&!Object.values(hub.s.windows).some(w=>w.instance_id===iid);
   if(ended)continue;
   if((tasks??[]).some(t=>(t.thread_id===thread||t.resume_thread_id===thread)&&!(iid===owner&&task.task_id&&t.task_id===task.task_id)&&!c?.retiredTaskResources?.has(t.task_id)&&['DISPATCHING','RUNNING','WAITING_APPROVAL','STEERING','CANCEL_PENDING','UNKNOWN',...(task.task_id?[]:['QUEUED'])].includes(t.state)))return blocked('NATIVE_SESSION_TASK_ACTIVE_OR_UNKNOWN',iid);
   if(c?.resourceActivity?.has(thread)&&!(iid===owner&&task.task_id&&tasks?.some(t=>t.task_id===task.task_id&&t.thread_id===thread)))return blocked('NATIVE_SESSION_ACTIVE',iid);
   if(iid!==owner&&Object.values(hub.s.bindings).some(b=>b.instance_id===iid&&b.thread_id===thread))return blocked('NATIVE_SESSION_OTHER_OWNER',iid);
   if(iid!==owner&&Object.values(hub.s.windows).some(w=>w.instance_id===iid&&w.thread_id===thread))return blocked('NATIVE_SESSION_WINDOW_OWNER',iid);
  }
  for(const b of Object.values(hub.s.bindings))if(b.thread_id===thread&&!hub.s.instances[b.instance_id])return blocked('SESSION_BINDING_RESPONSIBILITY_UNKNOWN',b.instance_id);
  for(const w of Object.values(hub.s.windows))if(w.thread_id===thread&&!hub.s.instances[w.instance_id])return blocked('WINDOW_RESPONSIBILITY_UNKNOWN',w.instance_id);
  return {blocked:false,reason:'NATIVE_SESSION_NO_CONFLICT',contract:HUB_AUTHORIZATION_CONTRACT,concurrency_policy:SESSION_CONCURRENCY_POLICY};
 }catch{return blocked('SESSION_OR_SCOPE_UNPROVEN');}
}
