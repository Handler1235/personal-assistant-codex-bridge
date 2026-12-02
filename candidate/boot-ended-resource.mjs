// R15.6: resource facts only. Never dispatch, signal, reattach or settle business history.
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fixedHelperInvocation} from './helper-policy.mjs';
import {Controller,canonical,digest} from './controller.mjs';
import {safeHubPath,instanceInventoryStatus} from './hub-authorization.mjs';
import {verifyStoredBytes} from './output-integrity.mjs';
import {taskDomains} from './write-policy.mjs';
const check=(v,c)=>{if(!v)throw Error(c);};
const copy=x=>structuredClone(x);
const noResourceQuery=r=>r?.kind==='instance_close'&&r.state==='RETURNED'&&r.result?.state==='NOT_SENT'&&r.result.dispatch_state==='NOT_SENT'&&r.result.resource_action==='BOOT_QUERY_ONLY_NO_RESOURCE_DISPATCH'&&r.result.request_hash===r.hash;
const ticks=x=>typeof x==='string'&&/^[1-9][0-9]{0,23}$/.test(x);
const identity=p=>{check(Number.isInteger(p?.pid)&&p.pid>0&&p.pid<=2147483647&&ticks(p.started_ticks),'BOOT_RESOURCE_IDENTITY_MISSING');return {pid:p.pid,started_ticks:p.started_ticks};};
const instant=x=>{check(typeof x==='string'&&Number.isFinite(Date.parse(x)),'BOOT_EVENT_TIME_MISSING');return (BigInt(Date.parse(x))*10000n+621355968000000000n).toString();};
const norm=p=>{check(typeof p==='string'&&path.isAbsolute(p)&&!p.includes('\0'),'BOOT_SCOPE_INVALID');return path.resolve(p).replaceAll('\\','/').toLowerCase();};
function read(root,file){safeHubPath(root,file,{file:true});const a=fs.statSync(file),raw=fs.readFileSync(file),b=fs.statSync(file);check(a.ino===b.ino&&a.dev===b.dev&&a.size===b.size&&a.mtimeMs===b.mtimeMs,'BOOT_LEDGER_CHANGED');return{value:JSON.parse(raw),identity:{file:path.relative(root,file),file_id:String(a.ino),bytes:a.size,sha256:createHash('sha256').update(raw).digest('hex')}};}
// Read only the existing native-resource evidence, not terminal result/output files.
// Completed commands do not prove that their descendants ended. The boot proof
// ends the prior local epoch; unresolved typed executions/TTYs must have local provenance.
function localResourceEvidence(hub,i,tid,t){
 if(!t.event_integrity?.main){check(t.state==='QUEUED'&&!(t.operations?.length)&&!(t.events?.length),'BOOT_NATIVE_RESOURCE_EVIDENCE_MISSING');return {task_id:tid,not_dispatched:true};}
 const archives=[];
 for(const suffix of ['', '.late']){const file=path.join(hub.root,i.instance_id,'event-continuations',tid+suffix+'.ndjson'),proof=t.event_integrity?.[suffix||'main'];
 if(!fs.existsSync(file)){check(!proof,'BOOT_NATIVE_RESOURCE_EVIDENCE_MISSING');continue;}
 check(proof,'BOOT_NATIVE_RESOURCE_EVIDENCE_UNCOMMITTED');safeHubPath(hub.root,file,{file:true});verifyStoredBytes({path:file,...proof});
 const bytes=fs.readFileSync(file);check(createHash('sha256').update(bytes).digest('hex')===proof.sha256,'BOOT_NATIVE_EVIDENCE_CHANGED');archives.push({suffix,file,bytes,sha256:proof.sha256});}
 const commands=new Map(),locals=new Map(),terminals=new Map(),others=new Map();let last=0n;const used=[];
 const sameExecution=e=>e.execution_identity?.machine_id===i.machine_id&&e.execution_identity?.instance_id===i.instance_id&&e.execution_identity?.process?.pid===i.process.pid&&e.execution_identity?.process?.started_ticks===i.process.started_ticks&&e.source_connection_id===i.connection_id;
 for(const archive of archives)for(const line of archive.bytes.toString('utf8').trimEnd().split('\n')){
  const e=JSON.parse(line);e.archive_suffix=archive.suffix;check(e.task_id===tid&&sameExecution(e),'BOOT_NATIVE_RESOURCE_OWNER_CHANGED');
  const at=BigInt(instant(e.received_at));if(at>last)last=at;
  const q=e.params??{},item=q.item;
  if(e.method==='item/started'&&item?.type==='commandExecution'){check(!commands.has(item.id),'BOOT_EXECUTION_ID_AMBIGUOUS');commands.set(item.id,{item:copy(item),start:e,completed:false});}
  if(e.method==='item/completed'&&item?.type==='commandExecution'){
   check(commands.has(item.id),'BOOT_NATIVE_RESOURCE_START_MISSING');commands.get(item.id).completed=true;
  }
  if(e.method==='item/started'&&['mcpToolCall','dynamicToolCall'].includes(item?.type))others.set(item.id,item.type);
  if(e.method==='item/completed')others.delete(item?.id);
  if(e.method==='bridge/approval'&&q.request?.method==='item/commandExecution/requestApproval'){
   const a=q.request.params;check(!locals.has(a.itemId),'BOOT_NATIVE_RESOURCE_LOCAL_AMBIGUOUS');locals.set(a.itemId,{params:a,event:e});
  }
  if(e.method==='item/commandExecution/terminalInteraction'){
   check(typeof q.processId==='string'&&q.processId.length>0,'BOOT_TTY_ID_MISSING');
   const prev=terminals.get(q.itemId);check(!prev||prev.tty_id===q.processId,'BOOT_TTY_BINDING_CHANGED');
   terminals.set(q.itemId,{tty_id:q.processId,event:e});
  }
 }
 check(others.size===0,'BOOT_NONLOCAL_RESOURCE_UNRESOLVED');
 for(const id of terminals.keys())check(commands.has(id),'BOOT_TTY_EXECUTION_MISSING');
 const resources=[];
 for(const [id,c]of commands){
  if(c.completed&&!terminals.has(id))continue; // Not an assertion of descendant absence.
  const local=locals.get(id),a=local?.params,e=c.start;
  check(a?.environmentId==='local'&&a.kind==='command'&&a.itemId===id&&a.threadId===e.params.threadId&&a.turnId===e.params.turnId&&a.cwd===c.item.cwd&&a.command===c.item.command&&a.startedAtMs===c.item.startedAtMs,'BOOT_LOCAL_EXECUTION_UNPROVEN');
  check(e.thread_id===a.threadId&&e.turn_id===a.turnId,'BOOT_EXECUTION_CONTEXT_CHANGED');
  const terminal=terminals.get(id);
  if(terminal)check(terminal.event.params.threadId===a.threadId&&terminal.event.params.turnId===a.turnId,'BOOT_TTY_CONTEXT_CHANGED');
  used.push(e,local.event,...(terminal?[terminal.event]:[]));
  resources.push({item_id:id,thread_id:a.threadId,turn_id:a.turnId,environment_id:'local',started_at_ms:a.startedAtMs,tty_id:terminal?.tty_id??null,source_connection_id:i.connection_id,scope:'PRIOR_LOCAL_EXECUTION_AND_LOCAL_DESCENDANTS_ONLY'});
 }
 // Verify the actual native frames used for local provenance, not model text/stdout.
 const rawFiles=new Map();
 for(const e of used){
  const ref=e.raw_ref;check(ref&&Number.isSafeInteger(ref.offset)&&ref.offset>=0&&Number.isSafeInteger(ref.bytes)&&ref.bytes>0,'BOOT_NATIVE_FRAME_MISSING');
  if(!rawFiles.has(e.archive_suffix)){const rawFile=path.join(hub.root,i.instance_id,'raw-events',tid+e.archive_suffix+'.ndjson');safeHubPath(hub.root,rawFile,{file:true});rawFiles.set(e.archive_suffix,fs.readFileSync(rawFile));}
  const b=rawFiles.get(e.archive_suffix).subarray(ref.offset,ref.offset+ref.bytes);check(b.length===ref.bytes&&createHash('sha256').update(b).digest('hex')===ref.sha256,'BOOT_NATIVE_FRAME_CHANGED');
  const native=JSON.parse(b),expected=e.method==='bridge/approval'?e.params.request:e;
  check(native.method===expected.method&&canonical(native.params)===canonical(expected.params),'BOOT_NATIVE_FRAME_BINDING');
 }
 return {task_id:tid,sources:archives.map(a=>({file:path.relative(hub.root,a.file),bytes:a.bytes.length,sha256:a.sha256})),last_received_ticks:last.toString(),resources,native_frames:used.map(e=>({event_id:e.event_id,method:e.method,raw_ref:copy(e.raw_ref)})),scope:'LOCAL_RESOURCE_EVIDENCE_NOT_BUSINESS_OUTCOME'};
}
export function bootResourceSnapshot(hub,iid,excludeRequest=null,{localEvidence=true}={}){
 hub.assertHubJournal();const i=hub.s.instances[iid];
 check(i&&!hub.live.has(iid),'BOOT_DETACHED_INSTANCE_REQUIRED');
 const reader=hub.readers.get(iid);
 check(!reader||reader instanceof Controller&&reader.readOnly===true&&reader.io===null&&reader.controllerClosed===true&&reader.fd===undefined&&path.resolve(reader.root)===path.resolve(hub.root,iid),'BOOT_READER_HAS_CONTROL_OR_WRONG_ROOT');
 check(i.process?.transport_kind==='task_scoped_stdio'&&!i.process.generation_id&&(i.write_scope||i.search_binding),'BOOT_RESOURCE_LAYOUT_UNPROVEN');
 check(i.window===null&&!Object.values(hub.s.windows).some(w=>w.instance_id===iid)&&!hub.settlementPending(iid),'BOOT_WINDOW_RESOURCE_UNPROVEN');
 check(i.resource_scope_complete===true&&Array.isArray(i.resource_domains)&&i.resource_domains.length,'BOOT_RESOURCE_SCOPE_INCOMPLETE');
 const inv=instanceInventoryStatus(hub,iid);check(inv.state==='COMPLETE','BOOT_INVENTORY_UNPROVEN');
 const dir=path.join(hub.root,iid),names=fs.readdirSync(safeHubPath(hub.root,dir)).sort();
 // This existing transport has no generation/supervisor/proxy/TUI launch path.
 check(!names.includes('generations')&&!names.includes('shared-initial.claim.json')&&names.includes('writer.lock'),'BOOT_UNREGISTERED_RESOURCE_LAYOUT');
 const ledger=read(hub.root,path.join(dir,'state.json')),lock=read(hub.root,path.join(dir,'writer.lock'));
 check(ledger.identity.sha256===inv.sha256,'BOOT_LEDGER_CHANGED');
 if(localEvidence)for(const sub of ['event-continuations','raw-events']){const d=path.join(dir,sub);if(fs.existsSync(d)){const known=new Set(Object.keys(ledger.value.tasks).flatMap(id=>[id+'.ndjson',id+'.late.ndjson']));check(fs.readdirSync(safeHubPath(hub.root,d)).filter(n=>n.endsWith('.ndjson')).every(n=>known.has(n)),'BOOT_UNREGISTERED_EXECUTION_EVIDENCE');}}
 const localExecutions=[],rows=[],add=(label,p)=>rows.push({source:label,...identity(p)});
 add('instance.process',i.process);
 const requests=Object.entries(hub.s.requests).filter(([rid,r])=>r.instance_id===iid&&rid!==excludeRequest);
 check(requests.length>0,'BOOT_CREATE_OWNER_MISSING');
 const create=requests.filter(([,r])=>r.kind==='instance_create');
 check(create.length===1&&create[0][1].state==='RETURNED'&&create[0][1].result?.connection_id===i.connection_id&&canonical(create[0][1].result?.process)===canonical(i.process),'BOOT_CREATE_RESOURCE_UNPROVEN');
 if(i.write_authorization)check(canonical(create[0][1].result.write_scope)===canonical(i.write_scope)&&canonical(create[0][1].result.write_authorization)===canonical(i.write_authorization),'BOOT_PROJECT_APPROVAL_UNPROVEN');
 for(const [rid,r]of requests){if(noResourceQuery(r))continue;check(!hub.currentClaims.has(rid),'BOOT_CURRENT_CONTROL_UNKNOWN');add('request.'+rid+'.owner_host',r.owner_host);}
 const creator=create[0][1].owner_host;check(lock.value.pid===creator.pid,'BOOT_WRITER_OWNER_MISMATCH');add('writer.lock.owner',creator);
 const bindings=Object.entries(hub.s.bindings).filter(([,b])=>b.instance_id===iid);
 const domains=i.resource_domains.map(norm),covers=p=>domains.some(d=>{const n=norm(p);return n===d||n.startsWith(d+'/');});
 check(covers(i.cwd),'BOOT_SCOPE_COVERAGE_MISSING');
 for(const [key,b]of bindings){check(b.machine_id===i.machine_id&&b.process?.pid===i.process.pid&&b.process?.started_ticks===i.process.started_ticks&&covers(b.cwd),'BOOT_BINDING_CHANGED');add('binding.'+key+'.process',b.process);}
 const collectIdentity=(label,x)=>{check(x?.machine_id===i.machine_id&&x.instance_id===iid,'BOOT_EXECUTION_IDENTITY_MISMATCH');check(x.process?.pid===i.process.pid&&x.process?.started_ticks===i.process.started_ticks,'BOOT_EXECUTION_PROCESS_CHANGED');add(label+'.process',x.process);add(label+'.host_identity',x.host_identity);};
 for(const [tid,t]of Object.entries(ledger.value.tasks??{})){check(taskDomains(t).every(covers)&&(!t.cwd||covers(t.cwd)),'BOOT_TASK_SCOPE_MISSING');collectIdentity('task.'+tid,t.execution_identity);if(localEvidence)localExecutions.push(localResourceEvidence(hub,i,tid,t));}
 for(const [oid,o]of Object.entries(ledger.value.observations??{})){check(covers(o.cwd),'BOOT_OBSERVATION_SCOPE_MISSING');collectIdentity('observation.'+oid,o.identity);}
 check(typeof i.connection_id==='string'&&i.connection_id.length>0,'BOOT_CONNECTION_MISSING');
 return {schema:1,layout:'task_scoped_stdio',machine_id:i.machine_id,instance_id:iid,connection_id:i.connection_id,process:copy(i.process),resource_domains:copy(i.resource_domains),...(i.write_authorization?{write_authorization_sha256:digest(i.write_authorization)}:{}),resources:rows,local_executions:localExecutions,ledger:ledger.identity,writer:lock.identity,resource_layout:'task_scoped_stdio_no_generation_windows',requests:copy(requests),bindings:copy(bindings)};
}
export function queryBootProcesses(root,resources){
 const pids=[...new Set(resources.map(p=>identity(p).pid))];const h=fixedHelperInvocation(root,'Probe-BootResources.ps1',['-TargetPids',pids.join(',')]);
 return JSON.parse(execFileSync(h.file,h.args,{windowsHide:true,encoding:'utf8',maxBuffer:1048576}));
}
export function proveBootEnded(snapshot,observation){
 check(observation?.schema===1&&observation.source==='NT_KERNEL_BOOT_PROCESS_TIMES'&&ticks(observation.boot_ticks)&&ticks(observation.observed_ticks)&&BigInt(observation.observed_ticks)>BigInt(observation.boot_ticks),'BOOT_KERNEL_PROOF_REQUIRED');
 check(Array.isArray(observation.processes),'BOOT_PROCESS_QUERY_INCOMPLETE');
 const ids=[...new Set(snapshot.resources.map(r=>r.pid))];
 check(observation.processes.length===ids.length&&new Set(observation.processes.map(p=>p.pid)).size===ids.length&&observation.processes.every(p=>ids.includes(p.pid)),'BOOT_PROCESS_QUERY_INCOMPLETE');
 for(const task of snapshot.local_executions??[]){if(task.last_received_ticks)check(BigInt(task.last_received_ticks)<BigInt(observation.boot_ticks),'BOOT_LOCAL_EXECUTION_NOT_PRIOR_BOOT');}
 for(const r of snapshot.resources){
  check(BigInt(r.started_ticks)<BigInt(observation.boot_ticks),'BOOT_CURRENT_BOOT_RESOURCE');
  const p=observation.processes.find(p=>p.pid===r.pid);
  check(p.state==='ABSENT'||p.state==='PRESENT'&&ticks(p.started_ticks)&&p.started_ticks!==r.started_ticks&&BigInt(p.started_ticks)>=BigInt(observation.boot_ticks),'BOOT_RESOURCE_ALIVE_OR_QUERY_UNKNOWN');
 }
 return {schema:1,state:'BOOT_ENDED',contract:'r131-boot-ended-stdio-v1',exit_code:null,signal_sent:false,scope:'PRIOR_LOCAL_PROCESSES_AND_TTYS_ONLY',external_effects:'UNCHANGED_NOT_PROVEN_TERMINATED',snapshot:copy(snapshot),snapshot_sha256:digest(snapshot),kernel:copy(observation)};
}
export function bootEndedProven(hub,i){
 try{
  const r=i?.resource_end;if(!r||r.state!=='BOOT_ENDED'||r.contract!=='r131-boot-ended-stdio-v1'||r.exit_code!==null||r.signal_sent!==false||hub.live.has(i.instance_id)||hub.persistenceFailure)return false;
  const req=hub.s.requests[r.request_id];check(req?.kind==='instance_close'&&req.instance_id===i.instance_id&&req.state==='RETURNED'&&req.hash===r.request_hash&&canonical(req.result?.resource_end)===canonical(r),'BOOT_RECEIPT_COMMIT_UNPROVEN');
  const snap=bootResourceSnapshot(hub,i.instance_id,r.request_id,{localEvidence:false});snap.local_executions=copy(r.snapshot.local_executions);check(digest(snap)===r.snapshot_sha256&&digest(r.snapshot)===r.snapshot_sha256,'BOOT_RECEIPT_RESOURCE_CHANGED');
  proveBootEnded(snap,r.kernel);return true;
 }catch{return false;}
}
// Synchronous from admission through commit: no interleaved Hub mutation/late callback.
// The runtime calls this with the fixed query above; injected synthetic query is unit-only.
export function settleBootEnded(hub,a,query=queryBootProcesses){
 hub.mutationReady();check(!hub.hubClosing&&!hub.closingInstances.has(a.instance_id),'INSTANCE_CLOSING_OR_UNKNOWN');
 check(!hub.s.instances[a.instance_id].resource_end,'BOOT_ALREADY_RECORDED_USE_ORIGINAL_REQUEST');
 hub.closingInstances.set(a.instance_id,{state:'BOOT_VERIFYING',request_id:a.request_id});let claim;
 try{
  const before=bootResourceSnapshot(hub,a.instance_id);claim=hub.claim('instance_close',a);
  const observed=query(path.dirname(hub.root),before.resources);check(!observed?.then,'BOOT_SYNCHRONOUS_QUERY_REQUIRED');
  const after=bootResourceSnapshot(hub,a.instance_id,a.request_id);check(canonical(before)===canonical(after),'BOOT_RESOURCE_CHANGED_DURING_VERIFY');
  const proof={...proveBootEnded(after,observed),request_id:a.request_id,request_hash:hub.s.requests[a.request_id].hash};
  const row=hub.s.instances[a.instance_id];row.resource_end=proof;
  // One atomic Hub commit stores receipt and new close result; old UNKNOWN/holds stay untouched.
  hub.s.requests[a.request_id].state='RETURNED';hub.s.requests[a.request_id].result={state:'BOOT_ENDED',resource_end:copy(proof)};
  try{hub.save();}catch(e){delete row.resource_end;hub.s.requests[a.request_id].state='UNKNOWN_NO_REPLAY';delete hub.s.requests[a.request_id].result;throw e;}
  return copy(hub.s.requests[a.request_id].result);
 }catch(e){if(claim&&!hub.persistenceFailure){const r=hub.s.requests[claim.id];r.state='RETURNED';r.result={state:'NOT_SENT',dispatch_state:'NOT_SENT',reason:e.code??e.message,resource_action:'BOOT_QUERY_ONLY_NO_RESOURCE_DISPATCH',request_hash:r.hash};try{hub.save();}catch(writeError){r.state='UNKNOWN_NO_REPLAY';delete r.result;throw writeError;}hub.currentClaims.delete(claim.id);}throw e;}
 finally{if(!hub.persistenceFailure)hub.closingInstances.delete(a.instance_id);}
}
