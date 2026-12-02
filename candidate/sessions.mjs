import {nativeWriterRefusal,legacyWriterRefusal} from './session-concurrency.mjs';
import {settleBootEnded} from './boot-ended-resource.mjs';
import fs from 'node:fs';
import {settleOwnedWindow} from './window-settlement.mjs';
import {createHash} from 'node:crypto';
import path from 'node:path';
import {Controller,canonical,digest,exact,resourceThreadInactive} from './controller.mjs';
import {nativePreSpawnFailure} from './native-channel.mjs';
import {readGeneralHubState,occupancyDecision,instanceInventoryStatus,closedProven,notCreatedProven,safeHubPath} from './hub-authorization.mjs';
import {McpFacade} from './mcp.mjs';
import {instanceRequestReadback} from './request-readback.mjs';
import {StdioTransport} from './transport.mjs';
import {closeOwnedController} from './close-controller.mjs';
import {requireConnectorDisabled,bindDirectThreadConfig} from './connector-guard.mjs';
import {writeThreadParams,verifyWriteEffective,verifyWritePolicy,writeBinding,inspectWritePaths,taskDomains,overlap,isRegisteredWriteScope,projectAdmission} from './write-policy.mjs';
import {searchThreadParams,verifySearchReadOnlyEffective,verifySearchReadOnlyPolicy,createSearchBinding,verifySearchSubmit,verifyTextOnlySubmit} from './search-policy.mjs';
import {writeDiagnostic} from './diagnostic-files.mjs';
import {PROTECTED_LOGIN_OPERATION} from './config.mjs';
const copy=x=>structuredClone(x);
const requireThat=(ok,msg)=>{if(!ok)throw new Error(msg);};
const key=x=>{requireThat(typeof x==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(x)&&!['constructor','__proto__','prototype'].includes(x),'INVALID_ID');return x;};
// Pinned 0.166.0 schema: omitted/empty defaults to interactive sources only.
export const ALL_SOURCES=['cli','vscode','exec','appServer','subAgent','subAgentReview','subAgentCompact','subAgentThreadSpawn','subAgentOther','unknown'];
const sameDirectory=(a,b)=>typeof a==='string'&&typeof b==='string'&&path.isAbsolute(a)&&path.isAbsolute(b)&&path.resolve(a).toLowerCase()===path.resolve(b).toLowerCase();
const idle=t=>t?.status?.type==='idle'||t?.status?.type==='notLoaded';
const metadata=t=>Object.fromEntries(['id','sessionId','parentThreadId','forkedFromId','name','cwd','ephemeral','status','source','createdAt','updatedAt'].filter(k=>Object.hasOwn(t,k)).map(k=>[k,copy(t[k])]));

const loginWriter=Symbol('own root lock');
const caseReads=Symbol('protected consumed inventory');
function createWriter(file,owner){
  const fd=fs.openSync(file,'wx');
  try{
    fs.writeFileSync(fd,JSON.stringify({format:1,owner,created_at:new Date().toISOString()}));
    fs.fsyncSync(fd);
    return fd;
  }catch(error){fs.closeSync(fd);throw error;}
}
function verifyWriter(root,fd,owner){
  const file=path.join(root,'sessions.lock');
  safeHubPath(root,file,{file:true});
  const source=fs.fstatSync(fd,{bigint:true}),named=fs.statSync(file,{bigint:true});
  requireThat(source.ino===named.ino&&source.dev===named.dev&&named.nlink===1n&&
    JSON.stringify(JSON.parse(fs.readFileSync(file,'utf8')).owner)===JSON.stringify(owner),'HOST_WRITER_IDENTITY_CHANGED');
}
export class SessionHub {
  verifyLoginWriter(){verifyWriter(this.root,this.fd,this.hostIdentity);}
  static async openForLogin(options,startup){
    await startup.waitSelected();
    const fd=createWriter(path.join(options.root,'sessions.lock'),options.host_identity);
    try{
      verifyWriter(options.root,fd,options.host_identity);
      const diag=writeDiagnostic(options.root,'host.identity.json',options.host_identity);
      requireThat(diag.available,'HOST_IDENTITY_PUBLICATION_FAILED');
      const proof=await startup.waitInventory();
      verifyWriter(options.root,fd,options.host_identity);
      return new SessionHub({...options,[loginWriter]:fd,[caseReads]:proof});
    }catch(error){
      fs.closeSync(fd); // Retain the claimed name after an incomplete login.
      throw error;
    }
  }
  constructor({root,machine_id='example-host',factory=()=>new StdioTransport(),safetyProvider=null,windowProvider=null,host_identity=null,orphanDisposition=null,writePathInspect=inspectWritePaths,projectRegistry=null,[loginWriter]:reserved,[caseReads]:proof}){
    requireThat(orphanDisposition===null,'HUB_AUTHORIZATION_PROVIDER_INJECTION_FORBIDDEN');
    const initial=readGeneralHubState(root,machine_id);
    this.root=root;this.inspectWritePaths=writePathInspect;this.machine=machine_id;this.factory=factory;this.safety=safetyProvider;this.windows=windowProvider;this.hostIdentity=copy(host_identity);this.projectRegistry=projectRegistry;
    this.live=new Map();this.readers=new Map();this.facades=new Map();this.holds=new Map();this.orphanTasks=new Map();this.scopedThreads=new Set();this.closingInstances=new Map();this.hubClosing=false;this.file=path.join(root,'sessions.json');this.lock=path.join(root,'sessions.lock');
    this.requestResolutions=new Map();this.resourceHoldFacts=new Map();this.currentClaims=new Set();this.windowSettlements=new Map();
    this.fd=reserved??createWriter(this.lock,this.hostIdentity);let writeStarted=false;
    try{
      const loaded=readGeneralHubState(root,machine_id);requireThat(loaded.fingerprint===initial.fingerprint,'HUB_STATE_CHANGED_DURING_LOCK');
      if(reserved!==undefined){
        requireThat(proof && proof.operation===PROTECTED_LOGIN_OPERATION && proof.root===loaded.journalSha256 && proof.members &&
          loaded.inventoryProofs.size===Object.keys(proof.members).length && [...loaded.inventoryProofs].every(([id,actual])=>{
            const want=Object.hasOwn(proof.members,id) && proof.members[id];
            return want && actual.state===want.state && (actual.state==='COMPLETE'
              ? /^[0-9a-f]{64}$/.test(want.sha256) && actual.sha256===want.sha256
              : ['MISSING_DIRECTORY','MISSING_LEDGER','UNREADABLE_LEDGER'].includes(actual.state) && !Object.hasOwn(want,'sha256'));
          }),'CASE_CONSUMED_INVENTORY_CHANGED');
      }
      this.hubJournalSha256=loaded.journalSha256;this.s=loaded.state;this.persistedTasks=loaded.tasks;this.persistedInstanceRequests=loaded.instanceRequests;this.persistedObservations=loaded.observations;this.inventoryProofs=loaded.inventoryProofs;this.inventoryFaults=new Map();
      for(const [rid,r]of Object.entries(this.s.requests))if(['CLAIMED','UNKNOWN_NO_REPLAY'].includes(r.state))for(const tid of r.affected_ids??[])this.holds.set(tid,rid);
      for(const i of Object.values(this.s.instances)){
        const tasks=loaded.tasks.get(i.instance_id);this.orphanTasks.set(i.instance_id,(tasks??[]).filter(t=>!['COMPLETED','FAILED','CANCELLED'].includes(t.state)).map(t=>({task_id:t.task_id,target_version:t.target_version,cwd:t.cwd,domain:t.domain,write_scope:t.write_scope??null,...(t.write_authorization?{write_authorization:copy(t.write_authorization)}:{}),state:'UNKNOWN_PERSISTED_OWNER'})));
        for(const t of tasks??[])if((t.write_scope||t.search_binding)&&t.thread_id)this.scopedThreads.add(t.thread_id);
        if(!['CLOSED','BLOCKED','EXTERNALLY_SETTLED'].includes(i.state))i.state='UNKNOWN_NO_AUTO_REATTACH';
      }
      this.refreshRejectedHolds();writeStarted=true;this.save();
    }catch(e){if(!writeStarted&&reserved===undefined){fs.closeSync(this.fd);this.fd=undefined;fs.unlinkSync(this.lock);}throw e;}
  }
  mutationReady(){requireThat(!this.persistenceFailure,'HUB_PERSISTENCE_UNKNOWN_NO_REPLAY');}
  assertHubJournal(){
    this.mutationReady();
    try{
      requireThat(!fs.existsSync(this.file+'.next'),'HUB_COMMIT_UNKNOWN_NO_REPLAY');
      if(this.hubJournalSha256===null){requireThat(!fs.existsSync(this.file),'HUB_JOURNAL_CHANGED');return;}
      safeHubPath(this.root,this.file,{file:true});
      requireThat(createHash('sha256').update(fs.readFileSync(this.file)).digest('hex')===this.hubJournalSha256,'HUB_COMMITTED_BYTES_CHANGED');
    }catch(error){this.persistenceFailure={state:'UNKNOWN_NO_REPLAY',code:error.code??error.message,at:new Date().toISOString()};throw error;}
  }
  save(){this.mutationReady();this.assertHubJournal();const tmp=this.file+'.next',raw=JSON.stringify(this.s);let fd;try{fd=fs.openSync(tmp,'wx');try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}fs.renameSync(tmp,this.file);this.hubJournalSha256=createHash('sha256').update(raw).digest('hex');}catch(e){this.persistenceFailure={state:'UNKNOWN_NO_REPLAY',code:e.code??'PERSISTENCE_FAILURE',at:new Date().toISOString()};throw e;}}
  claim(kind,a){this.mutationReady();key(a.request_id);const hash=digest({kind,args:a});const old=this.s.requests[a.request_id];if(old){requireThat(old.hash===hash,'IDEMPOTENCY_CONFLICT');return {old:copy(old)};}this.currentClaims.add(a.request_id);this.s.requests[a.request_id]={hash,kind,state:'CLAIMED',instance_id:a.instance_id,owner_host:this.hostIdentity?{pid:this.hostIdentity.pid,started_ticks:this.hostIdentity.started_ticks}:null};this.save();return {id:a.request_id};}
  done(c,result){this.s.requests[c.id].state='RETURNED';this.s.requests[c.id].result=copy(result);this.save();for(const [id,rid]of this.holds)if(rid===c.id)this.holds.delete(id);return result;}
  uncertain(c){this.s.requests[c.id].state='UNKNOWN_NO_REPLAY';this.save();}
  refused(c,error){const r=this.s.requests[c.id];r.state='RETURNED';r.result={state:'NOT_SENT',reason:error.code??error.message,dispatch_state:'NOT_SENT'};this.save();for(const[id,rid]of this.holds)if(rid===c.id)this.holds.delete(id);}
  rejected(c,proof){const result={...copy(proof),no_replay:true};return this.done(c,result);}
  refreshRejectedHolds(){
    if(this.persistenceFailure)return; // No release based on an uncommitted in-memory state.
    const resolutions=new Map(),pending=new Map();
    // Preserve orphan in-memory controls with no durable request record as unknown.
    for(const [thread,rid]of this.holds)if(!Object.hasOwn(this.s.requests,rid))pending.set(thread,[rid]);
    for(const [rid,r]of Object.entries(this.s.requests)){
      if(r.kind==='session_resume'&&r.state==='UNKNOWN_NO_REPLAY'){
        const proof=legacyWriterRefusal(this,rid,p=>safeHubPath(this.root,p,{file:true}));
        if(proof)resolutions.set(rid,proof);
      }
    }
    // Decide over every unresolved request BEFORE reducing to the thread lookup.
    // Releasing one definite rejection must never shadow a different UNKNOWN.
    for(const [rid,r]of Object.entries(this.s.requests))if(['CLAIMED','UNKNOWN_NO_REPLAY'].includes(r.state)&&!resolutions.has(rid))for(const thread of r.affected_ids??[]){
      const ids=pending.get(thread)??[];if(!ids.includes(rid))ids.push(rid);pending.set(thread,ids);
    }
    this.requestResolutions=resolutions;this.holdConflicts=new Map();this.holds.clear();
    for(const [thread,ids]of pending){this.holds.set(thread,ids[0]);if(ids.length>1)this.holdConflicts.set(thread,ids);}
  }
  requireUnambiguousControlResource(instance){
    this.refreshRejectedHolds();
    for(const [thread,ids]of this.holdConflicts??[])requireThat(!ids.some(rid=>this.s.requests[rid]?.instance_id===instance)&&!Object.values(this.s.bindings).some(b=>b.instance_id===instance&&b.thread_id===thread),'INSTANCE_MULTIPLE_UNRESOLVED_CONTROLS');
  }
  prior(kind,a){const r=this.s.requests[a.request_id];if(!r)return null;requireThat(r.hash===digest({kind,args:a}),'IDEMPOTENCY_CONFLICT');return{replayed:true,receipt:copy(r)};}
  readController(a){this.instance(a);const c=this.live.get(a.instance_id);requireThat(c&&!c.controllerClosed&&c.io,'INSTANCE_HAS_NO_OWNED_CONNECTION');return c;}
  rememberDomain(instance_id,task){const i=this.s.instances[instance_id];requireThat(i?.resource_scope_complete===true,'RESOURCE_SCOPE_UNPROVEN');const added=[...taskDomains(task),...(task.cwd?[task.cwd]:[])];requireThat(added.length&&added.every(p=>typeof p==='string'&&path.isAbsolute(p)&&!p.includes('\0')),'RESOURCE_DOMAIN_INVALID');i.resource_domains=[...new Set([...i.resource_domains,...added])];this.save();}

  instance(a){requireThat(a.machine_id===this.machine,'MACHINE_MISMATCH');key(a.instance_id);const i=this.s.instances[a.instance_id];requireThat(i,'INSTANCE_NOT_FOUND');return i;}
  capabilities(){return {
    window:{provider_configured:typeof this.windows==='function',implementation:typeof this.windows==='function'?'PROVIDER_CONFIGURED_REQUIRES_EXACT_OBSERVATION':'NOT_IMPLEMENTED_PROVIDER_NOT_CONFIGURED',configured_provider_is_not_runtime_verification:true},
    archive:{preview_implemented:true,unsaved_provider_configured:typeof this.safety==='function',unsaved_state:typeof this.safety==='function'?'REQUIRES_FRESH_PROVIDER_CHECK':'UNKNOWN',exact_thread_native_request:true,known_window_requires_unsaved_proof:true,idle_is_not_unsaved_proof:true,unarchive_exact_id_implemented:true}
  };}
  settlementPending(instance){return [...this.windowSettlements.values()].some(r=>r.instance_id===instance);}
  settleWindow(a,context){return settleOwnedWindow(this,a,context);}
  controller(a){this.mutationReady();const i=this.instance(a);this.requireInventory(a.instance_id);requireThat(!this.hubClosing&&!this.closingInstances.has(a.instance_id)&&!this.settlementPending(a.instance_id),'INSTANCE_CLOSING_OR_UNKNOWN');requireThat(i.state==='READY'&&this.live.get(a.instance_id)?.ready,'INSTANCE_NOT_CONNECTED');return this.live.get(a.instance_id);}
  inventoryStatus(id){return instanceInventoryStatus(this,id);}
  hasUnknownInventory(){return Object.keys(this.s.instances).some(id=>this.inventoryStatus(id).state!=='COMPLETE');}
  hasUnresolvedHistory(){return this.hasUnknownInventory()||Object.keys(this.s.windows).length>0||Object.entries(this.s.instances).some(([id,i])=>!this.live.has(id)&&!closedProven(i,this.persistedTasks.get(id))&&!notCreatedProven(this,i,this.persistedTasks.get(id)));}
  requireInventory(id){requireThat(this.inventoryStatus(id).state==='COMPLETE','INSTANCE_INVENTORY_UNKNOWN_NO_REPLAY');}
  domainBusy(task,owner){this.lastOccupancyDecision=occupancyDecision(this,task,owner);return this.lastOccupancyDecision.blocked;}
  isScopedThread(id){return this.scopedThreads.has(id)||[...this.live.values()].some(c=>Object.values(c.s.tasks).some(t=>(t.write_scope||t.search_binding)&&t.thread_id===id));}
  async create(a){
    this.mutationReady();
    exact(a,['request_id','machine_id','instance_id','cwd'],['write_scope','search_mode','task_id','target_version','text_only']);requireThat(!this.hubClosing,'HOST_CLOSING');requireThat(a.machine_id===this.machine,'MACHINE_MISMATCH');key(a.instance_id);key(a.request_id);
    const prior=this.s.requests[a.request_id];if(prior){requireThat(prior.hash===digest({kind:'instance_create',args:a}),'IDEMPOTENCY_CONFLICT');return{replayed:true,receipt:copy(prior)};}
    const writeScope=a.write_scope?writeBinding(a.write_scope):null;
    const writeAuthorization=isRegisteredWriteScope(writeScope?.scope_id)?projectAdmission(this.projectRegistry,writeScope,a.cwd):null;
    const scopeOptions=writeScope?{write_scope:writeScope,...(writeAuthorization?{write_authorization:writeAuthorization}:{})}:{};
    requireThat(path.isAbsolute(a.cwd)&&fs.statSync(a.cwd).isDirectory(),'ABSOLUTE_CWD_REQUIRED');
    const text_only=Object.hasOwn(a,'text_only');
    if(text_only)requireThat(a.text_only===true&&a.search_mode==='disabled'&&!Object.hasOwn(a,'write_scope'),'TEXT_ONLY_REQUIRES_EXPLICIT_DISABLED_READONLY');
    const search_binding=createSearchBinding(a);
    if(writeAuthorization)requireThat(!search_binding||search_binding.search_mode==='disabled','PROJECT_SCOPE_SEARCH_MUST_BE_DISABLED');
    if(Object.hasOwn(a,'write_scope')||search_binding){
      // Fixed identity reads only, synchronously before a durable create claim.
      // A rejection here cannot authorize replay of any previously claimed request.
      requireThat(typeof this.factory.preflightCreate==='function','SCOPED_CREATE_PREFLIGHT_REQUIRED');
      const proof=this.factory.preflightCreate({machine_id:a.machine_id,instance_id:a.instance_id,cwd:a.cwd,write_scope:null,...copy(scopeOptions),search_binding,...(text_only?{text_only:true}:{})});
      const preflightKind=writeAuthorization?'PROJECT_SCOPE_PREFLIGHT':text_only?'TEXT_ONLY_PREFLIGHT':'APPROVED_AUXILIARY_IDENTITY_PREFLIGHT';
      requireThat(proof?.kind===preflightKind&&typeof proof.then!=='function','SCOPED_CREATE_PREFLIGHT_NOT_CONFIRMED');
      if(!writeAuthorization&&!text_only)requireThat(Number.isInteger(proof.files_verified)&&proof.files_verified>0&&proof.normal_stdio_cleanup_only===true&&proof.desktop_operations_authorized===false,'SCOPED_CREATE_PREFLIGHT_NOT_CONFIRMED');
      if(writeScope)this.inspectWritePaths(a.cwd,writeScope,writeAuthorization);
    }
    requireThat(!Object.hasOwn(this.s.instances,a.instance_id),'INSTANCE_ID_CONFLICT');
    const scopedTarget={cwd:a.cwd,domain:a.cwd,...scopeOptions};
    const occupation=occupancyDecision(this,scopedTarget,null);
    requireThat(!occupation.blocked,'INSTANCE_DOMAIN_BUSY_OR_UNKNOWN');
    if(writeAuthorization)requireThat(canonical(projectAdmission(this.projectRegistry,writeScope,a.cwd))===canonical(writeAuthorization),'PROJECT_APPROVAL_CHANGED_BEFORE_CREATE');
    const claim=this.claim('instance_create',a);if(claim.old)return {replayed:true,receipt:claim.old};
    const record={instance_id:a.instance_id,machine_id:this.machine,cwd:a.cwd,state:'CREATING',process:null,window:null,resource_scope_complete:true,resource_domains:taskDomains(scopedTarget),...copy(scopeOptions),...(search_binding?{search_binding:copy(search_binding)}:{}),...(text_only?{text_only:true}:{})};this.s.instances[a.instance_id]=record;this.save();
    const dir=path.join(this.root,a.instance_id);let c;
      try{fs.mkdirSync(dir);const io=await this.factory({machine_id:this.machine,instance_id:a.instance_id,cwd:a.cwd,...copy(scopeOptions),search_binding,...(text_only?{text_only:true}:{})});c=new Controller({root:dir,transport:io,writeScope,writeAuthorization,projectRegistry:this.projectRegistry,searchBinding:search_binding,textOnly:text_only,identity:{machine_id:this.machine,instance_id:a.instance_id,host_identity:this.hostIdentity},canDispatch:t=>!this.domainBusy(t,a.instance_id),projectResumeAllowed:t=>this.projectBindingMatches(a.instance_id,c,t),onThread:t=>this.bindOwnedThread(a.instance_id,t,c),onCapacity:()=>{for(const other of this.live.values())other.schedule();}});this.live.set(a.instance_id,c);await c.handshake();
      const facts=io.identity?.();requireThat(Number.isInteger(facts?.pid)&&facts.pid>0&&typeof facts.started_at==='string'&&Number.isFinite(Date.parse(facts.started_at)),'PROCESS_IDENTITY_NOT_PROVEN');
      record.process=copy(facts);record.connection_id=io.connectionId;record.state='READY';c.identity.process=copy(facts);const facade=new McpFacade(c);facade.initialized=true;this.facades.set(a.instance_id,facade);return this.done(claim,copy(record));
    }catch(e){const noResource=c&&(!c.io.channel||c.io.stdinAttemptedBytes===0)?nativePreSpawnFailure(c.io):null;if(noResource){
      c.close();this.live.delete(a.instance_id);record.state='BLOCKED';record.reason=e.message;record.creation_outcome={...noResource,instance_id:a.instance_id,request_id:a.request_id,request_hash:this.s.requests[a.request_id].hash};
      this.done(claim,{state:'NOT_SENT',dispatch_state:'NOT_SENT',resource_state:'NOT_CREATED',reason:e.message,creation_outcome:copy(record.creation_outcome)});e.dispatch_state='NOT_SENT';throw e;
    }record.state='UNKNOWN';record.reason=e.message;if(c){if(!c.io.channel||c.io.exit){await c.io.close();c.close();this.live.delete(a.instance_id);}else{try{record.process=copy(c.io.identity());}catch{}record.close_state={state:'OWNED_PROCESS_RETAINED_UNKNOWN_NO_FORCE'};}}this.uncertain(claim);throw e;}
  }
  bindOwnedThread(instance,t,c){
    requireThat(this.live.get(instance)===c&&c.io.connectionId===this.s.instances[instance].connection_id,'THREAD_OWNER_CHANGED');
    if(!t.session_id)return;key(t.thread_id);key(t.session_id);
    const binding={machine_id:this.machine,instance_id:instance,thread_id:t.thread_id,session_id:t.session_id,cwd:t.cwd,process:copy(c.io.identity()),source:'official_thread_response',no_model_turn_submitted:false};
    requireThat(!this.domainBusy(t,instance),'NATIVE_SESSION_WRITER_CONFLICT');this.s.bindings[instance+'/'+t.thread_id]=binding;this.save();
  }
  activeProject(instance,cwd){
    const current=projectAdmission(this.projectRegistry,instance.write_scope,cwd);
    requireThat(current&&canonical(current)===canonical(instance.write_authorization),'PROJECT_APPROVAL_CHANGED');
    return current;
  }
  projectBindingMatches(instanceId,c,t){
    this.assertHubJournal();
    const instance=this.s.instances[instanceId],thread=t.resume_thread_id??t.thread_id,session=t.resume_session_id??t.session_id;
    const binding=this.s.bindings[instanceId+'/'+thread],actual=c.io.identity?.();
    if(!binding||!actual||this.live.get(instanceId)!==c||instance.state!=='READY'||c.io.connectionId!==instance.connection_id)return false;
    this.activeProject(instance,t.cwd);
    return t.write_scope?.scope_id===instance.write_scope.scope_id&&binding.machine_id===this.machine&&binding.instance_id===instanceId
      &&binding.thread_id===thread&&binding.session_id===session&&['official_thread_response','official_thread_resume'].includes(binding.source)
      &&sameDirectory(binding.cwd,t.cwd)&&binding.process?.pid===actual.pid&&binding.process.started_ticks===actual.started_ticks
      &&instance.process?.pid===actual.pid&&instance.process.started_ticks===actual.started_ticks;
  }
  requireProjectHistory(instance,thread,session){
    this.assertHubJournal();
    const approval=this.activeProject(instance,instance.cwd);
    let known=false;
    for(const binding of Object.values(this.s.bindings)){
      if(binding.thread_id!==thread||!['official_thread_response','official_thread_resume'].includes(binding.source))continue;
      const source=this.s.instances[binding.instance_id],live=this.live.get(binding.instance_id);
      const tasks=live?Object.values(live.s.tasks):this.persistedTasks.get(binding.instance_id);
      this.requireInventory(binding.instance_id);
      const owned=tasks?.filter(t=>(t.thread_id===thread||t.resume_thread_id===thread)&&t.origin!=='observed_external')??[];
      const dispatched=owned.filter(t=>t.turn_id);
      requireThat(source&&binding.machine_id===this.machine&&binding.session_id===session&&sameDirectory(binding.cwd,instance.cwd)
        &&binding.process?.pid===source.process?.pid&&binding.process?.started_ticks===source.process?.started_ticks
        &&canonical(source.write_authorization??null)===canonical(approval)
        &&dispatched.every(t=>t.thread_id===thread&&t.session_id===session&&t.write_scope?.scope_id===approval.scope_id
          &&sameDirectory(t.cwd,instance.cwd)&&canonical(t.write_authorization??null)===canonical(approval)),
      'PROJECT_THREAD_AUTHORIZATION_MISMATCH');
      if(source.instance_id!==instance.instance_id){
        const receipt=source.close_state?.receipt;
        requireThat(source.state==='CLOSED'&&closedProven(source,tasks)&&receipt?.exit?.code===0&&receipt.exit.signal===null
          &&receipt.forced===false&&Array.isArray(receipt.pendingUnknown)&&receipt.pendingUnknown.length===0,'PROJECT_THREAD_OLD_OWNER_NOT_RELEASED');
        requireThat(owned.every(t=>['COMPLETED','FAILED','CANCELLED'].includes(t.state)),'PROJECT_THREAD_OLD_TASK_UNRESOLVED');
      }
      if(dispatched.some(t=>['COMPLETED','FAILED','CANCELLED'].includes(t.state)))known=true;
    }
    requireThat(known,'PROJECT_THREAD_ORIGIN_UNPROVEN');
    return approval;
  }
  listInstances(a){exact(a,['machine_id']);requireThat(a.machine_id===this.machine,'MACHINE_MISMATCH');return {machine_id:this.machine,instances:copy(Object.values(this.s.instances).map(i=>({...i,inventory:this.inventoryStatus(i.instance_id),state:i.state==='READY'&&!this.live.get(i.instance_id)?.ready?'UNKNOWN_TRANSPORT':i.state}))),windows:copy(Object.values(this.s.windows).map(w=>this.windows?.snapshot?.(w)??w))};}
  request(a){exact(a,['machine_id','request_id'],['instance_id']);requireThat(a.machine_id===this.machine,'MACHINE_MISMATCH');key(a.request_id);if(Object.hasOwn(a,'instance_id')){this.instance(a);return instanceRequestReadback(this,a);}this.refreshRejectedHolds();return {machine_id:this.machine,request_id:a.request_id,receipt:copy(this.s.requests[a.request_id]??null),effective_resolution:copy(this.requestResolutions.get(a.request_id)??null),not_found_is_not_historical_absence:true,no_replay:true};}
  closePreconditions(instance_id,c,excludeRequest=null){
    this.assertHubJournal();this.requireUnambiguousControlResource(instance_id);
    requireThat(this.live.get(instance_id)===c,'CLOSE_CONTROLLER_CHANGED');
    requireThat(!Object.entries(this.s.requests).some(([rid,r])=>rid!==excludeRequest&&r.instance_id===instance_id&&r.state==='CLAIMED'&&this.currentClaims.has(rid)),'INSTANCE_HAS_PENDING_CONTROL');
    for(const [thread,rid]of this.holds){
      if(rid===excludeRequest)continue;
      const b=Object.values(this.s.bindings).find(b=>b.thread_id===thread),r=this.s.requests[rid];
      if(b?.instance_id===instance_id||r?.instance_id===instance_id){
        if(r?.state==='RETURNED')continue;
        const f=this.resourceHoldFacts.get(thread),p=c.io.exit?.process??c.io.identity();
        requireThat(r?.kind==='session_resume'&&r.state==='UNKNOWN_NO_REPLAY'&&f&&f.request_id===rid&&f.request_hash===r.hash&&f.connection_id===c.io.connectionId&&f.process.pid===p.pid&&f.process.started_ticks===p.started_ticks,'INSTANCE_CONTROL_RESPONSIBILITY_UNKNOWN');
      }
    }
    c.resourceCloseReady();
  }
  async observeHeldResourceThreads(instance_id,c){
    this.requireUnambiguousControlResource(instance_id);const io=c.io;
    for(const [thread,rid]of this.holds){
      const r=this.s.requests[rid],b=this.s.bindings[instance_id+'/'+thread];
      if(r?.instance_id!==instance_id&&!b)continue;
      if(r?.state==='RETURNED')continue;
      requireThat(r?.kind==='session_resume'&&r.state==='UNKNOWN_NO_REPLAY'&&!io.pending.size&&!io.serverRequests.size,'INSTANCE_CONTROL_RESPONSIBILITY_UNKNOWN');
      if(io.exit){const process=io.exit.process,expected=this.s.instances[instance_id].process;requireThat(process?.pid===expected?.pid&&process?.started_ticks===expected?.started_ticks,'CLOSE_HELD_EXIT_IDENTITY_UNPROVEN');this.resourceHoldFacts.set(thread,{request_id:rid,request_hash:r.hash,connection_id:io.connectionId,process:copy(process),resource_only:true,exit_observed:true});continue;}
      const process=copy(io.identity()),reply=await io.rpc('thread/read',{threadId:thread,includeTurns:true});
      requireThat(this.live.get(instance_id)===c&&c.io===io&&this.holds.get(thread)===rid&&this.s.requests[rid]===r,'CLOSE_HELD_RESOURCE_CHANGED');
      requireThat(reply.thread?.id===thread&&(!b||reply.thread.sessionId===b.session_id)&&Array.isArray(reply.thread.turns)&&reply.thread.turns.every(t=>['completed','failed','interrupted'].includes(t.status))&&resourceThreadInactive(reply.thread),'CLOSE_HELD_THREAD_ACTIVE_OR_UNOBSERVED');
      requireThat(canonical(io.identity())===canonical(process),'CLOSE_HELD_PROCESS_CHANGED');
      this.resourceHoldFacts.set(thread,{request_id:rid,request_hash:r.hash,connection_id:io.connectionId,process,thread_id:thread,observed_at:new Date().toISOString(),resource_only:true});
    }
  }
  requireSettledWindows(instance_id){requireThat(!Object.values(this.s.windows).some(w=>w.instance_id===instance_id),'INSTANCE_WINDOW_SETTLEMENT_REQUIRED');}
  async closeOwned(instance_id,c,closeRequest=null){
    const io=c.io;
    const verify=()=>{this.mutationReady();requireThat(this.live.get(instance_id)===c&&c.io===io,'CLOSE_CONTROLLER_CHANGED');requireThat(this.s.instances[instance_id].connection_id===io.connectionId,'CLOSE_CONNECTION_CHANGED');this.closePreconditions(instance_id,c,closeRequest);this.requireSettledWindows(instance_id);};
    await c.observeResourceTasks();await this.observeHeldResourceThreads(instance_id,c);
    verify();
    requireThat(this.s.instances[instance_id].connection_id===c.io.connectionId,'CLOSE_CONNECTION_CHANGED');
    for(const t of Object.values(c.s.tasks))if((t.write_scope||t.search_binding)&&t.thread_id)this.scopedThreads.add(t.thread_id);
    await this.windows?.beforeInstanceClose?.(instance_id);
    for(const b of Object.values(this.s.bindings).filter(b=>b.instance_id===instance_id)){
      const r=await c.io.rpc('thread/read',{threadId:b.thread_id,includeTurns:true});
      const known=Object.values(c.s.tasks).filter(t=>t.thread_id===b.thread_id).map(t=>t.turn_id).filter(Boolean);
      requireThat(r.thread?.id===b.thread_id&&r.thread.sessionId===b.session_id&&resourceThreadInactive(r.thread,known),'CLOSE_BOUND_SESSION_ACTIVE_OR_CHANGED');
    }
    const life=await closeOwnedController(c,{validateClose:verify,expectedIdentity:()=>this.s.instances[instance_id].process,onState:s=>{this.s.instances[instance_id].close_state={...s,connection_id:c.io.connectionId};this.save();}});
    verify();
    const generation=this.s.instances[instance_id].process?.generation_id;
    if(generation){
      const facts=this.factory.generationSnapshot?.().generations?.find(g=>g.generation_id===generation&&g.connection_id===c.io.connectionId);
      requireThat(facts?.phase==='EXITED' && facts.backend_exit && facts.proxy_exit && facts.active===false &&
        Array.isArray(facts.durable_faults) && facts.durable_faults.length===0,'HUB_GENERATION_EXIT_UNPROVEN');
      this.s.instances[instance_id].close_state.generation_exit=copy(facts);
    }
    this.persistedTasks.set(instance_id,copy(Object.values(c.s.tasks)));this.persistedInstanceRequests.set(instance_id,copy(Object.values(c.s.requests)));this.persistedObservations.set(instance_id,copy(c.s.observations));this.inventoryProofs.set(instance_id,{state:'COMPLETE',sha256:c.journalSha256});const row=this.s.instances[instance_id];
    verify();
    const closedState={...row.close_state,state:'CLOSED',receipt:life};
    requireThat(closedProven({...row,state:'CLOSED',close_state:closedState},Object.values(c.s.tasks)),'OWNED_CLOSE_EXIT_IDENTITY_UNPROVEN');
    row.state='CLOSED';row.close_state=closedState;
    try{this.save();}catch(error){row.state='UNKNOWN';row.close_state={...row.close_state,state:'CLOSE_UNKNOWN_NO_FORCE',reason:'CLOSE_COMMIT_UNCONFIRMED'};throw error;}
    c.close();this.readers.set(instance_id,c);this.live.delete(instance_id);this.closingInstances.delete(instance_id);return life;
  }
  async closeInstance(a){
    exact(a,['request_id','machine_id','instance_id']);this.instance(a);key(a.request_id);
    const old=this.s.requests[a.request_id];if(old){requireThat(old.hash===digest({kind:'instance_close',args:a}),'IDEMPOTENCY_CONFLICT');return {replayed:true,receipt:copy(old)};}
    if(!this.live.has(a.instance_id))return settleBootEnded(this,a);
    const c=this.readController(a);this.requireSettledWindows(a.instance_id);
    // Close admission precedes the first await; result/status and exact replay remain readable.
    this.closingInstances.set(a.instance_id,{state:'CLOSING',request_id:a.request_id});
    // A known live window is a metadata precondition rejection, not an unknown
    // dispatched close. No close claim or EOF has happened at this point.
    try{await this.windows?.beforeInstanceClose?.(a.instance_id);await c.observeResourceTasks();await this.observeHeldResourceThreads(a.instance_id,c);this.closePreconditions(a.instance_id,c);this.requireSettledWindows(a.instance_id);}catch(e){this.closingInstances.delete(a.instance_id);throw e;}
    const claim=this.claim('instance_close',a);
    try{const life=await this.closeOwned(a.instance_id,c,a.request_id);this.assertHubJournal();return this.done(claim,{state:'CLOSED',lifecycle:life});}
    catch(e){this.s.instances[a.instance_id].state='UNKNOWN';this.s.instances[a.instance_id].close_state={...this.s.instances[a.instance_id].close_state,state:'CLOSE_UNKNOWN_NO_FORCE',reason:e.message};this.closingInstances.set(a.instance_id,{state:'UNKNOWN_NO_REPLAY',request_id:a.request_id});this.uncertain(claim);throw e;}
  }
  async list(a){exact(a,['machine_id','instance_id'],['cursor','limit','archived','cwd','searchTerm']);const c=this.readController(a);const p={limit:a.limit??20,archived:a.archived??false,sourceKinds:ALL_SOURCES};requireThat(Number.isInteger(p.limit)&&p.limit>0&&p.limit<=100,'PAGE_LIMIT');for(const k of ['cursor','cwd','searchTerm'])if(a[k]!==undefined){requireThat(typeof a[k]==='string','FILTER_TYPE');p[k]=a[k];}requireThat(typeof p.archived==='boolean','ARCHIVED_BOOLEAN');const r=await c.io.rpc('thread/list',p);requireThat(Array.isArray(r.data),'LIST_SHAPE');return {machine_id:this.machine,instance_id:a.instance_id,data:r.data.map(metadata),nextCursor:r.nextCursor??null,identity_keys:['machine_id','instance_id','id','sessionId'],filters_are_not_identity:true};}
  async read(a){exact(a,['machine_id','instance_id','thread_id']);key(a.thread_id);const c=this.readController(a);const r=await c.io.rpc('thread/read',{threadId:a.thread_id,includeTurns:false});requireThat(r.thread?.id===a.thread_id,'THREAD_ID_MISMATCH');return {machine_id:this.machine,instance_id:a.instance_id,thread:metadata(r.thread)};}
  busy(threadId,owner=null){return occupancyDecision(this,{domain:this.s.instances[owner]?.cwd??this.root,thread_id:threadId},owner).blocked;}
  hold(ids,claim){const owner=this.s.requests[claim.id]?.instance_id;requireThat(ids.every(id=>!this.busy(id,owner)),'SESSION_HAS_INFLIGHT_OR_UNKNOWN_OPERATION');for(const id of ids)this.holds.set(id,claim.id);this.s.requests[claim.id].affected_ids=copy(ids);this.save();}
  recheckController(a,c,io){requireThat(this.controller(a)===c&&c.io===io&&!c.halted,'CONTROLLER_CHANGED_OR_HALTED');c.assertJournalIntegrity();}
  async resume(a){
    exact(a,['request_id','machine_id','instance_id','thread_id','session_id'],['observe']);
    if(a.observe!==undefined)requireThat(typeof a.observe==='boolean','OBSERVE_BOOLEAN');
    key(a.thread_id);key(a.session_id);
    const instance=this.instance(a);
    requireThat(!instance.text_only,'TEXT_ONLY_SESSION_RESUME_FORBIDDEN');
    const prior=this.prior('session_resume',a);if(prior)return prior;
    const c=this.controller(a),io=c.io;
    const project=instance.write_authorization
      ?this.requireProjectHistory(instance,a.thread_id,a.session_id):null;
    requireThat(!project||!a.observe,'PROJECT_SCOPE_OBSERVATION_NOT_AUTHORIZED');
    let sent=false,refusal=null;
    const claim=this.claim('session_resume',a);if(claim.old)return {replayed:true,receipt:claim.old};
    try{
      const before=(await this.read({machine_id:a.machine_id,instance_id:a.instance_id,thread_id:a.thread_id})).thread;
      requireThat(before.sessionId===a.session_id,'SESSION_ID_MISMATCH');
      requireThat(idle(before)&&!this.busy(a.thread_id,a.instance_id),'THREAD_ACTIVE_OR_UNKNOWN');
      const cwd=before.cwd??io.cwd;
      this.recheckController(a,c,io);
      if(project){
        requireThat(sameDirectory(cwd,instance.cwd),'PROJECT_THREAD_CWD_MISMATCH');
        this.activeProject(instance,cwd);
        this.inspectWritePaths(cwd,c.writeScope,project);
      }
      this.rememberDomain(a.instance_id,{domain:cwd});this.hold([a.thread_id],claim);
      const binding={machine_id:this.machine,instance_id:a.instance_id,thread_id:a.thread_id,session_id:a.session_id,
        cwd,process:copy(instance.process),no_model_turn_submitted:true};
      if(a.observe){
        binding.source='official_metadata_resume_observation';
        sent=true;const observation=await c.observeSession(binding);
        this.s.bindings[a.instance_id+'/'+a.thread_id]=binding;
        return this.done(claim,{...binding,observation});
      }
      await requireConnectorDisabled(io,cwd,c.identity?.process);
      this.recheckController(a,c,io);
      if(project){this.activeProject(instance,cwd);this.inspectWritePaths(cwd,c.writeScope,project);}
      const options=c.writeScope?writeThreadParams(cwd,c.writeScope,project):{cwd,sandbox:'read-only',approvalPolicy:'on-request'};
      const params=searchThreadParams(c.searchBinding,{...options,threadId:a.thread_id,excludeTurns:true});
      let r,request;
      try{request=io.rpc('thread/resume',bindDirectThreadConfig(params));r=await request;sent=true;}
      catch(e){sent=e.dispatch_state!=='NOT_SENT';refusal=nativeWriterRefusal(e,a.thread_id,io.connectionId,request?.requestId);throw e;}
      if(c.writeScope)verifyWritePolicy(r,cwd,c.writeScope,project);else verifySearchReadOnlyPolicy(r,cwd);
      requireThat(r.thread?.id===a.thread_id&&r.thread.sessionId===a.session_id,'RESUME_IDENTITY_MISMATCH');
      requireThat(idle(r.thread),'RESUME_THREAD_NOT_IDLE');
      this.recheckController(a,c,io);
      if(project)this.activeProject(instance,cwd);
      binding.cwd=r.cwd??r.thread.cwd;
      binding.source='official_thread_resume';
      this.s.bindings[a.instance_id+'/'+a.thread_id]=binding;
      return this.done(claim,binding);
    }catch(e){if(refusal)this.rejected(claim,refusal);else if(!sent)this.refused(claim,e);else this.uncertain(claim);throw e;}
  }
  async task(a){exact(a,['machine_id','instance_id','tool','arguments']);this.instance(a);requireThat(['handshake','status','guard_status','task_submit','task_query','task_events','task_result','task_output_read','task_steer','task_cancel','task_approval_reply','task_reconcile'].includes(a.tool),'TOOL_NOT_EXPOSED');if(Object.hasOwn(a.arguments??{},'disposition'))throw Error('HISTORICAL_OPERATION_RETIRED');let owned=this.live.get(a.instance_id)??this.readers.get(a.instance_id),facade=this.facades.get(a.instance_id);if(!owned&&['status','task_query','task_events','task_result','task_output_read'].includes(a.tool)){owned=new Controller({root:path.join(this.root,a.instance_id),transport:null,readOnly:true});this.readers.set(a.instance_id,owned);}if(owned&&!facade){facade=new McpFacade(owned);facade.initialized=true;this.facades.set(a.instance_id,facade);}const invoke=()=>facade.handle({jsonrpc:'2.0',id:1,method:'tools/call',params:{name:a.tool,arguments:a.arguments}});
    // Read the already-owned local journal without restoring execution readiness.
    if(['status','task_query','task_events','task_result','task_output_read','task_reconcile'].includes(a.tool)&&owned&&facade)return invoke();
    if(['task_submit','task_approval_reply','task_steer','task_cancel'].includes(a.tool)&&owned&&facade&&Object.hasOwn(owned.s.requests,a.arguments?.request_id??''))return invoke();
    if(a.tool==='task_cancel'&&owned?.io&&this.live.get(a.instance_id)===owned&&(owned.halted||owned.s.tasks[a.arguments?.task_id]?.storage_halted)){
      exact(a.arguments,['request_id','task_id','target_version']);const t=owned.task(a.arguments.task_id);requireThat(t.origin!=='observed_external'&&t.target_version===a.arguments.target_version&&t.thread_id&&t.turn_id,'EXACT_OWNED_TURN_REQUIRED');
      const args={...a.arguments,machine_id:a.machine_id,instance_id:a.instance_id},prior=this.prior('task_cancel',args);if(prior)return {jsonrpc:'2.0',id:1,result:{content:[{type:'text',text:JSON.stringify(prior)}]}};
      const claim=this.claim('task_cancel',args);let request;
      try{request=owned.io.rpc('turn/interrupt',{threadId:t.thread_id,turnId:t.turn_id});const result=await request;const value=this.done(claim,{state:'INTERRUPT_ACKNOWLEDGED',business_state:t.state,task_id:t.task_id,thread_id:t.thread_id,turn_id:t.turn_id,native_result:result});return {jsonrpc:'2.0',id:1,result:{content:[{type:'text',text:JSON.stringify(value)}]}};}
      catch(e){if(e.dispatch_state==='NOT_SENT')this.refused(claim,e);else this.uncertain(claim);throw e;}
    }
    this.mutationReady();requireThat(!this.hubClosing&&!this.closingInstances.has(a.instance_id)&&!this.settlementPending(a.instance_id),'INSTANCE_CLOSING_OR_UNKNOWN');
    if(owned)this.requireInventory(a.instance_id);
    if(a.tool==='handshake'){requireThat(owned&&facade,'INSTANCE_HAS_NO_OWNED_CONNECTION');const r=await invoke();if(!r.error&&!r.result?.isError){const facts=owned.io.identity?.();if(!(Number.isInteger(facts?.pid)&&facts.pid>0&&typeof facts.started_at==='string'&&Number.isFinite(Date.parse(facts.started_at)))){owned.unknownAll('RECONNECT_PROCESS_IDENTITY_UNPROVEN');this.s.instances[a.instance_id].state='UNKNOWN';this.save();throw new Error('PROCESS_IDENTITY_NOT_PROVEN');}this.s.instances[a.instance_id].process=copy(facts);this.s.instances[a.instance_id].connection_id=owned.io.connectionId;this.s.instances[a.instance_id].state='READY';owned.identity.process=copy(facts);this.save();}return r;}
    this.controller(a);
    if(a.tool==='task_submit'){
      const instance=this.s.instances[a.instance_id];
      if(instance.text_only)verifyTextOnlySubmit(instance.search_binding,a.arguments);
      verifySearchSubmit(instance.search_binding??null,a.arguments,a.instance_id);
      const binding=instance.write_scope;
      if(binding||Object.hasOwn(a.arguments,'write_scope')){
        requireThat(binding&&a.arguments.write_scope,'WRITE_INSTANCE_TASK_VERSION_BINDING_REQUIRED');
        const requested=writeBinding(a.arguments.write_scope,a.arguments.task_id,a.arguments.target_version);
        requireThat(binding?.scope_id===requested.scope_id,'WRITE_INSTANCE_TASK_VERSION_BINDING_REQUIRED');
        if(instance.write_authorization){
          requireThat(canonical(instance.write_authorization)===canonical(owned.writeAuthorization),'PROJECT_SCOPE_INSTANCE_BINDING_MISMATCH');
          this.activeProject(instance,a.arguments.cwd);
          if(a.arguments.thread_id)requireThat(this.projectBindingMatches(a.instance_id,owned,a.arguments),'EXACT_PROJECT_RESUME_BINDING_REQUIRED');
          else requireThat(!Object.values(owned.s.tasks).length&&!Object.values(this.s.bindings).some(b=>b.instance_id===a.instance_id),'EXISTING_PROJECT_THREAD_IDENTITY_REQUIRED');
        }
      }
      if(a.arguments.thread_id){
        const b=this.s.bindings[a.instance_id+'/'+a.arguments.thread_id];requireThat(b&&b.session_id===a.arguments.session_id,'EXACT_RESUME_BINDING_REQUIRED');
        const live=(await this.read({machine_id:a.machine_id,instance_id:a.instance_id,thread_id:b.thread_id})).thread;
        requireThat(idle(live)&&live.sessionId===b.session_id&&!this.busy(b.thread_id,a.instance_id),'THREAD_ACTIVE_OR_UNKNOWN');
        if(instance.write_authorization)requireThat(this.projectBindingMatches(a.instance_id,owned,a.arguments),'EXACT_PROJECT_RESUME_BINDING_REQUIRED');
      }
      const {write_authorization}=owned.validateSubmit(a.arguments);
      this.rememberDomain(a.instance_id,{...a.arguments,domain:a.arguments.cwd,...(write_authorization?{write_authorization}:{})});
    }
    return invoke();
  }
  async archiveScope(a){
    // Native 0.166 requests one exact threadId. Do not manufacture a family
    // transaction by scanning the entire account or requiring parent fields
    // absent from its public contract. No descendant-completion claim is made.
    const thread=(await this.read({machine_id:a.machine_id,instance_id:a.instance_id,thread_id:a.thread_id})).thread;
    return {complete:true,root:a.thread_id,affected:[thread],scope:'EXACT_REQUESTED_THREAD',native_related_effects_not_inferred:true};
  }

  async preview(a){exact(a,['machine_id','instance_id','thread_id']);key(a.thread_id);const scope=await this.archiveScope(a);const hash=digest({machine_id:a.machine_id,instance_id:a.instance_id,scope});const preview={preview_id:hash,...copy(a),scope,observed_at:new Date().toISOString(),unsaved_state:this.safety?'REQUIRES_FRESH_PROVIDER_CHECK':'UNKNOWN',unsaved_state_reason:this.safety?'FRESH_TRUSTED_PROVIDER_CHECK_REQUIRED':'TRUSTED_UNSAVED_PROVIDER_NOT_CONFIGURED',idle_is_not_unsaved_proof:true,atomic_scope_guarantee:false};this.s.previews[hash]=preview;return copy(preview);}
  async archive(a){
    exact(a,['request_id','machine_id','instance_id','thread_id'],['preview_id']);const c=this.controller(a),io=c.io;const prior=this.prior('session_archive',a);if(prior)return prior;requireThat(!this.instance(a).write_authorization,'PROJECT_SCOPE_SESSION_MUTATION_FORBIDDEN');const p=a.preview_id?this.s.previews[a.preview_id]:null;if(p)requireThat(p.machine_id===a.machine_id&&p.instance_id===a.instance_id&&p.thread_id===a.thread_id,'EXACT_PREVIEW_REQUIRED');let sent=false;const claim=this.claim('session_archive',a);if(claim.old)return {replayed:true,receipt:claim.old};
    try{const scope=await this.archiveScope(a);requireThat(scope.complete,'INCOMPLETE_DESCENDANT_SCOPE');if(p)requireThat(canonical(scope.affected.map(x=>x.id))===canonical(p.scope.affected.map(x=>x.id)),'ARCHIVE_SCOPE_CHANGED');
      for(const t of scope.affected){const live=(await this.read({machine_id:a.machine_id,instance_id:a.instance_id,thread_id:t.id})).thread;requireThat(idle(live)&&!live.ephemeral&&!this.busy(t.id,a.instance_id),'ARCHIVE_THREAD_ACTIVE_EPHEMERAL_OR_UNKNOWN');if(Object.values(this.s.windows).some(w=>w.thread_id===t.id)){requireThat(this.safety,'UNSAVED_STATE_UNPROVEN');const proof=await this.safety({...copy(a),thread_id:t.id});requireThat(proof?.thread_id===t.id&&proof.instance_id===a.instance_id&&proof.machine_id===this.machine&&proof.unsaved===false&&proof.idle===true,'UNSAVED_STATE_UNPROVEN');}}
      this.recheckController(a,c,io);this.hold(scope.affected.map(t=>t.id),claim);try{await c.io.rpc('thread/archive',{threadId:a.thread_id});sent=true;}catch(e){sent=e.dispatch_state!=='NOT_SENT';throw e;}
      return this.done(claim,{state:'NATIVE_ARCHIVE_ACKNOWLEDGED',requested_thread_id:a.thread_id,native_acknowledged:true,descendant_effects_not_inferred:true});
    }catch(e){if(!sent)this.refused(claim,e);else this.uncertain(claim);throw e;}
  }
  async unarchive(a){
    exact(a,['request_id','machine_id','instance_id','thread_id']);key(a.thread_id);const prior=this.prior('session_unarchive',a);if(prior)return prior;const c=this.controller(a),io=c.io;
    requireThat(!this.instance(a).write_authorization,'PROJECT_SCOPE_SESSION_MUTATION_FORBIDDEN');
    requireThat(!this.busy(a.thread_id,a.instance_id),'THREAD_HAS_INFLIGHT_TASK');const before=(await this.read({machine_id:a.machine_id,instance_id:a.instance_id,thread_id:a.thread_id})).thread;requireThat(idle(before),'THREAD_ACTIVE_OR_UNKNOWN');this.recheckController(a,c,io);
    const claim=this.claim('session_unarchive',a);let sent=false;try{this.hold([a.thread_id],claim);let r;try{r=await io.rpc('thread/unarchive',{threadId:a.thread_id});sent=true;}catch(e){sent=e.dispatch_state!=='NOT_SENT';throw e;}requireThat(r.thread?.id===a.thread_id,'UNARCHIVE_IDENTITY_MISMATCH');return this.done(claim,{thread:metadata(r.thread),only_exact_selected_id_requested:true});}catch(e){if(!sent)this.refused(claim,e);else this.uncertain(claim);throw e;}
  }
  async window(a){exact(a,['request_id','machine_id','instance_id','thread_id','session_id']);const instance=this.instance(a);requireThat(!instance.text_only,'TEXT_ONLY_WINDOW_FORBIDDEN');const prior=this.prior('window_open',a);if(prior)return prior;requireThat(!instance.write_authorization,'PROJECT_SCOPE_SESSION_MUTATION_FORBIDDEN');this.controller(a);const b=this.s.bindings[a.instance_id+'/'+a.thread_id];requireThat(b&&b.session_id===a.session_id,'EXACT_RESUME_BINDING_REQUIRED');const claim=this.claim('window_open',a);if(claim.old)return {replayed:true,receipt:claim.old};
    if(!this.windows)return this.done(claim,{state:'NOT_IMPLEMENTED_WINDOW_PROVIDER',reason:'WINDOW_PROVIDER_NOT_CONFIGURED',not_a_platform_denial:true,official_plan:{command:'codex',args:['resume',a.thread_id],same_instance_guaranteed:false},same_instance_remote_endpoint_not_configured:true,required_connection:'official_remote_endpoint_for_exact_owned_backend',new_window_is_not_new_thread:true,no_last:true,real_window_verified:false,side_effects:{frontend_started:false,listener_started:false,model_turn_submitted:false}});
    let sent=false;try{const current=(await this.read({machine_id:a.machine_id,instance_id:a.instance_id,thread_id:a.thread_id})).thread;requireThat(idle(current)&&current.sessionId===a.session_id,'WINDOW_THREAD_ACTIVE_OR_CHANGED');this.hold([a.thread_id],claim);const c=this.controller(a);sent=true;await c.observeSession(b);c.pauseObservation(a.thread_id);const w=await this.windows(copy({...b,request_id:a.request_id}));const process=this.s.instances[a.instance_id].process;requireThat(w?.thread_id===b.thread_id&&w.session_id===b.session_id&&w.machine_id===this.machine&&w.instance_id===a.instance_id&&Number.isInteger(w.pid)&&w.pid!==process.pid&&typeof w.started_at==='string'&&Number.isFinite(Date.parse(w.started_at))&&typeof w.window_id==='string'&&w.backend_pid===process.pid&&w.backend_started_at===process.started_at&&w.binding_source==='official_session_observation','WINDOW_BINDING_NOT_PROVEN');this.s.windows[w.window_id]=w;this.save();const observation=await this.controller(a).observeSession(b,{rejoin:true});return this.done(claim,{window:copy(w),observation,output_gap_preserved:true,provider_fact_only:true});}catch(e){if(!sent)this.refused(claim,e);else this.uncertain(claim);throw e;}
  }
  maintenancePreconditions(){
    this.mutationReady();
    requireThat(!this.windowSettlements.size&&!this.windows?.hasLive?.(),'CURRENT_RESOURCE_ACTIVE_OR_UNKNOWN');
    requireThat(this.live.size===0,'CURRENT_OWNED_INSTANCES_REQUIRE_EXPLICIT_NORMAL_CLOSE');
    const proof=this.factory.maintenanceSnapshot?.();
    if(proof)requireThat(proof.entries.every(e=>e.fully_exited===true),'CURRENT_UNBOUND_NATIVE_RESOURCE');
    return{historical_inventory_unknowns_preserved:Object.keys(this.s.instances).filter(id=>this.inventoryStatus(id).state!=='COMPLETE').length,historical_unknowns_preserved:Object.values(this.s.requests).filter(r=>r.state==='UNKNOWN_NO_REPLAY').length,holds_preserved:this.holds.size};
  }
  async closeForMaintenance(){return this.close();}
  async close(){
    this.mutationReady();requireThat(!this.windows?.hasLive?.()&&!this.windowSettlements.size,'CURRENT_WINDOW_ACTIVE_OR_UNKNOWN');
    this.hubClosing=true;
    for(const[id,c]of [...this.live]){requireThat(!this.closingInstances.has(id),'INSTANCE_CLOSING_OR_UNKNOWN');this.closingInstances.set(id,{state:'HOST_PLANNED_CLOSING'});try{await this.closeOwned(id,c);}catch(error){this.s.instances[id].state='UNKNOWN';this.s.instances[id].close_state={...this.s.instances[id].close_state,state:'CLOSE_UNKNOWN_NO_FORCE',reason:error.message};this.closingInstances.set(id,{state:'UNKNOWN_NO_REPLAY'});if(!this.persistenceFailure)this.save();throw error;}}
    this.maintenancePreconditions();this.assertHubJournal();
    if(this.fd!==undefined){fs.closeSync(this.fd);this.fd=undefined;fs.unlinkSync(this.lock);}
  }
}
