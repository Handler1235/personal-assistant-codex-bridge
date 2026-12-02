import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {after,test} from 'node:test';

const tempParent=fs.realpathSync(os.tmpdir());
const tempPrefix='direct-request-readback-';
function clearFixture(root){
  assert.equal(path.dirname(root),tempParent);
  assert.ok(path.basename(root).startsWith(tempPrefix));
  fs.rmSync(root,{recursive:true,force:true});
}
function shadowRuntime(sourceRelative,{bindPortableRoots=false}={}){
  const runtime=fs.mkdtempSync(path.join(tempParent,tempPrefix));
  after(()=>clearFixture(runtime));
  const source=fileURLToPath(new URL(sourceRelative,import.meta.url));
  for(const member of fs.readdirSync(source,{withFileTypes:true})){
    if(member.isFile()&&['.mjs','.json'].includes(path.extname(member.name))&&member.name!=='model-settings.json'){
      fs.copyFileSync(path.join(source,member.name),path.join(runtime,member.name));
    }
  }
  if(bindPortableRoots){
    const scopes=path.join(runtime,'write-scopes.mjs');
    const raw=fs.readFileSync(scopes,'utf8');
    const fixed=raw.replaceAll('__DIRECT_NOVEL_ROOT__',path.join(runtime,'novel').replaceAll('\\','/'))
      .replaceAll('__DIRECT_USER_HOME__',path.join(runtime,'home').replaceAll('\\','/'))
      .replaceAll('__DIRECT_PROJECT_ROOT__',path.join(runtime,'project').replaceAll('\\','/'));
    assert.notEqual(raw,fixed);
    fs.writeFileSync(scopes,fixed);
  }
  fs.writeFileSync(path.join(runtime,'model-settings.json'),JSON.stringify({model:'gpt-6.2-sol',model_reasoning_effort:'ultra',service_tier:'fast'}),{flag:'wx'});
  return member=>import(pathToFileURL(path.join(runtime,member)));
}
const sealed=process.env.ExampleBridge_TEST_SEALED_CONTINUITY_PAIR==='1';
const load=shadowRuntime(sealed?'./source-pair-01/forward/':'../../candidate-r1-continuity-20261201/');
const {HUB_AUTHORIZATION_CONTRACT}=await load('hub-authorization.mjs');
const {SessionHub}=await load('sessions.mjs');
const {SessionMcp}=await load('session-mcp.mjs');

const machine_id='example-host';
const instance_id='fixture-instance';
const other='other-instance';
const task_id='fixture-task';
const thread_id='fixture-thread';
const session_id='fixture-session';
const turn_id='fixture-turn';
const prompt='test-only-prompt';
const resultSecret='test-only-result';
const originalHash='a'.repeat(64);
const ledgerHash=raw=>createHash('sha256').update(raw).digest('hex');

function fixture(t,{controller={},hubRequests={},tasks={},controllerFile=true,live=false}={}){
  const root=fs.mkdtempSync(path.join(tempParent,tempPrefix));
  t.after(()=>clearFixture(root));
  const dir=path.join(root,instance_id);
  fs.mkdirSync(dir);
  // Any lookup in the other instance can neither reveal nor affect this result.
  fs.writeFileSync(path.join(root,other),'unreadable-as-directory');
  const instances=Object.fromEntries([instance_id,other].map(i=>[i,{machine_id,instance_id:i,state:'CLOSED'}]));
  const hubJournal={format:2,authorization_contract:HUB_AUTHORIZATION_CONTRACT,machine_id,instances,requests:hubRequests};
  const hubBytes=JSON.stringify(hubJournal);
  fs.writeFileSync(path.join(root,'sessions.json'),hubBytes);
  const file=path.join(dir,'state.json');
  const controllerBytes=JSON.stringify({format:3,tasks,requests:controller});
  if(controllerFile)fs.writeFileSync(file,controllerBytes);
  const pin=ledgerHash(controllerBytes);
  const reader={
    root,machine:machine_id,s:hubJournal,hubJournalSha256:ledgerHash(hubBytes),
    live:live?new Map([[instance_id,{journalSha256:pin}]]) :new Map(),
    inventoryProofs:controllerFile&&!live?new Map([[instance_id,{state:'COMPLETE',sha256:pin}]]) :new Map(),
    requestResolutions:new Map(),legacyReads:0,
    refreshRejectedHolds(){this.legacyReads++;},
    instance:SessionHub.prototype.instance,
    request:SessionHub.prototype.request,
  };
  return {reader,file,root,query:request_id=>reader.request({machine_id,instance_id,request_id})};
}

const fixtureTask=(request_id,state='RUNNING')=>({task_id,request_id,target_version:'target-current',thread_id,session_id,turn_id,prompt,state,dispatch:{model_turn:'REPLIED'},result:resultSecret});
const controllerRow=(kind,state,result={})=>({hash:originalHash,kind,state,task_id,result});
const hubCancel=(id=instance_id)=>({hash:originalHash,kind:'task_cancel',state:'RETURNED',instance_id:id,result:{state:'INTERRUPT_ACKNOWLEDGED',task_id,thread_id,turn_id,native_result:resultSecret}});

test('optional scope is advertised while legacy Hub query still returns its original receipt',async t=>{
  const {reader}=fixture(t,{hubRequests:{cancel:hubCancel()}});
  const mcp=new SessionMcp(reader);
  await mcp.handle({jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-06-18'}});
  const list=await mcp.handle({jsonrpc:'2.0',id:2,method:'tools/list'});
  const tool=list.result.tools.find(row=>row.name==='request_query');
  assert.deepEqual(tool.inputSchema.required,['machine_id','request_id']);
  assert.equal(tool.inputSchema.properties.instance_id.type,'string');
  assert.equal(tool.inputSchema.additionalProperties,false);
  const old=await mcp.handle({jsonrpc:'2.0',id:3,method:'tools/call',params:{name:'request_query',arguments:{machine_id,request_id:'cancel'}}});
  assert.deepEqual(JSON.parse(old.result.content[0].text),{machine_id,request_id:'cancel',receipt:hubCancel(),effective_resolution:null,not_found_is_not_historical_absence:true,no_replay:true});
  const selected=await mcp.handle({jsonrpc:'2.0',id:4,method:'tools/call',params:{name:'request_query',arguments:{machine_id,instance_id,request_id:'cancel'}}});
  const value=JSON.parse(selected.result.content[0].text);
  assert.equal(value.receipt.namespace,'HUB');
  assert.equal(value.receipt.dispatch_state,'REPLIED');
  assert.equal(value.no_replay,true);
  assert.ok(!selected.result.content[0].text.includes(resultSecret));
  assert.equal(reader.legacyReads,1);
});

test('original Controller submit and current task are distinct and ordinary controls do not borrow submit dispatch',t=>{
  const submit=controllerRow('submit','RETURNED',{task_id,state:'QUEUED',prompt,result:resultSecret});
  submit.target_version='target-submitted';
  const cancel=controllerRow('cancel','RETURNED',{task_id,state:'CANCEL_PENDING'});
  const {query,reader,file}=fixture(t,{controller:{submit,cancel},tasks:{[task_id]:fixtureTask('submit','COMPLETED')},live:true});
  const before=fs.readFileSync(file);
  const found=query('submit');
  assert.deepEqual([found.state,found.receipt.namespace,found.receipt.receipt_state,found.receipt.current_task_state,found.receipt.target_version,found.receipt.current_task_target_version,found.receipt.dispatch_state],['FOUND','CONTROLLER','QUEUED','COMPLETED','target-submitted','target-current','REPLIED']);
  assert.deepEqual([found.receipt.thread_id,found.receipt.session_id,found.receipt.turn_id],[thread_id,session_id,turn_id]);
  assert.equal(query('cancel').receipt.dispatch_state,null);
  assert.ok(!JSON.stringify(found).includes(prompt));
  assert.ok(!JSON.stringify(found).includes(resultSecret));
  assert.deepEqual(fs.readFileSync(file),before);
  assert.equal(reader.legacyReads,0);
});

test('both namespaces remain ambiguous, wrong-instance Hub requests reveal nothing',t=>{
  const {query}=fixture(t,{controller:{duplicate:controllerRow('cancel','RETURNED',{task_id,dispatch_state:'SENT'})},hubRequests:{duplicate:hubCancel(),wrong:hubCancel(other)},tasks:{[task_id]:fixtureTask('submit')}});
  const ambiguous=query('duplicate');
  assert.equal(ambiguous.state,'AMBIGUOUS_NO_REPLAY');
  assert.equal(ambiguous.receipt,null);
  assert.deepEqual(ambiguous.matches.map(r=>r.namespace),['HUB','CONTROLLER']);
  const absent=query('wrong');
  assert.equal(absent.state,'NOT_FOUND');
  assert.deepEqual(absent.matches,[]);
  assert.equal(absent.not_found_is_not_historical_absence,true);
  assert.equal(absent.no_replay,true);
});

test('claims, uncertain dispatch, missing journals and staged writes never imply no send',t=>{
  const {query,file}=fixture(t,{controller:{claimed:controllerRow('submit','CLAIMED'),unknown:controllerRow('cancel','RETURNED',{task_id,dispatch_state:'SENT_UNKNOWN'})},tasks:{[task_id]:fixtureTask('claimed')}});
  assert.equal(query('claimed').state,'UNKNOWN_NO_REPLAY');
  assert.equal(query('unknown').state,'UNKNOWN_NO_REPLAY');
  fs.writeFileSync(file+'.next','{}',{flag:'wx'});
  const staged=query('claimed');
  assert.equal(staged.state,'UNKNOWN_NO_REPLAY');
  assert.equal(staged.sources.find(r=>r.namespace==='CONTROLLER').code,'JOURNAL_UPDATE_UNCOMMITTED');
  fs.unlinkSync(file+'.next');
  fs.unlinkSync(file);
  const missing=query('claimed');
  assert.equal(missing.state,'UNKNOWN_NO_REPLAY');
  assert.equal(missing.sources.find(r=>r.namespace==='CONTROLLER').code,'ENOENT');
});

test('an acknowledged submit keeps queue receipt while its native outcome remains unknown',t=>{
  const submit=controllerRow('submit','RETURNED',{task_id,state:'QUEUED'});
  const task={...fixtureTask('submit','UNKNOWN'),dispatch:{model_turn:'SENT'}};
  const {query}=fixture(t,{controller:{submit},tasks:{[task_id]:task}});
  const lost=query('submit');
  assert.equal(lost.state,'UNKNOWN_NO_REPLAY');
  assert.equal(lost.receipt.record_state,'RETURNED');
  assert.equal(lost.receipt.receipt_state,'QUEUED');
  assert.equal(lost.receipt.dispatch_state,'SENT');
  assert.equal(lost.receipt.current_task_state,'UNKNOWN');
});

test('tampering with either committed ledger cannot prove a readback',t=>{
  const {query,file,root}=fixture(t,{hubRequests:{cancel:hubCancel()}});
  fs.appendFileSync(file,'\n');
  const controllerChanged=query('cancel');
  assert.equal(controllerChanged.state,'UNKNOWN_NO_REPLAY');
  assert.equal(controllerChanged.receipt,null);
  assert.equal(controllerChanged.sources.find(r=>r.namespace==='CONTROLLER').code,'JOURNAL_COMMITTED_BYTES_CHANGED');
  fs.appendFileSync(path.join(root,'sessions.json'),'\n');
  const hubChanged=query('cancel');
  assert.equal(hubChanged.sources.find(r=>r.namespace==='HUB').code,'JOURNAL_COMMITTED_BYTES_CHANGED');
  assert.deepEqual(hubChanged.matches,[]);
});

test('an older completed turn never substitutes for a later holder with missing inventory',()=>{
  const first='first-instance',second='second-instance',third='third-instance';
  const cwd=path.join(tempParent,'synthetic-project');
  const approval={scope_id:'project-v1:synthetic:'+'a'.repeat(64)};
  const source=(instance_id,pid)=>{
    const process={pid,started_ticks:String(pid)};
    const connection_id='connection-'+pid;
    const close_state={state:'CLOSED',connection_id,receipt:{identity:process,exit:{code:0,signal:null},forced:false,pendingUnknown:[]}};
    return {instance_id,process,connection_id,close_state,state:'CLOSED',write_authorization:approval,cwd};
  };
  const one=source(first,1),two=source(second,2);
  const next={instance_id:third,cwd};
  const binding=s=>({machine_id,instance_id:s.instance_id,thread_id,session_id,cwd,process:s.process,source:'official_thread_response'});
  const t={task_id,thread_id,session_id,turn_id,cwd,write_scope:{scope_id:approval.scope_id},write_authorization:approval,state:'COMPLETED'};
  const reader={
    machine:machine_id,live:new Map(),persistedTasks:new Map([[first,[t]]]),
    s:{instances:{[first]:one,[second]:two,[third]:next},bindings:{[first+'/'+thread_id]:binding(one)}},
    assertHubJournal(){},activeProject(){return approval;},
    requireInventory(i){assert.ok(Array.isArray(this.persistedTasks.get(i)),'FIXTURE_INVENTORY_MISSING');},
  };
  const query=()=>SessionHub.prototype.requireProjectHistory.call(reader,next,thread_id,session_id);
  assert.deepEqual(query(),approval);
  reader.s.bindings[second+'/'+thread_id]=binding(two);
  assert.throws(query,/FIXTURE_INVENTORY_MISSING/);
  reader.persistedTasks.set(second,[{...t,turn_id:null,state:'UNKNOWN'}]);
  assert.throws(query,/PROJECT_THREAD_OLD_TASK_UNRESOLVED/);
  reader.persistedTasks.set(second,[]);
  assert.deepEqual(query(),approval);
});

test('recovery reads the same completed continuity ledger and refuses new registered work before claiming',async t=>{
  const recovery=shadowRuntime(sealed?'./source-pair-01/recovery/':'../../candidate-r1-continuity-20261201-recovery/',{bindPortableRoots:!sealed});
  const {readGeneralHubState}=await recovery('hub-authorization.mjs');
  const {SessionHub:RecoveryHub}=await recovery('sessions.mjs');
  const {WRITE_SCOPE_IDS,fixedScope}=await recovery('write-scopes.mjs');
  const {writeThreadParams}=await recovery('write-policy.mjs');
  const run=fileURLToPath(new URL(sealed?'./host-lifecycle-continuity-06/':'./host-lifecycle-continuity-04/',import.meta.url));
  const marker=JSON.parse(fs.readFileSync(path.join(run,'HOST_LIFECYCLE.json'),'utf8'));
  assert.equal(marker.evidence_class,'HOST_MCP_AND_STDIO_TRANSPORT_WITH_SYNTHETIC_APP_SERVER');
  assert.equal(marker.status,'PASS_CONTINUITY_SYNTHETIC_HOST_MCP');
  const root=path.join(run,'host-state');
  const id='film-successor';
  const rootFile=path.join(root,'sessions.json');
  const instanceFile=path.join(root,id,'state.json');
  const before=fs.readFileSync(rootFile);
  const beforeInstance=fs.readFileSync(instanceFile);
  const data=readGeneralHubState(root,machine_id);
  assert.equal(data.inventoryProofs.get('film-first').state,'COMPLETE');
  assert.equal(data.inventoryProofs.get(id).state,'COMPLETE');
  const [task]=data.tasks.get(id);
  const firstRound=data.tasks.get('film-first').find(t=>t.task_id==='film-first-task');
  assert.equal(task.state,'COMPLETED');
  assert.equal(task.thread_id,firstRound.thread_id);
  assert.equal(task.session_id,firstRound.session_id);
  const hub=Object.assign(Object.create(RecoveryHub.prototype),{
    root,machine:machine_id,s:data.state,hubJournalSha256:data.journalSha256,inventoryProofs:data.inventoryProofs,
    live:new Map(),readers:new Map(),facades:new Map(),requestResolutions:new Map(),holds:new Map(),closingInstances:new Map(),windowSettlements:new Map(),
    mutationReady(){},requireInventory(){},factory(){throw Error('FIXTURE_WOULD_START_WRITER');},
    controller(){throw Error('FIXTURE_WOULD_GET_WRITER');},claim(){throw Error('FIXTURE_WOULD_CLAIM');},
  });
  const scope=data.state.instances[id].write_scope;
  const selected={machine_id,instance_id:id};
  const request=hub.request({...selected,request_id:task.request_id});
  assert.equal(request.state,'FOUND');
  const queried=await hub.task({...selected,tool:'task_result',arguments:{task_id:task.task_id,target_version:task.target_version}});
  const result=JSON.parse(queried.result.content[0].text);
  assert.equal(result.state,'COMPLETED');
  assert.equal(result.result_id,task.result_ref.sha256);
  assert.ok(result.artifact_available);
  await assert.rejects(hub.create({machine_id,instance_id:'new-registered',request_id:'new-request',cwd:task.cwd,write_scope:scope}),/RECOVERY_PROJECT_HISTORY_READ_ONLY/);
  await assert.rejects(hub.resume({...selected,request_id:'new-resume',thread_id:task.thread_id,session_id:task.session_id}),/RECOVERY_PROJECT_HISTORY_READ_ONLY/);
  for(const tool of ['task_submit','task_steer','task_approval_reply']){
    await assert.rejects(hub.task({...selected,tool,arguments:{request_id:'new-control',response:{answers:{}}}}),/RECOVERY_PROJECT_HISTORY_READ_ONLY/);
  }
  await assert.rejects(hub.task({...selected,tool:'task_cancel',arguments:{request_id:'new-cancel'}}),/FIXTURE_WOULD_GET_WRITER/);
  await assert.rejects(hub.task({...selected,tool:'task_approval_reply',arguments:{request_id:'new-decline',response:{decision:'decline'}}}),/FIXTURE_WOULD_GET_WRITER/);
  assert.equal(WRITE_SCOPE_IDS.length,3);
  hub.factory.preflightCreate=()=>({kind:'APPROVED_AUXILIARY_IDENTITY_PREFLIGHT',files_verified:1,normal_stdio_cleanup_only:true,desktop_operations_authorized:false});
  hub.inspectWritePaths=()=>{};
  for(const scope_id of sealed?[]:WRITE_SCOPE_IDS){
    const write_scope={scope_id,task_id:'fixture-task',target_version:'test-v'};
    const cwd=fixedScope(scope_id).roots[0];
    fs.mkdirSync(cwd,{recursive:true});
    assert.equal(writeThreadParams(cwd,write_scope).approvalPolicy,'on-request');
    await assert.rejects(hub.create({machine_id,instance_id:'fixed-instance',request_id:'new-fixed',cwd,write_scope}),/FIXTURE_WOULD_CLAIM/);
  }
  assert.deepEqual(fs.readFileSync(rootFile),before);
  assert.deepEqual(fs.readFileSync(instanceFile),beforeInstance);

  // Exercise real SessionHub lock acquisition and release only on a separate copy.
  const leasedFixture=fs.mkdtempSync(path.join(tempParent,tempPrefix));
  t.after(()=>clearFixture(leasedFixture));
  const leasedRoot=path.join(leasedFixture,'ledger');
  fs.cpSync(root,leasedRoot,{recursive:true,errorOnExist:true,force:false});
  const leasedFile=path.join(leasedRoot,'sessions.json');
  const withUnknown=JSON.parse(fs.readFileSync(leasedFile,'utf8'));
  const unknownId='archived-unknown-request';
  withUnknown.requests[unknownId]={kind:'task_cancel',state:'UNKNOWN_NO_REPLAY',instance_id:id,hash:originalHash};
  fs.writeFileSync(leasedFile,JSON.stringify(withUnknown));
  const host_identity={pid:77701,started_ticks:'77701',session_id:2,user_sid:'SYNTHETIC'};
  const runtimeOptions={root:leasedRoot,machine_id,host_identity,factory:hub.factory};
  const owner=new RecoveryHub(runtimeOptions);
  try{
    assert.equal(owner.live.size,0);
    assert.throws(()=>new RecoveryHub(runtimeOptions),{code:'EEXIST'});
    assert.equal(owner.request({...selected,request_id:unknownId}).state,'UNKNOWN_NO_REPLAY');
    assert.equal(owner.request({...selected,request_id:task.request_id}).state,'FOUND');
    assert.deepEqual(JSON.parse(fs.readFileSync(leasedFile,'utf8')).requests,withUnknown.requests);
  }finally{await owner.close();}
  assert.equal(fs.existsSync(path.join(leasedRoot,'sessions.lock')),false);
});
