import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash, randomUUID} from 'node:crypto';
import path from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';

const here=path.dirname(fileURLToPath(import.meta.url));
const root=path.resolve(here,'../..');
const candidate=path.join(root,'candidate-local-status-p01-20261201');
const native=path.join(here,'native-lab/run-1b9b0bf6');
const native172=path.join(here,'native-lab/run-15570618');
const report=JSON.parse(fs.readFileSync(path.join(native,'NATIVE_OWNER_RESULT.json'),'utf8'));
const report172=JSON.parse(fs.readFileSync(path.join(native172,'NATIVE_OWNER_RESULT.json'),'utf8'));
const release=JSON.parse(fs.readFileSync(path.join(candidate,'release.json'),'utf8'));
const manifest=JSON.parse(fs.readFileSync(path.join(candidate,'source-manifest.json'),'utf8'));
const sha=b=>createHash('sha256').update(b).digest('hex');
const output=fs.mkdtempSync(path.join(here,'candidate-run-'));
const runtime=path.join(output,'runtime');
fs.mkdirSync(runtime);
for(const name of [...Object.keys(manifest),'release.json','source-manifest.json']) {
  const bytes=fs.readFileSync(path.join(candidate,name));
  if(manifest[name])assert.equal(sha(bytes),manifest[name]);
  fs.writeFileSync(path.join(runtime,name),bytes,{flag:'wx'});
}
fs.writeFileSync(path.join(runtime,'model-settings.json'),JSON.stringify({model:'gpt-6.2-sol',model_reasoning_effort:'ultra',service_tier:'fast'}),{flag:'wx'});
const imp=name=>import(pathToFileURL(path.join(runtime,name)).href);
const {initializeValidatedHost}=await imp('release-files.mjs');
const {CLI,BRIDGE_VERSION}=await imp('config.mjs');
const {HostMcp}=await imp('host-mcp.mjs');
const {SessionHub}=await imp('sessions.mjs');
const {createLocalTaskStatus}=await imp('local-task-status.mjs');
const {maintainProjectRegistry,openProjectRegistry}=await imp('project-registry.mjs');
const registryPath=path.join(output,'registry');
const journal=path.join(output,'ledger');
fs.mkdirSync(registryPath); fs.mkdirSync(journal);
const registry=openProjectRegistry(registryPath);
function register(project_id,cwd) {
  return maintainProjectRegistry(registryPath,{action:'register',expected_revision:registry.read().revision,project_id,cwd,
    writable_roots:[cwd],protected_directories:[]}).changes[0].approval.scope_id;
}
const a=register('p01-native-a',path.join(native,'project-a'));
const b=register('p01-native-b',path.join(native,'project-b'));
const a172=register('p01-native-172-a',path.join(native172,'project-a'));
const b172=register('p01-native-172-b',path.join(native172,'project-b'));
const machine_id='example-host';
const aThread='7983fa13-072f-56e4-a73f-bdb97b18502c';
const bThread='fc6fbd4c-4dd7-5fb9-898d-04067ea5d725';
const target=(project_ref,thread_id,turn_id)=>({machine_id,project_ref,thread_id,turn_id});
const completed=target(a,aThread,'4c8d4664-3d10-5809-8dce-0d0f22231624');
const interrupted=target(a,aThread,'ff1c86b9-4c94-51f5-bdc2-89e274f53f88');
const failed=target(b,bThread,'d295429a-79a7-5251-8fa9-dce48d8906af');
const deps={machine_id,projectRegistry:registry};
let factoryCalls=0, requestId=0, host;
const options={root:journal,machine_id,projectRegistry:registry,
  factory(){factoryCalls++;throw Error('EXECUTION_NOT_ALLOWED')},
  host_identity:{pid:process.pid,started_ticks:'100',started_at:new Date().toISOString()}};
const historyHome=path.join(native,'home');
const seen={};
let hub;
function call(method,params){return host.handle({jsonrpc:'2.0',id:++requestId,method,params});}
async function init(){const r=await call('initialize',{protocolVersion:'2025-06-18'});assert.equal(r.result.serverInfo.version,BRIDGE_VERSION);}
async function run(identity,expected){
  const r=await call('tools/call',{name:'local_task_status',arguments:identity});
  assert.equal(r.result?.isError,undefined,JSON.stringify(r));
  const result=JSON.parse(r.result.content[0].text);
  assert.deepEqual(result.identity,identity);
  assert.equal(result.state,expected,JSON.stringify(result));
  assert.equal(result.control_allowed,false);
  assert.deepEqual(result.waiting,{type:null,native_request_id:null});
  assert.equal(result.source.owner_reachability,'UNVERIFIED');
  assert.deepEqual(Object.keys(result).sort(),['control_allowed','coverage','identity','last_event_at_utc','native_state','reason','source','state','terminal_evidence','waiting']);
  return result;
}

try {
  assert.equal(report.status,'PASS_ACTUAL_ISOLATED_NATIVE_EXPERIMENT');
  assert.equal(report.cli_sha256,CLI.sha256);
  await initializeValidatedHost(runtime,async validated=>{
    assert.deepEqual(validated,release);
    hub=new SessionHub(options);
    host=new HostMcp(hub,options.host_identity,null,createLocalTaskStatus({...deps,historyHome}));
  });
  await init();
  const schemas=(await call('tools/list',{})).result.tools;
  const schema=schemas.find(tool=>tool.name==='local_task_status');
  assert.equal(schema.annotations.readOnlyHint,true);
  assert.deepEqual(schema.inputSchema.required,['machine_id','project_ref','thread_id','turn_id']);
  assert.equal(schema.inputSchema.additionalProperties,false);
  const statePath=path.join(journal,'sessions.json');
  const unchanged=sha(fs.readFileSync(statePath));
  assert.equal(hub.live.size,0);
  assert.equal(Object.keys(hub.s.instances).length,0);
  assert.equal(Object.keys(hub.s.requests).length,0);
  [seen.T03,seen.T04,seen.T05]=await Promise.all([run(completed,'COMPLETED'),run(failed,'FAILED'),run(interrupted,'INTERRUPTED')]);
  for(const item of Object.values(seen))assert.equal(item.terminal_evidence?.state,item.state);
  assert.notEqual(seen.T03.identity.turn_id,seen.T05.identity.turn_id);
  assert.equal(seen.T03.identity.thread_id,seen.T05.identity.thread_id);
  seen.T11={two_parallel_exact_projects:true,wrong_project:await run({...completed,project_ref:b},'UNKNOWN')};
  assert.equal(seen.T11.wrong_project.reason,'PROJECT_SCOPE_UNVERIFIED');
  const wrongTurn=completed.turn_id.replace(/.$/,'0');
  seen.T12=await run({...completed,turn_id:wrongTurn},'UNKNOWN');
  assert.equal(seen.T12.reason,'TARGET_TURN_NOT_FOUND');
  const wrong=await call('tools/call',{name:'local_task_status',arguments:{...completed,machine_id:'OTHER'}});
  assert.equal(wrong.result.isError,true);
  const extra=await call('tools/call',{name:'local_task_status',arguments:{...completed,cwd:native}});
  assert.equal(extra.result.isError,true);
  const arrayId=await call('tools/call',{name:'local_task_status',arguments:{...completed,turn_id:[completed.turn_id]}});
  assert.equal(arrayId.result.isError,true);
  assert.equal(sha(fs.readFileSync(statePath)),unchanged);
  assert.equal(factoryCalls,0);
  assert.equal(host.activeMutations,0);
  assert.equal(Object.keys(hub.s.requests).length,0);
  seen.T13={state_sha256:unchanged,forbidden_control_calls:factoryCalls,model_calls:0,instance_count:0,request_count:0,
    machine_mismatch_rejected:true,caller_path_rejected:true};

  // Only the synthetic observer loses its input. The official execution files
  // and identities are preserved for the recovery read.
  const inaccessible=path.join(output,'empty-observer-home');fs.mkdirSync(inaccessible);
  host=new HostMcp(hub,options.host_identity,null,createLocalTaskStatus({...deps,historyHome:inaccessible}));
  await init();
  const missing=await run(completed,'UNKNOWN');
  await hub.close();hub=null;
  hub=new SessionHub(options);
  host=new HostMcp(hub,options.host_identity,null,createLocalTaskStatus({...deps,historyHome}));
  await init();
  seen.T08={unavailable:missing,recovered:await run(completed,'COMPLETED')};
  seen.T09={new_observer_hub:true,no_replay:factoryCalls===0,result:await run(failed,'FAILED')};
  seen.T10={earlier:await run(completed,'COMPLETED'),later:await run(interrupted,'INTERRUPTED'),
    concurrent_live_turn_covered_by_native_lab_only:true};
  assert.equal(report172.status,'PASS_ACTUAL_ISOLATED_NATIVE_EXPERIMENT');
  assert.equal(report172.cli_sha256,'9eb3dff7b395cb5b8456dbad73b8b535baec3fe8dd91fa3bda99153c4ec54070');
  host=new HostMcp(hub,options.host_identity,null,createLocalTaskStatus({...deps,historyHome:path.join(native172,'home')}));
  await init();
  seen.STANDALONE_0172={completed:await run(target(a172,'9960f753-5f8a-54dc-8c43-b96ff6b940cf','1ff062b7-f6c6-53a5-8cda-4d1783820bc4'),'COMPLETED'),
    interrupted:await run(target(a172,'9960f753-5f8a-54dc-8c43-b96ff6b940cf','f2bde1e2-8c99-56c2-a471-ffd53be15e72'),'INTERRUPTED'),
    failed:await run(target(b172,'e4ce2039-e3dd-5ee4-abbc-0f068bfab9fe','89130e9e-5e22-577a-9e1f-183ffc79f260'),'FAILED')};
  for(const result of Object.values(seen.STANDALONE_0172))assert.equal(result.source.creator_cli_version,'0.172.0');
  assert.equal(sha(fs.readFileSync(statePath)),unchanged);
  assert.equal(factoryCalls,0);
  await hub.close();hub=null;
  const result={status:'PASS_P01_CANDIDATE_HOST_HISTORICAL_READBACK',bridge_version:BRIDGE_VERSION,release,
    cli_sha256:CLI.sha256,scope:'ACTUAL_PINNED_NATIVE_ROLLOUTS_THROUGH_ISOLATED_CANDIDATE_HOST_MCP',observed_at_utc:new Date().toISOString(),
    tool_schema:schema,seen,isolated_host_module_loaded:true,original_login_loader_called:false,original_dot_tested:false,
    formal_adoption:false,live_owner_connected_by_candidate:false};
  fs.writeFileSync(path.join(output,'RESULT.json'),JSON.stringify(result,null,2)+'\n',{flag:'wx'});
  console.log(JSON.stringify({status:result.status,output,tests:Object.keys(seen)}));
} catch(error) {
  fs.writeFileSync(path.join(output,'STOP.json'),JSON.stringify({status:'FAIL',reason:error.message},null,2)+'\n',{flag:'wx'});
  throw error;
} finally {
  if(hub)await hub.close();
}
