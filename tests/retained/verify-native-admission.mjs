import {spawn} from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';import {pathToFileURL,fileURLToPath} from 'node:url';
const home=path.dirname(fileURLToPath(import.meta.url));
const run=path.join(home,process.argv[2]??'');
if(!/^native-admission-[a-z0-9-]{1,30}$/.test(process.argv[2]??'')||process.argv.length!==3)throw Error('FRESH_NATIVE_RUN_REQUIRED');
fs.mkdirSync(run);
const cwd=path.join(run,'project');
fs.mkdirSync(cwd);
const registryRoot=path.join(run,'registry');
fs.mkdirSync(registryRoot);
const root=path.resolve('evidence/r1-continuity-20261201/isolated-runtime-01');
const m=x=>import(pathToFileURL(path.join(root,x)).href);
const {BRIDGE_VERSION, CLI, CLI_DEFAULTS, OWNER, validateUser}=await m('config.mjs'),{StdioTransport}=await m('transport.mjs'),{productionOps}=await m('native-channel.mjs'),{directConnectorOverride}=await m('connector-guard.mjs'),{projectOverride}=await m('shared-protocol.mjs'),{textOnlyOverrides}=await m('task-turn-policy.mjs'),{scopedToolOverrides}=await m('write-policy.mjs');
const {makeTaskTurnAdmission}=await m('task-turn-policy.mjs');
const {openProjectRegistry,maintainProjectRegistry}=await m('project-registry.mjs');
const {projectAdmission}=await m('write-policy.mjs');
const registry=openProjectRegistry(registryRoot);
const approval=maintainProjectRegistry(registryRoot,{action:'register',expected_revision:0,project_id:'continuity-native-fixture',
 cwd,writable_roots:[cwd],protected_directories:[]}).changes[0].approval;
const scope={scope_id:approval.scope_id,task_id:'native-policy-fixture-task',target_version:'registry-r1'};
const binding=projectAdmission(registry,scope,cwd);
const ops=productionOps(root);
if(ops.hash(CLI.path)!==CLI.sha256)throw Error('CLI_PIN_CHANGED');
const actor=validateUser(ops.inspect(process.pid),OWNER);
const result={at:new Date().toISOString(),stage:'STARTING',actor_session:actor.session_id,account:'ExampleUser',scope:'ORDINARY_PINNED_NATIVE_USER_HOME_READBACK',model_turns:0,thread_starts:0,raw_config_saved:false,rpc:[]};
const flags=[...Object.entries(CLI_DEFAULTS).flatMap(([k,v])=>['-c',k+'='+JSON.stringify(v)]),'-c',directConnectorOverride(),'-c',projectOverride(cwd),'-c','sandbox_mode="read-only"',...scopedToolOverrides(),'-c','windows.sandbox="mxc"',...textOnlyOverrides()];
let child;
const io=new StdioTransport({cwd,closeMs:10000,channelFactory({args}){
 child=spawn(CLI.path,[...args,...flags],{cwd,stdio:['pipe','pipe','pipe'],windowsHide:true});
 child.once('error',e=>io.lost(e.code??'CLI_SPAWN_ERROR','process'));
 return {stdin:child.stdin,stdout:child.stdout,stderr:child.stderr,lifecycle:{onExit(callback){
  const done=(code,signal)=>callback({code,signal,at:new Date().toISOString()});
  child.once('close',done);return ()=>child.off('close',done);
 }}};
}});
io.onOutcome=({id,method,state,reason})=>{if(state!=='CLAIMED')result.rpc.push({id,method,state,reason});};
try{
 await io.rpc('initialize',{clientInfo:{name:'ExampleBridge_direct_codex_mcp',version:BRIDGE_VERSION},capabilities:{experimentalApi:true}},12000);
 io.notify('initialized',{});
 result.stage='CONFIG_READ';
 const meta=validateUser(ops.inspect(child.pid),OWNER);
 result.cli_actor={session:meta.session_id,pid:meta.pid,started_ticks:meta.started_ticks};
 const returned=await io.rpc('config/read',{cwd,includeLayers:false},12000);
 const c=returned.config;
 if(!c||typeof c!=='object')throw Error('CONFIG_READ_RESPONSE_SHAPE');
 const hooks=c.hooks;
 const map=c.mcp_servers;
 result.configuration={windows_sandbox:c.windows?.sandbox??null,sandbox_mode:c.sandbox_mode??null,search_mode:c.web_search??null,
   nonempty_hooks:!!hooks&&typeof hooks==='object'&&Object.keys(hooks).length>0,
   known_state_hook_key:!!hooks&&Object.prototype.hasOwnProperty.call(hooks,'state'),
   hooks_key_count:hooks&&typeof hooks==='object'?Object.keys(hooks).length:0,
   enabled_mcp:map&&typeof map==='object'?Object.values(map).filter(x=>x?.enabled!==false).length:null,
   plugins_feature:c.features?.plugins??null,apps_feature:c.features?.apps??null};
 result.stage='R1_REAL_ACCOUNT_ADMISSION_NO_TURN';
 const admission=makeTaskTurnAdmission(io,cwd,scope,null,false,binding);
 const outcome=await admission.initialize();
 const req=await io.rpc('configRequirements/read',{},12000);
 const next={...scope,task_id:'native-policy-fixture-next',target_version:'registry-r2'};
 const accepted=await admission.admit(req,next);
 let wrongScope=null;
 try{await admission.admit(req,{...next,scope_id:'project-v1:wrong:'+'a'.repeat(64)});}
 catch(e){wrongScope=e.message;}
 if(!outcome.admitted||!accepted.admitted||accepted.scope.task_id!==next.task_id||
   accepted.scope.target_version!==next.target_version||wrongScope!=='TASK_POLICY_INSTANCE_SCOPE_MISMATCH')throw Error('NATIVE_TASK_SCOPE_PROJECTION_UNEXPECTED');
 result.admitted=outcome.admitted;
 result.second_task_scope=accepted.scope;
 result.second_task_projection_sha256=accepted.projection_sha256;
 result.wrong_scope=wrongScope;
 result.stage='R1_REAL_ACCOUNT_ADMISSION_PASSED_NO_TURN';
}catch(e){result.failure={stage:result.stage,error:e.name,code:e.code??null,message:e.message,rpc_id:e.rpcId??null};result.stage='STOPPED';}
finally {if(io.channel)result.close=await io.close().catch(e=>({err:e.code??e.message}));}
fs.writeFileSync(path.join(run,'R1_USER_ACCOUNT_ADMISSION.json'),JSON.stringify(result,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify(result));
if(result.stage!=='R1_REAL_ACCOUNT_ADMISSION_PASSED_NO_TURN'||result.close?.exit?.code!==0||result.close?.pendingUnknown?.length!==0)process.exitCode=1;