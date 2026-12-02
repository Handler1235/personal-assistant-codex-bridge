// Manual deployment entry only. Importing the adapter modules never launches CLI.
import fs from 'node:fs';
import path from 'node:path';
import {homedir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {validateSettings,validateUser,NODE} from './config.mjs';
import {productionOps,nativeFactory} from './native-channel.mjs';
import {HostMcp,attachNoticeA,installNoticeAWindow,createScopedRoute,createFixtureHost,noticeAApproved} from './host-mcp.mjs';
import {createNoticeBReadbackRoute} from './notice-b-readback.mjs';
import {sharedRuntime} from './shared-channel.mjs';
import {toolCallShape} from './session-mcp.mjs';
import {serveHostMcp,logonReceipts} from './host-runtime.mjs';
import {initializeValidatedHost} from './release-files.mjs';
import {productionProjectRegistry} from './project-registry.mjs';
import {createLocalTaskStatus} from './local-task-status.mjs';
const root=path.dirname(fileURLToPath(import.meta.url));
if(process.argv.length!==3||process.argv[2]!=='--serve')throw new Error('EXPLICIT_SERVE_REQUIRED');
await initializeValidatedHost(root,async release=>{
const settings=validateSettings(JSON.parse(fs.readFileSync(path.join(root,'host.settings.json'),'utf8')),root);
const hashes=JSON.parse(fs.readFileSync(path.join(root,'source-manifest.json'),'utf8'));
for(const [name,hash]of Object.entries(hashes)){if(!/^[A-Za-z0-9_.-]+$/.test(name)||createHash('sha256').update(fs.readFileSync(path.join(root,name))).digest('hex')!==hash)throw new Error('SOURCE_MANIFEST_MISMATCH');}
const ops=productionOps(root);if(ops.hash(process.execPath)!==NODE.sha256)throw new Error('NODE_PIN_MISMATCH');
const facts=validateUser(ops.inspect(process.pid),settings);
// Mandatory original authorization assembly; import failure remains fatal and
// precedes persistent startup effects. No fallback or replacement SessionHub.
const {SessionHub}=await import('./sessions.mjs');
const state=path.join(root,'state');fs.mkdirSync(state,{recursive:true});
// Stale locks are deliberately preserved. No adoption, PID killing or UNKNOWN replay.
const projectRegistry=productionProjectRegistry();
const shared=sharedRuntime({root,settings,ops,projectRegistry});
const receipt={pid:process.pid,started_at:facts.started_at,started_ticks:facts.started_ticks,user_sid:facts.target_owner_sid,session_id:facts.session_id,at:new Date().toISOString()};
const startupRoot='C:/ProgramData/ExampleBridge Direct Codex/Startup';
const startup=logonReceipts(startupRoot,receipt,release,process.ppid);
let noticeA,noticeB;
const runtime=serveHostMcp({startup,identity:receipt,stateDir:state,input:process.stdin,output:process.stdout,onResponse:(m,r,sent)=>noticeA?.afterWrite(m,r,sent),
 onDetached:()=>{noticeA?.stop('HOST_DETACHED');noticeB?.revoke();},
 onPlannedExit:()=>{noticeA?.stop('HOST_STOPPED');noticeB?.revoke();}});
process.once('SIGINT',()=>runtime.detach('OWNER_SIGNAL_UNKNOWN_NO_IMPLICIT_CLI_STOP'));
process.once('SIGTERM',()=>runtime.detach('OWNER_SIGNAL_UNKNOWN_NO_IMPLICIT_CLI_STOP'));
const hub=await SessionHub.openForLogin({root:state,machine_id:settings.machine_id,factory:shared.factory,
 windowProvider:shared.windowProvider,host_identity:receipt,projectRegistry},startup);
const localTaskStatus=createLocalTaskStatus({machine_id:settings.machine_id,projectRegistry,historyHome:path.join(homedir(),'.codex')});
const mcp=new HostMcp(hub,receipt,{root,release},localTaskStatus);
noticeA=attachNoticeA(mcp,{startup,startupRoot,identity:receipt,release,binding:noticeAApproved,
 runParent:path.resolve(root,'../evidence/notice-dots-20261124-01/original-dots-a-maintenance-01/activated'),
 installNoticeAWindow,createScopedRoute,createFixtureHost});
noticeB=createNoticeBReadbackRoute({
 normal:{get ready(){return mcp.ready;},handle:mcp.handle.bind(mcp)},
 binding:Object.freeze({"case_id":"r131-notice-b-dots-20261124-0ae2b7641ee3","machine_id":"example-host","instance_id":"r131-notice-b-dots-20261124-0ae2b7641ee3-instance","task_id":"r131-notice-b-dots-20261124-0ae2b7641ee3-terminal","target_version":"notice-b-readback-20261125-01"}),
 caseRoot:path.resolve(root,'../evidence/notice-dots-20261124-01/native-events-b-04/window-live-01'),
 resolveWindow:()=>{
  const boot=startup.noticeABootTicks();
  if(!boot)return null;
  return {lifecycle:{operation_id:"r131-notice-b-readback-20261125-01",boot_ticks:boot,host_pid:receipt.pid,
   host_started_ticks:receipt.started_ticks,release_id:release.release_id,manifest_sha256:release.manifest_sha256},
   windowFile:path.join(startupRoot,'runs',boot,'NOTICE_B_WINDOW.json')};
 }
});
mcp.handle=noticeB.handle;
runtime.attach(hub,mcp);
});
