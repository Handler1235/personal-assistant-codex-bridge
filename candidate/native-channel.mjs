// Production implementation source. Importing does not launch anything.
import {execFileSync} from 'node:child_process';
import {spawnOrdinaryApp} from './workload-launch.mjs';
import {fixedHelperInvocation} from './helper-policy.mjs';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {CLI,CLI_DEFAULTS,validateUser} from './config.mjs';
import {StdioTransport} from './transport.mjs';
import {scopedToolOverrides} from './write-policy.mjs';
import {searchMode as validateSearchMode} from './search-policy.mjs';
import {projectOverride} from './shared-protocol.mjs';
import {scopedPluginToolOverrides,textOnlyOverrides,verifyApprovedAuxiliaryPins} from './task-turn-policy.mjs';
import {directConnectorOverride} from './connector-guard.mjs';
import {StartupDiagnostics,observeStartupChild} from './startup-diagnostics.mjs';
import {futureCliSpawnOptions} from './cli-shell-path.mjs';
const launchStates=new WeakMap();
export function nativePreSpawnFailure(io){const p=launchStates.get(io);return p?.resource_state==='NOT_CREATED'?structuredClone(p):null;}
const same=(a,b)=>a.replaceAll('\\','/').toLowerCase()===b.replaceAll('\\','/').toLowerCase();
export function productionOps(root){
 return {
  hash:file=>createHash('sha256').update(fs.readFileSync(file)).digest('hex'),
  inspect:pid=>{if(!Number.isInteger(pid)||pid<=0)throw new Error('OWNED_PID_REQUIRED');const h=fixedHelperInvocation(root,'Probe-Session.ps1',['-TargetPid',String(pid)]);return JSON.parse(execFileSync(h.file,h.args,{windowsHide:true,encoding:'utf8',maxBuffer:65536}));},
  spawn:spawnOrdinaryApp
 }; // No env enumeration, reconstruction, RunAs, shell or arbitrary PowerShell.
}
export function nativeFactory({root,settings,ops,hostPid,hostFacts,taskScoped=false,scopedMxc=false,searchMode='disabled',textOnly=false,registeredProject=false,verifyProjectBeforeSpawn=null}){
 validateSearchMode(searchMode);
 if(searchMode!=='disabled'&&!taskScoped)throw Error('HOSTED_SEARCH_REQUIRES_DEDICATED_INSTANCE');
 if(scopedMxc&&!taskScoped)throw Error('MXC_REQUIRES_DEDICATED_SCOPED_INSTANCE');
 if(textOnly&&!(taskScoped&&scopedMxc&&searchMode==='disabled'))throw Error('TEXT_ONLY_REQUIRES_EXPLICIT_DISABLED_READONLY');
 if(registeredProject&&(!taskScoped||!scopedMxc||searchMode!=='disabled'||textOnly||typeof verifyProjectBeforeSpawn!=='function'))throw Error('PROJECT_SCOPE_NATIVE_PREFLIGHT_REQUIRED');
 const restrictedTools=textOnly||registeredProject;
 validateUser(hostFacts,settings);
 return function create({cwd}){
 let auxiliaryIdentity=null,io,diagnostic;const channelFactory=({cwd,pin,args})=>{
  let launchArgs,launchOptions,stage='CHECK_OWNER';
  try{
  validateUser(ops.inspect(hostPid),settings);
  stage='CHECK_CLI_PIN';
  if(!same(pin.path,CLI.path)||pin.sha256!==CLI.sha256||JSON.stringify(args)!==JSON.stringify(['app-server','--listen','stdio://'])||ops.hash(CLI.path)!==CLI.sha256)throw new Error('FIXED_CODEX_PIN_OR_ARGUMENTS_REQUIRED');
  stage='CHECK_AUXILIARY_PIN';
  if(scopedMxc&&!restrictedTools)auxiliaryIdentity=verifyApprovedAuxiliaryPins(ops.hash,ops.verifyGeneratedAuxiliary);
  launchArgs=[...args,...Object.entries(CLI_DEFAULTS).flatMap(([key,value])=>['-c',key+'='+JSON.stringify(value)]),'-c',directConnectorOverride(),...(taskScoped?['-c',projectOverride(cwd),'-c','sandbox_mode="read-only"',...scopedToolOverrides(searchMode)]:[]),...(scopedMxc?['-c','windows.sandbox="mxc"',...(restrictedTools?textOnlyOverrides():scopedPluginToolOverrides())]:[])];
  stage='CHECK_SHELL_PATH';
  launchOptions=futureCliSpawnOptions({cwd,stdio:['pipe','pipe','pipe'],windowsHide:true},ops.hash);
  if(registeredProject){stage='CHECK_PROJECT_APPROVAL';verifyProjectBeforeSpawn();}
  }catch(error){diagnostic.record(stage,error);launchStates.set(io,{schema:1,source:'nativeFactory',stage:'BEFORE_SPAWN',resource_state:'NOT_CREATED',connection_id:io.connectionId,cwd,observed_at:new Date().toISOString()});throw error;}
  launchStates.set(io,{resource_state:'SPAWN_ATTEMPTED'});
  const notCreated=()=>launchStates.set(io,{schema:1,source:'nativeFactory',stage:'BEFORE_SPAWN',resource_state:'NOT_CREATED',connection_id:io.connectionId,cwd,observed_at:new Date().toISOString()});
  let child;try{child=observeStartupChild(ops.spawn(CLI.path,launchArgs,launchOptions),diagnostic);}catch(error){if(error.workloadOutcome==='BEFORE_CLI_CREATE')notCreated();diagnostic.record('SPAWN_CALL',error);throw error;}
  if(child.whenOwned)child.whenOwned(()=>{
   const observed=validateUser(ops.inspect(child.pid),settings);
   if(observed.session_id!==hostFacts.session_id||observed.started_ticks!==child.startedTicks)throw Error('CHILD_GENERATION_NOT_PROVEN');
  });
  let exit=null,observedIdentity=null,callbackFailures=0;const listeners=new Set();
  const notifyExit=cb=>{try{cb(structuredClone(exit));}catch{callbackFailures++;}};
  const finish=f=>{if(exit)return;exit={...f,...(observedIdentity?{process:structuredClone(observedIdentity),identity_source:"OWNED_CHILD_EXIT_BOUND_TO_VERIFIED_METADATA"}:{})};for(const cb of [...listeners])notifyExit(cb);};
  child.once('exit',(code,signal)=>finish({code,signal,at:new Date().toISOString()}));
  child.once('error',()=>{if(!child.pid&&(!child.whenOwned||child.workloadOutcome==='BEFORE_CLI_CREATE')){
   if(child.workloadOutcome==='BEFORE_CLI_CREATE')notCreated();
   finish({code:null,spawn_error:true,at:new Date().toISOString()});
  }});
  return {stdin:child.stdin,stdout:child.stdout,stderr:child.stderr,readyForInitialize:child.readyForInitialize,lifecycle:{
   identity:()=>{if(!child.pid||exit)return null;try{const f=validateUser(ops.inspect(child.pid),settings);if(f.session_id!==hostFacts.session_id||(child.whenOwned&&f.started_ticks!==child.startedTicks)||typeof f.started_at!=='string'||typeof f.started_ticks!=='string'||!/^\d+$/.test(f.started_ticks)||!Number.isFinite(Date.parse(f.started_at)))throw new Error('CHILD_GENERATION_NOT_PROVEN');const current={pid:child.pid,started_at:f.started_at,started_ticks:f.started_ticks,user_sid:f.target_owner_sid,session_id:f.session_id,executable:CLI.path,sha256:CLI.sha256,...(taskScoped?{transport_kind:'task_scoped_stdio'}:{}),source:'Windows_process_metadata'};if(observedIdentity&&['pid','started_ticks','started_at','user_sid','session_id','executable','sha256'].some(k=>current[k]!==observedIdentity[k]))throw new Error('CHILD_GENERATION_CHANGED');observedIdentity=structuredClone(current);return current;}catch(error){diagnostic.record('VERIFY_OWNED_IDENTITY',error);throw error;}},
   onExit:cb=>{listeners.add(cb);if(exit)notifyExit(cb);return()=>listeners.delete(cb);},
   observerFailures:()=>callbackFailures
  }};
 };
 io=new StdioTransport({cwd,pin:CLI,channelFactory,reconnectFactory:restrictedTools?null:()=>create({cwd})});
 io.prepareInitialize=()=>{io.start();return io.channel.readyForInitialize;};
 diagnostic=new StartupDiagnostics('NATIVE_STDIO',()=>io.emitDiagnostic());io.startupDiagnostics=diagnostic;io.recordStartupFailure=(stage,error)=>diagnostic.record(stage,error);io.scopedStatusEnabled=taskScoped&&scopedMxc&&!restrictedTools;Object.defineProperty(io,'approvedAuxiliaryIdentity',{get:()=>auxiliaryIdentity});return io;
 };
}
