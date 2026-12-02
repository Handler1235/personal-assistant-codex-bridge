import path from 'node:path';
import {CLI} from './config.mjs';

// This affects only the named connector in the bridge-owned Codex process.
export const DIRECT_CONNECTOR_ID='asdk_app_example_fixture';
export const directConnectorOverride=()=>`apps.${DIRECT_CONNECTOR_ID}.enabled=false`;
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const check=(ok,code)=>{if(!ok)throw Error(code);};
const sameProcess=(a,b)=>Number.isInteger(a?.pid)&&a.pid>0&&a.pid===b?.pid&&
 typeof a.started_ticks==='string'&&a.started_ticks.length>0&&a.started_ticks===b?.started_ticks;
export function bindDirectThreadConfig(params){
 check(plain(params),'DIRECT_THREAD_PARAMETERS_INVALID');
 const config=params.config??{};check(plain(config),'DIRECT_THREAD_CONFIG_INVALID');
 const apps=config.apps??{};check(plain(apps),'DIRECT_THREAD_APPS_INVALID');
 const app=apps[DIRECT_CONNECTOR_ID]??{};check(plain(app),'DIRECT_THREAD_TARGET_CONFIG_INVALID');
 return {...params,config:{...config,apps:{...apps,[DIRECT_CONNECTOR_ID]:{...app,enabled:false}}}};
}

// The observation comes from the owned connection, bracketed by identity checks.
// A config file or a separate probe is not substituted for that response.
export async function readConnectorGuard(io,cwd,expectedProcess){
 check(typeof io?.rpc==='function'&&typeof io?.identity==='function'&&!io.closed,'DIRECT_CONNECTION_UNAVAILABLE');
 check(typeof cwd==='string'&&path.isAbsolute(cwd)&&typeof io.cwd==='string'&&path.isAbsolute(io.cwd),'DIRECT_CONNECTION_CWD_UNKNOWN');
 const before=io.identity();
 check(sameProcess(before,expectedProcess),'DIRECT_PROCESS_IDENTITY_UNBOUND');
 const connection=io.connectionId;
 check(typeof connection==='string'&&connection.length>0,'DIRECT_CONNECTION_ID_UNKNOWN');
 const response=await io.rpc('config/read',{includeLayers:true,cwd},15000);
 const after=io.identity();
 check(!io.closed&&io.connectionId===connection&&sameProcess(before,after),'DIRECT_PROCESS_OR_CONNECTION_CHANGED');
 const app=plain(response?.config?.apps)?response.config.apps[DIRECT_CONNECTOR_ID]:undefined;
 const enabled=plain(app)&&Object.hasOwn(app,'enabled')&&typeof app.enabled==='boolean'?app.enabled:null;
 const origin=response?.origins?.[`apps.${DIRECT_CONNECTOR_ID}.enabled`]?.name?.type;
 return {
  process:{pid:after.pid,started_ticks:after.started_ticks,started_at:after.started_at??null},
  cwd:{configuration:cwd,process_launch:io.cwd}, cwd_source:'config_read_argument_and_owned_launch_cwd',
  version:{value:after.sha256===CLI.sha256?CLI.version:null,source:after.sha256===CLI.sha256?'owned_spawn_binary_hash_and_version_pin':'UNKNOWN',runtime_version_independently_observed:false},
  target:{id:DIRECT_CONNECTOR_ID,enabled},
  source:{interface:'config/read',connection_id:connection,origin_type:['commandLine','user','system','project','sessionFlags','managed'].includes(origin)?origin:null,raw_config_retained:false}
 };
}
export async function requireConnectorDisabled(io,cwd,expectedProcess){
 const observation=await readConnectorGuard(io,cwd,expectedProcess);
 check(observation.target.enabled===false,observation.target.enabled===true?'DIRECT_CONNECTOR_ENABLED':'DIRECT_CONNECTOR_VALUE_UNKNOWN');
 return observation;
}
