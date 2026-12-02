import {validateTicket,registeredEndpoint} from './generation-validation.mjs';
import path from 'node:path';import{createHash}from'node:crypto';
import{BRIDGE_VERSION,CLI,CLI_DEFAULTS,INSTALL_ROOT,OWNER}from'./config.mjs';
import {directConnectorOverride} from './connector-guard.mjs';
export const check=(v,c)=>{if(!v)throw Error(c);};
export function safeId(v){check(typeof v==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(v)&&!['constructor','prototype','__proto__'].includes(v),'INVALID_NATIVE_ID');return v;}
const hex=v=>createHash('sha256').update(v).digest('hex').slice(0,24);
export const endpointFor=registeredEndpoint;
export const GENERATION_SCHEMA=2,GENERATION_LAYOUT='r131-shared-generation-v2';
export function generationId(v){check(typeof v==='string'&&/^g-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v),'GENERATION_SCHEMA_REQUIRED');return v;}
export function ticketPaths(root,instance,kind,request,generation){safeId(instance);safeId(request);generationId(generation);check(['backend','tui'].includes(kind),'NATIVE_KIND');const stem=kind+(kind==='tui'?'-'+hex(request):'');const dir=path.join(root,'state',instance,'generations',generation);return{dir,ticket:path.join(dir,stem+'.launch.json'),claim:path.join(dir,stem+'.claim.json'),runtime:path.join(dir,stem+'.runtime.json')};}
export const GENERATION_FIELDS=['schema_version','layout','bridge_version','machine_id','instance_id','generation_id','previous_generation_id','request_id','connection_id','cwd','endpoint','cli_pin'];
export function generationBinding(t){return Object.fromEntries(GENERATION_FIELDS.map(k=>[k,structuredClone(t[k])]));}
export function sameGeneration(a,b){return GENERATION_FIELDS.every(k=>JSON.stringify(a?.[k])===JSON.stringify(b?.[k]));}
export function validateGenerationTicket(t){return validateTicket(t);}
export const projectOverride=cwd=>'projects={'+JSON.stringify(path.resolve(cwd))+'={trust_level="untrusted"}}';
export function nativeArgs(t){
 validateGenerationTicket(t);
 check(path.isAbsolute(t.cwd)&&!t.cwd.includes('\0'),'ABSOLUTE_CWD_REQUIRED');
 check(t.endpoint===endpointFor(t.machine_id,t.instance_id),'REGISTERED_ENDPOINT_REQUIRED');
 const config=Object.entries(CLI_DEFAULTS).flatMap(([k,v])=>['-c',k+'='+JSON.stringify(v)]);
 if(t.kind==='backend')return['app-server','--listen','unix://'+t.endpoint.replaceAll('\\','/'),...config,'-c',directConnectorOverride(),'-c',projectOverride(t.cwd),'-c','sandbox_mode="read-only"','-c','thread_unload_delay_secs=0'];
 check(t.kind==='tui','NATIVE_KIND');safeId(t.thread_id);safeId(t.session_id);
 return['resume',t.thread_id,'--remote','unix://'+t.endpoint.replaceAll('\\','/'),'--no-alt-screen','--cd',t.cwd,...config,'-c',directConnectorOverride(),'-c',projectOverride(t.cwd)];
}
