import {WRITE_SCOPE_IDS,fixedScope} from './write-scopes.mjs';
// Private fixed helper invocation construction. No process startup at module load.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
export const POWERSHELL=Object.freeze({
 path:'C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe'
});
export const HELPER_PREFIX=Object.freeze(['-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File']);
const names=new Set(['Probe-BootResources.ps1','Probe-Session.ps1','Start-NativeConsole.ps1','Inspect-NativeConsole.ps1','Inspect-WriteScope.ps1','Inspect-ProjectPaths.ps1']);
const fail=(ok,msg)=>{if(!ok)throw Error(msg);};
export function assertParentPolicyAbsent(env=process.env){
 fail(!Object.keys(env).some(k=>k.toLowerCase()==='psexecutionpolicypreference'),'PARENT_PROCESS_POLICY_ENV_PRESENT');
}
export function fixedHelperInvocation(root,name,args){
 assertParentPolicyAbsent();
 fail(names.has(name)&&Array.isArray(args)&&args.every(x=>typeof x==='string'),'FIXED_HELPER_ARGUMENTS_REQUIRED');
 const id=x=>/^[A-Za-z0-9_-]{1,128}$/.test(x),pid=x=>/^[1-9][0-9]{0,9}$/.test(x)&&Number(x)<=2147483647;
 if(name==='Probe-BootResources.ps1')fail(args.length===2&&args[0]==='-TargetPids'&&args[1].split(',').every(pid)&&new Set(args[1].split(',')).size===args[1].split(',').length,'FIXED_BOOT_RESOURCE_ARGUMENTS');
 if(name==='Probe-Session.ps1')fail(args.length===2&&args[0]==='-TargetPid'&&pid(args[1]),'FIXED_PROBE_ARGUMENTS');
 if(name==='Start-NativeConsole.ps1'||name==='Inspect-NativeConsole.ps1'){
  fail(args.length===(name==='Start-NativeConsole.ps1'?8:10)&&args[0]==='-Kind'&&['backend','tui'].includes(args[1])&&args[2]==='-InstanceId'&&id(args[3])&&args[4]==='-RequestId'&&id(args[5])&&args[6]==='-GenerationId'&&/^g-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(args[7]),'FIXED_CONSOLE_ARGUMENTS');
  if(name==='Inspect-NativeConsole.ps1')fail(args[8]==='-Action'&&['Inspect','RequestNormalExit','ConfirmClosedWindow'].includes(args[9])&& (args[9]!=='ConfirmClosedWindow'||args[1]==='tui'),'FIXED_CONSOLE_ACTION');
 }
 if(name==='Inspect-WriteScope.ps1'){
  const norm=x=>x.replaceAll('\\','/').toLowerCase();
  fail(args.length===6&&args.every(x=>typeof x==='string')&&args[0]==='-Candidate'&&args[2]==='-Evidence'&&args[4]==='-Cwd','FIXED_WRITE_SCOPE_ARGUMENTS');
  const grant=WRITE_SCOPE_IDS.map(fixedScope).find(g=>norm(args[1])===norm(g.roots[0])&&norm(args[3])===norm(g.roots[1]));
  fail(grant&&/^[A-Za-z]:[\\/]/.test(args[5])&&!args[5].slice(2).includes(':')&&!args[5].includes('\0')&&!args[5].split(/[\\/]/).includes('..')&&(norm(args[5])===norm(args[1])||!grant.exact_cwd&&norm(args[5]).startsWith(norm(args[1])+'/')),'FIXED_WRITE_SCOPE_ARGUMENTS');
 }
 if(name==='Inspect-ProjectPaths.ps1'){
  fail(args.length===2&&args[0]==='-PathsBase64'&&args[1].length<=24000&&/^[A-Za-z0-9+/]+={0,2}$/.test(args[1]),'FIXED_PROJECT_PATH_ARGUMENTS');
  const bytes=Buffer.from(args[1],'base64');
  fail(bytes.toString('base64')===args[1],'FIXED_PROJECT_PATH_ARGUMENTS');
  const paths=JSON.parse(bytes.toString('utf8'));
  fail(Array.isArray(paths)&&paths.length>0&&paths.every(p=>typeof p==='string'&&/^[A-Za-z]:\//.test(p)&&!p.slice(3).includes(':')&&
    p.slice(3).split('/').every(s=>s.length>0&&!/[. ]$|[\\\u0000-\u001f]/.test(s))),'FIXED_PROJECT_PATH_ARGUMENTS');
 }
 const hash=file=>createHash('sha256').update(fs.readFileSync(file)).digest('hex');
 const manifest=JSON.parse(fs.readFileSync(path.join(root,'source-manifest.json'),'utf8')),script=path.join(root,name);
 fail(/^[a-f0-9]{64}$/.test(manifest[name]??'')&&hash(script)===manifest[name],'FIXED_HELPER_SOURCE_CHANGED');
 try{
  fs.readFileSync(script+':Zone.Identifier');
  throw Error('FIXED_HELPER_ZONE_REQUIRES_REVIEW');
 }catch(e){if(e.code!=='ENOENT')throw e;}
 return {file:POWERSHELL.path,args:[...HELPER_PREFIX,script,...args]};
}

