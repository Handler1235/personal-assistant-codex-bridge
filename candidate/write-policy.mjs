import {verifyEffectiveModel} from './model-policy.mjs';
import {fixedHelperInvocation} from './helper-policy.mjs';
// Fixed grants retain their native behavior. Registered grants require a Host-held approval.
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';

import {WRITE_SCOPE_ID,WRITE_ROOTS,WRITE_SCOPE_IDS,FILM_SCOPE_ID,scopeRoots,fixedScope} from './write-scopes.mjs';
import {assertProjectAuthorization,canonicalProjectPath,inspectProjectDirectories,isRegisteredWriteScope} from './project-registry.mjs';
import {searchMode} from './search-policy.mjs';
export {WRITE_SCOPE_ID,WRITE_ROOTS,WRITE_SCOPE_IDS,FILM_SCOPE_ID,scopeRoots,assertProjectAuthorization,isRegisteredWriteScope};
export {WRITE_SCOPE_SCHEMA} from './write-scope-schema.mjs';
function selected(scope,authorization){
 writeBinding(scope);
 if(!isRegisteredWriteScope(scope.scope_id)){check(authorization==null,'UNEXPECTED_PROJECT_AUTHORIZATION');return fixedScope(scope.scope_id);}
 const entry=assertProjectAuthorization(scope,authorization?.cwd,authorization);
 return {roots:entry.writable_roots,cwd:entry.cwd,authorization:entry};
}
function boundCwd(cwd,grant){
 if(grant.authorization){const p=canonicalProjectPath(cwd);check(same(p,grant.cwd),'PROJECT_CWD_MISMATCH');return p;}
 const p=cleanAbsolute(cwd);check(within(p,grant.roots[0])&&(!grant.exact_cwd||same(p,grant.roots[0])),'WRITE_SCOPE_CWD_OUTSIDE_CANDIDATE');return p;
}
export function projectAdmission(registry,scope,cwd){
 if(!isRegisteredWriteScope(scope?.scope_id))return null;
 check(typeof registry?.resolve==='function','PROJECT_REGISTRY_REQUIRED');
 return assertProjectAuthorization(scope,cwd,registry.resolve(scope.scope_id,cwd));
}
// Keep the requested hosted-search mode; do not globally disable unrelated MCPs.
export const SCOPED_MCP_DISABLE=Object.freeze([]);
export const scopedToolOverrides=(mode='disabled')=>['-c','web_search='+JSON.stringify(searchMode(mode))];
const check=(v,c)=>{if(!v)throw Error(c);};
const copy=x=>structuredClone(x);
const norm=s=>s.replaceAll('\\','/').replace(/^\/\/\?\//,'').replace(/\/$/,'').toLowerCase();
const same=(a,b)=>norm(a)===norm(b);
const within=(p,r)=>same(p,r)||norm(p).startsWith(norm(r)+'/');
const plain=x=>x&&typeof x==='object'&&!Array.isArray(x);
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
export function writeBinding(scope,task_id=scope?.task_id,target_version=scope?.target_version){
 check(plain(scope)&&Object.keys(scope).sort().join('|')==='scope_id|target_version|task_id','EXACT_WRITE_SCOPE_REQUIRED');
 if(!isRegisteredWriteScope(scope.scope_id))scopeRoots(scope.scope_id);
 for(const v of [scope.task_id,scope.target_version])check(typeof v==='string'&&/^[A-Za-z0-9_-]{1,96}$/.test(v)&&!['__proto__','prototype','constructor'].includes(v),'INVALID_WRITE_BINDING');
 check(scope.task_id===task_id&&scope.target_version===target_version,'WRITE_SCOPE_BINDING_MISMATCH');
 return copy(scope);
}
export function sameWriteBinding(a,b){return !!a&&!!b&&['scope_id','task_id','target_version'].every(k=>a[k]===b[k]);}
function cleanAbsolute(p){
 check(typeof p==='string'&&/^[A-Za-z]:[\\/]/.test(p)&&!p.slice(2).includes(':')&&!p.includes('\0')&&!p.startsWith('\\\\')&&!p.split(/[\\/]/).some(x=>x==='..'),'WRITE_SCOPE_PATH_SYNTAX');
 return path.resolve(p);
}
function realDir(p){const absolute=cleanAbsolute(p),s=fs.lstatSync(absolute);check(s.isDirectory()&&!s.isSymbolicLink(),'WRITE_SCOPE_DIRECTORY_REQUIRED');return fs.realpathSync.native(absolute);}
export function inspectWritePaths(cwd,scope,authorization=null){
 const grant=selected(scope,authorization),binding=copy(scope),requested=boundCwd(cwd,grant);
 if(grant.authorization){
  const {identities,windows_entries_checked,observed_at}=inspectProjectDirectories(grant.authorization);
  check(JSON.stringify(identities)===JSON.stringify(grant.authorization.path_identities),'PROJECT_DIRECTORY_IDENTITY_CHANGED');
  return {scope:binding,cwd:requested,writable_roots:[...grant.roots],protected_directories:[...authorization.protected_directories],
   path_identities:identities,approval_sha256:authorization.approval_sha256,approval_revision:authorization.approval_revision,
   inspection_scope:'ROOTS_PROTECTIONS_CWD_AND_ANCESTRY_ONLY',reparse_points:0,windows_entries_checked,observed_at};
 }
 const roots=grant.roots.map(realDir),real=realDir(requested);
 check(roots.every((r,i)=>same(r,grant.roots[i])),'WRITE_SCOPE_ROOT_REDIRECTED');
 check(within(real,roots[0])&&same(requested,real),'WRITE_SCOPE_CWD_OUTSIDE_CANDIDATE');
 const entries=new Set([...roots,real]).size;let parsed;
 try{const h=fixedHelperInvocation(path.dirname(fileURLToPath(import.meta.url)),'Inspect-WriteScope.ps1',['-Candidate',roots[0],'-Evidence',roots[1],'-Cwd',real]);parsed=JSON.parse(execFileSync(h.file,h.args,{windowsHide:true,encoding:'utf8',maxBuffer:8192}));}catch{throw Error('WRITE_SCOPE_REPARSE_OR_METADATA_CHECK_FAILED');}
 check(parsed.ok===true&&parsed.reparse_points===0,'WRITE_SCOPE_REPARSE_OR_METADATA_CHECK_FAILED');
 return {scope:binding,cwd:real,writable_roots:roots,entries_checked:entries,windows_entries_checked:parsed.entries_checked,inspection_scope:'ROOTS_CWD_AND_ANCESTRY_ONLY',reparse_points:0,observed_at:parsed.observed_at,root_identity:roots.map(r=>{const s=fs.statSync(r);return{path:r,dev:s.dev,ino:s.ino,birthtime_ms:s.birthtimeMs};})};
}
export function recheckWritePaths(cwd,prior,scope,authorization=null){
 check(sameWriteBinding(writeBinding(scope),prior?.scope),'WRITE_SCOPE_PATH_BINDING_CHANGED');
 const current=inspectWritePaths(cwd,scope,authorization);
 if(authorization)check(current.approval_sha256===prior.approval_sha256&&JSON.stringify(current.path_identities)===JSON.stringify(prior.path_identities),'PROJECT_DIRECTORY_IDENTITY_CHANGED');
 else check(current.root_identity.every((s,i)=>same(s.path,prior.root_identity[i]?.path)&&s.dev===prior.root_identity[i].dev&&s.ino===prior.root_identity[i].ino&&s.birthtime_ms===prior.root_identity[i].birthtime_ms),'WRITE_SCOPE_ROOT_IDENTITY_CHANGED');
 return current;
}
export function taskDomains(t){return t?.write_scope?selected(t.write_scope,t.write_authorization).roots.map(norm):[typeof t==='string'?t:t.domain];}
export const overlap=(a,b)=>a===b||a.startsWith(b+'/')||b.startsWith(a+'/');
export function nativeWritePolicy(scope,authorization=null){const roots=selected(scope,authorization).roots;return{type:'workspaceWrite',writableRoots:[...roots],networkAccess:false,excludeTmpdirEnvVar:true,excludeSlashTmp:true};}
export function writeThreadParams(cwd,scope,authorization=null){const grant=selected(scope,authorization);boundCwd(cwd,grant);return{cwd,ephemeral:false,sandbox:'workspace-write',approvalPolicy:authorization?'never':'on-request',config:{sandbox_workspace_write:{writable_roots:[...grant.roots],network_access:false,exclude_tmpdir_env_var:true,exclude_slash_tmp:true}}};}
export function requirementProjection(result,writeRequested=true,authorization=null){
 check(plain(result)&&Object.hasOwn(result,'requirements'),'MANAGED_REQUIREMENTS_RESPONSE_UNKNOWN');const r=result.requirements;
 check(r===null||plain(r),'MANAGED_REQUIREMENTS_RESPONSE_UNKNOWN');
 if(r){
  if(r.allowedSandboxModes!==undefined&&r.allowedSandboxModes!==null)check(Array.isArray(r.allowedSandboxModes)&&r.allowedSandboxModes.includes(writeRequested?'workspace-write':'read-only'),'MANAGED_SANDBOX_MODE_NOT_ALLOWED');
  if(r.allowedApprovalPolicies!==undefined&&r.allowedApprovalPolicies!==null)check(Array.isArray(r.allowedApprovalPolicies)&&r.allowedApprovalPolicies.includes(authorization?'never':'on-request'),'MANAGED_APPROVAL_POLICY_NOT_ALLOWED');
  check(r.defaultPermissions==null&&r.allowedPermissionProfiles==null,'MANAGED_NAMED_PROFILE_REQUIRES_EXACT_SCOPE_REVIEW');
 }
 return {observed_at:new Date().toISOString(),requirements_sha256:hash(r),configured:r!==null,allowedSandboxModes:r?.allowedSandboxModes??null,allowedApprovalPolicies:r?.allowedApprovalPolicies??null,native_remains_authority:true};
}
// Native filesystem policy does not constrain remote MCP tool implementations.
// Other tools retain their own existing permission and approval policies.
export function verifyScopedAuxiliaryTools(config,mode='disabled'){
 check(plain(config),'WRITE_SCOPE_CONFIG_UNVERIFIED');
 check(config.web_search===searchMode(mode),'WRITE_SCOPE_WEB_SEARCH_MODE_MISMATCH');
 const servers=config.mcp_servers??{};
 check(plain(servers),'WRITE_SCOPE_MCP_CONFIGURATION_UNVERIFIED');
 check(Object.values(servers).every(plain),'WRITE_SCOPE_MCP_CONFIGURATION_UNVERIFIED');
 return {web_search:mode,configured_mcp_servers:Object.keys(servers).length,enabled_mcp_servers:Object.values(servers).filter(s=>s.enabled!==false).length,remote_tools_not_a_filesystem_sandbox:true,hosted_search_not_local_network:true};
}
export function verifyWritePolicy(r,cwd,scope,authorization=null){
 const grant=selected(scope,authorization);boundCwd(cwd,grant);const s=r?.sandbox;check(typeof r?.cwd==='string'&&same(r.cwd,cwd),'WRITE_EFFECTIVE_CWD_MISMATCH');
 check(s?.type==='workspaceWrite'&&s.networkAccess===false&&s.excludeTmpdirEnvVar===true&&s.excludeSlashTmp===true,'WRITE_EFFECTIVE_POLICY_MISMATCH');
 check(Array.isArray(s.writableRoots)&&s.writableRoots.every(r=>typeof r==='string'),'WRITE_EFFECTIVE_ROOTS_MISMATCH');
 // Official 0.166 removes the implicit cwd from explicit writableRoots. Compare
 // effective coverage, never widen an allowed root to its parent.
 const canonicalRoots=s.writableRoots.map(p=>{const input=p.replaceAll('\\','/').replace(/^\/\/\?\//,'');const canonical=cleanAbsolute(input);check(same(input,canonical),'WRITE_EFFECTIVE_NONCANONICAL_ROOT');return canonical;});
 const roots=[...new Set([...canonicalRoots,cwd].map(norm))];
 const coverage=roots.filter(p=>!roots.some(other=>other!==p&&within(p,other)));
 check(coverage.length===grant.roots.length&&grant.roots.every(p=>coverage.includes(norm(p))),'WRITE_EFFECTIVE_ROOTS_MISMATCH');
 check(r.approvalPolicy===(authorization?'never':'on-request'),'WRITE_EFFECTIVE_APPROVAL_MISMATCH');
 return {cwd:r.cwd,sandbox:copy(s),scope:copy(scope),effective_writable_roots:[...grant.roots],native_explicit_writable_roots:copy(s.writableRoots),approvalPolicy:r.approvalPolicy,model:r.model??null,reasoningEffort:r.reasoningEffort??null,serviceTier:r.serviceTier??null,observed_at:new Date().toISOString(),implicit_cwd_root:cwd,implicit_tmp_roots_excluded:true,
  ...(authorization?{approval_sha256:authorization.approval_sha256,approval_revision:authorization.approval_revision,protected_directories:[...authorization.protected_directories]}:{})};
}

export function verifyWriteEffective(r,cwd,scope,model=null,resume=null,authorization=null){
 const policy=verifyWritePolicy(r,cwd,scope,authorization);
 verifyEffectiveModel(r,model,'WRITE_EFFECTIVE_MODEL_DEFAULTS_MISMATCH',resume);
 return policy;
}
