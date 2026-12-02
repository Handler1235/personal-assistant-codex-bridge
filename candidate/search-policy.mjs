import {verifyEffectiveModel} from './model-policy.mjs';
// Task-bound hosted search only. Import has no filesystem/process/network effects.
const check=(ok,code)=>{if(!ok)throw Error(code);};
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,96}$/.test(x)&&!['constructor','prototype','__proto__'].includes(x);
export const SEARCH_MODES=Object.freeze(['disabled','cached','live']);
export const SEARCH_MODE_SCHEMA=Object.freeze({type:'string',enum:[...SEARCH_MODES]});
export function searchMode(mode='disabled'){
 check(SEARCH_MODES.includes(mode),'SEARCH_MODE_NOT_APPROVED');return mode;
}
export function searchBinding(binding){
 check(plain(binding)&&Object.keys(binding).sort().join('|')==='instance_id|search_mode|target_version|task_id','EXACT_SEARCH_BINDING_REQUIRED');
 check([binding.instance_id,binding.task_id,binding.target_version].every(id),'SEARCH_BINDING_ID_REQUIRED');
 searchMode(binding.search_mode);return structuredClone(binding);
}
export function sameSearchBinding(a,b){
 if(a===null||b===null)return a===null&&b===null;
 const left=searchBinding(a),right=searchBinding(b);
 return ['instance_id','task_id','target_version','search_mode'].every(k=>left[k]===right[k]);
}
export function createSearchBinding(a){
 const fields=['search_mode','task_id','target_version'],present=fields.filter(k=>Object.hasOwn(a,k));
 if(!present.length)return null; // Preserve legacy instances and request hashes.
 check(present.length===fields.length,'COMPLETE_SEARCH_CREATE_BINDING_REQUIRED');
 const b=searchBinding({instance_id:a.instance_id,search_mode:a.search_mode,task_id:a.task_id,target_version:a.target_version});
 if(a.write_scope)check(a.write_scope.task_id===b.task_id&&a.write_scope.target_version===b.target_version,'SEARCH_WRITE_BINDING_MISMATCH');
 return b;
}
export function verifySearchSubmit(binding,a,instance_id){
 if(!binding){check(!Object.hasOwn(a,'search_mode'),'LEGACY_INSTANCE_SEARCH_MODE_IMMUTABLE');return null;} // No bound mode; original native inheritance is unchanged.
 const b=searchBinding(binding);
 check(b.instance_id===instance_id&&Object.hasOwn(a,'search_mode')&&b.search_mode===a.search_mode,'SEARCH_INSTANCE_TASK_VERSION_MODE_MISMATCH');
 searchMode(a.search_mode);return b.search_mode;
}
export function verifyTextOnlySubmit(binding,a){
 check(binding&&binding.task_id===a.task_id&&binding.target_version===a.target_version,'TEXT_ONLY_TASK_BINDING_MISMATCH');
 check(!Object.hasOwn(a,'thread_id')&&!Object.hasOwn(a,'session_id'),'TEXT_ONLY_FRESH_THREAD_REQUIRED');
}
export function verifySearchConfiguration(config,requirements,mode='disabled'){
 searchMode(mode);
 check(plain(config)&&Object.hasOwn(config,'web_search')&&config.web_search===mode,'HOSTED_SEARCH_EFFECTIVE_MODE_MISMATCH');
 check(requirements===null||plain(requirements),'HOSTED_SEARCH_REQUIREMENTS_UNKNOWN');
 // Fixed 0.166 exposes this optional nullable requirement. Missing/null is unconstrained.
 // Indexed is a legitimate native requirement value, not a mode this interface grants.
 const allowed=requirements?.allowedWebSearchModes??null;
 if(allowed!==null){
  check(Array.isArray(allowed)&&allowed.every(x=>['disabled','cached','indexed','live'].includes(x)),'HOSTED_SEARCH_REQUIREMENTS_INVALID');
  check(allowed.includes(mode),'HOSTED_SEARCH_MODE_DISALLOWED_BY_MANAGEMENT');
 }
 return {search_mode:mode,configured_web_search:config.web_search,allowed_web_search_modes:allowed===null?null:[...allowed],hosted_tool:true,local_command_network_granted:false,native_remains_authority:true};
}
export function searchThreadParams(binding,params){
 if(!binding)return params;
 const b=searchBinding(binding);
 return {...params,config:{...(params.config??{}),web_search:b.search_mode}};
}
export function verifySearchReadOnlyPolicy(r,cwd){
 const norm=x=>typeof x==='string'?x.replaceAll('\\','/').replace(/\/$/,'').toLowerCase():null;
 check(norm(r?.cwd)===norm(cwd)&&norm(cwd)!==null,'SEARCH_EFFECTIVE_CWD_MISMATCH');
 check(r?.sandbox?.type==='readOnly'&&r.sandbox.networkAccess!==true,'SEARCH_READONLY_NETWORK_POLICY_MISMATCH');
 check(r.approvalPolicy==='on-request','SEARCH_APPROVAL_POLICY_MISMATCH');
 return {cwd:r.cwd,sandbox:structuredClone(r.sandbox),approvalPolicy:r.approvalPolicy,write_scope:null,local_command_network_granted:false};
}

export function verifySearchReadOnlyEffective(r,cwd,model=null,resume=null){
 const policy=verifySearchReadOnlyPolicy(r,cwd);
 verifyEffectiveModel(r,model,'SEARCH_MODEL_DEFAULTS_MISMATCH',resume);
 return policy;
}
