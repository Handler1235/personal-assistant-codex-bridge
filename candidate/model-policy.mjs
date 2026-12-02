// Native model selection for a new dedicated task. No filesystem, process or network effects on import.
import {createHash} from 'node:crypto';
import {CLI,CLI_DEFAULTS,MODEL_SELECTION_ENABLED,matchesLaunchDefaults} from './config.mjs';
const check=(ok,code)=>{if(!ok)throw Error(code);};
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const token=x=>typeof x==='string'&&/^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$/.test(x);
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,96}$/.test(x)&&!['constructor','prototype','__proto__'].includes(x);
export const MODEL_FIELDS=Object.freeze(['model','reasoning_effort','service_tier']);
export const MODEL_VALUE_SCHEMA=Object.freeze({type:'string',minLength:1,maxLength:128,pattern:'^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'});
const keys=['machine_id','instance_id','task_id','target_version',...MODEL_FIELDS];
const ordered=x=>Array.isArray(x)?x.map(ordered):plain(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,ordered(x[k])])):x;
const hash=x=>createHash('sha256').update(JSON.stringify(ordered(x))).digest('hex');
export function modelBinding(value){
 check(plain(value)&&Object.keys(value).sort().join('|')===[...keys].sort().join('|'),'EXACT_MODEL_BINDING_REQUIRED');
 check(keys.slice(0,4).every(k=>id(value[k]))&&MODEL_FIELDS.every(k=>token(value[k])),'MODEL_BINDING_VALUE_INVALID');
 check(value.model!=='gpt-6.2-astra'||value.service_tier==='default','ASTRA_REQUIRES_STANDARD_SERVICE_TIER');
 return structuredClone(value);
}
export function createModelBinding(a,identity){
 const present=MODEL_FIELDS.filter(k=>Object.hasOwn(a,k));
 if(!present.length&&(a.thread_id||a.session_id))return null; // Preserve the native session's model on resume.
 const selection=present.length?a:{model:CLI_DEFAULTS.model,reasoning_effort:CLI_DEFAULTS.model_reasoning_effort,service_tier:CLI_DEFAULTS.service_tier};
 check(MODEL_SELECTION_ENABLED,'MODEL_SELECTION_DISABLED_IN_COMPATIBLE_ROLLBACK');
 check(present.length===0||present.length===MODEL_FIELDS.length,'COMPLETE_MODEL_SELECTION_REQUIRED');
 return modelBinding({machine_id:identity?.machine_id,instance_id:identity?.instance_id,task_id:a.task_id,target_version:a.target_version,model:selection.model,reasoning_effort:selection.reasoning_effort,service_tier:selection.service_tier});
}
export function verifyModelTask(t,identity){
 const hasFields=MODEL_FIELDS.some(k=>Object.hasOwn(t,k));
 if(!t.model_binding){check(!hasFields,'MODEL_BINDING_MISSING');return null;}
 const b=modelBinding(t.model_binding);
 check(MODEL_SELECTION_ENABLED,'MODEL_SELECTION_DISABLED_IN_COMPATIBLE_ROLLBACK');
 check(b.machine_id===identity?.machine_id&&b.instance_id===identity?.instance_id&&b.task_id===t.task_id&&b.target_version===t.target_version&&MODEL_FIELDS.every(k=>b[k]===t[k]),'MODEL_TASK_BINDING_CHANGED');
 return b;
}
// Keep requested fast in the immutable task binding; fixed native RPC uses priority.
export const nativeServiceTier=tier=>tier==='fast'?'priority':tier;
export async function readModelSelection(io,binding,timeoutMs=15000){
 const b=modelBinding(binding),data=[],cursors=new Set();let cursor=null,pages=0;
 do{
  check(pages<20,'MODEL_CATALOG_PAGE_LIMIT');
  const result=await io.rpc('model/list',{limit:100,includeHidden:true,...(cursor===null?{}:{cursor})},timeoutMs);
  check(plain(result)&&Array.isArray(result.data)&&Object.hasOwn(result,'nextCursor'),'MODEL_CATALOG_RESPONSE_INVALID');
  data.push(...result.data);pages++;cursor=result.nextCursor;
  check(cursor===null||typeof cursor==='string'&&cursor.length>0&&!cursors.has(cursor),'MODEL_CATALOG_CURSOR_INVALID');
  if(cursor!==null)cursors.add(cursor);
 }while(cursor!==null);
 const matches=data.filter(m=>plain(m)&&m.model===b.model&&m.hidden!==true);
 check(matches.length===1,'MODEL_NOT_UNIQUELY_AVAILABLE');const m=matches[0];
 check(Array.isArray(m.supportedReasoningEfforts)&&m.supportedReasoningEfforts.some(x=>x?.reasoningEffort===b.reasoning_effort),'MODEL_REASONING_EFFORT_UNSUPPORTED');
 const nativeTier=nativeServiceTier(b.service_tier);
 check(Array.isArray(m.serviceTiers),'MODEL_CATALOG_RESPONSE_INVALID');
 if(nativeTier==='default'){
  check(CLI.version==='0.171.0'&&CLI.sha256==='2b4599512048add5cbdbac0f3e17910c53bbe9417c3c629d042c525606513d68','MODEL_STANDARD_TIER_CONTRACT_UNVERIFIED');
 }else check(m.serviceTiers.filter(x=>x?.id===nativeTier).length===1,'MODEL_SERVICE_TIER_UNSUPPORTED');
 if(b.service_tier==='fast')check(CLI.version==='0.171.0'&&Array.isArray(m.additionalSpeedTiers)&&m.additionalSpeedTiers.includes('fast'),'MODEL_FAST_ALIAS_NOT_ADVERTISED');
 return{binding:b,requested_service_tier:b.service_tier,native_service_tier:nativeTier,service_tier_mapping:b.service_tier==='fast'?'PINNED_NATIVE_FAST_ALIAS_TO_PRIORITY':nativeTier==='default'?'PINNED_NATIVE_STANDARD_TIER':'IDENTITY',cli_version:CLI.version,cli_sha256:CLI.sha256,observed_at:new Date().toISOString(),pages,catalog_count:data.length,catalog_sha256:hash(data),pagination_complete:true,selected:{id:m.id,model:m.model,supported_reasoning_efforts:m.supportedReasoningEfforts.map(x=>x.reasoningEffort),service_tiers:m.serviceTiers.map(x=>x.id)},model_turn_sent:false};
}
export function modelThreadParams(binding,params){
 if(!binding)return params;const b=modelBinding(binding);
 return{...params,model:b.model,serviceTier:nativeServiceTier(b.service_tier),config:{...(params.config??{}),model_reasoning_effort:b.reasoning_effort}};
}
export function modelTurnParams(binding,params){
 if(!binding)return params;const b=modelBinding(binding);
 return{...params,model:b.model,effort:b.reasoning_effort,serviceTier:nativeServiceTier(b.service_tier)};
}
export function verifyEffectiveModel(r,binding=null,legacyError='MODEL_DEFAULTS_MISMATCH',resume=null,threadMethod='thread/start'){
 if(resume!==null){
  check(!binding&&id(resume.thread_id)&&id(resume.session_id)&&
    r?.thread?.id===resume.thread_id&&r.thread.sessionId===resume.session_id&&
    ['idle','notLoaded'].includes(r.thread.status?.type),'RESUME_BINDING_CHANGED');
  check(token(r.model),'RESUME_EFFECTIVE_MODEL_UNKNOWN');
  check(r.model!=='gpt-6.2-astra'||r.serviceTier==='default','ASTRA_REQUIRES_STANDARD_SERVICE_TIER');
  return {model:r.model,reasoning_effort:r.reasoningEffort??null,service_tier:r.serviceTier??null,
    source:'native thread/resume response without a model override',requested_source:'NO_EXPLICIT_MODEL_OVERRIDE',actual_service_tier:null,actual_service_tier_source:'NOT_OBSERVED'};
 }
 if(!binding){check(r&&matchesLaunchDefaults(r.model,r.reasoningEffort,r.serviceTier),legacyError);return null;}
 const b=modelBinding(binding);
 check(['thread/start','thread/resume'].includes(threadMethod),'MODEL_NATIVE_THREAD_METHOD_INVALID');
 check(r?.model===b.model&&r.reasoningEffort===b.reasoning_effort&&r.serviceTier===nativeServiceTier(b.service_tier),'MODEL_EFFECTIVE_SELECTION_MISMATCH');
 return{model:r.model,reasoning_effort:r.reasoningEffort,service_tier:r.serviceTier,source:`native ${threadMethod} response`,actual_service_tier:null,actual_service_tier_source:'NOT_OBSERVED',observed_at:new Date().toISOString()};
}
