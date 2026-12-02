import {BRIDGE_VERSION} from './config.mjs';
export function checkEnvelope(m){
 const invalid=!m||typeof m!=='object'||Array.isArray(m)||m.jsonrpc!=='2.0'||typeof m.method!=='string'||!m.method.length;
 const hasId=!invalid&&Object.hasOwn(m,'id');
 const validId=hasId&&(typeof m.id==='string'||(typeof m.id==='number'&&Number.isSafeInteger(m.id)));
 if(invalid||(hasId&&!validId))return {error:{jsonrpc:'2.0',id:null,error:{code:-32600,message:'INVALID_ENVELOPE_OR_ID'}}};
 return {notification:!hasId};
}
import {TOOLS as BASE} from './mcp.mjs';
import {exact} from './controller.mjs';
import {WRITE_SCOPE_SCHEMA} from './write-policy.mjs';
import {SEARCH_MODE_SCHEMA} from './search-policy.mjs';
import {LOCAL_TASK_STATUS_TOOL} from './local-task-status.mjs';
// MCP call arguments are optional. Tool schemas still validate the resulting object.
export function toolCallParams(p){
 exact(p,['name'],['arguments','_meta']);
 if(Object.hasOwn(p,'_meta')&&(!p._meta||typeof p._meta!=='object'||Array.isArray(p._meta)))throw new Error('MCP_META_OBJECT_REQUIRED');
 return {name:p.name,arguments:Object.hasOwn(p,'arguments')?p.arguments:{}};
}
// Counts and type tags only: never names or values from tool arguments/metadata.
export function toolCallShape(m){
 const kind=(v,present=true)=>!present?'omitted':v===null?'null':Array.isArray(v)?'array':typeof v;
 const p=m?.params,isObject=p&&typeof p==='object'&&!Array.isArray(p),hasArgs=!!isObject&&Object.hasOwn(p,'arguments');
 return {params_kind:kind(p,!!m&&Object.hasOwn(m,'params')),arguments_present:hasArgs,arguments_kind:kind(p?.arguments,hasArgs),argument_key_count:hasArgs&&p.arguments&&typeof p.arguments==='object'&&!Array.isArray(p.arguments)?Object.keys(p.arguments).length:null,meta_present:!!isObject&&Object.hasOwn(p,'_meta'),extra_param_count:isObject?Object.keys(p).filter(k=>!['name','arguments','_meta'].includes(k)).length:null};
}
const id={type:'string',pattern:'^[A-Za-z0-9_-]{1,128}$'},str={type:'string'};
const binding={machine_id:id,instance_id:id};
const spec=(name,properties,required=Object.keys(properties),readOnly=false)=>({name,description:'Exact-identity local Codex instance and session control; host_status reports window and archive capabilities.',inputSchema:{type:'object',properties,required,additionalProperties:false},annotations:{readOnlyHint:readOnly,destructiveHint:false,idempotentHint:readOnly,openWorldHint:!readOnly}});
const tools=[
 spec('instance_create',{request_id:id,...binding,cwd:str,write_scope:structuredClone(WRITE_SCOPE_SCHEMA),search_mode:structuredClone(SEARCH_MODE_SCHEMA),task_id:id,target_version:id,text_only:{type:'boolean',enum:[true]}},['request_id','machine_id','instance_id','cwd']),spec('instance_list',{machine_id:id},undefined,true),spec('instance_close',{request_id:id,...binding}),
 spec('request_query',{machine_id:id,request_id:id,instance_id:id},['machine_id','request_id'],true),
 LOCAL_TASK_STATUS_TOOL,
 spec('session_list',{...binding,cursor:str,limit:{type:'integer',minimum:1,maximum:100},archived:{type:'boolean'},cwd:str,searchTerm:str},['machine_id','instance_id'],true),
 spec('session_read',{...binding,thread_id:id},undefined,true),spec('session_resume',{request_id:id,...binding,thread_id:id,session_id:id,observe:{type:'boolean'}},['request_id','machine_id','instance_id','thread_id','session_id']),
 spec('session_archive_preview',{...binding,thread_id:id},undefined,true),spec('session_archive',{request_id:id,...binding,thread_id:id,preview_id:str},['request_id','machine_id','instance_id','thread_id']),spec('session_unarchive',{request_id:id,...binding,thread_id:id}),
 spec('window_open',{request_id:id,...binding,thread_id:id,session_id:id}),
 ...BASE.map(t=>({...t,inputSchema:{...t.inputSchema,properties:{...binding,...t.inputSchema.properties},required:['machine_id','instance_id',...t.inputSchema.required]}}))
];
const methods={instance_create:'create',instance_list:'listInstances',instance_close:'closeInstance',request_query:'request',session_list:'list',session_read:'read',session_resume:'resume',session_archive_preview:'preview',session_archive:'archive',session_unarchive:'unarchive',window_open:'window'};
export class SessionMcp {
 constructor(hub,localTaskStatus=null){this.hub=hub;this.localTaskStatus=localTaskStatus;this.ready=false;}
 async handle(m){const err=(code,message)=>({jsonrpc:'2.0',id:m?.id??null,error:{code,message}});const envelope=checkEnvelope(m);if(envelope.error)return envelope.error;if(envelope.notification)return null;const reply=result=>({jsonrpc:'2.0',id:m.id,result});
  if(m.method==='ping')return reply({});
  if(m.method==='initialize'){const requested=m.params?.protocolVersion;if(typeof requested!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(requested))return err(-32602,'PROTOCOL_VERSION_REQUIRED');const version=['2024-11-05','2025-03-26','2025-06-18'].includes(requested)?requested:'2025-06-18';this.ready=true;return reply({protocolVersion:version,capabilities:{tools:{}},serverInfo:{name:'ExampleBridge_direct_codex_mcp',version:BRIDGE_VERSION}});}
  if(!this.ready)return err(-32600,'INITIALIZE_REQUIRED');if(m.method==='tools/list')return reply({tools});if(m.method!=='tools/call')return err(-32601,'METHOD_NOT_EXPOSED');
  try{const {name,arguments:a}=toolCallParams(m.params);const tool=tools.find(t=>t.name===name);if(!tool)return err(-32602,'TOOL_NOT_EXPOSED');exact(a,tool.inputSchema.required,Object.keys(tool.inputSchema.properties).filter(k=>!tool.inputSchema.required.includes(k)));
   if(name==='local_task_status'){if(!this.localTaskStatus)throw Error('LOCAL_TASK_STATUS_SOURCE_UNAVAILABLE');return reply({content:[{type:'text',text:JSON.stringify(await this.localTaskStatus(a))}]});}
   if(methods[name]){const c=this.hub.live?.get?.(a.instance_id),job=this.hub[methods[name]](a);if(name!=='instance_close'&&job?.then&&typeof c?.track==='function')c.track(job);return reply({content:[{type:'text',text:JSON.stringify(await job)}]});}
    const {machine_id,instance_id,...args}=a;const c=this.hub.live?.get?.(instance_id),job=this.hub.task({machine_id,instance_id,tool:name,arguments:args});if(job?.then&&typeof c?.track==='function')c.track(job,{lifecycle:name==='handshake'});const r=await job;if(r.result?.structuredContent&&!r.result.isError){r.result.structuredContent={machine_id,instance_id,payload:r.result.structuredContent};}else if(r.result?.content&&!r.result.isError){const payload=JSON.parse(r.result.content[0].text);r.result.content[0].text=JSON.stringify({machine_id,instance_id,payload});}return {...r,id:m.id};
  }catch(e){return reply({isError:true,content:[{type:'text',text:e.message}]});}
 }
}
