import {BRIDGE_VERSION} from './config.mjs';
import {exact} from './controller.mjs';
import {WRITE_SCOPE_SCHEMA} from './write-policy.mjs';
import {SEARCH_MODE_SCHEMA} from './search-policy.mjs';
import {MODEL_VALUE_SCHEMA} from './model-policy.mjs';
const str={type:'string',minLength:1,maxLength:16384};
const identity={type:'string',pattern:'^[A-Za-z0-9_-]{1,96}$'};
// Read-only observed_external tasks have no submitted target version. The
// Controller still requires exact equality (null only for that stored task).
const readVersion={...identity,type:['string','null']};
function tool(name,props,required=Object.keys(props),readOnly=false){return {name,description:'Direct local Codex '+name+'. No intermediate inference agent.',inputSchema:{type:'object',properties:props,required,additionalProperties:false},annotations:{readOnlyHint:readOnly,destructiveHint:false,idempotentHint:readOnly,openWorldHint:!readOnly}};}
export const TOOLS=[
  tool('handshake',{}),tool('status',{},[],true),tool('guard_status',{},[],true),
  tool('task_submit',{request_id:identity,task_id:identity,cwd:str,target_version:identity,prompt:str,model:structuredClone(MODEL_VALUE_SCHEMA),reasoning_effort:structuredClone(MODEL_VALUE_SCHEMA),service_tier:structuredClone(MODEL_VALUE_SCHEMA),thread_id:identity,session_id:identity,write_scope:structuredClone(WRITE_SCOPE_SCHEMA),search_mode:structuredClone(SEARCH_MODE_SCHEMA)},['request_id','task_id','cwd','target_version','prompt']),
  tool('task_query',{task_id:identity},undefined,true),
  tool('task_events',{task_id:identity,after:{type:'integer',minimum:0},limit:{type:'integer',minimum:1,maximum:100},wait_ms:{type:'integer',minimum:0,maximum:1000},expected_epoch:{type:'string',maxLength:128}},['task_id','after'],true),
  tool('task_result',{task_id:identity,target_version:readVersion},undefined,true),
  tool('task_output_read',{task_id:identity,target_version:readVersion,artifact:{type:'string',enum:['terminal','events','raw_events']},offset_bytes:{type:'integer',minimum:0},limit_bytes:{type:'integer',minimum:1,maximum:262144},expected_sha256:{type:'string',pattern:'^[a-f0-9]{64}$'}},['task_id','target_version','artifact','offset_bytes','limit_bytes'],true),
  tool('task_steer',{request_id:identity,task_id:identity,expected_version:identity,target_version:identity,prompt:str}),
  tool('task_cancel',{request_id:identity,task_id:identity,target_version:identity}),
  tool('task_approval_reply',{request_id:identity,task_id:readVersion,target_version:readVersion,server_request_id:{type:['string','integer']},request_digest:{type:'string'},response:{type:'object'}}),
  tool('task_reconcile',{task_id:identity},['task_id'],true)
];
const mapping={guard_status:'guardStatus',task_submit:'submit',task_query:'query',task_events:'events',task_result:'result',task_output_read:'readOutput',task_steer:'steer',task_cancel:'cancel',task_approval_reply:'approval',task_reconcile:'reconcile'};
export class McpFacade {
  constructor(controller){this.c=controller;this.initialized=false;}
  async handle(m){
    const err=(code,message)=>({jsonrpc:'2.0',id:m?.id??null,error:{code,message}});
    if(!m||typeof m!=='object'||Array.isArray(m)||m.jsonrpc!=='2.0'||typeof m.method!=='string')return err(-32600,'INVALID_ENVELOPE');
    if(Object.hasOwn(m,'id')&&!(typeof m.id==='string'||typeof m.id==='number'&&Number.isFinite(m.id)))return err(-32600,'INVALID_REQUEST_ID');
    const reply=result=>({jsonrpc:'2.0',id:m.id,result});
    if(m.method==='notifications/initialized'&&!Object.hasOwn(m,'id'))return null;
    if(!Object.hasOwn(m,'id'))return null;
    try{
      if(m.method==='initialize'){if(this.initialized)return err(-32600,'ALREADY_INITIALIZED');const version=m.params?.protocolVersion; if(!['2024-11-05','2025-03-26','2025-06-18'].includes(version))return err(-32602,'PROTOCOL_VERSION_UNSUPPORTED');this.initialized=true;return reply({protocolVersion:version,capabilities:{tools:{}},serverInfo:{name:'ExampleBridge_direct_codex_mcp',version:BRIDGE_VERSION}});}
      if(!this.initialized)return err(-32600,'INITIALIZE_REQUIRED');
      if(m.method==='ping')return reply({});
      if(m.method==='tools/list')return reply({tools:TOOLS});
      if(m.method!=='tools/call')return err(-32601,'METHOD_NOT_EXPOSED');
      exact(m.params,['name','arguments']);const {name,arguments:a}=m.params;
      if(!TOOLS.some(t=>t.name===name))return err(-32602,'TOOL_NOT_EXPOSED');
      let value;if(name==='handshake'||name==='status'){exact(a,[]);value=await this.c[name]();}else value=await this.c[mapping[name]](a);
      if(name==='task_output_read')return reply({content:[{type:'text',text:'Bound output chunk is in structuredContent.'}],structuredContent:value});
      return reply({content:[{type:'text',text:JSON.stringify(value)}]});
    }catch(e){return reply({isError:true,content:[{type:'text',text:e.message}]});}
  }
}
