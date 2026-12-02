// Native 0.166.0 elicitation, through the existing query/reply interface.
// This module validates protocol data; it never supplies a user decision.
const check=(v,e)=>{if(!v)throw Error(e);};
const object=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
export const nativeInputMethods=new Set(['item/commandExecution/requestApproval','item/fileChange/requestApproval','item/tool/requestUserInput','item/permissions/requestApproval','mcpServer/elicitation/request']);
export const nativeIdEqual=(a,b)=>typeof a===typeof b&&a===b;
export const nativeInputKey=(connection,id)=>JSON.stringify([connection,typeof id,id]);
export function elicitationMode(p){
 check(object(p)&&typeof p.serverName==='string'&&p.serverName.length>0&&typeof p.threadId==='string'&&p.threadId.length>0&&(p.turnId==null||typeof p.turnId==='string'),'NATIVE_ELICITATION_IDENTITY_INVALID');
 check(['form','openai/form','openaiForm','url','openai/userVerification'].includes(p.mode),'NATIVE_ELICITATION_MODE_UNSUPPORTED');
 if(p.mode==='openai/userVerification')check(['challenge','description','title'].every(k=>typeof p[k]==='string'),'NATIVE_ELICITATION_VERIFICATION_INVALID');
 else check(typeof p.message==='string','NATIVE_ELICITATION_MESSAGE_INVALID');
 if(p.mode==='url')check(typeof p.url==='string'&&typeof p.elicitationId==='string','NATIVE_ELICITATION_URL_INVALID');
 if(['form','openai/form','openaiForm'].includes(p.mode))check(Object.hasOwn(p,'requestedSchema'),'NATIVE_ELICITATION_SCHEMA_MISSING');
 return p.mode;
}
function formValue(v,s){
 check(object(s),'NATIVE_FORM_SCHEMA_UNSUPPORTED');
 if(s.type==='boolean')check(typeof v==='boolean','NATIVE_FORM_VALUE_TYPE');
 else if(s.type==='number'||s.type==='integer'){
  check(typeof v==='number'&&Number.isFinite(v)&&(s.type!=='integer'||Number.isInteger(v)),'NATIVE_FORM_VALUE_TYPE');
  check((s.minimum==null||v>=s.minimum)&&(s.maximum==null||v<=s.maximum),'NATIVE_FORM_VALUE_RANGE');
 }else if(s.type==='string'){
  check(typeof v==='string','NATIVE_FORM_VALUE_TYPE');const n=[...v].length;
  check((s.minLength==null||n>=s.minLength)&&(s.maxLength==null||n<=s.maxLength),'NATIVE_FORM_VALUE_LENGTH');
  const choices=s.enum??s.oneOf?.map(x=>x.const);if(choices)check(Array.isArray(choices)&&choices.includes(v),'NATIVE_FORM_VALUE_CHOICE');
  // Formats remain native-owned. Do not invent a stricter email/URL policy.
 }else if(s.type==='array'){
  const choices=s.items?.enum??s.items?.anyOf?.map(x=>x.const);
  check(Array.isArray(choices)&&Array.isArray(v)&&v.every(x=>typeof x==='string'&&choices.includes(x)),'NATIVE_FORM_VALUE_CHOICE');
  check((s.minItems==null||v.length>=s.minItems)&&(s.maxItems==null||v.length<=s.maxItems),'NATIVE_FORM_VALUE_LENGTH');
 }else throw Error('NATIVE_FORM_SCHEMA_UNSUPPORTED');
}
export function validateElicitationResponse(request,response){
 check(object(response)&&Object.keys(response).every(k=>['action','content','_meta'].includes(k))&&['accept','decline','cancel'].includes(response.action),'NATIVE_ELICITATION_RESPONSE_INVALID');
 if(response.action!=='accept'){check(response.content==null,'NATIVE_ELICITATION_NONACCEPT_CONTENT');return;}
 const mode=elicitationMode(request.params);
 if(mode==='form'){
  const s=request.params.requestedSchema,v=response.content;
  check(object(s)&&s.type==='object'&&object(s.properties)&&object(v),'NATIVE_FORM_OBJECT_REQUIRED');
  check((s.required==null||Array.isArray(s.required))&&(s.required??[]).every(k=>Object.hasOwn(v,k)),'NATIVE_FORM_REQUIRED_FIELD');
  check(Object.keys(v).every(k=>Object.hasOwn(s.properties,k)),'NATIVE_FORM_UNREQUESTED_FIELD');
  for(const [k,value]of Object.entries(v))formValue(value,s.properties[k]);
 }
 // The version's openai/* schema and content are arbitrary JSON. Preserve the
 // user's exact native response, including verification metadata. No logging
 // of response content or guessing a result for URL/verification requests.
}
export function inputProjection(ap,{task=null,connection=null,closed=true,reviewContext=null}={}){
 return structuredClone({server_request_id:ap.request.id,method:ap.request.method,digest:ap.digest,state:ap.state,task_id:task?.task_id??null,target_version:ap.target_version??null,connection_id:ap.connection_id??null,thread_id:ap.request.params?.threadId??null,turn_id:ap.request.params?.turnId??null,reply_permitted:ap.state==='PENDING'&&!closed&&ap.connection_id===connection,request:ap.request.params,original_request:ap.file,...(ap.request.method==='item/fileChange/requestApproval'?{review_context:reviewContext??{status:'UNAVAILABLE',read_only:true,complete:false,reason:'PREVIEW_NOT_COLLECTED'}}:{}),native_response_schema:ap.request.method==='mcpServer/elicitation/request'?{action:['accept','decline','cancel'],content:'Native form/schema content; omit for decline/cancel',_meta:'Optional native client metadata'}:null});
}
