// Approved concurrency hotfix: one native session writer, not one directory writer.
// A definite native refusal is an observation, never permission to replay a request.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {digest} from './controller.mjs';
import {writeThreadParams} from './write-policy.mjs';
import {searchThreadParams} from './search-policy.mjs';
import {bindDirectThreadConfig} from './connector-guard.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
const ok=(v,c)=>{if(!v)throw Error(c);};
const sameProcess=(a,b)=>Number.isInteger(a?.pid)&&a.pid>0&&a.pid===b?.pid&&typeof a.started_ticks==='string'&&/^\d+$/.test(a.started_ticks)&&a.started_ticks===b?.started_ticks;
export const SESSION_CONCURRENCY_POLICY='r131-native-session-single-writer-v1';
export function nativeWriterRefusal(error,thread,connection,rpcId){
 if(error?.dispatch_state!=='REPLIED_ERROR'||error.rpcCode!==-32600||error.rpcMessage!==`thread ${thread} already has an active writer`||error.rpcId!==rpcId||error.connection_id!==connection||typeof rpcId!=='string'||!rpcId.startsWith(connection+':'))return null;
 return {state:'REJECTED',reason:'NATIVE_ACTIVE_WRITER',dispatch_state:'REPLIED_ERROR',rpc_code:-32600,rpc_id:rpcId,connection_id:connection,thread_id:thread,no_replay:true};
}
// Conservative compatibility for old receipts lacking a root rpc_id. The root
// claim must be the ONLY resume for that owned instance, with no task/observation
// resume, one exact native claim/reply pair and the original create identity.
// Ambiguity, missing/changed bytes or a late reply retains the original hold.
export function legacyWriterRefusal(hub,rid,safeFile){
 try{
  const r=hub.s.requests[rid],i=hub.s.instances[r?.instance_id];
  ok(r?.kind==='session_resume'&&r.state==='UNKNOWN_NO_REPLAY'&&r.affected_ids?.length===1&&i,'RESUME_CLAIM_REQUIRED');
  const thread=r.affected_ids[0],conn=i.connection_id;
  ok(typeof thread==='string'&&typeof conn==='string'&&conn.length>0,'IDENTITY_REQUIRED');
  const requests=Object.values(hub.s.requests).filter(x=>x.instance_id===i.instance_id);
  ok(requests.filter(x=>x.kind==='session_resume').length===1,'AMBIGUOUS_ROOT_RESUME');
  const created=requests.filter(x=>x.kind==='instance_create'&&x.state==='RETURNED'&&x.result?.state==='READY');
  ok(created.length===1&&created[0].result.connection_id===conn&&sameProcess(created[0].result.process,i.process)&&sameProcess(created[0].owner_host,r.owner_host),'CREATE_IDENTITY_REQUIRED');
  ok(hub.inventoryStatus(i.instance_id).state==='COMPLETE','INVENTORY_REQUIRED');
  const tasks=hub.live.get(i.instance_id)?Object.values(hub.live.get(i.instance_id).s.tasks):hub.persistedTasks.get(i.instance_id);
  const observations=hub.live.get(i.instance_id)?.s.observations??hub.persistedObservations.get(i.instance_id);
  ok(Array.isArray(tasks)&&tasks.every(t=>Array.isArray(t.operations)&&!t.operations.some(o=>o.method==='thread/resume'))&&observations&&Object.keys(observations).length===0,'AMBIGUOUS_TASK_OR_OBSERVATION_RESUME');
  const file=safeFile(path.join(hub.root,i.instance_id,'rpc-outcomes.ndjson'));
  const before=fs.statSync(file);ok(before.isFile()&&before.nlink===1&&before.size<=32*1024*1024,'AUDIT_FILE_REQUIRED');
  const raw=fs.readFileSync(file),after=fs.statSync(file);
  ok(before.dev===after.dev&&before.ino===after.ino&&before.size===after.size&&before.mtimeMs===after.mtimeMs&&raw.length===after.size&&raw.at(-1)===10,'AUDIT_READ_CHANGED_OR_PARTIAL');
  const rows=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw).trimEnd().split('\n').map(x=>JSON.parse(x));
  ok(rows.every(x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&typeof x.id==='string'&&typeof x.connection_id==='string'&&x.connection_id.length>0&&x.id.startsWith(x.connection_id+':')&&typeof x.method==='string'&&x.method.length>0&&['CLAIMED','RESULT','RPC_ERROR','UNKNOWN','NOT_SENT'].includes(x.state)),'AUDIT_RECORD_SHAPE_REQUIRED');
  const resumes=rows.filter(x=>x.connection_id===conn&&x.method==='thread/resume');
  ok(resumes.length===2,'AMBIGUOUS_NATIVE_RESUME');
  const [claim,reply]=resumes;
  const response=reply.response;
  ok(response!==null&&typeof response==='object'&&!Array.isArray(response)&&!Object.hasOwn(response,'result')&&!Object.hasOwn(response,'method')&&Object.hasOwn(response,'error')&&response.error!==null&&typeof response.error==='object'&&!Array.isArray(response.error)&&!Object.hasOwn(claim,'response')&&!claim.received,'NATIVE_RESPONSE_SHAPE_INVALID');
  ok(claim.state==='CLAIMED'&&claim.dispatch_state==='NOT_SENT'&&reply.state==='RPC_ERROR'&&reply.dispatch_state==='SENT'&&reply.received===true&&claim.id===reply.id&&reply.response?.id===reply.id&&claim.params_sha256===reply.params_sha256&&reply.id.startsWith(conn+':')&&!reply.late_received&&!reply.late_response,'EXACT_NATIVE_REFUSAL_REQUIRED');
  const error={dispatch_state:'REPLIED_ERROR',rpcCode:reply.response?.error?.code,rpcMessage:reply.response?.error?.message,rpcId:reply.id,connection_id:conn};
  const refusal=nativeWriterRefusal(error,thread,conn,reply.id);ok(refusal,'WRITER_REFUSAL_REQUIRED');
  const readRows=rows.filter(x=>x.connection_id===conn&&x.method==='thread/read'&&x.params_sha256===hash(JSON.stringify({threadId:thread,includeTurns:false}))&&rows.indexOf(x)<rows.indexOf(claim));
  const reads=readRows.filter(x=>x.state==='RESULT');
  const object=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
  ok(reads.length>0&&reads.every(x=>x.received===true&&object(x.response)&&x.response.id===x.id&&!Object.hasOwn(x.response,'method')&&!Object.hasOwn(x.response,'error')&&Object.hasOwn(x.response,'result')&&object(x.response.result)&&object(x.response.result.thread)&&!x.late_received&&!x.late_response),'ORIGINAL_THREAD_RESPONSE_SHAPE_REQUIRED');
  const selectedRead=reads.at(-1),pair=rows.filter(x=>x.id===selectedRead.id);
  ok(typeof selectedRead.id==='string'&&selectedRead.id.startsWith(conn+':')&&pair.length===2&&pair[0].state==='CLAIMED'&&pair[0].dispatch_state==='NOT_SENT'&&pair[0].method==='thread/read'&&pair[0].connection_id===conn&&pair[0].params_sha256===selectedRead.params_sha256&&!Object.hasOwn(pair[0],'response')&&!pair[0].received&&pair[1]===selectedRead&&selectedRead.response.result.thread.id===thread,'ORIGINAL_THREAD_READ_PAIR_REQUIRED');
  const t=reads.at(-1).response.result.thread;
  ok(typeof t.sessionId==='string'&&typeof t.cwd==='string'&&path.isAbsolute(t.cwd)&&['idle','notLoaded'].includes(t.status?.type),'THREAD_BINDING_REQUIRED');
  const args={request_id:rid,machine_id:hub.machine,instance_id:i.instance_id,thread_id:thread,session_id:t.sessionId};
  ok([args,{...args,observe:false}].some(a=>digest({kind:'session_resume',args:a})===r.hash),'ORIGINAL_REQUEST_HASH_REQUIRED');
  const params=bindDirectThreadConfig(searchThreadParams(i.search_binding??null,{...(i.write_scope?writeThreadParams(t.cwd,i.write_scope):{cwd:t.cwd,sandbox:'read-only',approvalPolicy:'on-request'}),threadId:thread,excludeTurns:true}));
  ok(hash(JSON.stringify(params))===reply.params_sha256,'ORIGINAL_RPC_PARAMETERS_REQUIRED');
  return {...refusal,source:'EXACT_ORIGINAL_NATIVE_RPC_REFUSAL',original_receipt_state:r.state,request_hash:r.hash,process:{pid:i.process.pid,started_ticks:i.process.started_ticks},audit_sha256:hash(raw),audit_bytes:raw.length,original_journal_unchanged:true};
 }catch{return null;}
}
