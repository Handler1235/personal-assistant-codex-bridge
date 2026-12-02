import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {HUB_AUTHORIZATION_CONTRACT,safeHubPath} from './hub-authorization.mjs';

const record=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const sha=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(v)&&!['constructor','prototype','__proto__'].includes(v);
const field=(o,k)=>record(o)&&Object.hasOwn(o,k)?o[k]:undefined;
const firstId=(...values)=>values.find(id)??null;
const check=(ok,code)=>{if(!ok)throw Error(code);};
const known=(values,v)=>values.includes(v)?v:null;
const taskStates=['QUEUED','DISPATCHING','RUNNING','WAITING_APPROVAL','STEERING','CANCEL_PENDING','UNKNOWN','COMPLETED','FAILED','CANCELLED'];
const requestStates=['CLAIMED','RETURNED','UNKNOWN_NO_REPLAY','BLOCKED_BEFORE_LAUNCH'];
const dispatchStates=['NOT_SENT','SENT','SENT_UNKNOWN','REPLIED','REPLIED_ERROR'];
const hubKinds=['instance_create','instance_close','session_resume','session_archive','session_unarchive','window_open','window_settle','task_cancel'];
const controllerMethods={submit:'turn/start',steer:'turn/steer',cancel:'turn/interrupt',native_input:'jsonrpc/response',approval:'jsonrpc/response'};
const resultStates=[...taskStates,'READY','CLOSED','WINDOW_SETTLED','BOOT_ENDED','NOT_SENT','INTERRUPT_ACKNOWLEDGED','NATIVE_INPUT_ANSWERED','ANSWERED','PENDING'];
const recoveryCodes=['EACCES','EPERM','EIO','EBUSY','ENOENT','ENOTDIR','HUB_PATH_OUTSIDE_ROOT','HUB_PATH_REDIRECT','HUB_FILE_HARDLINK','HUB_FILE_REQUIRED','JOURNAL_COMMIT_UNPROVEN','JOURNAL_UPDATE_UNCOMMITTED','JOURNAL_READ_CHANGED','JOURNAL_LIMIT','JOURNAL_COMMITTED_BYTES_CHANGED','JOURNAL_BINDING_CHANGED','REQUEST_RECORD_INVALID'];

function noStagedJournal(file){
  try{fs.lstatSync(file+'.next');}
  catch(e){if(e.code==='ENOENT')return;throw e;}
  throw Error('JOURNAL_UPDATE_UNCOMMITTED');
}

function sameFile(a,b){
  return b.isFile()&&b.nlink===1&&a.dev===b.dev&&a.ino===b.ino&&a.birthtimeMs===b.birthtimeMs&&a.size===b.size&&a.mtimeMs===b.mtimeMs;
}

// Read only the selected, fsynced journal and compare it with its owner's pin.
function committed(root,file,pin,maxBytes=Infinity){
  check(sha(pin),'JOURNAL_COMMIT_UNPROVEN');
  noStagedJournal(file);
  const safe=safeHubPath(root,file,{file:true});
  const before=fs.lstatSync(safe);
  check(before.size<=maxBytes,'JOURNAL_LIMIT');
  const fd=fs.openSync(safe,'r');
  let bytes;
  try{
    check(sameFile(before,fs.fstatSync(fd)),'JOURNAL_READ_CHANGED');
    bytes=fs.readFileSync(fd);
    check(sameFile(before,fs.fstatSync(fd))&&sameFile(before,fs.lstatSync(safe)), 'JOURNAL_READ_CHANGED');
  }finally{fs.closeSync(fd);}
  noStagedJournal(file);
  check(bytes.length===before.size&&createHash('sha256').update(bytes).digest('hex')===pin,'JOURNAL_COMMITTED_BYTES_CHANGED');
  return JSON.parse(bytes);
}

function readSource(namespace,journal,pin,read){
  try{return {evidence:{namespace,journal,integrity:'COMMITTED_SHA256_MATCH',sha256:pin},receipt:read()};}
  catch(e){return {evidence:{namespace,journal,integrity:'UNPROVEN',code:known(recoveryCodes,e.code??e.message)??'JOURNAL_UNREADABLE'},receipt:null};}
}

function project(namespace,r,result,task=null){
  const submitted=namespace==='CONTROLLER'&&r.kind==='submit';
  const control=namespace==='CONTROLLER'&&!submitted;
  const evidence=field(r,'dispatch_evidence');
  const interruptAck=namespace==='HUB'&&r.kind==='task_cancel'&&result?.state==='INTERRUPT_ACKNOWLEDGED';
  const submitTask=submitted?task:null;
  const dispatch=known(dispatchStates,evidence?.state)??known(dispatchStates,r.dispatch_state)??known(dispatchStates,result?.dispatch_state)??
    (interruptAck?'REPLIED':known(dispatchStates,submitTask?.dispatch?.model_turn));
  return {
    namespace,kind:r.kind,request_sha256:r.hash,record_state:r.state,
    receipt_state:known(resultStates,result?.state),
    task_id:firstId(r.task_id,result?.task_id),
    target_version:firstId(r.target_version,result?.target_version),
    thread_id:firstId(evidence?.thread_id,r.thread_id,result?.thread_id,submitTask?.thread_id),
    session_id:firstId(evidence?.session_id,r.session_id,result?.session_id,submitTask?.session_id),
    turn_id:firstId(evidence?.turn_id,r.turn_id,result?.turn_id,submitTask?.turn_id),
    method:namespace==='CONTROLLER'?controllerMethods[r.kind]:r.kind==='task_cancel'?'turn/interrupt':null,
    dispatch_state:dispatch,
    current_task_state:known(taskStates,task?.state),
    current_task_target_version:firstId(task?.target_version),
    ...(control?{control_state:known(['NOT_SENT','REJECTED'],result?.control_state),approval_state:known(['ANSWERED','UNKNOWN','PENDING','SENDING','RESOLVED'],result?.approval_state)}:{})
  };
}

export function instanceRequestReadback(hub,{machine_id,instance_id,request_id}){
  check(machine_id===hub.machine&&id(instance_id)&&id(request_id),'REQUEST_READBACK_IDENTITY');
  const hubRead=readSource('HUB','sessions.json',hub.hubJournalSha256,()=>{
    check(!hub.persistenceFailure,'JOURNAL_COMMIT_UNPROVEN');
    const journal=committed(hub.root,path.join(hub.root,'sessions.json'),hub.hubJournalSha256);
    const instance=field(journal.instances,instance_id);
    check(journal.format===2&&journal.authorization_contract===HUB_AUTHORIZATION_CONTRACT&&journal.machine_id===machine_id&&instance?.machine_id===machine_id&&instance?.instance_id===instance_id&&record(journal.requests),'JOURNAL_BINDING_CHANGED');
    const request=field(journal.requests,request_id);
    if(!request||request.instance_id!==instance_id)return null;
    check(sha(request.hash)&&hubKinds.includes(request.kind)&&requestStates.includes(request.state),'REQUEST_RECORD_INVALID');
    return project('HUB',request,request.result);
  });
  const live=hub.live.get(instance_id);
  const proof=hub.inventoryProofs.get(instance_id);
  const pin=live?live.journalSha256:proof?.state==='COMPLETE'?proof.sha256:null;
  const controllerRead=readSource('CONTROLLER','state.json',pin,()=>{
    const journal=committed(hub.root,path.join(hub.root,instance_id,'state.json'),pin,8*1024*1024);
    check(journal.format===3&&record(journal.tasks)&&record(journal.requests),'JOURNAL_BINDING_CHANGED');
    const request=field(journal.requests,request_id);
    if(!request)return null;
    check(sha(request.hash)&&Object.hasOwn(controllerMethods,request.kind)&&requestStates.slice(0,3).includes(request.state),'REQUEST_RECORD_INVALID');
    const task=field(journal.tasks,request.task_id);
    if(request.kind==='native_input')check(request.task_id===undefined,'REQUEST_RECORD_INVALID');
    else check(id(request.task_id)&&task?.task_id===request.task_id,'REQUEST_RECORD_INVALID');
    if(request.kind==='submit')check(task.request_id===request_id,'REQUEST_RECORD_INVALID');
    if(request.result?.task_id!=null)check(request.result.task_id===request.task_id,'REQUEST_RECORD_INVALID');
    return project('CONTROLLER',request,request.result,task);
  });
  const matches=[hubRead.receipt,controllerRead.receipt].filter(Boolean);
  const sources=[hubRead.evidence,controllerRead.evidence];
  const complete=sources.every(s=>s.integrity==='COMMITTED_SHA256_MATCH');
  let state='UNKNOWN_NO_REPLAY',receipt=null;
  if(matches.length>1)state='AMBIGUOUS_NO_REPLAY';
  else if(complete&&matches.length===0)state='NOT_FOUND';
  else if(complete){
    receipt=matches[0];
    const uncertain=['CLAIMED','UNKNOWN_NO_REPLAY'].includes(receipt.record_state)||receipt.receipt_state==='UNKNOWN'||receipt.dispatch_state==='SENT_UNKNOWN'
      || (receipt.namespace==='CONTROLLER'&&receipt.kind==='submit'&&receipt.current_task_state==='UNKNOWN');
    if(!uncertain)state='FOUND';
  }
  return {machine_id,instance_id,request_id,state,receipt,matches,sources,not_found_is_not_historical_absence:true,no_replay:true};
}
