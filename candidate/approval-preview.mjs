// Read-only presentation. Decisions and response validation remain native-owned.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {safeStat,fileIdentity} from './output-integrity.mjs';
import {MAX_WIRE_MESSAGE_BYTES,MAX_RAW_ARCHIVE_BYTES,MAX_EVENT_ARCHIVE_BYTES} from './limits.mjs';
export const PREVIEW_ITEM_BYTES=64*1024,PREVIEW_INDEX_LIMIT=128,PREVIEW_CACHE_LIMIT=16;
const unavailable=reason=>({status:'UNAVAILABLE',read_only:true,complete:false,reason});
const check=(v,e)=>{if(!v)throw Error(e);};
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const terminal=new Set(['COMPLETED','FAILED','CANCELLED','UNKNOWN']);
const key=(connection,thread,turn,item)=>[connection,thread,turn,item].every(x=>typeof x==='string'&&x.length>0&&x.length<=1024)?JSON.stringify([connection,thread,turn,item]):null;
export class ApprovalPreview {
 constructor(root,connection){this.root=root;this.connection=connection;this.rows=new Map();this.cache=new Map();}
 record(t,m,e,sourceConnection,tasks){
  // The source connection is captured by bindTransport, not read from current io.
  if(!e||sourceConnection!==this.connection||e.source_connection_id!==sourceConnection)return;
  const p=m.params??{};
  if(p.threadId!==t.thread_id||(p.turnId??p.turn?.id)!==t.turn_id)return;
  if(m.method==='turn/completed'){
   for(const row of this.rows.values())if(row.anchor.task_id===t.task_id)row.stale=true;
   return;
  }
  if(!['item/started','item/completed'].includes(m.method))return;
  const k=key(sourceConnection,p.threadId,p.turnId,p.item?.id);if(!k)return;
  const old=this.rows.get(k);
  if(m.method==='item/completed'&&old){old.stale=true;return;}
  if(m.method==='item/started'&&old){old.count++;return;}
  for(const [id,row]of this.rows){const task=tasks[row.anchor.task_id];if(!task||terminal.has(task.state)||task.turn_id!==row.anchor.turn_id){this.rows.delete(id);this.cache.delete(id);}}
  if(this.rows.size>=PREVIEW_INDEX_LIMIT){t.preview_gap_through=e.seq;return;}
  const anchor={source_connection_id:sourceConnection,task_id:t.task_id,event_epoch:e.event_epoch,event_seq:e.seq,event_id:e.event_id,received_at:e.received_at,thread_id:p.threadId,turn_id:p.turnId,item_id:p.item.id,raw_ref:e.raw_ref?structuredClone(e.raw_ref):null};
  this.rows.set(k,{anchor,count:m.method==='item/started'?1:0,stale:m.method==='item/completed',native_type:p.item?.type==='fileChange'?'fileChange':'other',history_unverified:!!t.preview_gap_through});
 }
 bind(t,m,sourceConnection,eventEpoch,beforeSeq,records){
  if(sourceConnection!==this.connection)return {state:'UNAVAILABLE',reason:'CONNECTION_MISMATCH'};
  const p=m.params??{},k=key(sourceConnection,p.threadId,p.turnId,p.itemId),row=this.rows.get(k);
  if(!t||!row||row.anchor.task_id!==t.task_id)return {state:'UNAVAILABLE',reason:t?.preview_gap_through?'ITEM_NOT_TRACKED_AFTER_INDEX_CAPACITY':'MISSING_PRIOR_NATIVE_ITEM'};
  if(row.history_unverified){
   // Only a newly tracked item in a task that previously lost index coverage
   // needs this one-time uniqueness audit. Ordinary queries never scan history.
   try{
    const proof=t.event_integrity?.main,file=path.join(this.root,'event-continuations',t.task_id+'.ndjson'),st=safeStat(file);
    check(proof&&proof.bytes<=MAX_EVENT_ARCHIVE_BYTES&&st.size===proof.bytes&&same(fileIdentity(st),proof.file_identity),'PREVIEW_HISTORY_UNAVAILABLE');
    const hash=createHash('sha256');let bytes=0,count=0,stale=false;
    for(const e of records(chunk=>{bytes+=chunk.length;check(bytes<=proof.bytes,'PREVIEW_HISTORY_CHANGED');hash.update(chunk);}))if(e.task_id===t.task_id&&e.source_connection_id===sourceConnection&&e.event_epoch===eventEpoch&&e.thread_id===p.threadId&&e.turn_id===p.turnId&&e.seq<=beforeSeq){
     if(e.params?.threadId===p.threadId&&e.params?.turnId===p.turnId&&e.params?.item?.id===p.itemId){if(e.method==='item/started')count++;if(e.method==='item/completed')stale=true;}
     if(e.method==='turn/completed'&&e.params?.threadId===p.threadId&&e.params?.turn?.id===p.turnId)stale=true;
    }
    const now=safeStat(file);check(bytes===proof.bytes&&hash.digest('hex')===proof.sha256&&same(fileIdentity(now),fileIdentity(st))&&now.size===st.size&&now.mtimeMs===st.mtimeMs,'PREVIEW_HISTORY_CHANGED');
    row.count=count;row.stale=stale;row.history_unverified=false;
   }catch{return {state:'UNAVAILABLE',reason:'PREVIEW_HISTORY_UNVERIFIABLE'};}
  }
  if(row.count!==1)return {state:'UNAVAILABLE',reason:'AMBIGUOUS_NATIVE_ITEM'};
  if(row.stale)return {state:'UNAVAILABLE',reason:'STALE_NATIVE_ITEM'};
  if(row.native_type!=='fileChange')return {state:'UNAVAILABLE',reason:'NATIVE_ITEM_TYPE_MISMATCH'};
  if(row.anchor.event_epoch!==eventEpoch||row.anchor.event_seq>beforeSeq)return {state:'UNAVAILABLE',reason:'STALE_PREVIEW_ANCHOR'};
  if(!row.anchor.raw_ref)return {state:'UNAVAILABLE',reason:'RAW_EVENT_REFERENCE_MISSING'};
  return {state:'BOUND',...structuredClone(row.anchor),before_seq:beforeSeq};
 }
 review(ap,t,{connection,ready,event_epoch,reads=new Map()}){
  if(ap.request.method!=='item/fileChange/requestApproval')return null;
  const a=ap.preview_anchor,p=ap.request.params??{};
  if(ap.connection_id!==connection||connection!==this.connection)return unavailable('CONNECTION_MISMATCH');
  if(!ready||ap.state!=='PENDING')return unavailable('STALE_NATIVE_REQUEST');
  if(!a)return unavailable('PREVIEW_ANCHOR_MISSING');
  if(a.state!=='BOUND')return unavailable(a.reason??'PREVIEW_ANCHOR_MISSING');
  if(a.source_connection_id!==connection)return unavailable('CONNECTION_MISMATCH');
  if(!t||t.task_id!==a.task_id||t.thread_id!==p.threadId||t.turn_id!==p.turnId||t.target_version!==ap.target_version||terminal.has(t.state))return unavailable('TASK_BINDING_UNAVAILABLE');
  if(a.event_epoch!==event_epoch||!Number.isSafeInteger(a.before_seq)||a.event_seq>a.before_seq)return unavailable('STALE_PREVIEW_ANCHOR');
  const k=key(connection,p.threadId,p.turnId,p.itemId),row=this.rows.get(k);
  if(!row)return unavailable('PREVIEW_INDEX_UNAVAILABLE');
  if(row.count!==1)return unavailable('AMBIGUOUS_NATIVE_ITEM');
  if(row.stale)return unavailable('STALE_NATIVE_ITEM');
  if(!Object.entries(row.anchor).every(([n,v])=>same(a[n],v)))return unavailable('PREVIEW_BINDING_CHANGED');
  const r=a.raw_ref,proof=t.raw_integrity?.main;
  if(!r||!Number.isSafeInteger(r.offset)||r.offset<0||!Number.isSafeInteger(r.bytes)||r.bytes<2||r.bytes>MAX_WIRE_MESSAGE_BYTES+1||!proof||!Number.isSafeInteger(proof.bytes)||proof.bytes>MAX_RAW_ARCHIVE_BYTES||r.offset+r.bytes>proof.bytes)return unavailable('RAW_EVENT_REFERENCE_INVALID');
  const file=path.join(this.root,'raw-events',t.task_id+'.ndjson');
  // One read per exact record in a synchronous query snapshot. Later queries
  // re-read and hash the selected bytes; a cached parse never replaces hashing.
  const readKey=JSON.stringify([file,r,proof.bytes,proof.sha256]);
  if(reads.has(readKey))return structuredClone(reads.get(readKey));
  let fd,review;
  try{
   const st=safeStat(file);check(st.size===proof.bytes&&same(fileIdentity(st),proof.file_identity),'PREVIEW_SOURCE_CHANGED');
   fd=fs.openSync(file,'r');const before=fs.fstatSync(fd);
   check(same(fileIdentity(before),fileIdentity(st))&&before.nlink===1&&before.size===st.size,'PREVIEW_SOURCE_CHANGED');
   const raw=Buffer.alloc(r.bytes);let n=0;
   while(n<raw.length){const got=fs.readSync(fd,raw,n,raw.length-n,r.offset+n);check(got>0,'PREVIEW_SOURCE_CHANGED');n+=got;}
   const after=fs.fstatSync(fd),now=safeStat(file);
   check([after,now].every(s=>same(fileIdentity(s),fileIdentity(before))&&s.size===before.size&&s.mtimeMs===before.mtimeMs&&s.nlink===1),'PREVIEW_SOURCE_CHANGED');
   check(createHash('sha256').update(raw).digest('hex')===r.sha256&&raw.at(-1)===10,'PREVIEW_SOURCE_DIGEST_MISMATCH');
   let data=this.cache.get(k);
   if(!data||data.raw_sha256!==r.sha256){
    const m=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw.subarray(0,-1))),item=m.params?.item;
    check(m.method==='item/started'&&!Object.hasOwn(m,'id')&&m.params.threadId===a.thread_id&&m.params.turnId===a.turn_id&&item?.id===a.item_id&&item.type==='fileChange','PREVIEW_NATIVE_IDENTITY_MISMATCH');
    check(Array.isArray(item.changes)&&item.changes.every(c=>c&&typeof c.path==='string'&&typeof c.diff==='string'),'PREVIEW_NATIVE_ITEM_INCOMPLETE');
    const bytes=Buffer.from(JSON.stringify(item)),complete=bytes.length<=PREVIEW_ITEM_BYTES;
    const excerpt=complete?null:new TextDecoder('utf-8',{fatal:true}).decode(bytes.subarray(0,PREVIEW_ITEM_BYTES/2),{stream:true});
    data={raw_sha256:r.sha256,status:'AVAILABLE',read_only:true,complete,item_bytes:bytes.length,item_sha256:createHash('sha256').update(bytes).digest('hex'),digest_format:'SHA256_UTF8_JSON_STRINGIFY_NATIVE_ITEM',
     ...(complete?{format:'NATIVE_ITEM',item}:{format:'UTF8_JSON_PREFIX',item_excerpt:excerpt,shown_bytes:Buffer.byteLength(excerpt),omitted_bytes:bytes.length-Buffer.byteLength(excerpt)})};
    if(this.cache.size>=PREVIEW_CACHE_LIMIT)this.cache.delete(this.cache.keys().next().value);
    this.cache.set(k,data);
   }
   const {raw_sha256,...content}=data;
   review={...structuredClone(content),source:{...structuredClone(row.anchor),raw_file:file,raw_ref_status:'EXACT_RANGE_SHA256_VERIFIED',verification_scope:'selected native frame; unrelated archive bytes are not rehashed',archive_committed_bytes:proof.bytes}};
  }catch(e){review=unavailable(['PREVIEW_SOURCE_CHANGED','PREVIEW_SOURCE_DIGEST_MISMATCH','PREVIEW_NATIVE_IDENTITY_MISMATCH','PREVIEW_NATIVE_ITEM_INCOMPLETE'].includes(e.message)?e.message:'PREVIEW_READ_FAILED');}
  finally{if(fd!==undefined)try{fs.closeSync(fd);}catch{review=unavailable('PREVIEW_READ_FAILED');}}
  reads.set(readKey,structuredClone(review));return review;
 }
}
