// Candidate native record consumer. No process creation, control, authorization,
// external receipt import, or production pin registration occurs in this module.
import {createHmac,createHash,timingSafeEqual} from 'node:crypto';
const fail=(v,c)=>{if(!v)throw Error(c);};
const hash=b=>createHash('sha256').update(b).digest('hex');
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const keys=(x,k)=>fail(x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join('|')===[...k].sort().join('|'),'NATIVE_RECORD_SHAPE');
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,96}$/.test(x)&&!['constructor','prototype','__proto__'].includes(x);
const identity=x=>{keys(x,['pid','started_ticks','image_sha256']);fail(Number.isSafeInteger(x.pid)&&x.pid>0&&typeof x.started_ticks==='string'&&/^[1-9][0-9]{0,23}$/.test(x.started_ticks)&&hex(x.image_sha256),'NATIVE_PROCESS_IDENTITY');};
const stream=x=>{keys(x,['mode','bytes','sha256','eof']);fail(x.mode==='OWNED_PIPE'&&x.eof===true&&Number.isSafeInteger(x.bytes)&&x.bytes>=0&&x.bytes<=64*1024*1024&&hex(x.sha256),'NATIVE_DUAL_PIPE_UNPROVEN');};
export const NATIVE_OBSERVATION_CONTRACT='r131-native-observation-v1';
export function verifyNativeRecords(raw,{key,binding,nativePid,nativeSHA,nodeSHA}){
 fail(Buffer.isBuffer(raw)&&raw.length<=4*65536&&raw.at(-1)===10,'NATIVE_CONTROL_TRUNCATED_OR_LIMIT');
 fail(Buffer.isBuffer(key)&&key.length===32&&hex(nativeSHA)&&hex(nodeSHA),'NATIVE_EXPECTED_BINDING');
 keys(binding,['handoff_id','content_sha256','connection_id','generation','nonce']);
 fail(['handoff_id','connection_id','generation','nonce'].every(k=>id(binding[k]))&&hex(binding.content_sha256),'NATIVE_EXPECTED_BINDING');
 const lines=new TextDecoder('utf-8',{fatal:true}).decode(raw).slice(0,-1).split('\n');fail(lines.length===2,'NATIVE_RECORD_COUNT');
 let previous='',native,terminal;
 for(let i=0;i<lines.length;i++){
  fail(Buffer.byteLength(lines[i])<=65536,'NATIVE_FRAME_LIMIT');
  // Producer uses a fixed Go struct. Preserve authenticated body bytes; reject
  // alternative encodings, duplicate keys, unknown fields, and JSON tails.
  const match=/^\{"body":(.*),"mac":"([a-f0-9]{64})"\}$/.exec(lines[i]);fail(match,'NATIVE_WIRE_SHAPE');
  const want=createHmac('sha256',key).update(NATIVE_OBSERVATION_CONTRACT+'\0').update(match[1]).digest();
  fail(timingSafeEqual(want,Buffer.from(match[2],'hex')),'NATIVE_RECORD_AUTH');
  const b=JSON.parse(match[1]);fail(JSON.stringify(b)===match[1],'NATIVE_RECORD_ENCODING');
  keys(b,['contract','binding','seq','previous_sha256','record']);keys(b.binding,Object.keys(binding));
  fail(b.contract===NATIVE_OBSERVATION_CONTRACT&&Object.keys(binding).every(k=>b.binding[k]===binding[k])&&b.seq===i+1&&b.previous_sha256===previous,'NATIVE_BINDING_ORDER');
  identity(b.record.native);fail(b.record.native.pid===nativePid&&b.record.native.image_sha256===nativeSHA,'NATIVE_OWNED_PROCESS');
  if(i===0){keys(b.record,['kind','native','exit_known']);fail(b.record.kind==='NATIVE_BOUND'&&b.record.exit_known===false,'NATIVE_START_RECORD');native=b.record.native;}
  else{
   keys(b.record,['kind','native','host','stdout','stderr','exit_code','exit_known','host_counts']);identity(b.record.host);
   fail(b.record.kind==='HOST_EXIT_OBSERVED'&&JSON.stringify(b.record.native)===JSON.stringify(native)&&b.record.host.pid!==nativePid&&b.record.host.image_sha256===nodeSHA,'NATIVE_HOST_BINDING');
   fail(b.record.exit_known===true&&b.record.exit_code===0,'NATIVE_HOST_EXIT_UNPROVEN');stream(b.record.stdout);stream(b.record.stderr);
   keys(b.record.host_counts,['start_attempts','started','input_write_attempts','input_bytes','wait_returns']);
   const c=b.record.host_counts;fail(c.start_attempts===1&&c.started===1&&c.input_write_attempts===1&&Number.isSafeInteger(c.input_bytes)&&c.input_bytes>0&&c.wait_returns===1,'NATIVE_HOST_OPERATION_COUNTS');terminal=b.record;
  }
  previous=hash(Buffer.from(lines[i]));
 }
 return {native,host:terminal.host,stdout:terminal.stdout,stderr:terminal.stderr,host_exit:terminal.exit_code,host_counts:terminal.host_counts,terminal_frame_sha256:previous,control_bytes:raw.length,control_sha256:hash(raw)};
}
