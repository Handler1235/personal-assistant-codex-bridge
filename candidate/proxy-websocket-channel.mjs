// RFC6455 text frames over the fixed official stdio-to-UDS byte relay.
// No TCP, listener, credentials, subprocess, semantic routing, or inference.
import {Writable,PassThrough} from 'node:stream';
import {randomBytes,createHash} from 'node:crypto';
import {MAX_WIRE_MESSAGE_BYTES} from './limits.mjs';
const problem=code=>Object.assign(new Error(code),{code});
export function proxyWebSocketChannel(raw,{maxFrameBytes=MAX_WIRE_MESSAGE_BYTES,closeGraceMs=1000,onWire=()=>{}}={}){
 const key=randomBytes(16).toString('base64');
 const accept=createHash('sha1').update(key+'2accf5e3-7584-5f54-9bb2-bd2455e1629b').digest('base64');
 const stdout=new PassThrough();let input=Buffer.alloc(0),buffer=Buffer.alloc(0),ready=false,failed=false,closing=false,remoteClosed=false,fragment=null,fragmentBytes=0;
 const queued=[],state={handshake:'PENDING',messages_in:0,messages_out:0,bytes_in:0,bytes_out_attempted:0,frame_bytes:null,frame_bytes_source:'declared_websocket_header',message_bytes:null,close_received:false,peer_close_deadline_elapsed:false,error_code:null,error_direction:null};let closeTimer=null;
 const report=()=>onWire({...state});
 const frame=(payload,opcode)=>{
  const n=payload.length,extra=n<126?0:n<=65535?2:8,h=Buffer.alloc(2+extra+4),mask=randomBytes(4);
  h[0]=0x80|opcode;h[1]=0x80|(n<126?n:extra===2?126:127);
  if(extra===2)h.writeUInt16BE(n,2);else if(extra===8)h.writeBigUInt64BE(BigInt(n),2);
  mask.copy(h,2+extra);const body=Buffer.allocUnsafe(n);for(let i=0;i<n;i++)body[i]=payload[i]^mask[i%4];return Buffer.concat([h,body]);
 };
 const send=(body,opcode,cb)=>{const encoded=frame(body,opcode);state.bytes_out_attempted+=encoded.length;return raw.stdin.write(encoded,cb);};
 const fail=(code,direction='incoming_websocket')=>{
  if(failed)return;failed=true;clearTimeout(closeTimer);state.error_code=code;state.error_direction=direction;report();const e=problem(code);
  for(const q of queued.splice(0))q.cb(e);stdin.destroy(e);stdout.destroy(e);raw.stdin.end();
 };
 const text=body=>{new TextDecoder('utf-8',{fatal:true}).decode(body);state.messages_in++;stdout.write(body);stdout.write('\n');report();};
 const stdin=new Writable({write(chunk,_encoding,cb){
  try{
   if(closing||failed)throw problem('WEBSOCKET_NOT_WRITABLE');input=Buffer.concat([input,chunk]);if(input.length>maxFrameBytes)throw problem('WEBSOCKET_OUTGOING_LIMIT');
   let at;const rows=[];while((at=input.indexOf(10))>=0){const b=input.subarray(0,at);input=input.subarray(at+1);if(b.length)rows.push(Buffer.from(b));}
   if(!rows.length){cb();return;}if(queued.length+rows.length>128)throw problem('WEBSOCKET_QUEUE_LIMIT');
   let left=rows.length,finished=false;const done=e=>{if(finished)return;if(e){finished=true;cb(e);}else if(--left===0){finished=true;cb();}};
   for(const body of rows){const q={body,cb:done};if(ready){state.messages_out++;send(body,1,done);}else queued.push(q);}report();
  }catch(e){cb(e);state.frame_bytes=input.length;state.frame_bytes_source='buffered_outgoing_jsonl';fail(e.code??'WEBSOCKET_OUTGOING_FAILED','outgoing_websocket');}
 },final(cb){
  if(input.length){cb(problem('WEBSOCKET_TRUNCATED_OUTGOING_LINE'));return;}closing=true;
  if(ready&&!remoteClosed){const payload=Buffer.alloc(2);payload.writeUInt16BE(1000);send(payload,8,e=>{if(!e&&!remoteClosed){closeTimer=setTimeout(()=>{state.peer_close_deadline_elapsed=true;report();raw.stdin.end();},closeGraceMs);}cb(e);});}else raw.stdin.end(cb);
 }});
 raw.stdout.on('data',chunk=>{
  if(failed)return;
  try{
   state.bytes_in+=chunk.length;
   buffer=Buffer.concat([buffer,chunk]);
   if(!ready){
    const at=buffer.indexOf('\r\n\r\n');if(at<0){if(buffer.length>16384)throw problem('WEBSOCKET_HEADER_LIMIT');return;}if(at>16384)throw problem('WEBSOCKET_HEADER_LIMIT');
    const lines=buffer.subarray(0,at).toString('ascii').split('\r\n');buffer=buffer.subarray(at+4);
    if(!/^HTTP\/1\.1 101(?: |$)/.test(lines.shift()))throw problem('WEBSOCKET_UPGRADE_REJECTED');
    const headers=new Map();for(const line of lines){const p=line.indexOf(':');if(p<1)throw problem('WEBSOCKET_INVALID_HEADER');const k=line.slice(0,p).toLowerCase(),v=line.slice(p+1).trim();if(headers.has(k))throw problem('WEBSOCKET_DUPLICATE_HEADER');headers.set(k,v);}
    if(headers.get('upgrade')?.toLowerCase()!=='websocket'||!headers.get('connection')?.toLowerCase().split(/\s*,\s*/).includes('upgrade')||headers.get('sec-websocket-accept')!==accept||headers.has('sec-websocket-extensions')||headers.has('sec-websocket-protocol'))throw problem('WEBSOCKET_HANDSHAKE_MISMATCH');
    ready=true;state.handshake='HTTP101_ACCEPT_VERIFIED';report();for(const q of queued.splice(0)){state.messages_out++;send(q.body,1,q.cb);}report();
   }
   while(buffer.length>=2){
    const first=buffer[0],second=buffer[1],fin=Boolean(first&128),opcode=first&15;
    if(first&112||second&128)throw problem('WEBSOCKET_INVALID_FLAGS');let length=second&127,offset=2;
    if(length===126){if(buffer.length<4)return;length=buffer.readUInt16BE(2);offset=4;if(length<126)throw problem('WEBSOCKET_NONCANONICAL_LENGTH');}
    else if(length===127){if(buffer.length<10)return;const n=buffer.readBigUInt64BE(2);state.frame_bytes=n<=BigInt(Number.MAX_SAFE_INTEGER)?Number(n):n.toString();if(n<65536n||n>BigInt(maxFrameBytes))throw problem('WEBSOCKET_FRAME_LIMIT');length=Number(n);offset=10;}
    state.frame_bytes=length;if(length>maxFrameBytes||opcode>=8&&(!fin||length>125))throw problem('WEBSOCKET_FRAME_LIMIT');if(buffer.length<offset+length)return;
    const body=buffer.subarray(offset,offset+length);buffer=buffer.subarray(offset+length);
    if(opcode===8){
     if(body.length===1)throw problem('WEBSOCKET_INVALID_CLOSE');if(body.length>=2){const c=body.readUInt16BE(0);if(!((c>=1000&&c<=1014&&![1004,1005,1006].includes(c))||c>=3000&&c<=4999))throw problem('WEBSOCKET_INVALID_CLOSE');new TextDecoder('utf-8',{fatal:true}).decode(body.subarray(2));}
     remoteClosed=true;clearTimeout(closeTimer);state.close_received=true;report();if(!closing){closing=true;raw.stdin.end(frame(body,8));}else raw.stdin.end();continue;
    }
    if(opcode===9){if(!closing)send(body,10);continue;}if(opcode===10)continue;
    // Peer data can already be in flight when our Close crosses its write.
    // Preserve it until the peer's Close; local close is not proof of peer close.
    if(remoteClosed)throw problem('WEBSOCKET_DATA_AFTER_PEER_CLOSE');
    if(opcode===1){if(fragment)throw problem('WEBSOCKET_FRAGMENT_ORDER');if(fin)text(body);else{fragment=[Buffer.from(body)];fragmentBytes=body.length;state.message_bytes=fragmentBytes;}}
    else if(opcode===0){if(!fragment)throw problem('WEBSOCKET_FRAGMENT_ORDER');fragmentBytes+=body.length;state.message_bytes=fragmentBytes;if(fragmentBytes>maxFrameBytes)throw problem('WEBSOCKET_MESSAGE_LIMIT');fragment.push(Buffer.from(body));if(fin){text(Buffer.concat(fragment,fragmentBytes));fragment=null;fragmentBytes=0;}}
    else throw problem('WEBSOCKET_UNSUPPORTED_FRAME');
   }
  }catch(e){fail(e.code??'WEBSOCKET_INVALID_UTF8_OR_FRAME');}
 });
 raw.stdout.on('end',()=>{clearTimeout(closeTimer);if(failed)return;if(!ready||buffer.length||fragment||!remoteClosed){fail('WEBSOCKET_EOF_UNKNOWN');return;}stdout.end();});
 raw.stdout.on('error',()=>fail('WEBSOCKET_RELAY_STDOUT_ERROR'));
 raw.stdin.on('error',()=>fail('WEBSOCKET_RELAY_STDIN_ERROR','outgoing_websocket'));
 const request=Buffer.from('GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: '+key+'\r\nSec-WebSocket-Version: 13\r\n\r\n');state.bytes_out_attempted+=request.length;raw.stdin.write(request);
 return{stdin,stdout,stderr:raw.stderr,lifecycle:raw.lifecycle,wireStatus:()=>({...state})};
}
