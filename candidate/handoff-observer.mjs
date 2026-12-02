// Observation only. No spawn, shutdown, signal, cancellation, authorization or deployment.
import {ChildProcess} from 'node:child_process';import {StringDecoder} from 'node:string_decoder';import {createHash} from 'node:crypto';import path from 'node:path';
import {NODE,INSTALL_ROOT} from './config.mjs';import {productionOps} from './native-channel.mjs';
import {checkDrainNotification,HANDOFF_DRAIN_METHOD} from './handoff-evidence.mjs';
import {validateFirstHandoffFacts} from './first-handoff.mjs';import {canonical,digest} from './controller.mjs';
import fs from 'node:fs';
import {safeHubPath} from './hub-authorization.mjs';
import {verifyNativeRecords} from './native-handoff-wire.mjs';
const check=(v,c)=>{if(!v)throw Error(c);};
const norm=p=>path.resolve(p).replaceAll('\\','/').toLowerCase();
const trusted=new WeakMap();
export function requireOwnedObservation(value){check(trusted.has(value)&&trusted.get(value)===canonical(value),'HANDOFF_OWNED_OBSERVATION_REQUIRED');return value;}
function proc(v){check(Number.isSafeInteger(v?.pid)&&v.pid>0&&typeof v.started_ticks==='string'&&/^[1-9][0-9]{0,23}$/.test(v.started_ticks),'HANDOFF_OBSERVER_PROCESS_IDENTITY');return {pid:v.pid,started_ticks:v.started_ticks};}
export function observeOwnedHost({child,content,owner,root,ops=null}){
 check(child instanceof ChildProcess&&Number.isSafeInteger(child.pid)&&child.pid>0&&child.exitCode===null&&child.signalCode===null&&child.stdout&&child.stderr,'HANDOFF_OWNED_CHILD_REQUIRED');
 check(norm(child.spawnfile)===norm(NODE.path),'HANDOFF_OWNER_EXECUTABLE');
 const isolated=ops!==null;if(!ops){check(norm(root)===norm(INSTALL_ROOT),'HANDOFF_OBSERVER_FIXED_ROOT');ops=productionOps(root);}
 const actual=ops.inspect(child.pid),self=ops.inspect(process.pid);proc(actual);proc(self);
 check(actual.pid===child.pid&&actual.pid===owner.pid&&actual.started_ticks===owner.started_ticks&&self.pid===process.pid&&self.pid!==actual.pid,'HANDOFF_OBSERVER_OWNER_IDENTITY');
 check(ops.hash(NODE.path)===NODE.sha256,'HANDOFF_OBSERVER_NODE_PIN');
 for(const k of ['user_sid','session_id']){const actualValue=k==='user_sid'?(actual.user_sid??actual.target_owner_sid):actual.session_id;check(actualValue===owner[k],'HANDOFF_OBSERVER_OWNER_SESSION');}
 let receipt=null,error=null,exit=null,stdoutEnd=false,stderrEnd=false,closed=false,text='',drained=null,stdoutBytes=0,stderrBytes=0;
 const decoder=new StringDecoder('utf8'),stdoutHash=createHash('sha256'),stderrHash=createHash('sha256'),timeline=[];
 const event=(phase,extra={})=>timeline.push({phase,at:new Date().toISOString(),...extra});
 const fail=e=>{error??=String(e?.message??e);event('OBSERVATION_INVALID',{reason:error});};
 const parse=chunk=>{text+=chunk;check(Buffer.byteLength(text)<=1048576,'HANDOFF_OBSERVER_FRAME_LIMIT');let at;while((at=text.indexOf('\n'))>=0){const line=text.slice(0,at);text=text.slice(at+1);if(!line.trim())continue;const m=JSON.parse(line);check(m.jsonrpc==='2.0','HANDOFF_OBSERVER_PROTOCOL_INVALID');if(m.method===HANDOFF_DRAIN_METHOD){check(!drained,'HANDOFF_DRAIN_DUPLICATE');drained=checkDrainNotification(m);event('OWNER_DRAIN_RECEIVED',{artifact_sha256:drained.artifact_sha256});}}};
 child.stdout.on('data',b=>{const raw=Buffer.from(b);stdoutHash.update(raw);stdoutBytes+=raw.length;try{check(stdoutBytes<=64*1024*1024,'HANDOFF_OBSERVER_OUTPUT_LIMIT');parse(decoder.write(raw));}catch(e){fail(e);}});
 child.stderr.on('data',b=>{const raw=Buffer.from(b);stderrHash.update(raw);stderrBytes+=raw.length;});
 child.stdout.once('end',()=>{try{parse(decoder.end());check(text.length===0,'HANDOFF_OBSERVER_TRUNCATED_OUTPUT');stdoutEnd=true;event('STDOUT_EOF');}catch(e){fail(e);}});
 child.stderr.once('end',()=>{stderrEnd=true;event('STDERR_EOF');});
 child.once('error',e=>fail(e));child.stdout.once('error',e=>fail(e));child.stderr.once('error',e=>fail(e));
 child.once('exit',(code,signal)=>{exit={code,signal};event('OWNED_EXIT',{code,signal});});
 let finish;const settled=new Promise(r=>finish=r);
 child.once('close',(code,signal)=>{
  closed=true;event('OWNED_CLOSE',{code,signal});
  try{
   check(!error,'HANDOFF_OBSERVATION_INVALID:'+error);check(exit&&exit.code===code&&exit.signal===signal&&code===0&&signal===null&&stdoutEnd&&stderrEnd&&drained,'HANDOFF_EXIT_OR_DRAIN_UNPROVEN');
   const provenance={kind:'OWNED_CHILD_PIPE_AND_EXIT_EVENTS',owner_process:proc(actual),observer_process:proc(self),stdout_bytes:stdoutBytes,stdout_sha256:stdoutHash.digest('hex'),stderr_bytes:stderrBytes,stderr_sha256:stderrHash.digest('hex'),timeline,identity_source:isolated?'EXPLICIT_ISOLATED_OPS_ADAPTER':'FIXED_PROBE_SESSION_HELPER',formal_entry: norm(child.spawnargs?.[1]??'.')===norm(path.join(root,'user-host.mjs')),owner_exit:{code,signal},output_drained:true};
   const {before,after}=drained;
   const expected={handoff_id:content.handoff_id,content_sha256:content.content_sha256,owner,current:content.current,next:content.next,before_sha256:before.snapshot_sha256,after_sha256:after.snapshot_sha256};
   const exitFact={contract:'r131-first-handoff-exit-v1',handoff_id:content.handoff_id,content_sha256:content.content_sha256,owner,current:content.current,after_sha256:after.snapshot_sha256,process:proc(actual),exit_code:code,signal,output_drained:true,observer:proc(self),observation_sha256:digest(provenance)};
   const checked=validateFirstHandoffFacts({content,before,after,exit:exitFact,expected});
   receipt={contract:'r131-owned-handoff-observation-v1',before,after,exit:exitFact,expected,provenance,artifact_sha256:drained.artifact_sha256,registration_sha256:drained.registration_sha256,facts:checked,publication_authorized:false};trusted.set(receipt,canonical(receipt));
   finish({state:'OBSERVED_OWNED_EXIT_NOT_AUTHORIZATION',receipt});
  }catch(e){fail(e);finish({state:'UNKNOWN_OR_INVALID_NO_REPLAY',reason:error,timeline,exit,stdout_end:stdoutEnd,stderr_end:stderrEnd,publication_authorized:false});}
 });
 event('OWNED_IDENTITY_BOUND',{owner_process:proc(actual),observer_process:proc(self)});
 return Object.freeze({settled,snapshot:()=>({closed,exit,stdout_end:stdoutEnd,stderr_end:stderrEnd,drained_received:!!drained,error,no_control_actions:true}),receipt:()=>{check(receipt,'HANDOFF_EXIT_NOT_SETTLED');return requireOwnedObservation(receipt);}});
}

// R13 candidate integration. No production producer profile is registered yet.
// Explicit isolated identity context cannot become field approval. The observer
// owns no control action; it listens only to the original child and its pipes.
export function observeOwnedNativeHost({child,key,binding,content,ownerContext,artifactRoot,isolationRoot,ops=null,deadlineMs=20000}){
 check(ops?.mode==='ISOLATED_PINNED_NEW_PROCESS','NATIVE_PRODUCER_PROFILE_UNREGISTERED');
 check(child instanceof ChildProcess&&child.pid>0&&child.exitCode===null&&child.signalCode===null&&child.stdout&&child.stderr&&child._handle,'NATIVE_ORIGINAL_CHILD_REQUIRED');
 check(Buffer.isBuffer(key)&&key.length===32&&binding.handoff_id===content.handoff_id&&binding.content_sha256===content.content_sha256,'NATIVE_CONTENT_BINDING');
 check(Number.isSafeInteger(deadlineMs)&&deadlineMs>=1&&deadlineMs<=120000,'NATIVE_DEADLINE');
 const expectedPid=child.pid,spawnfile=child.spawnfile,privateKey=Buffer.from(key);
 check(norm(spawnfile)===norm(ops.native.path)&&ops.hash(spawnfile)===ops.native.sha256&&ops.hash(NODE.path)===NODE.sha256,'NATIVE_PRODUCER_PIN');
 const observer=proc(ops.observer_identity);check(observer.pid===process.pid,'NATIVE_OBSERVER_IDENTITY');
 const relative=path.relative(isolationRoot,artifactRoot);check(relative&&!relative.startsWith('..')&&!path.isAbsolute(relative),'NATIVE_ARTIFACT_ROOT');
 safeHubPath(isolationRoot,artifactRoot);
 let receipt=null,error=null,exit=null,stdoutEnd=false,stderrEnd=false,closed=false,timedOut=false,raw=[],bytes=0;
 const controlHash=createHash('sha256'),diagnosticHash=createHash('sha256'),timeline=[];let diagnosticBytes=0;
 const event=(phase,extra={})=>timeline.push({phase,at:new Date().toISOString(),...extra});
 const fail=e=>{error??=String(e?.message??e);event('OBSERVATION_INVALID',{reason:error});};
 let resolve;const settled=new Promise(r=>resolve=r);
 const timer=setTimeout(()=>{timedOut=true;fail('NATIVE_OBSERVER_DEADLINE_UNKNOWN_NO_REPLAY');resolve({state:'UNKNOWN_OR_INVALID_NO_REPLAY',reason:error,publication_authorized:false});},deadlineMs);
 child.stdout.on('data',chunk=>{const b=Buffer.from(chunk);bytes+=b.length;controlHash.update(b);if(bytes<=4*65536)raw.push(b);else fail('NATIVE_CONTROL_LIMIT_INCOMPLETE');});
 child.stderr.on('data',chunk=>{const b=Buffer.from(chunk);diagnosticBytes+=b.length;diagnosticHash.update(b);});
 child.stdout.once('end',()=>{stdoutEnd=true;event('NATIVE_STDOUT_EOF');});child.stderr.once('end',()=>{stderrEnd=true;event('NATIVE_STDERR_EOF');});
 for(const stream of [child,child.stdout,child.stderr])stream.once('error',fail);
 child.once('exit',(code,signal)=>{exit={code,signal};event('ORIGINAL_NATIVE_EXIT',exit);});
 const readArtifact=(name,expected)=>{
  const file=safeHubPath(isolationRoot,path.join(artifactRoot,name),{file:true}),fd=fs.openSync(file,'r');
  try{const a=fs.fstatSync(fd);check(a.isFile()&&a.nlink===1&&a.size===expected.bytes&&a.size<=64*1024*1024,'NATIVE_ARTIFACT_SIZE');
   const b=fs.readFileSync(fd),z=fs.lstatSync(file);check(a.dev===z.dev&&a.ino===z.ino&&a.size===z.size&&a.mtimeMs===z.mtimeMs&&z.nlink===1&&!z.isSymbolicLink(),'NATIVE_ARTIFACT_CHANGED');
   check(createHash('sha256').update(b).digest('hex')===expected.sha256,'NATIVE_ARTIFACT_HASH');return b;
  }finally{fs.closeSync(fd);}
 };
 child.once('close',(code,signal)=>{
  closed=true;clearTimeout(timer);event('ORIGINAL_NATIVE_CLOSE',{code,signal});
  try{
   check(!timedOut&&!error,'NATIVE_OBSERVATION_UNKNOWN:'+error);check(child.pid===expectedPid&&child.spawnfile===spawnfile&&ops.hash(spawnfile)===ops.native.sha256,'NATIVE_ORIGINAL_BINDING_CHANGED');
   check(exit?.code===0&&exit.signal===null&&code===0&&signal===null&&stdoutEnd&&stderrEnd,'NATIVE_EXIT_OR_OUTPUT_UNPROVEN');
   const facts=verifyNativeRecords(Buffer.concat(raw),{key:privateKey,binding,nativePid:expectedPid,nativeSHA:ops.native.sha256,nodeSHA:NODE.sha256});
   const output=readArtifact('host.stdout.bin',facts.stdout);readArtifact('host.stderr.bin',facts.stderr);
   const text=new TextDecoder('utf-8',{fatal:true}).decode(output);check(text.endsWith('\n'),'NATIVE_HOST_OUTPUT_TRUNCATED');
   let drained=null;for(const line of text.trimEnd().split('\n')){const message=JSON.parse(line);check(message.jsonrpc==='2.0','NATIVE_HOST_PROTOCOL');if(message.method===HANDOFF_DRAIN_METHOD){check(!drained,'HANDOFF_DRAIN_DUPLICATE');drained=checkDrainNotification(message);}}
   check(drained,'HANDOFF_DRAIN_MISSING');
   const owner={machine_id:ownerContext.machine_id,pid:facts.host.pid,started_ticks:facts.host.started_ticks,user_sid:ownerContext.user_sid,session_id:ownerContext.session_id};
   const {before,after}=drained,provenance={kind:'OWNED_NATIVE_AUTHENTICATED_HOST_EXIT',owner_process:proc(facts.host),observer_process:observer,native_process:proc(facts.native),identity_source:'EXPLICIT_ISOLATED_OPS_ADAPTER',formal_entry:false,output_drained:true,owner_exit:{code:0,signal:null},stdout_bytes:facts.stdout.bytes,stdout_sha256:facts.stdout.sha256,stderr_bytes:facts.stderr.bytes,stderr_sha256:facts.stderr.sha256,control_bytes:bytes,control_sha256:controlHash.digest('hex'),native_stderr_bytes:diagnosticBytes,native_stderr_sha256:diagnosticHash.digest('hex'),binding,native_pin:ops.native,host_counts:facts.host_counts,timeline};
   const expected={handoff_id:content.handoff_id,content_sha256:content.content_sha256,owner,current:content.current,next:content.next,before_sha256:before.snapshot_sha256,after_sha256:after.snapshot_sha256};
   const exitFact={contract:'r131-first-handoff-exit-v1',handoff_id:content.handoff_id,content_sha256:content.content_sha256,owner,current:content.current,after_sha256:after.snapshot_sha256,process:proc(facts.host),exit_code:0,signal:null,output_drained:true,observer,observation_sha256:digest(provenance)};
   const checked=validateFirstHandoffFacts({content,before,after,exit:exitFact,expected});
   receipt={contract:'r131-owned-handoff-observation-v1',before,after,exit:exitFact,expected,provenance,artifact_sha256:drained.artifact_sha256,registration_sha256:drained.registration_sha256,facts:checked,publication_authorized:false};
   trusted.set(receipt,canonical(receipt));resolve({state:'OBSERVED_OWNED_EXIT_NOT_AUTHORIZATION',receipt});
  }catch(e){fail(e);resolve({state:'UNKNOWN_OR_INVALID_NO_REPLAY',reason:error,exit,stdout_end:stdoutEnd,stderr_end:stderrEnd,publication_authorized:false});}
  finally{privateKey.fill(0);}
 });
 return Object.freeze({settled,snapshot:()=>({closed,exit,stdout_end:stdoutEnd,stderr_end:stderrEnd,timed_out:timedOut,error,no_control_actions:true}),receipt:()=>{check(receipt&&!timedOut,'HANDOFF_EXIT_NOT_SETTLED');return requireOwnedObservation(receipt);}});
}
