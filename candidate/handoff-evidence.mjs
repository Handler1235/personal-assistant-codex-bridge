// R12 observation producer. Does not change shutdown admission or attest owner exit.
import fs from 'node:fs';import path from 'node:path';
import {captureFirstHandoffOwner,validateOwnerObservation,HANDOFF_METADATA_BYTES} from './first-handoff.mjs';
import {safeHubPath} from './hub-authorization.mjs';
import {canonical,digest} from './controller.mjs';
import {safeId,hash} from './release-files.mjs';
const bindings=new WeakMap();
const check=(v,c)=>{if(!v)throw Error(c);};
export const HANDOFF_DRAIN_METHOD='notifications/r131/handoffDrained';
export function responsibilityAnchor(observed){
 check(observed&&typeof observed==='object'&&!Array.isArray(observed),'HANDOFF_REGISTRATION_SHAPE');const {snapshot_sha256,...body}=observed;check(digest(body)===snapshot_sha256,'HANDOFF_REGISTRATION_HASH');
 const fields=['contract','handoff_id','content_sha256','owner','current','watermark','occupancy','owned_instance_ids','resources'];
 check(fields.every(k=>Object.hasOwn(observed,k)),'HANDOFF_REGISTRATION_SHAPE');return digest(Object.fromEntries(fields.map(k=>[k,observed[k]])));
}
export function bindHandoffObservation(mcp,{handoff_id,content_sha256},observed){
 safeId(handoff_id);check(typeof content_sha256==='string'&&/^[a-f0-9]{64}$/.test(content_sha256),'HANDOFF_HASH');
 check(observed?.handoff_id===handoff_id&&observed?.content_sha256===content_sha256,'HANDOFF_REGISTRATION_IDENTITY');
 const anchor_sha256=responsibilityAnchor(observed),old=bindings.get(mcp);
 check(!old||(old.handoff_id===handoff_id&&old.content_sha256===content_sha256),'HANDOFF_OBSERVATION_ALREADY_BOUND');
 check(!old||old.anchor_sha256===anchor_sha256,'HANDOFF_REGISTRATION_DRIFT');
 if(!old)bindings.set(mcp,Object.freeze({handoff_id,content_sha256,anchor_sha256,initial:structuredClone(observed)})); // Memory observation association only; never an authorization or close request.
}
function create(parent,name,value){
 safeHubPath(parent,parent);const file=path.join(parent,name),raw=canonical(value)+'\n';
 check(Buffer.byteLength(raw)<=2*HANDOFF_METADATA_BYTES+8192,'HANDOFF_DRAIN_RECORD_LIMIT');
 const fd=fs.openSync(file,'wx');try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
 return {file,sha256:hash(raw)};
}
function directory(root,parent,name){
 safeHubPath(root,parent);const dir=path.join(parent,name);
 try{fs.mkdirSync(dir);}catch(e){if(e.code!=='EEXIST')throw e;}
 safeHubPath(root,dir);check(fs.lstatSync(dir).isDirectory(),'HANDOFF_OBSERVATION_DIRECTORY');return dir;
}
export function produceHandoffDrain({mcp,hub,identity,channel}){
 const binding=bindings.get(mcp);if(!binding)return null;
 check(mcp.hub===hub&&mcp.identity===identity&&mcp.lifecycle?.release,'HANDOFF_RUNTIME_CONTEXT_UNAVAILABLE');
 check(mcp.shutdownRequested&&channel.state==='PLANNED_EXIT_READY'&&channel.shutdown_ack_delivered&&channel.pending_requests===0&&channel.pending_writes===0,'HANDOFF_POST_DRAIN_NOT_READY');
 const core=directory(hub.root,hub.root,'core-maintenance'),base=directory(hub.root,core,'handoff-observations');
 const dir=path.join(base,binding.handoff_id);fs.mkdirSync(dir);safeHubPath(hub.root,dir); // One attempt, never reopen/overwrite a previous identity.
 const attempt=create(dir,'owner-observation.attempt.json',{contract:'r131-owner-observation-attempt-v1',...binding,owner:identity,current:mcp.lifecycle.release,no_replay:true});
 const take=()=>captureFirstHandoffOwner({hub,identity,release:mcp.lifecycle.release,channel,handoff_id:binding.handoff_id,content_sha256:binding.content_sha256,sequence:++mcp.handoffObservationSequence,active_mutations:mcp.activeMutations});
 const before=take();validateOwnerObservation(before);
 check(responsibilityAnchor(before)===binding.anchor_sha256,'HANDOFF_REGISTRATION_DRIFT');
 const after=take();validateOwnerObservation(after);
 check(canonical(before.watermark)===canonical(after.watermark)&&canonical(before.occupancy)===canonical(after.occupancy)&&canonical(before.resources)===canonical(after.resources),'HANDOFF_POST_DRAIN_DRIFT');
 const body={contract:'r131-owner-drained-v1',registration_sha256:attempt.sha256,before,after},stored=create(dir,'owner-drained.json',body);
 return {jsonrpc:'2.0',method:HANDOFF_DRAIN_METHOD,params:{...body,artifact_sha256:stored.sha256}};
}
export function checkDrainNotification(message){
 check(message?.jsonrpc==='2.0'&&message.method===HANDOFF_DRAIN_METHOD&&!Object.hasOwn(message,'id'),'HANDOFF_DRAIN_NOTIFICATION');
 const p=message.params;check(p&&Object.keys(p).sort().join('|')===['after','artifact_sha256','before','contract','registration_sha256'].sort().join('|')&&p.contract==='r131-owner-drained-v1','HANDOFF_DRAIN_SHAPE');
 check(Buffer.byteLength(JSON.stringify(p))<=2*HANDOFF_METADATA_BYTES+8192,'HANDOFF_DRAIN_RECORD_LIMIT');
 check(typeof p.registration_sha256==='string'&&/^[a-f0-9]{64}$/.test(p.registration_sha256),'HANDOFF_REGISTRATION_HASH');
 validateOwnerObservation(p.before);validateOwnerObservation(p.after);
 check(p.artifact_sha256===hash(canonical({contract:p.contract,registration_sha256:p.registration_sha256,before:p.before,after:p.after})+'\n'),'HANDOFF_DRAIN_ARTIFACT_HASH');
 check(p.after.sequence>p.before.sequence&&canonical(p.before.watermark)===canonical(p.after.watermark)&&canonical(p.before.occupancy)===canonical(p.after.occupancy)&&canonical(p.before.resources)===canonical(p.after.resources)&&canonical(p.before.owner)===canonical(p.after.owner),'HANDOFF_DRAIN_ANCHOR_DRIFT');
 return structuredClone(p);
}
