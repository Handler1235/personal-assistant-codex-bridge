// Read-only revalidation immediately before a prospective commit. Never grants commit permission.
import fs from 'node:fs';import path from 'node:path';
import {requireOwnedObservation} from './handoff-observer.mjs';
import {responsibilityAnchor} from './handoff-evidence.mjs';
import {verifyFirstHandoffContents,validateFirstHandoffFacts} from './first-handoff.mjs';
import {readGeneralHubState,safeHubPath} from './hub-authorization.mjs';
import {GenerationStore,generationRead} from './generation-store.mjs';
import {canonical,digest} from './controller.mjs';
import {hash,readJson,safePath} from './release-files.mjs';
const check=(v,c)=>{if(!v)throw Error(c);};
function file(root,name,limit=8*1024*1024){const f=safeHubPath(root,path.join(root,name),{file:true}),fd=fs.openSync(f,'r');try{const a=fs.fstatSync(fd);check(a.nlink===1&&a.size<=limit,'HANDOFF_PRECOMMIT_FILE_LIMIT');const raw=fs.readFileSync(fd),b=fs.lstatSync(f);check(a.dev===b.dev&&a.ino===b.ino&&a.size===b.size&&a.mtimeMs===b.mtimeMs&&b.nlink===1&&!b.isSymbolicLink(),'HANDOFF_PRECOMMIT_FILE_CHANGED');return raw;}finally{fs.closeSync(fd);}}
function absent(root,name){try{fs.lstatSync(path.join(root,name));throw Error('HANDOFF_PRECOMMIT_PENDING:'+name);}catch(e){if(e.code!=='ENOENT')throw e;}}
function bundle(dir){safePath(dir);const releaseRaw=readJson(path.join(dir,'release.json')).raw,manifestRaw=readJson(path.join(dir,'source-manifest.json')).raw;return {releaseRaw,manifestRaw,readBytes:n=>file(dir,n)};}
function stateCheck(stateRoot,after){
 safeHubPath(stateRoot,stateRoot);absent(stateRoot,'sessions.lock');absent(stateRoot,'sessions.json.next');absent(stateRoot,'mcp-channel.json.next');
 readGeneralHubState(stateRoot,after.owner.machine_id); // Execute the real completeness, domain and current-format reader; no lock or migration.
 check(hash(file(stateRoot,'sessions.json'))===after.watermark.hub_sha256,'HANDOFF_PRECOMMIT_HUB_DRIFT');
 const owner=JSON.parse(file(stateRoot,'host.identity.json')),channel=JSON.parse(file(stateRoot,'mcp-channel.json'));
 for(const k of ['pid','started_ticks','user_sid','session_id'])check(owner[k]===after.owner[k]&&channel.host_identity?.[k]===owner[k],'HANDOFF_PRECOMMIT_OWNER_DRIFT');
 check(channel.state==='PLANNED_EXIT_READY'&&channel.shutdown_ack_delivered===true&&channel.pending_requests===0&&channel.pending_writes===0&&channel.reason==='HOST_SHUTDOWN_ACK_AND_WRITER_DRAINED','HANDOFF_PRECOMMIT_CHANNEL_UNKNOWN');
 for(const row of after.occupancy.inventory){absent(stateRoot,path.join(row.instance_id,'state.json.next'));check(hash(file(stateRoot,path.join(row.instance_id,'state.json')))===row.proof.sha256,'HANDOFF_PRECOMMIT_INVENTORY_DRIFT');}
 for(const row of after.resources)if(row.generation_id){
  const dir=path.join(stateRoot,row.instance_id,'generations',row.generation_id);safeHubPath(stateRoot,dir);
  const ticket=generationRead(path.join(dir,'backend.launch.json')),view=new GenerationStore(path.dirname(stateRoot)).snapshot(ticket);
  check(view.phase==='EXITED'&&!view.active&&!view.persistence_failure&&!view.exit_invalid&&view.durable_faults.length===0,'HANDOFF_PRECOMMIT_GENERATION_UNKNOWN');
  for(const k of ['instance_id','generation_id','connection_id','backend','proxy','backend_exit','proxy_exit'])check(canonical(view[k])===canonical(row.proof[k]),'HANDOFF_PRECOMMIT_GENERATION_DRIFT');
 }
 return {hub_sha256:after.watermark.hub_sha256,occupancy_sha256:after.watermark.occupancy_sha256,channel_sha256:hash(file(stateRoot,'mcp-channel.json')),identity_sha256:hash(file(stateRoot,'host.identity.json'))};
}
export function recheckFirstHandoffBeforeCommit({observation,content,stateRoot,currentDir,nextDir}){
 requireOwnedObservation(observation);
 const fresh=verifyFirstHandoffContents(content.handoff_id,bundle(currentDir),bundle(nextDir));
 check(canonical(fresh)===canonical(content),'HANDOFF_PRECOMMIT_CONTENT_DRIFT');
 const {before,after,exit,expected}=observation;const facts=validateFirstHandoffFacts({content:fresh,before,after,exit,expected});
 const first=stateCheck(stateRoot,after);
 const registration=file(stateRoot,path.join('core-maintenance','handoff-observations',content.handoff_id,'owner-observation.attempt.json'),1024*1024);
 check(hash(registration)===observation.registration_sha256,'HANDOFF_PRECOMMIT_REGISTRATION_CHANGED');
 const initial=JSON.parse(registration);check(initial.contract==='r131-owner-observation-attempt-v1'&&initial.handoff_id===content.handoff_id&&initial.content_sha256===content.content_sha256&&initial.no_replay===true&&canonical(initial.current)===canonical(content.current),'HANDOFF_PRECOMMIT_REGISTRATION_BINDING');
 for(const k of ['pid','started_ticks','user_sid','session_id'])check(initial.owner?.[k]===after.owner[k],'HANDOFF_PRECOMMIT_REGISTRATION_OWNER');
 check(responsibilityAnchor(initial.initial)===initial.anchor_sha256&&responsibilityAnchor(before)===initial.anchor_sha256,'HANDOFF_REGISTRATION_DRIFT');
 const artifact=file(stateRoot,path.join('core-maintenance','handoff-observations',content.handoff_id,'owner-drained.json'),1024*1024);
 check(hash(artifact)===observation.artifact_sha256,'HANDOFF_PRECOMMIT_OWNER_RECORD_DRIFT');
 const stored=JSON.parse(artifact);check(stored.contract==='r131-owner-drained-v1'&&stored.registration_sha256===observation.registration_sha256&&canonical(stored.before)===canonical(before)&&canonical(stored.after)===canonical(after),'HANDOFF_PRECOMMIT_OWNER_RECORD_BINDING');
 const second=stateCheck(stateRoot,after);check(canonical(first)===canonical(second),'HANDOFF_PRECOMMIT_WATERMARK_CHANGED');
 const finalContent=verifyFirstHandoffContents(content.handoff_id,bundle(currentDir),bundle(nextDir));check(canonical(finalContent)===canonical(fresh),'HANDOFF_PRECOMMIT_CONTENT_CHANGED');
 return {state:'PRECOMMIT_FACTS_RECHECKED_NOT_AUTHORIZATION',handoff_id:content.handoff_id,content_sha256:content.content_sha256,owner_observation_sha256:digest(observation),registration_sha256:observation.registration_sha256,facts,watermark:first,publication_authorized:false,persistent_commit_claim_created:false,field_load_ready:false,limits:['POINT_IN_TIME_ONLY_NOT_ATOMIC_COMMIT','EXTERNAL_FIELD_AUTHORITY_AND_SAME_ID_COMMIT_ADAPTER_REQUIRED',...(observation.provenance.identity_source==='EXPLICIT_ISOLATED_OPS_ADAPTER'?['ISOLATED_IDENTITY_ADAPTER_NOT_FORMAL_HELPER']:[]),...(!observation.provenance.formal_entry?['FORMAL_ENTRY_NOT_EXECUTED']:[])]};
}
