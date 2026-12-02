import fs from 'node:fs';import path from 'node:path';
import {LIFECYCLE_PROTOCOL,hash,safeId,exactKeys,safePath,readJson,tuple,same,sameTuple,releaseAt,maintenanceReleaseAt,validateInstallSource,identity,paths,inspectIntent,hostMaintenance} from './release-files.mjs';
export {LIFECYCLE_PROTOCOL,hash,safeId,exactKeys,safePath,readJson,tuple,same,sameTuple,releaseAt,maintenanceReleaseAt,validateInstallSource,identity,paths,inspectIntent,hostMaintenance} from './release-files.mjs';
const fail=(ok,msg)=>{if(!ok)throw Error(msg);};
export function createJson(p,value){
 safePath(path.dirname(p));const raw=JSON.stringify(value)+'\n',fd=fs.openSync(p,'wx');
 try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}return hash(raw);
}
function pointer(p,value){
 safePath(path.dirname(p));const tmp=p+'.next';createJson(tmp,value);fs.renameSync(tmp,p);
}
export function prepareUpgrade(root,id,nextId,owner){
 safePath(root);safeId(id);safeId(nextId);identity(owner);const current=releaseAt(root).release;
 const next=maintenanceReleaseAt(path.join(root,'releases',nextId)).release;fail(next.release_id===nextId,'RELEASE_ID');
 fail(!sameTuple(current,next),'MAINTENANCE_NO_RELEASE_CHANGE');
 const p=paths(root,id);fs.mkdirSync(p.base,{recursive:true});safePath(p.base);
 const lock=path.join(p.base,'admin.lock'),fd=fs.openSync(lock,'wx');
 try{
  if(fs.existsSync(p.current)){
   const prior=readJson(p.current).value;const prev=inspectIntent(root,prior.maintenance_id);
   fail(fs.existsSync(path.join(prev.dir,'activation.json')),'MAINTENANCE_ALREADY_PENDING');
   const active=readJson(path.join(prev.dir,'activation.json')).value;
   fail(active.protocol===1&&active.maintenance_id===prev.intent.maintenance_id&&active.intent_sha256===prev.intent_sha256,'MAINTENANCE_ACTIVATION_UNPROVEN');
   if(!(sameTuple(active.release,current)&&active.owner?.pid===owner.pid&&active.owner?.started_ticks===owner.started_ticks))fail(false,'PRIOR_MAINTENANCE_OWNER_OR_RELEASE_UNCONFIRMED');
  }
  let pointerTempExists=false;
  try{fs.lstatSync(p.current+'.next');pointerTempExists=true;}catch(error){if(error.code!=='ENOENT')throw error;}
  fail(!pointerTempExists,'MAINTENANCE_POINTER_TEMP_UNRESOLVED');
  fs.mkdirSync(p.dir);const intent={protocol:1,maintenance_id:id,owner,current,next};
  const intent_sha256=createJson(path.join(p.dir,'intent.json'),intent);
  pointer(p.current,{maintenance_id:id,intent_sha256});return{maintenance_id:id,intent_sha256,current,next};
 }finally{fs.closeSync(fd);fs.unlinkSync(lock);}
}
export function drainedProof(x){
 const proof=readJson(path.join(x.dir,'native-drained.json'));
 const v=proof.value;
 fail(v.protocol===1&&v.maintenance_id===x.intent.maintenance_id&&v.intent_sha256===x.intent_sha256&&v.pid===x.intent.owner.pid&&v.started_ticks===x.intent.owner.started_ticks&&Number.isSafeInteger(v.epoch)&&v.epoch>0&&v.exit_code===0&&v.exit_known===true&&v.output_drained===true&&v.planned===true&&v.trusted_peer===true&&v.pending===0&&v.unknown===0&&v.protocol_invalid===false,'NATIVE_DRAIN_UNPROVEN');
 identity(v.native);
 return proof;
}
function copyChecked(src,dst,n,h){
 const file=safePath(path.join(src,n)),st=fs.statSync(file);fail(st.isFile()&&st.nlink===1,'PUBLISH_SOURCE_CHANGED');const raw=fs.readFileSync(file);fail(hash(raw)===h,'PUBLISH_SOURCE_CHANGED');
 safePath(dst);const tmp=path.join(dst,n+'.publish-next');const fd=fs.openSync(tmp,'wx');
 try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
 fs.renameSync(tmp,path.join(dst,n));
}
function installRelease(src,root,expectedRelease){
 const verified=validateInstallSource(src,expectedRelease);
 for(const[n,h]of Object.entries(verified.manifest))copyChecked(src,root,n,h);
 copyChecked(src,root,'source-manifest.json',verified.release.manifest_sha256);
 copyChecked(src,root,'release.json',verified.release_descriptor_sha256);
 fail(sameTuple(maintenanceReleaseAt(root,expectedRelease).release,verified.release),'PUBLISH_READBACK');return verified.release;
}
function withAdmin(root,id,fn){
 const x=inspectIntent(root,id),lock=path.join(x.base,'admin.lock'),fd=fs.openSync(lock,'wx');
 try{fail(!fs.existsSync(path.join(x.dir,'commit.json')),'ALREADY_COMMITTED_NO_ROLLBACK');const proof=drainedProof(x);return fn(x,proof);}
 finally{fs.closeSync(fd);fs.unlinkSync(lock);}
}
export function publishUpgrade(root,id,{beforeCommit=()=>{}}={}){
 return withAdmin(root,id,(x,proof)=>{
  fail(sameTuple(maintenanceReleaseAt(root,x.intent.current).release,x.intent.current),'PUBLISH_OLD_RELEASE_CHANGED');
  const backup=path.join(x.dir,'rollback');fs.mkdirSync(backup);const old=maintenanceReleaseAt(root,x.intent.current);
  for(const[n,h]of Object.entries(old.manifest))copyChecked(root,backup,n,h);
  copyChecked(root,backup,'source-manifest.json',old.release.manifest_sha256);
  copyChecked(root,backup,'release.json',old.release_descriptor_sha256);
  maintenanceReleaseAt(backup,x.intent.current);
  const release=installRelease(path.join(root,'releases',x.intent.next.release_id),root,x.intent.next);
  fail(sameTuple(release,x.intent.next),'PUBLISH_TARGET_CHANGED');beforeCommit();
  const commit={protocol:1,maintenance_id:id,intent_sha256:x.intent_sha256,drained_sha256:proof.sha256,resolution:'upgrade',release};
  createJson(path.join(x.dir,'commit.json'),commit);return commit;
 });
}
export function rollbackUncommitted(root,id){
 return withAdmin(root,id,(x,proof)=>{
  const release=installRelease(path.join(x.dir,'rollback'),root,x.intent.current);fail(sameTuple(release,x.intent.current),'ROLLBACK_IDENTITY');
  const commit={protocol:1,maintenance_id:id,intent_sha256:x.intent_sha256,drained_sha256:proof.sha256,resolution:'rollback',release};
  createJson(path.join(x.dir,'commit.json'),commit);return commit;
 });
}
