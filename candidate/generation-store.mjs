import {generationEvidence,validateWriter} from './generation-validation.mjs';
import {backendOutputComplete} from './generation-exit.mjs';
// Internal fixed-layout persistence. No launch, grants, recovery or automatic replay.
import fs from 'node:fs';import path from 'node:path';import {randomUUID} from 'node:crypto';
import {BRIDGE_VERSION,CLI} from './config.mjs';
import {check,safeId,generationId,ticketPaths,endpointFor,validateGenerationTicket,sameGeneration,generationBinding,GENERATION_SCHEMA,GENERATION_LAYOUT} from './shared-protocol.mjs';
const norm=p=>path.resolve(p).replaceAll('\\','/').toLowerCase();
export function generationSafe(p,{file=false}={}){
 const abs=path.resolve(p);let at=path.parse(abs).root;
 for(const part of abs.slice(at.length).split(path.sep).filter(Boolean)){at=path.join(at,part);const s=fs.lstatSync(at);check(!s.isSymbolicLink(),'GENERATION_PATH_REDIRECT');if(s.isFile())check(s.nlink===1,'GENERATION_HARDLINK_DENIED');}
 check(norm(fs.realpathSync.native(abs))===norm(abs),'GENERATION_PATH_ALIAS');const st=fs.lstatSync(abs);check(file?st.isFile():st.isDirectory(),'GENERATION_PATH_TYPE');return abs;
}
export function generationRead(p){generationSafe(p,{file:true});const fd=fs.openSync(p,'r');try{const a=fs.fstatSync(fd);check(a.size<=1048576&&a.nlink===1,'GENERATION_FILE_LIMIT_OR_LINK');const raw=fs.readFileSync(fd),b=fs.lstatSync(p);check(a.dev===b.dev&&a.ino===b.ino&&a.size===b.size&&a.mtimeMs===b.mtimeMs&&!b.isSymbolicLink()&&b.nlink===1,'GENERATION_FILE_CHANGED');return JSON.parse(raw);}finally{fs.closeSync(fd);}}
export function generationCreate(p,v){generationSafe(path.dirname(p));const raw=JSON.stringify(v,null,2)+'\n';check(Buffer.byteLength(raw)<=1048576,'GENERATION_FILE_LIMIT');const fd=fs.openSync(p,'wx');try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
export function generationUpdate(p,v,ticket){
 check(sameGeneration(v,ticket),'GENERATION_UPDATE_BINDING');generationSafe(path.dirname(p));if(fs.existsSync(p))check(sameGeneration(generationRead(p),ticket),'GENERATION_UPDATE_BINDING');
 const temp=p+'.next';generationCreate(temp,v);if(fs.existsSync(p))generationSafe(p,{file:true});fs.renameSync(temp,p);
}
export function processIdentity(x){check(Number.isInteger(x?.pid)&&x.pid>0&&typeof x.started_ticks==='string'&&/^[0-9]{1,24}$/.test(x.started_ticks)&&typeof x.started_at==='string'&&Number.isFinite(Date.parse(x.started_at)),'GENERATION_PROCESS_IDENTITY_REQUIRED');return x;}
export function requireExit(proof,expected,kind){
 processIdentity(expected);check(proof&&Number.isInteger(proof.code)&&proof.forced!==true&&proof.spawn_error!==true&&proof.process?.pid===expected.pid&&proof.process.started_ticks===expected.started_ticks&&typeof proof.at==='string'&&Number.isFinite(Date.parse(proof.at)),kind+'_EXIT_IDENTITY_UNPROVEN');return proof;
}
export class GenerationStore{
 constructor(root){this.root=generationSafe(root);}
 instance(id){safeId(id);return generationSafe(path.join(this.root,'state',id));}
 claim({writer,machine_id,instance_id,cwd,connection_id,previous=null}){
  const state=path.join(this.root,'state');
  const lock=generationRead(path.join(state,'sessions.lock'));
  validateWriter(lock,generationRead(path.join(state,'host.identity.json')));
  const creator=validateWriter(lock,writer);
  check(creator.pid===process.pid,'SHARED_WRITER_PROCESS_REQUIRED');
  const dir=this.instance(instance_id);generationSafe(cwd);const parent=path.join(dir,'generations');
  if(!fs.existsSync(parent))fs.mkdirSync(parent);generationSafe(parent);
  if(previous){
   validateGenerationTicket(previous.ticket);check(previous.ticket.instance_id===instance_id&&previous.ticket.machine_id===machine_id&&previous.ticket.cwd===cwd,'GENERATION_PREDECESSOR_MISMATCH');
   const pp=ticketPaths(this.root,instance_id,'backend',previous.ticket.request_id,previous.ticket.generation_id);
   check(sameGeneration(generationRead(pp.ticket),previous.ticket),'GENERATION_PREDECESSOR_MISMATCH');requireExit(previous.backendExit,previous.backend,'BACKEND');requireExit(previous.proxyExit,previous.proxy,'PROXY');
   const runtime=this.runtime(previous.ticket),connection=generationRead(path.join(pp.dir,'connection.json'));
   const evidence=this.snapshot(previous.ticket);
   check(evidence.output_complete===true,'PREDECESSOR_OUTPUT_STILL_DRAINING');
   check(sameGeneration(connection,previous.ticket),'GENERATION_PREDECESSOR_MISMATCH');check(evidence.phase==='EXITED','PREDECESSOR_DOUBLE_EXIT_NOT_COMMITTED');
   for(const [stored,expected] of [[runtime.child,previous.backend],[connection.backend,previous.backend],[connection.proxy,previous.proxy]])check(stored?.pid===expected.pid&&stored.started_ticks===expected.started_ticks,'GENERATION_PERSISTED_PROCESS_MISMATCH');
   requireExit(runtime.exit,previous.backend,'BACKEND');requireExit(connection.backend_exit,previous.backend,'BACKEND');requireExit(connection.proxy_exit,previous.proxy,'PROXY');
   for(const [kind,live,stored]of [['BACKEND',previous.backendExit,connection.backend_exit],['PROXY',previous.proxyExit,connection.proxy_exit]])check(['code','at','forced'].every(k=>live[k]===stored[k])&&(live.signal??null)===(stored.signal??null)&&(live.spawn_error??false)===(stored.spawn_error??false),kind+'_EXIT_IDENTITY_UNPROVEN');
  }
  const generation='g-'+randomUUID(),ticket={schema_version:GENERATION_SCHEMA,layout:GENERATION_LAYOUT,bridge_version:BRIDGE_VERSION,kind:'backend',machine_id,instance_id,generation_id:generation,previous_generation_id:previous?.ticket.generation_id??null,request_id:'native-backend-'+generation,connection_id,cwd,endpoint:endpointFor(machine_id,instance_id),cli_pin:{...CLI}};
  validateGenerationTicket(ticket);
  const slot=previous?path.join(ticketPaths(this.root,instance_id,'backend',previous.ticket.request_id,previous.ticket.generation_id).dir,'successor.claim.json'):path.join(dir,'shared-initial.claim.json');
  // The slot is the durable no-replay decision and precedes all launch effects.
  generationCreate(slot,{...ticket,writer:creator,phase:'CLAIMED',at:new Date().toISOString(),no_replay:true});
  const p=ticketPaths(this.root,instance_id,'backend',ticket.request_id,generation);fs.mkdirSync(p.dir);generationCreate(p.ticket,ticket);
  return {ticket,paths:p,creation_claim:slot};
 }
 runtime(ticket){validateGenerationTicket(ticket);const p=ticketPaths(this.root,ticket.instance_id,ticket.kind,ticket.request_id,ticket.generation_id),r=generationRead(p.runtime);check(sameGeneration(r,ticket)&&r.kind===ticket.kind,'GENERATION_RUNTIME_BINDING');if(r.child)processIdentity(r.child);if(r.exit&&r.child)check(r.exit.process?.pid===r.child.pid&&r.exit.process.started_ticks===r.child.started_ticks,'BACKEND_EXIT_IDENTITY_UNPROVEN');return r;}
 evidence(ticket){
  validateGenerationTicket(ticket);check(ticket.kind==='backend','BACKEND_GENERATION_REQUIRED');const p=ticketPaths(this.root,ticket.instance_id,'backend',ticket.request_id,ticket.generation_id);
  generationSafe(p.dir);
  // Only this generation's flat directory. TUI supervisor/update uncertainty
  // also concerns an owned resource; backend READY cannot hide it.
  const relevant=()=>fs.readdirSync(p.dir).filter(n=>n==='connection.json.next'||n.endsWith('.runtime.json.next')||n.startsWith('native-entry-')&&n.endsWith('.failure.json')).sort();
  const before=relevant();
  const present=n=>{try{fs.lstatSync(path.join(p.dir,n));return true;}catch(error){if(error.code==='ENOENT')return false;throw error;}};
  const optional=n=>present(n)?generationRead(path.join(p.dir,n)):null;
  const exit_observations={};for(const k of ['backend','proxy']){const v=optional(k+'.exit.observed.json');if(v)exit_observations[k]=v;}
  const native_failures=before.filter(n=>n.startsWith('native-entry-')).map(name=>({name,record:generationRead(path.join(p.dir,name))}));
  const evidence={connection:optional('connection.json'),runtime:optional('backend.runtime.json'),failure:optional('connection.failure.json'),proxy_identity:optional('proxy.identity.json'),exit_observations,native_failures,pending_updates:before.filter(n=>n.endsWith('.next'))};
  // A changing file set is not evidence of absence. No repair or retry here.
  check(JSON.stringify(before)===JSON.stringify(relevant()),'GENERATION_EVIDENCE_CHANGED');return evidence;
 }
 snapshot(ticket){
  const e=this.evidence(ticket),r=e.runtime,view=generationEvidence(ticket,e);
  const outputComplete=backendOutputComplete(r);
  return {...generationBinding(ticket),...view,output_complete:outputComplete,runtime:r?{phase:r.state,child:r.child??null,supervisor:r.supervisor??null,exit:r.exit??null}:null,connection:e.connection,persistence_failure:e.failure,proxy_identity:e.proxy_identity,exit_observations:e.exit_observations,native_failures:e.native_failures,pending_updates:e.pending_updates,no_replay:true};
 }
}
