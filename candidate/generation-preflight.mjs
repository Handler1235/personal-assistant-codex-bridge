// Internal fixed-layout reader. Public helper entry supplies only its fixed installed root.
import fs from 'node:fs';import path from 'node:path';
import {generationRead,generationSafe,GenerationStore} from './generation-store.mjs';
import {ticketPaths} from './shared-protocol.mjs';
import {validateTicket,validateControlBundle,samePath} from './generation-validation.mjs';
const check=(v,c)=>{if(!v)throw Error(c);};
export function readControlBundle(root,kind,instance,request,generation,action){
 generationSafe(root);const p=ticketPaths(root,instance,kind,request,generation),ticket=validateTicket(generationRead(p.ticket));
 check(ticket.kind===kind&&ticket.instance_id===instance&&ticket.request_id===request&&ticket.generation_id===generation,'EXACT_GENERATION_TICKET_REQUIRED');
 const bp=ticketPaths(root,instance,'backend','native-backend-'+generation,generation),backend_ticket=kind==='backend'?ticket:validateTicket(generationRead(bp.ticket));
 const prev=ticket.previous_generation_id,pp=prev===null?null:ticketPaths(root,instance,'backend','native-backend-'+prev,prev);
 const slot=pp?path.join(pp.dir,'successor.claim.json'):path.join(root,'state',instance,'shared-initial.claim.json');
 generationSafe(ticket.cwd);check(samePath(fs.realpathSync.native(ticket.cwd),ticket.cwd),'GENERATION_CWD_BINDING');
 const b={ticket,backend_ticket,creation_claim:generationRead(slot),cwd_real:fs.realpathSync.native(ticket.cwd),predecessor_ticket:pp?generationRead(pp.ticket):null,predecessor_connection:pp?generationRead(path.join(pp.dir,'connection.json')):null};
 if(pp){check(!fs.existsSync(path.join(pp.dir,'connection.failure.json')),'PREDECESSOR_PERSISTENCE_UNKNOWN');const prior=validateTicket(b.predecessor_ticket),parent=prior.previous_generation_id;const priorSlot=parent===null?path.join(root,'state',instance,'shared-initial.claim.json'):path.join(ticketPaths(root,instance,'backend','native-backend-'+parent,parent).dir,'successor.claim.json');Object.assign(b,{predecessor_runtime:generationRead(pp.runtime),predecessor_claim:generationRead(pp.claim),predecessor_creation_claim:generationRead(priorSlot)});}
 if(kind==='tui')Object.assign(b,{backend_runtime:generationRead(bp.runtime),backend_claim:generationRead(bp.claim),backend_connection:generationRead(path.join(bp.dir,'connection.json'))});
 const store=new GenerationStore(root);b.backend_evidence=store.evidence(backend_ticket);
 if(kind==='tui'){b.backend_runtime=b.backend_evidence.runtime;b.backend_connection=b.backend_evidence.connection;}
 if(pp){b.predecessor_evidence=store.evidence(b.predecessor_ticket);b.predecessor_runtime=b.predecessor_evidence.runtime;b.predecessor_connection=b.predecessor_evidence.connection;}
 if(action!=='Start')Object.assign(b,{runtime:generationRead(p.runtime),runtime_claim:generationRead(p.claim)});
 else check(!fs.existsSync(p.claim),'NATIVE_CLAIM_ALREADY_EXISTS_NO_REPLAY');
 const state=path.join(root,'state');
 b.writer_lock=generationRead(path.join(state,'sessions.lock'));
 b.writer_identity=generationRead(path.join(state,'host.identity.json'));
 return validateControlBundle(b,action);
}
