// Candidate interface only. Real transport denies before any CLI spawn.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {SessionMcp} from './session-mcp.mjs';
import {initializeValidatedHost} from './release-files.mjs';
const root=path.dirname(fileURLToPath(import.meta.url));if(process.argv.length!==3||process.argv[2]!=='--serve')throw new Error('EXPLICIT_SERVE_REQUIRED');
await initializeValidatedHost(root,async()=>{
const {SessionHub}=await import('./sessions.mjs');
const state=path.join(root,'runtime-state');fs.mkdirSync(state,{recursive:true});const hub=new SessionHub({root:state}),mcp=new SessionMcp(hub);let buffer='',stopped=false;const pending=new Set();process.stdin.setEncoding('utf8');
process.stdin.on('data',chunk=>{if(stopped)return;buffer+=chunk;let at;while((at=buffer.indexOf('\n'))>=0){const line=buffer.slice(0,at);buffer=buffer.slice(at+1);if(Buffer.byteLength(line)>65536){stopped=true;break;}if(!line.trim())continue;const p=(async()=>{let msg;try{msg=JSON.parse(line);}catch{process.stdout.write(JSON.stringify({jsonrpc:'2.0',id:null,error:{code:-32700,message:'PARSE_ERROR'}})+'\n');return;}const r=await mcp.handle(msg);if(r)process.stdout.write(JSON.stringify(r)+'\n');})();pending.add(p);p.finally(()=>pending.delete(p)).catch(()=>{});}if(Buffer.byteLength(buffer)>65536)stopped=true;if(stopped)process.stdin.destroy();});
await new Promise(r=>{process.stdin.once('end',r);process.stdin.once('close',r);});await Promise.allSettled([...pending]);await hub.close();
});
