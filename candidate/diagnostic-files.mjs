// Optional diagnostics never authorize work. Refuse redirected targets at the
// write itself; preserve partial records and report failure without gating work.
import fs from 'node:fs';import path from 'node:path';
const allowed=new Set(['host.identity.json','mcp-channel.json','mcp-metadata.ndjson']);
function safe(p,file=false){let cur=path.parse(p).root;for(const part of p.slice(cur.length).split(path.sep).filter(Boolean)){cur=path.join(cur,part);const s=fs.lstatSync(cur);if(s.isSymbolicLink()||s.isFile()&&s.nlink!==1)throw Error('DIAGNOSTIC_PATH_UNSAFE');}const s=fs.lstatSync(p);if(file?!s.isFile():!s.isDirectory())throw Error('DIAGNOSTIC_PATH_TYPE');return s;}
function present(p){try{return safe(p,true);}catch(e){if(e.code==='ENOENT')return null;throw e;}}
function same(a,b){return a.dev===b.dev&&a.ino===b.ino&&b.nlink===1;}
export function writeDiagnostic(dir,name,value,{append=false}={}){
 try{if(!allowed.has(name)||append&&name!=='mcp-metadata.ndjson')throw Error('DIAGNOSTIC_NAME');dir=path.resolve(dir);safe(dir);const file=path.join(dir,name),old=present(file),bytes=Buffer.from((typeof value==='string'?value:JSON.stringify(value))+(append?'\n':''));
  if(append){const fd=fs.openSync(file,old?'r+':'wx');try{const current=fs.fstatSync(fd);if(current.nlink!==1||old&&!same(old,current)||!same(current,safe(file,true)))throw Error('DIAGNOSTIC_IDENTITY_CHANGED');fs.writeSync(fd,bytes,0,bytes.length,current.size);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
  else{const temp=file+'.next',fd=fs.openSync(temp,'wx');try{fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}safe(dir);const current=present(file);if(old?!current||!same(old,current):current!==null)throw Error('DIAGNOSTIC_IDENTITY_CHANGED');safe(temp,true);fs.renameSync(temp,file);}
  return {available:true};
 }catch(e){return{available:false,reason:typeof e.code==='string'?e.code:/^DIAGNOSTIC_[A-Z_]+$/.test(e.message)?e.message:'DIAGNOSTIC_IO_FAILED',partial_preserved:true};}
}
