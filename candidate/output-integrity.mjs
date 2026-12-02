// Stored-byte verification is independent of stream continuity and execution state.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
const check=(ok,code)=>{if(!ok)throw Error(code);};
export const fileIdentity=s=>({dev:s.dev,ino:s.ino,birthtime_ms:s.birthtimeMs});
const same=(s,i)=>i&&s.dev===i.dev&&s.ino===i.ino&&s.birthtimeMs===i.birthtime_ms;
export function safeStat(file){
 const s=fs.lstatSync(file);check(s.isFile()&&!s.isSymbolicLink()&&s.nlink===1,'OUTPUT_FILE_UNSAFE');
 const norm=p=>path.resolve(p).replaceAll('\\','/').replace(/^\/\/\?\//,'').toLowerCase();
 check(norm(fs.realpathSync.native(file))===norm(file),'OUTPUT_PATH_REDIRECTED');return s;
}
export function verifyStoredBytes(a,range=null){
 const beforePath=safeStat(a.path);check(a.prefix===true?beforePath.size>=a.bytes:beforePath.size===a.bytes,'OUTPUT_FILE_SIZE_CHANGED');
 if(a.file_identity)check(same(beforePath,a.file_identity),'OUTPUT_FILE_REPLACED');
 const fd=fs.openSync(a.path,'r'),h=createHash('sha256'),buf=Buffer.alloc(65536),chunk=range?Buffer.alloc(Math.min(range.limit,a.bytes-range.offset)):null;let pos=0,written=0;
 try{
  const before=fs.fstatSync(fd);check(same(before,fileIdentity(beforePath))&&before.nlink===1,'OUTPUT_FILE_REPLACED');
  while(pos<a.bytes){const n=fs.readSync(fd,buf,0,Math.min(buf.length,a.bytes-pos),pos);check(n>0,'OUTPUT_SHORT_READ');h.update(buf.subarray(0,n));
   if(chunk){const start=Math.max(pos,range.offset),end=Math.min(pos+n,range.offset+chunk.length);if(end>start){buf.copy(chunk,written,start-pos,end-pos);written+=end-start;}}pos+=n;
  }
  const after=fs.fstatSync(fd),now=safeStat(a.path);check(same(after,fileIdentity(before))&&same(now,fileIdentity(before))&&after.size===before.size&&now.size===before.size&&after.mtimeMs===before.mtimeMs&&now.mtimeMs===before.mtimeMs&&after.nlink===1&&(!chunk||written===chunk.length),'OUTPUT_CHANGED_DURING_READ');
  check(h.digest('hex')===a.sha256,'OUTPUT_CONTENT_HASH_MISMATCH');return chunk;
 }finally{fs.closeSync(fd);}
}
