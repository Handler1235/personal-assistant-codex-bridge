// Fixed installed generator/source binding plus an exact semantic profile, not a writer attestation.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const check=(v,c)=>{if(!v)throw Error(c);};
const sha=b=>createHash('sha256').update(b).digest('hex');
const ordered=x=>Array.isArray(x)?x.map(ordered):x&&typeof x==='object'?Object.fromEntries(Object.keys(x).sort().map(k=>[k,ordered(x[k])])):x;
export const canonical=x=>JSON.stringify(ordered(x));
// Exact currently installed official package layout; no dynamic version selection.
const packaged='C:/Program Files/WindowsApps/OpenAI.Codex_26.1120.6357.0_x64__2p2nqsd0c76g0/app/resources';
const runtimeFiles=['node.exe','node_repl.exe','node_modules/@oai/cua-repl/package.json','node_modules/@oai/cua-repl/bin/cua-repl.mjs','node_modules/@oai/cua-repl/dist/lib/js/oai_js_cua_repl/src/index.js','node_modules/@oai/cua-repl/dist/lib/js/oai_js_cua_repl/src/launch.js','node_modules/@oai/cua-repl/instructions/banner.js','node_modules/@oai/cua/package.json','node_modules/@oai/browser-desktop/package.json','node_modules/@oai/sky/package.json'];
export function selectedLayoutFiles(layout,contract,pins){
 check(layout==='app-package','AUXILIARY_LAYOUT_UNKNOWN');
 check(contract.archive===packaged+'/app.asar','AUXILIARY_LAYOUT_SOURCE_CHANGED');
 const files=runtimeFiles.map(name=>{const file=packaged+'/cua_node/bin/'+name,pin=pins.filter(p=>p.path===file);
  check(pin.length===1&&/^[a-f0-9]{64}$/.test(pin[0].sha256),'AUXILIARY_LAYOUT_PIN_MISSING');
  return {path:file,sha256:pin[0].sha256};
 });
 for(const file of [packaged+'/codex.exe',packaged+'/cua_node/bin/node_modules/@oai/cua-repl/dist/lib/js/oai_js_cua_repl/src/environment.js']){
  const x=contract.files.filter(p=>p.path===file);
  check(x.length===1&&/^[a-f0-9]{64}$/.test(x[0].sha256),'AUXILIARY_LAYOUT_PIN_MISSING');files.push({...x[0]});
 }
 return files;
}
export function verifyGeneratedDeclaration(value,contract){
 check(contract.kind==='FIXED_OFFICIAL_CUA_GENERATOR_PROFILE_V1','AUXILIARY_SOURCE_CONTRACT_CHANGED');
 const actual=structuredClone(value),expected=structuredClone(contract.declaration),env=actual?.mcpServers?.cua_repl?.env;
 check(env&&typeof env==='object'&&!Array.isArray(env),'AUXILIARY_DECLARATION_SHAPE');
 // A managed local native-pipe identifier is the sole semantic volatile value.
 // It grants no tool calls; authentication remains the installed runtime's authority.
 const pipe=env.SKY_CUA_NATIVE_PIPE_DIRECTORY;
 check(typeof pipe==='string'&&/^\\\\\.\\pipe\\codex-computer-use-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(pipe),'AUXILIARY_MANAGED_PIPE_SHAPE');
 env.SKY_CUA_NATIVE_PIPE_DIRECTORY='<APP_MANAGED_NATIVE_PIPE_UUID>';
 const normalized=canonical(actual);
 const layout=normalized===canonical(expected)?'app-package':null;
 check(layout!==null,'AUXILIARY_DECLARATION_POLICY_CHANGED');
 return{semantic_sha256:sha(normalized),path_layout:layout,volatile_fields:['mcpServers.cua_repl.env.SKY_CUA_NATIVE_PIPE_DIRECTORY'],writer_attestation:'NOT_CLAIMED',desktop_operations_authorized:false};
}
function canonicalFile(p){const st=fs.lstatSync(p);check(st.isFile()&&!st.isSymbolicLink(),'AUXILIARY_SOURCE_FILE_TYPE');check(fs.realpathSync.native(p).replaceAll('\\','/').toLowerCase()===p.replaceAll('\\','/').toLowerCase(),'AUXILIARY_SOURCE_ALIAS');return st;}
export function verifyGeneratorSources(contract){
 for(const x of contract.files){canonicalFile(x.path);check(sha(fs.readFileSync(x.path))===x.sha256,'AUXILIARY_GENERATOR_IDENTITY_CHANGED');}
 canonicalFile(contract.archive);const fd=fs.openSync(contract.archive,'r');
 try{
  const header=Buffer.alloc(16);check(fs.readSync(fd,header,0,16,0)===16,'AUXILIARY_ASAR_HEADER');
  const len=header.readUInt32LE(12),size=header.readUInt32LE(4);check(len>0&&len<=16777216&&size>=len&&size<=len+32,'AUXILIARY_ASAR_HEADER');
  const raw=Buffer.alloc(len);check(fs.readSync(fd,raw,0,len,16)===len,'AUXILIARY_ASAR_SHORT_READ');const index=JSON.parse(raw.toString('utf8'));
  for(const x of contract.entries){let item=index;for(const part of x.name.split('/'))item=item?.files?.[part];
   check(item&&!item.unpacked&&Number.isSafeInteger(item.size)&&item.size===x.bytes&&/^\d+$/.test(item.offset),'AUXILIARY_GENERATOR_ENTRY');
   const offset=8+size+Number(item.offset);check(Number.isSafeInteger(offset)&&offset>=8+size&&item.size<=16777216,'AUXILIARY_GENERATOR_ENTRY');
   const b=Buffer.alloc(item.size);check(fs.readSync(fd,b,0,b.length,offset)===b.length&&sha(b)===x.sha256,'AUXILIARY_GENERATOR_IDENTITY_CHANGED');
  }
 }finally{fs.closeSync(fd);}
 return{source_kind:'FIXED_INSTALLED_PACKAGE_AND_GENERATOR_BYTES',generator_entries:contract.entries.map(x=>({name:x.name,sha256:x.sha256})),writer_attestation:'NOT_CLAIMED'};
}
export function verifyGeneratedAuxiliaryFile(file){
 const contract=JSON.parse(fs.readFileSync(new URL('./auxiliary-source-contract.json',import.meta.url),'utf8'));
 check(file.replaceAll('\\','/').toLowerCase()===contract.declaration_path.toLowerCase(),'AUXILIARY_DECLARATION_PATH_CHANGED');canonicalFile(file);
 const source=verifyGeneratorSources(contract),raw=fs.readFileSync(file);check(raw.length<=16384,'AUXILIARY_DECLARATION_SIZE');
 const profile=verifyGeneratedDeclaration(JSON.parse(raw.toString('utf8')),contract);
 const pins=JSON.parse(fs.readFileSync(new URL('./auxiliary-pins.json',import.meta.url),'utf8'));
 const selected=selectedLayoutFiles(profile.path_layout,contract,pins);
 for(const x of selected){canonicalFile(x.path);check(sha(fs.readFileSync(x.path))===x.sha256,'AUXILIARY_SELECTED_FILE_IDENTITY_CHANGED');}
 return{...profile,...source,selected_files:selected,observed_raw_sha256:sha(raw),contract_sha256:sha(canonical(contract))};
}
