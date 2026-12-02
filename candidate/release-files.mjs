import fs from 'node:fs';import path from 'node:path';import {createHash} from 'node:crypto';
import {BRIDGE_VERSION,INSTALL_ROOT,CLI} from './config.mjs';
import {trustedReleaseProfile} from './release-trust.mjs';
export const LIFECYCLE_PROTOCOL=1;
const fail=(ok,msg)=>{if(!ok)throw Error(msg);};
export const hash=b=>createHash('sha256').update(b).digest('hex');
export const safeId=x=>{fail(typeof x==='string'&&/^[A-Za-z0-9_-]{1,96}$/.test(x)&&!['constructor','prototype','__proto__'].includes(x),'LIFECYCLE_ID');return x;};
export const exactKeys=(x,keys)=>fail(x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join('|')===[...keys].sort().join('|'),'LIFECYCLE_SHAPE');
export function safePath(p){
 const abs=path.resolve(p);let at=path.parse(abs).root;
 for(const part of abs.slice(at.length).split(path.sep).filter(Boolean)){at=path.join(at,part);const st=fs.lstatSync(at);fail(!st.isSymbolicLink(),'LIFECYCLE_LINK');}
 fail(fs.realpathSync(abs).toLowerCase()===abs.toLowerCase(),'LIFECYCLE_CANONICAL_PATH');return abs;
}
export function readJson(p){
 safePath(p);fail(fs.statSync(p).isFile()&&fs.statSync(p).nlink===1&&fs.statSync(p).size<1048576,'LIFECYCLE_FILE');
 const raw=fs.readFileSync(p);return{value:JSON.parse(raw.toString('utf8')),sha256:hash(raw),raw};
}
export function tuple(x){
 exactKeys(x,['protocol','release_id','version','manifest_sha256','scoped_threads']);
 fail(x.protocol===1&&x.scoped_threads===true,'LIFECYCLE_PROTOCOL_OR_SCOPE');
 safeId(x.release_id);fail(typeof x.version==='string'&&/^[0-9]+\.[0-9]+\.[0-9]+-[A-Za-z0-9_.-]{1,100}$/.test(x.version),'LIFECYCLE_VERSION');
 fail(typeof x.manifest_sha256==='string'&&/^[a-f0-9]{64}$/.test(x.manifest_sha256),'LIFECYCLE_MANIFEST');return x;
}
export const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
export const sameTuple=(a,b)=>['protocol','release_id','version','manifest_sha256','scoped_threads'].every(k=>a?.[k]===b?.[k]);

export const GENERATION_HELPERS=Object.freeze(['Probe-Session.ps1','Start-NativeConsole.ps1','Inspect-NativeConsole.ps1','Inspect-WriteScope.ps1']);
const REGISTRY_PREDECESSOR='0.12.49-r131-cli-selection-isolated.6-text.7';
export function validateGenerationRelease(release,manifest,contract,readBytes){
 fail(release.version===BRIDGE_VERSION,'GENERATION_RELEASE_VERSION_MISMATCH');
 return validateGenerationContract(release.version,manifest,contract,readBytes);
}
function validateGenerationContract(version,manifest,contract,readBytes){
 fail(contract?.schema_version===2&&contract.layout==='r131-shared-generation-v2'&&contract.bridge_version===version&&contract.fixed_install_root===INSTALL_ROOT&&contract.legacy_control==='REJECT_NO_MIGRATION'&&contract.hub_authorization_contract==='r131-general-occupancy-v1','GENERATION_RELEASE_CONTRACT_MISMATCH');
 const current=version===BRIDGE_VERSION;
 const registered=current||["0.12.50-r131-project-scope-registry.r1.1"].includes(version);
 const installedCli=registered||version===REGISTRY_PREDECESSOR;
 const cli=installedCli?CLI:{...CLI,path:'C:/Users/ExampleUser/AppData/Local/Programs/OpenAI/Codex/bin/codex.exe'};
 const helpers=registered?[...GENERATION_HELPERS,'Inspect-ProjectPaths.ps1']:GENERATION_HELPERS;
 fail(contract.cli_pin?.path===cli.path&&contract.cli_pin.version===cli.version&&contract.cli_pin.sha256===cli.sha256,'GENERATION_RELEASE_CLI_PIN_MISMATCH');
 for(const name of ['shared-generation-contract.json','generation-store.mjs','generation-exit.mjs','generation-validation.mjs','generation-preflight.mjs','native-preflight.mjs','shared-protocol.mjs','shared-channel.mjs','native-console.mjs','hub-authorization.mjs','sessions.mjs',...(installedCli?['window-settlement.mjs','workload-launch.mjs']:[]),...(registered?['project-registry.mjs','write-scope-schema.mjs']:[]),...helpers]){
  fail(Object.hasOwn(manifest,name)&&/^[a-f0-9]{64}$/.test(manifest[name]),'GENERATION_RELEASE_FILE_REQUIRED');
  fail(hash(readBytes(name))===manifest[name],'RELEASE_SOURCE_CHANGED');
 }
 for(const name of helpers)fail(contract.helper_sha256?.[name]===manifest[name],'GENERATION_RELEASE_HELPER_PIN_MISMATCH');
 if(installedCli){fail(manifest['Probe-BootResources.ps1']===contract.boot_resource_helper_sha256,'BOOT_RELEASE_HELPER_PIN_MISMATCH');fail(hash(readBytes('Probe-BootResources.ps1'))===manifest['Probe-BootResources.ps1'],'RELEASE_SOURCE_CHANGED');}
 if(registered)fail(contract.project_registry_contract==='r131-project-write-registry-v1','PROJECT_REGISTRY_RELEASE_CONTRACT_MISMATCH');
 return {schema_version:2,helpers_verified:helpers.length,cli_pin:{...cli}};
}
// Structural current-version checks remain separately testable with inert bytes. No trust is issued.
function validateFileBytes(manifest,readBytes){
 fail(manifest&&typeof manifest==='object'&&!Array.isArray(manifest),'RELEASE_MANIFEST_SHAPE');
 const names=Object.keys(manifest);fail(names.length>0&&names.length<=128,'RELEASE_FILE_COUNT');
 fail(new Set(names.map(n=>n.toLowerCase())).size===names.length,'RELEASE_FILE_ALIAS');
 for(const[n,h]of Object.entries(manifest)){fail(/^[A-Za-z0-9_-]+\.(mjs|ps1|json)$/.test(n)&&!['host.settings.json','release.json','source-manifest.json'].includes(n),'RELEASE_FILE_NAME');fail(typeof h==='string'&&/^[a-f0-9]{64}$/.test(h),'RELEASE_FILE_HASH');fail(hash(readBytes(n))===h,'RELEASE_SOURCE_CHANGED');}
}
export function validateReleaseContents(release,manifest,readBytes){
 fail(release.version===BRIDGE_VERSION,'GENERATION_RELEASE_VERSION_MISMATCH');
 validateFileBytes(manifest,readBytes);
 return validateGenerationRelease(release,manifest,JSON.parse(readBytes('shared-generation-contract.json').toString('utf8')),readBytes);
}
// Entire bundle gate used by both file readers and inert read-only tests. Caller cannot supply trust.
export function validateReleaseBundle(releaseRaw,manifestRaw,readBytes,{mode='runtime',expectedRelease}={}){
 fail(mode==='runtime'||mode==='maintenance','RELEASE_VERIFICATION_MODE');
 const release=tuple(JSON.parse(Buffer.from(releaseRaw).toString('utf8')));
 if(expectedRelease!==undefined){tuple(expectedRelease);fail(sameTuple(release,expectedRelease),'RELEASE_EXPECTED_TUPLE_MISMATCH');}
 if(mode==='runtime')fail(release.version===BRIDGE_VERSION,'RELEASE_VERSION_MISMATCH');
 const profile=trustedReleaseProfile(release.version),manifestBytes=Buffer.from(manifestRaw),manifest=JSON.parse(manifestBytes.toString('utf8'));
 fail(hash(manifestBytes)===release.manifest_sha256,'RELEASE_MANIFEST_CHANGED');
 fail(release.manifest_sha256===profile.manifest_sha256,'RELEASE_UNTRUSTED_MANIFEST');
 fail(manifest&&typeof manifest==='object'&&!Array.isArray(manifest),'RELEASE_MANIFEST_SHAPE');
 const names=Object.keys(manifest).sort();fail(names.join('|')===Object.keys(profile.manifest).sort().join('|'),'RELEASE_TRUST_FILE_SET');
 for(const n of names)fail(manifest[n]===profile.manifest[n],'RELEASE_TRUST_FILE_HASH');
 validateFileBytes(manifest,readBytes);
 const generation=validateGenerationContract(release.version,manifest,JSON.parse(readBytes('shared-generation-contract.json').toString('utf8')),readBytes);
 return {release,manifest,release_descriptor_sha256:hash(Buffer.from(releaseRaw)),validation:{mode,trust:profile.kind,source_manifest:profile.outer_source_manifest??null,package_seal:profile.package_seal??null,...generation}};
}
function bundleAt(dir,options){
 safePath(dir);const releaseRaw=readJson(path.join(dir,'release.json')),manifestRaw=readJson(path.join(dir,'source-manifest.json'));
 const readBytes=n=>{const file=safePath(path.join(dir,n)),st=fs.statSync(file);fail(st.isFile()&&st.nlink===1,'RELEASE_SOURCE_CHANGED');return fs.readFileSync(file);};
 return validateReleaseBundle(releaseRaw.raw,manifestRaw.raw,readBytes,options);
}
export function releaseAt(dir){return bundleAt(dir,{mode:'runtime'});}
export function maintenanceReleaseAt(dir,expectedRelease){return bundleAt(dir,{mode:'maintenance',expectedRelease});}
// This preflight must return before the caller creates any publish-next file.
export function validateInstallSource(dir,expectedRelease){tuple(expectedRelease);return maintenanceReleaseAt(dir,expectedRelease);}

// Internal startup sequencing, not an MCP action or authorization substitute.
// Original runtime/auth assembly is reached only after file validation.
export async function initializeValidatedHost(dir,initialize){
 const {release}=releaseAt(dir);fail(release.version===BRIDGE_VERSION,'RELEASE_VERSION_MISMATCH');
 fail(typeof initialize==='function','HOST_INITIALIZER_REQUIRED');return await initialize(release);
}

export function identity(x){exactKeys(x,['pid','started_ticks']);fail(Number.isSafeInteger(x.pid)&&x.pid>0&&/^[0-9]{1,24}$/.test(x.started_ticks),'LIFECYCLE_OWNER');return x;}
export function paths(root,id){
 safePath(root);safeId(id);const base=path.join(root,'state','core-maintenance');
 return{base,dir:path.join(base,id),current:path.join(base,'current.json')};
}
export function inspectIntent(root,id){
 const p=paths(root,id),current=readJson(p.current).value;exactKeys(current,['maintenance_id','intent_sha256']);
 fail(current.maintenance_id===id,'MAINTENANCE_ID_CHANGED');
 const raw=readJson(path.join(p.dir,'intent.json'));fail(raw.sha256===current.intent_sha256,'MAINTENANCE_INTENT_CHANGED');
 const i=raw.value;exactKeys(i,['protocol','maintenance_id','owner','current','next']);
 fail(i.protocol===1&&i.maintenance_id===id,'MAINTENANCE_PROTOCOL');identity(i.owner);tuple(i.current);tuple(i.next);
 fail(!sameTuple(i.current,i.next),'MAINTENANCE_NO_RELEASE_CHANGE');return{...p,intent:i,intent_sha256:raw.sha256};
}
export function hostMaintenance(root,id,owner,sourceRelease){
 const x=inspectIntent(root,id);identity(owner);fail(x.intent.owner.pid===owner.pid&&x.intent.owner.started_ticks===owner.started_ticks,'MAINTENANCE_WRONG_GENERATION');
 fail(sameTuple(x.intent.current,sourceRelease)&&sameTuple(releaseAt(root).release,sourceRelease),'MAINTENANCE_WRONG_RELEASE');
 fail(!fs.existsSync(path.join(x.dir,'commit.json'))&&!fs.existsSync(path.join(x.dir,'native-drained.json')),'MAINTENANCE_ALREADY_RESOLVED');
 const next=maintenanceReleaseAt(path.join(root,'releases',x.intent.next.release_id),x.intent.next).release;
 fail(sameTuple(next,x.intent.next),'MAINTENANCE_TARGET_CHANGED');return x;
}
