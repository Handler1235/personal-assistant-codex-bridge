// Admission for the single approved scoped writer; never an execution RPC.
// Responses stay in this process. Only this bounded nonsecret projection leaves it.
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {CLI,matchesLaunchDefaults} from './config.mjs';
import {verifyGeneratedAuxiliaryFile} from './auxiliary-source.mjs';
import {assertProjectAuthorization,isRegisteredWriteScope,writeBinding,sameWriteBinding,scopeRoots,requirementProjection,verifyScopedAuxiliaryTools,verifyWriteEffective} from './write-policy.mjs';
import {searchBinding,verifySearchConfiguration,verifySearchReadOnlyEffective} from './search-policy.mjs';
const own=(o,k)=>Object.hasOwn(o??{},k),plain=x=>x&&typeof x==='object'&&!Array.isArray(x);
const ordered=x=>Array.isArray(x)?x.map(ordered):plain(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,ordered(x[k])])):x;
export const policyFingerprint=x=>createHash('sha256').update(JSON.stringify(ordered(x))).digest('hex');
const hash=policyFingerprint;
const norm=s=>s.replaceAll('\\','/').replace(/\/$/,'').toLowerCase();
const check=(x,c)=>{if(!x)throw Error(c);};
const secret=/secret|token|password|credential|authorization|headers|api.?key|private.?key|instructions|command|prompt/i;
function safe(x,k='',depth=0){
 if(secret.test(k))return{redacted:true,type:Array.isArray(x)?'array':typeof x};
 if(depth>12)return{redacted:true,reason:'DEPTH_LIMIT'};
 if(Array.isArray(x))return x.slice(0,2000).map(v=>safe(v,k,depth+1));
 if(plain(x))return Object.fromEntries(Object.entries(x).slice(0,2000).map(([n,v])=>[n,safe(v,n,depth+1)]));
 if(typeof x==='string'&&(/:\/\/[^/\s]*@/.test(x)||/[?&](?:key|token|secret|password)=/i.test(x)||x.length>4096))return{redacted:true,type:'string'};
 return x??null;
}
export const TASK_TURN_SOURCE={ref:'rust-v0.171.0',cli_sha256:CLI.sha256,
 network_inputs:{path:'codex-rs/core/src/config/network_config.rs',blob:'505d896abec7ebf9d6cf5e9a3665ff29081aa065',lines:[76,126]},
 transform:{path:'codex-rs/sandboxing/src/manager.rs',blob:'4e4cf5566bccd334695e439ec95a7dc555d59c29',lines:[436,495]},
 config:{path:'codex-rs/app-server/src/config_manager_service.rs',semantics:'config/read includes cwd layers; requirements/read is thread-agnostic. Neither is a transformed command getter.'},
 exact_binary_to_source_reproducible_build:'NOT_PROVEN'};
const fields=['windows','sandbox_mode','sandbox_workspace_write','default_permissions','permissions','network','network_proxy','features','tools','web_search','approval_policy','approvals_reviewer','allow_login_shell','hooks','plugins','apps','computer_use','browser_use'];
// The fixed CLI serializes default event arrays even with no handlers. Its
// state entries are metadata keyed by source, event, group and handler index.
const CLI_HOOK_EVENTS = new Set([
 'PreModelRequest','PostModelRequest','PreToolUse','PermissionRequest','PostToolUse',
 'PreCompact','PostCompact','SessionStart','SessionEnd','UserPromptSubmit',
 'SubagentStart','SubagentStop','Stop','Interrupt'
]);
const CLI_STATE_EVENTS = new Set([...CLI_HOOK_EVENTS].map(event=>
 event.replace(/([a-z])([A-Z])/g,'$1_$2').toLowerCase()));
const CLI_HOOK_INDEX = /^(?:0|[1-9]\d*)$/;
const CLI_WINDOWS_HOOK_SOURCE = /^[A-Za-z]:[\\/][^:\u0000-\u001f<>|?*]+\.json$/;
const CLI_PLUGIN_HOOK_SOURCE = /^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+:(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+\.json$/;
const HOOK_REVIEW = 'PROJECT_HOOKS_REQUIRE_EXACT_SCOPE_REVIEW';

function knownHookStateEntry(key, state) {
 const parts = key.split(':');
 const [event,group,handler] = parts.splice(-3);
 const source = parts.join(':');
 if (/[\u0000-\u001f]/.test(key) || source.split(/[\\/]/).some(part=>part==='.'||part==='..')
     || !CLI_STATE_EVENTS.has(event) || !CLI_HOOK_INDEX.test(group??'') || !CLI_HOOK_INDEX.test(handler??'')
     || !(CLI_WINDOWS_HOOK_SOURCE.test(source)||CLI_PLUGIN_HOOK_SOURCE.test(source))) return false;
 if (!plain(state) || !Object.keys(state).every(field=>field==='enabled'||field==='trusted_hash')) return false;
 const hash = state.trusted_hash;
 return typeof hash==='string' && hash.length===71 && /^sha256:[a-f0-9]{64}$/.test(hash)
  && (!own(state,'enabled')||typeof state.enabled==='boolean');
}

function checkRegisteredHooks(configHooks, managedHooks) {
 check(absentOrEmpty(managedHooks),HOOK_REVIEW);
 if (absentOrEmpty(configHooks)) return;
 check(plain(configHooks),HOOK_REVIEW);
 for (const [key,value] of Object.entries(configHooks)) {
  if (key==='state') {
   check(plain(value)&&Object.entries(value).every(([selector,state])=>knownHookStateEntry(selector,state)),HOOK_REVIEW);
  } else {
   check(CLI_HOOK_EVENTS.has(key)&&Array.isArray(value)&&value.length===0,HOOK_REVIEW);
  }
 }
}

async function requireEmptyRegisteredHookCatalog(io, cwd, threadId=null) {
 if (threadId!==null) check(typeof threadId==='string'&&threadId.length>0,HOOK_REVIEW);
 const result = await io.rpc('hooks/list',threadId===null?{cwds:[cwd]}:{threadId},15000);
 check(plain(result)&&Object.keys(result).join('|')==='data'
  && Array.isArray(result.data)&&result.data.length===1,HOOK_REVIEW);
 const [entry] = result.data;
 check(plain(entry)&&Object.keys(entry).sort().join('|')==='cwd|errors|hooks|warnings'
  && typeof entry.cwd==='string'&&norm(entry.cwd)===norm(cwd)
  && [entry.errors,entry.hooks,entry.warnings].every(items=>Array.isArray(items)&&items.length===0),HOOK_REVIEW);
 return {source:'fixed_cli_hooks_list',scope:threadId===null?'cwd':'owned_thread',handlers:0,warnings:0,errors:0};
}
// Official per-plugin policy input: raw plugin server names, not normalized
// model-visible names. Never disable the plugin or replace its hooks.
const CUA_PLUGIN='unified-computer-use@openai-bundled';
const textOnlyFeatures=['plugins','apps','browser_use','computer_use','skill_mcp_dependency_install'];
const textOnlyDisabledMcp=['cheatengine','chrome_devtools','node_repl','playwright_chrome_backup','udl'];
export const textOnlyOverrides=()=>[
 ...textOnlyFeatures.flatMap(name=>['-c',`features.${name}=false`]),
 ...textOnlyDisabledMcp.flatMap(name=>['-c',`mcp_servers.${name}.enabled=false`])
];
export function verifyTextOnlyConfig(config,requirements){
 check(plain(config)&&config.sandbox_mode==='read-only'&&config.web_search==='disabled'&&
       textOnlyFeatures.every(name=>config.features?.[name]===false),'TEXT_ONLY_POLICY_UNCONFIRMED');
 const servers=own(config,'mcp_servers')?config.mcp_servers:{};
 check(plain(servers)&&Object.values(servers).every(s=>plain(s)&&s.enabled===false),'TEXT_ONLY_EXTERNAL_MCP_NOT_DISABLED');
 const managed=requirements?.featureRequirements;
 check(managed==null||plain(managed)&&textOnlyFeatures.every(name=>managed[name]===undefined||managed[name]===false),
       'TEXT_ONLY_MANAGED_FEATURE_CONFLICT');
 return {sandbox_mode:'read-only',web_search:'disabled',enabled_plugin_count:0,enabled_mcp_server_count:0,
  apps_enabled:false,browser_use_enabled:false,computer_use_enabled:false};
}
export function scopedPluginToolOverrides(){return [
 '-c',`plugins.${CUA_PLUGIN}.mcp_servers.cua_repl.enabled_tools=["turn_ended"]`,
 '-c',`plugins.${CUA_PLUGIN}.mcp_servers.cua_repl.disabled_tools=["js","js_reset"]`
 ];}
const pluginCache='C:/Users/ExampleUser/.codex/plugins/cache';
const validSegment=s=>typeof s==='string'&&/^[A-Za-z0-9_+.-]+$/.test(s)&&s!=='.'&&s!=='..';
function semver(s){
 const m=/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([A-Za-z0-9.-]+))?(?:\+[A-Za-z0-9.-]+)?$/.exec(s);
 if(!m||m[4]?.split('.').some(x=>!x||/^\d+$/.test(x)&&x.length>1&&x[0]==='0'))return null;
 return [BigInt(m[1]),BigInt(m[2]),BigInt(m[3]),m[4]?.split('.')??null];
}
export function comparePluginVersions(a,b){
 const x=semver(a),y=semver(b),cmp=(l,r)=>l<r?-1:l>r?1:0;
 if(!x||!y)return cmp(a,b);
 for(let i=0;i<3;i++){const c=cmp(x[i],y[i]);if(c)return c;}
 if(!x[3]||!y[3])return x[3]? -1:y[3]?1:0;
 for(let i=0;i<Math.max(x[3].length,y[3].length);i++){
  const l=x[3][i],r=y[3][i];if(l===undefined||r===undefined)return l===undefined?-1:1;
  const ln=/^\d+$/.test(l),rn=/^\d+$/.test(r),c=ln&&rn?cmp(BigInt(l),BigInt(r)):ln!==rn?(ln?-1:1):cmp(l,r);if(c)return c;
 }return 0;
}
function packageJson(root,relative){
 check(typeof relative==='string'&&!path.isAbsolute(relative),'PLUGIN_METADATA_RELATIVE_PATH_REQUIRED');
 const target=path.resolve(root,relative),base=fs.realpathSync.native(root),actual=fs.realpathSync.native(target);
 check(norm(actual).startsWith(norm(base)+'/'),'PLUGIN_METADATA_PATH_OUTSIDE_PACKAGE');
 const st=fs.statSync(actual);check(st.isFile()&&st.size<=1048576,'PLUGIN_METADATA_SIZE_OR_TYPE_UNSUPPORTED');
 const bytes=fs.readFileSync(actual);let value;try{value=JSON.parse(bytes);}catch{throw Error('PLUGIN_METADATA_INVALID_JSON');}
 return{value,source:{path:actual.replaceAll('\\','/'),sha256:createHash('sha256').update(bytes).digest('hex')}};
}
// Read only public installed package declarations. This is a fixed-version
// loader-input binding, never a claim that tools/list ran or that a helper lives.
export function inspectPluginSourceInputs(plugins={},cacheRoot=pluginCache){
 check(plain(plugins),'PLUGIN_CONFIGURATION_SHAPE_UNSUPPORTED');const inputs=[];
 for(const [id,p] of Object.entries(plugins).sort(([a],[b])=>a.localeCompare(b))){
  check(plain(p),'PLUGIN_CONFIGURATION_SHAPE_UNSUPPORTED');if(p.enabled===false)continue;
  const parts=id.split('@');check(parts.length===2&&parts.every(validSegment),'PLUGIN_ID_FORMAT_UNSUPPORTED');
  const base=path.join(cacheRoot,parts[1],parts[0]);
  let versions;try{versions=fs.readdirSync(base,{withFileTypes:true}).filter(d=>d.isDirectory()&&validSegment(d.name)).map(d=>d.name);}catch{throw Error('PLUGIN_SOURCE_INPUT_NOT_AVAILABLE');}
  check(versions.length>0&&versions.length<=100,'PLUGIN_SOURCE_VERSION_UNRESOLVED');
  versions.sort(comparePluginVersions);const version=versions.includes('local')?'local':versions.at(-1),root=path.join(base,version);
  const manifest=packageJson(root,'.codex-plugin/plugin.json'),m=manifest.value;
  check(plain(m)&&m.name===parts[0],'PLUGIN_MANIFEST_IDENTITY_MISMATCH');
  const sources=[manifest.source],servers=[],hooks=[];
  const declaration=m.mcpServers;
  if(declaration!=null){
   check(typeof declaration==='string','PLUGIN_MCP_DECLARATION_FORM_UNSUPPORTED');
   const item=packageJson(root,declaration);sources.push(item.source);
   check(plain(item.value.mcpServers),'PLUGIN_MCP_DECLARATION_FORM_UNSUPPORTED');
   for(const [name,s] of Object.entries(item.value.mcpServers)){
    check(validSegment(name)&&plain(s),'PLUGIN_MCP_DECLARATION_FORM_UNSUPPORTED');
    servers.push({name,enabled:s.enabled!==false,transport:typeof s.command==='string'?'stdio':typeof s.url==='string'?'http':'unknown',command_basename:typeof s.command==='string'?s.command.replaceAll('\\','/').split('/').at(-1):null,enabled_tools:s.enabled_tools??null,disabled_tools:s.disabled_tools??null});
   }
  }else check(!fs.existsSync(path.join(root,'.mcp.json')),'PLUGIN_UNDECLARED_MCP_FILE_REQUIRES_LOADER_REVIEW');
  let h=m.hooks;if(typeof h==='string'){const item=packageJson(root,h);sources.push(item.source);h=item.value;}
  if(h!=null){
   check(plain(h)&&plain(h.hooks??h),'PLUGIN_HOOK_DECLARATION_FORM_UNSUPPORTED');
   for(const [event,groups] of Object.entries(h.hooks??h)){
    check(Array.isArray(groups),'PLUGIN_HOOK_DECLARATION_FORM_UNSUPPORTED');
    for(const group of groups){check(plain(group)&&Array.isArray(group.hooks),'PLUGIN_HOOK_DECLARATION_FORM_UNSUPPORTED');
     for(const handler of group.hooks){check(plain(handler)&&typeof handler.type==='string','PLUGIN_HOOK_DECLARATION_FORM_UNSUPPORTED');hooks.push({event,type:handler.type,server:handler.server??null,tool:handler.tool??null});}
    }
   }
  }
  inputs.push({id,version,sources,servers,hooks,apps_declared:m.apps!=null,skills_declared:m.skills!=null});
 }
 return{kind:'FIXED_LOADER_DECLARATIVE_INPUTS',selection_ref:'rust-v0.171.0/core-plugin-common/src/installed.rs:active_plugin_version',config_sha256:hash(safe(plugins)),inputs,runtime_tool_inventory:'NOT_OBSERVED',helper_start_observed:false};
}
export function verifyPluginToolBoundary(c,bounds){
 const plugins=c.plugins??{};check(plain(bounds)&&bounds.kind==='FIXED_LOADER_DECLARATIVE_INPUTS'&&bounds.config_sha256===hash(plugins),'PLUGIN_SOURCE_INPUT_BINDING_MISMATCH');
 const enabled=Object.keys(plugins).filter(k=>plugins[k]?.enabled!==false).sort();
 check(JSON.stringify(bounds.inputs.map(p=>p.id).sort())===JSON.stringify(enabled),'PLUGIN_SOURCE_INPUT_BINDING_MISMATCH');
 const enabledServers=[];
 for(const input of bounds.inputs){
  const overrides=plugins[input.id].mcp_servers??{};check(plain(overrides),'PLUGIN_MCP_POLICY_SHAPE_UNSUPPORTED');
  for(const [name,policy]of Object.entries(overrides)){
   check(input.servers.some(s=>s.name===name)&&plain(policy),'PLUGIN_MCP_OVERRIDE_WITHOUT_DECLARED_SERVER');
  }
  for(const server of input.servers){
   const p=overrides[server.name]??{},effectiveEnabled=p.enabled??server.enabled;
   if(!effectiveEnabled)continue;
   const allow=p.enabled_tools??server.enabled_tools,deny=p.disabled_tools??server.disabled_tools??[];
   if(input.id===CUA_PLUGIN&&server.name==='cua_repl'){
    check(Array.isArray(allow)&&allow.length===1&&allow[0]==='turn_ended'&&Array.isArray(deny)&&deny.includes('js')&&deny.includes('js_reset')&&!deny.includes('turn_ended'),'PLUGIN_CLEANUP_FILTER_NOT_BOUND');
    check(server.transport==='stdio'&&server.command_basename==='node_repl.exe','PLUGIN_CLEANUP_TRANSPORT_CHANGED');
    enabledServers.push({plugin:input.id,server:server.name,transport:server.transport,command_basename:server.command_basename,model_tools_allowed_by_filter:['turn_ended']});
   }else enabledServers.push({plugin:input.id,server:server.name,policy:'EXISTING_NATIVE_TOOL_PERMISSIONS'});
  }
 }
 // Preserve the specifically approved cleanup-only restriction. Other servers
 // retain their existing native permissions and approval rules.
 return{enabled_plugins:enabled.length,enabled_plugin_mcp_servers:enabledServers.length,cleanup_servers:enabledServers.filter(s=>s.plugin===CUA_PLUGIN&&s.server==='cua_repl'),other_enabled_servers:enabledServers.filter(s=>!(s.plugin===CUA_PLUGIN&&s.server==='cua_repl')).length,source_inputs_sha256:hash(bounds),runtime_tool_inventory:'NOT_OBSERVED',hooks_changed:false,skills_rejected_for_enabled_status:false,approved_lifecycle_ref:'Sentinel_dbe3c7736abc8191b12c4c2a3c88c04a',desktop_operations_authorized:false,new_listener_authorized:false};
}
export function verifyApprovedAuxiliaryPins(hashFile,generatedVerifier=verifyGeneratedAuxiliaryFile){
 check(typeof generatedVerifier==='function','AUXILIARY_GENERATED_VERIFIER_REQUIRED');
 const pins=JSON.parse(fs.readFileSync(new URL('./auxiliary-pins.json',import.meta.url),'utf8'));
 check(Array.isArray(pins)&&pins.length>0&&new Set(pins.map(p=>p.path)).size===pins.length,'APPROVED_AUXILIARY_PIN_SET_CHANGED');
 const generated=[];
 for(const p of pins){
  check(typeof p.path==='string'&&/^[0-9a-f]{64}$/.test(p.sha256),'APPROVED_AUXILIARY_PIN_SET_CHANGED');
  if(p.validation==='official-generated-cua-v1')generated.push({...generatedVerifier(p.path),declaration_path:p.path});
  else check(p.validation==null&&hashFile(p.path)===p.sha256,'APPROVED_AUXILIARY_IDENTITY_CHANGED');
 }
 check(generated.length===1,'APPROVED_AUXILIARY_GENERATED_PROFILE_CHANGED');
 return{approval_ref:'R131_FIXED_APPX_26_1120_6357_AUXILIARY_SOURCE',files_verified:pins.length,pins_sha256:hash(pins),generated_declaration:generated[0],normal_stdio_cleanup_only:true,desktop_operations_authorized:false};
}
// A stable loader choice must be the same declaration that passed the fixed pin check.
export function verifyApprovedPluginSelection(q,identity){
 const inputs=q?.plugin_source_inputs?.inputs;
 check(Array.isArray(inputs),'PLUGIN_SOURCE_INPUT_BINDING_MISMATCH');
 const selected=inputs.filter(x=>x.id===CUA_PLUGIN);
 if(selected.length===0)return{state:'CUA_NOT_SELECTED',other_plugins_unchanged:true};
 const proof=identity?.generated_declaration;
 check(selected.length===1&&Number.isSafeInteger(identity?.files_verified)&&identity.files_verified>0&&identity.normal_stdio_cleanup_only===true&&typeof identity.pins_sha256==='string'&&/^[0-9a-f]{64}$/.test(identity.pins_sha256)&&typeof proof?.declaration_path==='string'&&path.isAbsolute(proof.declaration_path)&&typeof proof.observed_raw_sha256==='string'&&/^[0-9a-f]{64}$/.test(proof.observed_raw_sha256),'APPROVED_AUXILIARY_SELECTION_PROOF_REQUIRED');
 const source=selected[0].sources?.filter(x=>typeof x.path==='string'&&norm(x.path)===norm(proof.declaration_path));
 const version=path.win32.basename(path.win32.dirname(proof.declaration_path));
 check(source?.length===1&&source[0].sha256===proof.observed_raw_sha256&&selected[0].version===version,'APPROVED_AUXILIARY_SELECTED_SOURCE_MISMATCH');
 return{state:'BOUND_TO_APPROVED_AUXILIARY',plugin_id:CUA_PLUGIN,version,declaration_path:proof.declaration_path,declaration_sha256:proof.observed_raw_sha256,pins_sha256:identity.pins_sha256,other_plugins_unchanged:true};
}
export function verifyNativeCleanupCatalog(result,threadId,admitted){
 check(admitted?.admitted===true&&verifyPluginToolBoundary(admitted.config,admitted.plugin_source_inputs).cleanup_servers.length===1,'CLEANUP_FILTER_BINDING_REQUIRED');
 check(typeof threadId==='string'&&Array.isArray(result?.data)&&result.data.length===1&&result.nextCursor==null,'CLEANUP_CATALOG_SCOPE_NOT_EXACT');
 const s=result.data[0];check(s.name==='cua_repl'&&(s.pluginId==null||s.pluginId===CUA_PLUGIN)&&s.httpOrigin==null,'CLEANUP_CATALOG_SOURCE_CHANGED');
 check(s.runtimeStatus==='connected'&&s.toolsError==null&&plain(s.tools),'CLEANUP_CATALOG_NOT_READY');
 const names=Object.entries(s.tools).map(([key,t])=>{check(plain(t)&&typeof t.name==='string'&&key===t.name,'CLEANUP_CATALOG_TOOL_IDENTITY_MISMATCH');return t.name;}).sort();
 check(names.every(n=>['js','js_reset','turn_ended'].includes(n)),'CLEANUP_CATALOG_UNDECLARED_TOOL');
 return{observed_at:new Date().toISOString(),thread_id:threadId,server:s.name,plugin_id:s.pluginId??null,runtime_status:s.runtimeStatus,tool_names:names,catalog_semantics:'SERVER_CAPABILITIES_NOT_MODEL_PERMISSION',turn_ended_listed:names.includes('turn_ended'),js_or_js_reset_listed:names.some(n=>['js','js_reset'].includes(n)),model_tools_allowed_by_bound_filter:['turn_ended'],js_or_js_reset_model_allowed:false,raw_catalog_retained:false,transport:'existing_thread_stdio',only_original_hidden_cleanup_authorized:true};
}
export async function readNativeCleanupCatalog(io,threadId,admitted){
 const end=Date.now()+20000;let reads=0;
 while(true){
  const result=await io.rpc('mcpServerStatus/list',{threadId,serverName:'cua_repl',detail:'toolsAndAuthOnly',limit:1},20000);reads++;
  const s=result?.data?.length===1?result.data[0]:null;
  if(s?.name==='cua_repl'&&['notStarted','starting'].includes(s.runtimeStatus)&&Date.now()<end){await new Promise(resolve=>setTimeout(resolve,100));continue;}
  return {...verifyNativeCleanupCatalog(result,threadId,admitted),status_read_count:reads};
 }
}
export function taskPolicyProjection(response,requirements,cwd,scope,pluginSourceReader=inspectPluginSourceInputs,search=null,textOnly=false,authorization=null){
 check(plain(response?.config)&&Array.isArray(response.layers)&&plain(response.origins),'TASK_POLICY_CONFIG_ORIGINS_LAYERS_REQUIRED');
 check(plain(requirements)&&own(requirements,'requirements')&&(requirements.requirements===null||plain(requirements.requirements)),'TASK_POLICY_REQUIREMENTS_UNKNOWN');
 const c=response.config,r=requirements.requirements;
 const approved=authorization?assertProjectAuthorization(scope,cwd,authorization):null;
 const textOnlyPolicy=textOnly||approved?verifyTextOnlyConfig(c,r):null;
 // Inspect all raw fields before the diagnostic projection can clip entries.
 if(approved)checkRegisteredHooks(c.hooks,r?.hooks);
 const picked={};for(const k of fields)if(own(c,k))picked[k]=safe(c[k],k);
 // The sanitizer treats UserPromptSubmit as sensitive by name. Keep the
 // verified empty arrays so the projected policy can apply the same check.
 if(approved&&plain(c.hooks)){
  for(const event of CLI_HOOK_EVENTS)if(own(c.hooks,event))picked.hooks[event]=[];
 }
 // Presence is distinct from absence. Experimental API must have been negotiated.
 const q={config: picked,config_key_names:Object.keys(c).filter(k=>!secret.test(k)).sort(),requirements:safe(r),
  origins:Object.fromEntries(Object.entries(response.origins).filter(([k])=>fields.some(f=>k===f||k.startsWith(f+'.'))).map(([k,v])=>[k,{name:safe(v.name),version:v.version}])),
  layers:response.layers.map(l=>({name:safe(l.name),version:l.version,disabled:!!l.disabledReason,
   relevant_fields:fields.filter(k=>own(l.config,k)),projection_sha256:hash(Object.fromEntries(fields.filter(k=>own(l.config,k)).map(k=>[k,safe(l.config[k],k)])))})),
  cwd,scope:scope?writeBinding(scope):null,search_binding:search?searchBinding(search):null,model:{model:c.model??null,effort:c.model_reasoning_effort??null,tier:c.service_tier??null},
  auxiliary_tools:verifyScopedAuxiliaryTools(c,search?.search_mode??'disabled'),plugin_source_inputs:textOnly||approved?null:pluginSourceReader(c.plugins??{}),
  ...(textOnly?{text_only_policy:textOnlyPolicy}:{}),source:TASK_TURN_SOURCE,experimental_api:true,raw_config_retained:false,
  ...(approved?{write_authorization:approved,project_isolated_tools:textOnlyPolicy}:{}),
  private_final_getter_required:false,transformed_runtime_context:'NOT_DIRECTLY_OBSERVED'};
 q.projection_sha256=hash(q);return q;
}
function absentOrEmpty(v){return v==null||plain(v)&&Object.keys(v).length===0;}
export function verifyTaskPolicy(q){
 try{
  const c=q.config,r=q.requirements,scope=q.scope?writeBinding(q.scope):null;
  const authorization=isRegisteredWriteScope(scope?.scope_id)?assertProjectAuthorization(scope,q.cwd,q.write_authorization):null;
  requirementProjection({requirements:r},!!scope,authorization);
  const hostedSearch=verifySearchConfiguration(c,r,q.search_binding?.search_mode??'disabled');
  check(c.windows?.sandbox==='mxc','SCOPED_MXC_NOT_SELECTED');
  check(c.sandbox_mode==='read-only','SCOPED_DEFAULT_MUST_REMAIN_READONLY');
  check(matchesLaunchDefaults(q.model.model,q.model.effort,q.model.tier),'TASK_POLICY_MODEL_DEFAULTS_MISMATCH');
  check(q.layers.every(l=>typeof l.version==='string'&&plain(l.name)),'TASK_POLICY_LAYER_IDENTITY_UNKNOWN');
  if(r?.allowedWindowsSandboxImplementations!=null)check(Array.isArray(r.allowedWindowsSandboxImplementations)&&r.allowedWindowsSandboxImplementations.includes('mxc'),'MANAGED_MXC_NOT_ALLOWED');
  // Named/custom profiles require a separate exact policy mapping. Never replace one
  // with a legacy profile and silently lose its deny/protection semantics.
  check(c.default_permissions==null&&absentOrEmpty(c.permissions),'TASK_POLICY_CUSTOM_PROFILE_REQUIRES_EXACT_MAPPING');
  check(absentOrEmpty(r?.allowedPermissionProfiles)&&r?.defaultPermissions==null,'MANAGED_PROFILE_REQUIRES_EXACT_MAPPING');
  check(r===null||own(r,'network'),'MANAGED_NETWORK_FIELD_NOT_EXPOSED');
  const network=r?.network;
  // Even enabled:false constraints yield Some in fixed PreparedNetworkConfig::build.
  // Stop before an executor proxy/listener can be prepared; never disable it.
  check(network==null,'MANAGED_NETWORK_CONTEXT_CONFLICT_NO_LISTENER_STARTED');
  check(absentOrEmpty(c.network)&&absentOrEmpty(c.network_proxy),'CONFIGURED_NETWORK_CONTEXT_REQUIRES_EXACT_MAPPING');
  const proxy=c.features?.network_proxy;
  check(proxy==null||proxy===false,'NETWORK_PROXY_FEATURE_CONFLICT_NO_LISTENER_STARTED');
  check(c.features?.credential_masking!==true,'CREDENTIAL_BROKER_NETWORK_SOURCE_REQUIRES_EXACT_MAPPING');
  if(authorization)checkRegisteredHooks(c.hooks,r?.hooks);
  const pluginTools=q.text_only_policy||q.project_isolated_tools?{enabled_plugins:0,enabled_plugin_mcp_servers:0,cleanup_servers:[]}:verifyPluginToolBoundary(c,q.plugin_source_inputs);
  // Unknown policy fields are not treated as None.
  const unknown=q.config_key_names.filter(k=>/sandbox|permission|network|proxy|deny|protect/i.test(k)&&!fields.includes(k));
  check(!unknown.length,'UNMAPPED_POLICY_FIELD_REQUIRES_REVIEW');
  return{...q,admitted:true,hosted_search:hostedSearch,plugin_tools:pluginTools,managed_network_derivation:{state:'ABSENT_BY_BOUND_INPUTS_AND_FIXED_FLOW',requirements_network_present:false,configured_proxy_present:false,network_proxy_feature_enables:false,candidate_network_access:false,allow_local_binding:'NOT_INSTANTIATED_NO_PROXY_SPEC',private_runtime_getter:'NOT_USED'},
   canonical_profile:{selection:authorization?'registered workspace-write with disjoint protected directories':scope?'fixed legacy built-in workspace-write conversion; no custom profile selected':'fixed read-only built-in profile; hosted search only',scope:copyScope(scope),writable_roots:authorization?.writable_roots??(scope?scopeRoots(scope.scope_id):[]),implicit_tmp_excluded:true,configured_permission_profile_absent:true,managed_requirements_preserved:true,deny_and_protected_metadata:'PRESERVED_BY_OFFICIAL_PROFILE_CONVERSION_NOT_OS_BEHAVIOR_TESTED',
    ...(authorization?{approval_sha256:authorization.approval_sha256,protected_directories:authorization.protected_directories}: {})},
   hooks:{disabled_by_bridge:false,configuration_projection_sha256:hash(c.hooks??null),requirements_projection_sha256:hash(r?.hooks??null),applicable_hooks_remain_native_authority:true}};
 }catch(e){e.policy_projection={...q,admitted:false,rejection:e.message};throw e;}
}
const copyScope=x=>structuredClone(x);
// Rebuild only bridge-owned scoped admission. No launch, model call, or RPC is
// performed while configuring; all observations belong to the new transport.
export function restoreScopedAdmission(io,cwd,scope,search=null,authorization=null){
 const binding=scope?writeBinding(scope):null,searchGrant=search?searchBinding(search):null;
 check(binding||searchGrant,'TASK_TURN_BINDING_REQUIRED');
 const mode=searchGrant?.search_mode??'disabled';
 io.scopedAdmission=makeTaskTurnAdmission(io,cwd,binding,searchGrant,false,authorization);
 io.afterInitialize=async()=>{
  const response=await io.rpc('config/read',{includeLayers:true,cwd},15000),c=response.config??{};
  check(c.sandbox_mode==='read-only'&&Object.entries(c.projects??{}).some(([k,v])=>norm(k)===norm(cwd)&&v?.trust_level==='untrusted')&&matchesLaunchDefaults(c.model,c.model_reasoning_effort,c.service_tier),'NATIVE_RESTRICTED_DEFAULTS_NOT_CONFIRMED');
  io.scopedAuxiliaryMetadata={web_search:c.web_search??null,servers:Object.entries(c.mcp_servers??{}).map(([name,s])=>({name,enabled:s?.enabled!==false}))};
  io.scopedAuxiliaryPolicy=verifyScopedAuxiliaryTools(c,mode);
  await io.scopedAdmission.initialize();
 };
 return io;
}
export function makeTaskTurnAdmission(io,cwd,scope,search=null,textOnly=false,authorization=null){
 const binding=scope?writeBinding(scope):null,searchGrant=search?searchBinding(search):null;check(binding||searchGrant,'TASK_TURN_BINDING_REQUIRED');
 authorization=authorization?structuredClone(authorization):null;
 check(!textOnly||(!binding&&searchGrant?.search_mode==='disabled'),'TEXT_ONLY_REQUIRES_EXPLICIT_DISABLED_READONLY');
 if(isRegisteredWriteScope(binding?.scope_id)){
  assertProjectAuthorization(binding,cwd,authorization);
  check(!searchGrant||searchGrant.search_mode==='disabled','PROJECT_HOSTED_SEARCH_NOT_ALLOWED');
  io.registeredHookCatalogEnabled=true;
 }else check(authorization==null,'UNEXPECTED_PROJECT_AUTHORIZATION');
 let initial=null;
 const checkedScope=taskScope=>{
  const current=taskScope===null?null:writeBinding(taskScope);
  check((current?.scope_id??null)===(binding?.scope_id??null),'TASK_POLICY_INSTANCE_SCOPE_MISMATCH');
  return current;
 };
 const collect=async(requirements,taskScope)=>{
  const q=taskPolicyProjection(await io.rpc('config/read',{includeLayers:true,cwd},15000),requirements,cwd,taskScope,inspectPluginSourceInputs,searchGrant,textOnly,authorization);
  if(!textOnly&&!authorization)try{q.approved_auxiliary_selection=verifyApprovedPluginSelection(q,io.approvedAuxiliaryIdentity);}
  catch(e){e.policy_projection={...q,admitted:false,rejection:e.message};throw e;}
  return q;
 };
 const admitPolicy=async(q,threadId=null)=>{
  const admitted=verifyTaskPolicy(q);
  if(authorization)admitted.hooks.native_catalog=await requireEmptyRegisteredHookCatalog(io,cwd,threadId);
  return admitted;
 };
 return {
  async initialize(){const req=await io.rpc('configRequirements/read',{},15000);initial=await collect(req,binding);if(textOnly||authorization)initial=await admitPolicy(initial);io.taskPolicySnapshot=initial;return initial;},
  async admit(requirements,taskScope){return admitPolicy(await collect(requirements,checkedScope(taskScope)));},
  async beforeTurn(r,admitted,model=null,resume=null,taskScope){
   const current=checkedScope(taskScope);
   check(current?sameWriteBinding(admitted.scope,current):admitted.scope===null,'TASK_POLICY_SCOPE_CHANGED_BEFORE_TURN');
   const req=await io.rpc('configRequirements/read',{},15000);
   if(authorization)check(typeof r?.thread?.id==='string'&&r.thread.id.length>0,HOOK_REVIEW);
   const now=await admitPolicy(await collect(req,current),r?.thread?.id??null);
   if(now.projection_sha256!==admitted.projection_sha256){const e=Error('TASK_POLICY_SOURCES_CHANGED_BEFORE_TURN');e.policy_projection={...now,admitted:false,rejection:e.message,previous_projection_sha256:admitted.projection_sha256};throw e;}
   check(current?sameWriteBinding(now.scope,current):now.scope===null,'TASK_POLICY_SCOPE_CHANGED_BEFORE_TURN');
   check(JSON.stringify(admitted.search_binding)===JSON.stringify(searchGrant)&&JSON.stringify(now.search_binding)===JSON.stringify(searchGrant),'TASK_POLICY_SEARCH_BINDING_CHANGED');
   const effective=current?verifyWriteEffective(r,cwd,current,model,resume,authorization):verifySearchReadOnlyEffective(r,cwd,model,resume);
   const active=r.activePermissionProfile??null;
   if(active!==null){check(plain(active)&&typeof active.id==='string','THREAD_PROFILE_PROVENANCE_INVALID');check(active.extends==null&&active.id.startsWith(':'),'THREAD_CUSTOM_PROFILE_NOT_ALLOWED');}
   // A nullable field is normal for the official legacy sandbox path. The
   // verified same-instance inputs disallow custom/named profiles and the
   // native effective policy has already matched both exact roots and deny-net.
   const profileProvenance={source:active===null?'BOUND_LEGACY_BUILTIN_INPUTS_AND_NATIVE_EFFECTIVE_POLICY':'NATIVE_BUILTIN_PROFILE_ID',active_permission_profile:active,custom_profile_inputs_absent:true,requirements_unchanged:true};
   let nativeTools=null;
    if(now.plugin_tools.cleanup_servers.length){
    check(typeof r.thread?.id==='string','CLEANUP_CATALOG_THREAD_BINDING_REQUIRED');
    nativeTools=await readNativeCleanupCatalog(io,r.thread.id,now);
   }
   return{...now,thread_effective:effective,active_permission_profile:structuredClone(active),profile_provenance:profileProvenance,native_cleanup_tools:nativeTools,approved_auxiliary_identity:io.approvedAuxiliaryIdentity??null,initial_projection_sha256:initial?.projection_sha256??null};
  }
 };
}
