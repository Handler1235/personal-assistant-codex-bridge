import {nativeRuntimeRecorder,observeOwnedProcessExit} from './native-runtime.mjs';
import {StartupDiagnostics,observeStartupChild,startupErrorProjection} from './startup-diagnostics.mjs';
import {futureCliSpawnOptions} from './cli-shell-path.mjs';
import {assertOrdinaryConsoleOwner} from './workload-launch.mjs';
import {readControlBundle} from './generation-preflight.mjs';
// Fixed ordinary-user console host. No shell input, prompt, credentials or inference.
import fs from'node:fs';import path from'node:path';import{spawn}from'node:child_process';import{createHash}from'node:crypto';import{fileURLToPath}from'node:url';
import{CLI,NODE,OWNER,INSTALL_ROOT,validateUser}from'./config.mjs';import{productionOps}from'./native-channel.mjs';import{check,safeId,ticketPaths,nativeArgs}from'./shared-protocol.mjs';
import {generationRead,generationCreate,generationUpdate,generationSafe} from './generation-store.mjs';
import {generationBinding,validateGenerationTicket} from './shared-protocol.mjs';
const root=path.dirname(fileURLToPath(import.meta.url));let stage='CHECK_INSTALLED_ROOT',nativeSpawnAttempted=false,owned=null,recorder=null,startup=null;
process.on('uncaughtException',e=>{
 startup?.record(stage,e);
 const code=/^[A-Z0-9_]{1,100}$/.test(e?.message??'')?e.message:/^[A-Z0-9_]{1,40}$/.test(e?.code??'')?e.code:'NATIVE_ENTRY_FAILED_NO_CONTENT';
 if(recorder){recorder.fail(e,stage);process.exitCode=1;return;}
 if(owned)try{generationCreate(path.join(owned.p.dir,'native-entry-'+process.pid+'.failure.json'),{...generationBinding(owned.t),at:new Date().toISOString(),pid:process.pid,stage,error_code:code,error_details:startupErrorProjection(e),native_spawn_attempted:nativeSpawnAttempted,raw_error_not_saved:true});}catch{}
 process.exitCode=1;
});
check(root.replaceAll('\\','/').toLowerCase()===INSTALL_ROOT.toLowerCase(),'FIXED_INSTALLED_ROOT_REQUIRED');stage='CHECK_ARGV';
check(process.argv.length===6,'FIXED_NATIVE_ENTRY_REQUIRED');const[kind,instance,request,generation]=process.argv.slice(2),p=ticketPaths(root,instance,kind,request,generation),ops=productionOps(root);
stage='READ_TICKET';const {ticket:t,writer}=readControlBundle(root,kind,instance,request,generation,'Start');check(t.kind===kind&&t.instance_id===instance&&t.request_id===request&&t.machine_id===OWNER.machine_id&&t.generation_id===generation,'EXACT_NATIVE_TICKET_REQUIRED');
owned={p,t};stage='CHECK_OWNER';safeId(instance);safeId(request);const me=validateUser(ops.inspect(process.pid),OWNER);
const liveWriter=validateUser(ops.inspect(writer.pid),OWNER);
check(liveWriter.pid===writer.pid&&liveWriter.started_ticks===writer.started_ticks&&liveWriter.session_id===writer.session_id,'SHARED_WRITER_GENERATION_CHANGED');
check(me.session_id===writer.session_id&&ops.hash(process.execPath)===NODE.sha256,'PINNED_NORMAL_USER_NODE_REQUIRED');
assertOrdinaryConsoleOwner(me.started_ticks);
stage='CHECK_CLI_PIN';const binary=fs.readFileSync(CLI.path);check(createHash('sha256').update(binary).digest('hex')===CLI.sha256,'CLI_PIN_REQUIRED');
generationSafe(t.cwd);
if(kind==='tui'){check(process.stdin.isTTY&&process.stdout.isTTY,'REAL_CONSOLE_REQUIRED');const b=validateUser(ops.inspect(t.backend.pid),OWNER);check(b.started_ticks===t.backend.started_ticks,'EXACT_BACKEND_GENERATION_REQUIRED');}
const args=nativeArgs(t),state={...generationBinding(t),at:new Date().toISOString(),state:'CLAIMED',kind,machine_id:t.machine_id,instance_id:instance,request_id:request,endpoint:t.endpoint,cwd:t.cwd,thread_id:t.thread_id??null,session_id:t.session_id??null,backend:t.backend??null,args,cli:CLI,supervisor:{pid:process.pid,started_at:me.started_at,started_ticks:me.started_ticks,user_sid:me.current_user_sid,session_id:me.session_id},stderr_bytes:0,stdout_bytes:0,output_counters_final:false,raw_output_saved:false,parent_policy_env_present:Object.keys(process.env).some(k=>k.toLowerCase()==='psexecutionpolicypreference'),model_turns_submitted:0,ui_input_automated:false,diagnostic_codes:[]};
startup=new StartupDiagnostics(kind==='tui'?'NATIVE_TUI':'NATIVE_BACKEND',()=>{state.startup_diagnostic=startup.snapshot();});
stage='WRITE_NATIVE_CLAIM';generationCreate(p.claim,state);
recorder=nativeRuntimeRecorder({ticket:t,paths:p,state,pid:process.pid});
const save=next=>{stage=next;const ok=recorder.save(stage);if(!ok)process.exitCode=1;return ok;};
let diagnostic=Buffer.alloc(0);if(kind==='tui')process.env.TERM='xterm-256color';
stage='CHECK_SHELL_PATH';
const spawnOptions=futureCliSpawnOptions({cwd:t.cwd,windowsHide:kind==='backend',stdio:kind==='tui'?['inherit','inherit','pipe']:['ignore','pipe','pipe']},ops.hash);
stage='SPAWN_FIXED_CLI';nativeSpawnAttempted=true;state.native_spawn_attempted=true;const child=observeStartupChild(spawn(CLI.path,args,spawnOptions),startup);
state.child_pid=child.pid??null;state.state='STARTING';save('PERSIST_STARTING');
child.stdout?.on('data',b=>{state.stdout_bytes+=b.length;});
child.stderr.on('data',b=>{state.stderr_bytes+=b.length;if(diagnostic.length+b.length<=16384)diagnostic=Buffer.concat([diagnostic,b]);});
child.once('spawn',()=>{try{const f=validateUser(ops.inspect(child.pid),OWNER);state.child={pid:child.pid,started_at:f.started_at,started_ticks:f.started_ticks,user_sid:f.target_owner_sid,session_id:f.session_id,executable:CLI.path,sha256:CLI.sha256};state.state='RUNNING_OWNED';}catch(error){startup.record('VERIFY_OWNED_IDENTITY',error);state.state='IDENTITY_UNKNOWN_NO_FORCE';}save('PERSIST_OWNED_IDENTITY');});
child.once('error',()=>{state.state='SPAWN_FAILED';state.diagnostic_codes.push('SPAWN_ERROR_NO_CONTENT_RECORDED');if(!child.pid){state.exit={code:null,process:state.child??null,spawn_error:true,at:new Date().toISOString(),forced:false};}save('PERSIST_SPAWN_FAILURE');process.exitCode=1;});
observeOwnedProcessExit(child,kind,state,save);
child.once('close',()=>{state.state='EXITED';state.output_counters_final=true;const text=diagnostic.toString('utf8').trim().replace(/^Error:\s*/,'');if(text.length>=12&&text.length<=2048&&/^[\x20-\x7e]+$/.test(text)&&binary.includes(Buffer.from(text)))state.fixed_error_literal=text;state.os_error_codes=[...new Set([...text.matchAll(/os error (\d{1,6})/g)].map(m=>Number(m[1])))];diagnostic.fill(0);diagnostic=Buffer.alloc(0);save('PERSIST_OWNED_EXIT');recorder.preserveExit();process.exitCode=state.exit?.code===0&&!recorder.snapshot()?0:1;});
process.on('SIGINT',()=>{state.normal_console_ctrl_c_observed=true;save('PERSIST_NORMAL_SIGNAL');});process.on('SIGTERM',()=>{state.diagnostic_codes.push('SUPERVISOR_SIGNAL_NO_FORCE');save('PERSIST_SUPERVISOR_SIGNAL');});
