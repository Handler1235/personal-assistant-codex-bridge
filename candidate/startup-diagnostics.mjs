// Observation only. Never changes dispatch, authorization, resource or retry state.
import {CLI} from './config.mjs';

const MODES=Object.freeze({
  NATIVE_STDIO:{mode:'app-server-stdio',stdio:['pipe','pipe','pipe'],windowsHide:true},
  SHARED_PROXY:{mode:'app-server-proxy',stdio:['pipe','pipe','pipe'],windowsHide:true},
  NATIVE_BACKEND:{mode:'app-server-backend',stdio:['ignore','pipe','pipe'],windowsHide:true},
  NATIVE_TUI:{mode:'interactive-tui',stdio:['inherit','inherit','pipe'],windowsHide:false}
});
const STAGES=new Set(['CHECK_OWNER','CHECK_CLI_PIN','CHECK_AUXILIARY_PIN','CHECK_SHELL_PATH','SPAWN_CALL','SPAWN_EVENT_ERROR','VERIFY_OWNED_IDENTITY','INITIALIZE_RPC','INITIALIZED_NOTIFY','POST_INITIALIZE_ADMISSION','POST_INITIALIZE_IDENTITY','OWNED_PROCESS_EXIT','CHECK_INSTALLED_ROOT','CHECK_ARGV','READ_TICKET','WRITE_NATIVE_CLAIM','SPAWN_FIXED_CLI','PERSIST_STARTING','PERSIST_OWNED_IDENTITY','PERSIST_SPAWN_FAILURE','PERSIST_OWNED_EXIT','PERSIST_NORMAL_SIGNAL','PERSIST_SUPERVISOR_SIGNAL']);
const SYSTEM_CODES=new Set(['EACCES','EPERM','ENOENT','ENOTDIR','EISDIR','EINVAL','EIO','ENOSPC','EMFILE','ENFILE','ENOMEM','EAGAIN','EBUSY','EEXIST','EPIPE','ECONNRESET','ECONNREFUSED','ETIMEDOUT','ERR_INVALID_ARG_TYPE','ERR_INVALID_ARG_VALUE','ERR_OUT_OF_RANGE','ERR_CHILD_PROCESS_STDIO_MAXBUFFER','ERR_STREAM_DESTROYED']);
const BRIDGE_CODES=new Set(['APP_SERVER_RPC_ERROR','FIXED_CODEX_PIN_OR_ARGUMENTS_REQUIRED','CLI_ENTITY_SHELL_PIN_MISMATCH','CLI_PROCESS_PATH_UNAVAILABLE','CLI_CHILD_ENV_OPTIONS_CONFLICT','INTERACTIVE_EXPECTED_USER_SESSION_REQUIRED','CHILD_GENERATION_NOT_PROVEN','CHILD_GENERATION_CHANGED','PROCESS_IDENTITY_NOT_PROVEN','INITIALIZATION_CONNECTION_LOST','AUXILIARY_PIN_MISMATCH','APPROVED_AUXILIARY_PIN_MISMATCH','DIRECT_CONNECTOR_MUST_BE_DISABLED','RPC_TIMEOUT_UNKNOWN','TRANSPORT_LOST_UNKNOWN','DIAGNOSTIC_WRITE_FAILED']);
const SIGNALS=new Set(['SIGINT','SIGTERM','SIGKILL','SIGABRT','SIGSEGV','SIGBREAK','SIGHUP']);
const SYSCALLS=new Set(['spawn','open','read','write','stat','lstat','access','rename','fsync','close','mkdir']);
const TYPES=new Set(['Error','TypeError','RangeError','SyntaxError','AggregateError','URIError','ReferenceError','EvalError']);
const ownValue=(object,key)=>{try{return Object.getOwnPropertyDescriptor(object??{},key)?.value;}catch{return undefined;}};
const integer=value=>Number.isSafeInteger(value)?value:null;
export function startupErrorProjection(error){
  const code=ownValue(error,'code'),message=ownValue(error,'message'),name=ownValue(error,'name');
  let type=TYPES.has(name)?name:null;
  if(!type)for(const ctor of [TypeError,RangeError,SyntaxError,AggregateError,URIError,ReferenceError,EvalError,Error]){try{if(error instanceof ctor){type=ctor.name;break;}}catch{}}
  return {error_type:type,system_code:SYSTEM_CODES.has(code)?code:null,
    bridge_code:BRIDGE_CODES.has(code)?code:BRIDGE_CODES.has(message)?message:null,
    errno:integer(ownValue(error,'errno')),syscall:SYSCALLS.has(ownValue(error,'syscall'))?ownValue(error,'syscall'):null,
    native_rpc_code:integer(ownValue(error,'rpcCode'))};
}

export class StartupDiagnostics {
  #rows=[];#pid=null;#spawnObserved=false;#sinkFailures=0;#sinkError=null;#publish;#role;
  constructor(role,publish=()=>{}){if(!Object.hasOwn(MODES,role))throw Error('FIXED_STARTUP_DIAGNOSTIC_ROLE_REQUIRED');this.#role=role;this.#publish=publish;}
  child(child,spawnObserved=false){const pid=ownValue(child,'pid');if(Number.isSafeInteger(pid)&&pid>0)this.#pid=pid;if(spawnObserved)this.#spawnObserved=true;}
  record(stage,error,{exit_code=null,signal=null}={}){
    const row={schema:1,at:new Date().toISOString(),stage:STAGES.has(stage)?stage:'STAGE_NOT_CLASSIFIED',role:this.#role,
      expected_program:{path:CLI.path,version:CLI.version,sha256:CLI.sha256,source:'FIXED_CONFIG_NOT_RUNTIME_ATTESTATION'},
      creation_parameters:structuredClone(MODES[this.#role]),pid_from_owned_child:this.#pid,spawn_event_observed:this.#spawnObserved,
      ...startupErrorProjection(error),exit_code:integer(exit_code),signal:SIGNALS.has(signal)?signal:null,
      command_arguments_retained:false,environment_retained:false,error_message_retained:false,raw_stderr_retained:false};
    this.#rows.push(row);if(this.#rows.length>16)this.#rows.shift();
    // Copy before handing to any sink; diagnostic failures never replace the primary failure.
    try{if(this.#publish(structuredClone(row))===false)throw Error('DIAGNOSTIC_WRITE_FAILED');}
    catch(e){this.#sinkFailures++;this.#sinkError=startupErrorProjection(e);}
    return structuredClone(row);
  }
  snapshot(){return structuredClone({schema:1,observations:this.#rows,sink_failures:this.#sinkFailures,last_sink_error:this.#sinkError,authority:'DIAGNOSTIC_ONLY_NOT_PERMISSION_OR_RETRY_RECEIPT'});}
}

export function observeStartupChild(child,diagnostics){
  diagnostics.child(child);
  child.once('spawn',()=>diagnostics.child(child,true));
  child.once('error',error=>diagnostics.record('SPAWN_EVENT_ERROR',error));
  child.once('exit',(code,signal)=>{if(code!==0)diagnostics.record('OWNED_PROCESS_EXIT',null,{exit_code:code,signal});});
  return child;
}
