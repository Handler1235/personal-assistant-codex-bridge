import {spawn,execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {EventEmitter} from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import {PassThrough,Transform,Writable} from 'node:stream';
import {CLI} from './config.mjs';

export const WORKLOAD = Object.freeze({
  path:'C:/Program Files/ExampleBridge Direct Codex/runtime/workload/DirectWorkload.exe',
  sha256:'797144526df515713dffa6bed3e19f5d7804b3735cd3c55b497eb99345810858'
});
function check(ok,code){if(!ok)throw Error(code);}
function pinned(){
  check(createHash('sha256').update(fs.readFileSync(WORKLOAD.path)).digest('hex')===WORKLOAD.sha256,'FIXED_WORKLOAD_PIN_MISMATCH');
}
export function assertOrdinaryConsoleOwner(birth){
  pinned();
  const text=execFileSync(WORKLOAD.path,['--ordinary-owner'],{cwd:path.dirname(CLI.path),windowsHide:true,encoding:'utf8',maxBuffer:2048});
  check(text.trim()===String(process.pid)+' '+birth,'ORDINARY_CONSOLE_OWNER_UNVERIFIED');
}

// Only bytes in a D frame are the official CLI's stderr. S and E are independently
// checked kernel observations from the pinned relay. An exit of the relay alone is insufficient.
class Wire extends Transform{
  constructor(onStart){super();this.onStart=onStart;this.pending=Buffer.alloc(0);this.left=0;this.owned=null;this.terminal=null;this.failed=null;}
  _transform(chunk,enc,done){
    try{
      let input=this.pending.length?Buffer.concat([this.pending,chunk]):chunk;
      this.pending=Buffer.alloc(0);
      while(input.length){
        if(this.left){const n=Math.min(this.left,input.length);this.push(input.subarray(0,n));this.left-=n;input=input.subarray(n);continue;}
        check(!this.terminal&&!this.failed,'WORKLOAD_TRAILING_FRAME');
        const at=input.indexOf(10);
        if(at<0){check(input.length<=180,'WORKLOAD_HEADER_LIMIT');this.pending=Buffer.from(input);break;}
        check(at>0&&at<=180,'WORKLOAD_HEADER_LIMIT');
        const header=input.subarray(0,at);check(header.every(c=>c>=32&&c<=126),'WORKLOAD_HEADER_ENCODING');
        const line=header.toString('ascii');input=input.subarray(at+1);
        let m;
        if((m=/^R1 S ([1-9]\d{0,9}) ([1-9]\d{0,18}) ([1-9]\d{0,9}) ([1-9]\d{0,18})$/.exec(line))){
          check(!this.owned&&m[1]!==m[3]&&Number(m[1])<=0xffffffff&&Number(m[3])<=0xffffffff&&BigInt(m[2])>=BigInt(m[4]),'WORKLOAD_DUPLICATE_OR_INVALID_START');
          this.owned=Object.freeze({pid:Number(m[1]),started_ticks:m[2],worker_pid:Number(m[3]),worker_ticks:m[4]});this.onStart(this.owned);
        }else if((m=/^R1 D ([1-9]\d{0,4})$/.exec(line))){
          check(this.owned&&Number(m[1])<=16384,'WORKLOAD_STDERR_FRAME');this.left=Number(m[1]);
        }else if((m=/^R1 E ([1-9]\d{0,9}) ([1-9]\d{0,18}) (0|[1-9]\d{0,9})$/.exec(line))){
          check(this.owned?.pid===Number(m[1])&&this.owned?.started_ticks===m[2]&&Number(m[3])<=0xffffffff,'WORKLOAD_EXIT_BINDING');
          this.terminal={exit:Number(m[3])};
        }else if((m=/^R1 F ([A-Z_0-9]{1,80}) ([0-9]{1,10}) (BEFORE_CLI_CREATE|UNKNOWN)$/.exec(line))){
          check(!this.owned||m[3]==='UNKNOWN','WORKLOAD_FAILURE_ORDER');
          check(Number(m[2])<=0xffffffff,'WORKLOAD_INVALID_NATIVE_ERROR');
          this.failed={stage:m[1],winerror:Number(m[2]),outcome:m[3]};
        }else{throw Error('WORKLOAD_UNKNOWN_CONTROL');}
      }
      done();
    }catch(e){done(e);}
  }
  _flush(done){done(this.left||this.pending.length||(!this.terminal&&!this.failed)?Error('WORKLOAD_EOF_UNVERIFIED'):undefined);}
}

export function childFromWorkloadRelay(raw){
  const child=new EventEmitter(), binds=[];
  let admit,reject,broken=false,closed=false,decoded=false,code=null,signal=null;
  const ready=new Promise((a,r)=>{admit=a;reject=r;});ready.catch(()=>{});
  child.pid=undefined;child.startedTicks=undefined;child.workloadOutcome='UNKNOWN';
  child.stdout=new PassThrough();
  child.whenOwned=fn=>{if(child.pid)fn();else binds.push(fn);};
  child.readyForInitialize=ready;
  const fail=err=>{
    if(broken)return;broken=true;reject(err);
    raw.stdin.end();raw.stdout.resume();child.stdout.end();child.emit('error',err);
  };
  const wire=child.stderr=new Wire(identity=>{
    if(broken)throw Error('WORKLOAD_LATE_OWNERSHIP_UNKNOWN');
    child.pid=identity.pid;child.startedTicks=identity.started_ticks;child.workloadIdentity=identity;
    for(const fn of binds)fn();
    child.emit('spawn');raw.stdout.pipe(child.stdout);admit();
  });
  child.stdin=new Writable({
    write(data,encoding,cb){ready.then(()=>raw.stdin.write(data,encoding,cb),cb);},
    final(cb){ready.then(()=>raw.stdin.end(cb),cb);}
  });
  const finish=()=>{
    if(!closed||!decoded||broken)return;
    if(wire.failed){
      if(!signal&&code===75)child.workloadOutcome=wire.failed.outcome;
      const err=Error('WORKLOAD_'+wire.failed.stage);err.winerror=wire.failed.winerror;fail(err);return;
    }
    if(signal||code===null||!wire.terminal||(code>>>0)!==wire.terminal.exit){fail(Error('WORKLOAD_EXIT_UNVERIFIED'));return;}
    child.workloadOutcome='OWNED_EXIT_OBSERVED';child.emit('exit',code,null);
  };
  wire.on('error',fail);wire.once('finish',()=>{decoded=true;finish();});
  raw.once('error',e=>{if(!raw.pid)child.workloadOutcome='BEFORE_CLI_CREATE';fail(e);});
  raw.stdin.on('error',fail);raw.stdout.on('error',fail);raw.stderr.on('error',fail);
  raw.once('close',(c,s)=>{closed=true;code=c;signal=s;finish();});
  const timer=setTimeout(()=>fail(Error('WORKLOAD_OWNERSHIP_TIMEOUT_UNKNOWN')),45000);
  timer.unref();ready.then(()=>clearTimeout(timer),()=>clearTimeout(timer));
  raw.stderr.pipe(wire);
  return child;
}

// Start the fixed PowerShell validator on the ordinary desktop. The broker constructs
// the entire command itself and reports the helper's observed birth and exit.
export function startOrdinaryConsoleHelper(root,ticket,done){
  pinned();
  const args=['console-start',path.win32.resolve(root),ticket.kind,ticket.instance_id,ticket.request_id,ticket.generation_id];
  const relay=spawn(WORKLOAD.path,args,{cwd:path.dirname(WORKLOAD.path),stdio:['pipe','pipe','pipe'],windowsHide:true,shell:false});
  const child=childFromWorkloadRelay(relay);
  let settled=false,exit=null,ended=0;
  const stdout=[],stderr=[];
  function finish(error){
    if(settled)return;
    settled=true;
    clearTimeout(timer);
    done(error,Buffer.concat(stdout),Buffer.concat(stderr));
  }
  function complete(){
    if(exit===null||ended!==2)return;
    const error=exit===0?null:Object.assign(Error('FIXED_HELPER_FAILED'),{code:exit});
    finish(error);
  }
  const timer=setTimeout(()=>finish(Error('CONSOLE_HELPER_OUTCOME_UNKNOWN')),30000);
  for(const [stream,target] of [[child.stdout,stdout],[child.stderr,stderr]]){
    let bytes=0;
    stream.on('data',part=>{
      if(settled)return;
      bytes+=part.length;
      if(bytes>65536)finish(Error('CONSOLE_HELPER_OUTPUT_LIMIT'));
      else target.push(Buffer.from(part));
    });
    stream.once('end',()=>{ended++;complete();});
  }
  child.on('error',finish);
  child.stdin.on('error',finish);
  child.once('exit',code=>{exit=code;complete();});
  child.stdin.end();
  return child;
}

export function spawnOrdinaryApp(exe,args,options){
  try{
    check(exe===CLI.path&&Array.isArray(args)&&args[0]==='app-server'&&typeof options?.cwd==='string','FIXED_WORKLOAD_ENTRY_REQUIRED');
    pinned();
  }catch(error){error.workloadOutcome='BEFORE_CLI_CREATE';throw error;}
  const kind=args[1]==='proxy'?'proxy':'stdio';
  const relay=spawn(WORKLOAD.path,[kind,options.cwd,...args],{cwd:path.dirname(CLI.path),stdio:['pipe','pipe','pipe'],windowsHide:true,shell:false});
  return childFromWorkloadRelay(relay);
}
