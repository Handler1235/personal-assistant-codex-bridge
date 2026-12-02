"""Approved Windows observations and the one original native launch; no signal/kill/service APIs."""
import os,json,ctypes as C,ctypes.wintypes as W,subprocess,threading,time,hashlib,re,stat,datetime
from contextlib import contextmanager
from pathlib import Path
import urllib.request,urllib.parse
from adoption import need,Rejected,fingerprint,read_json,write_new,safe,now,ROOT,HERE,TARGET_VERSION,TARGET_SHA
from diagnostics import diagnostic_scope,trace_call,step

NODE='C:/Program Files/nodejs/node.exe'
NODE_SHA='5baa14736f1fe5942ec6ef4fa8d0cfa372e953f54283d0231cd6c507016f8aa2'
NATIVE='C:/BridgeExample/workspace/user-host/runtime-r130-recovery/tunnel-client.exe'
NATIVE_SHA='499d68c734734352fe8c5e280892382d07cd52000026d1cf4795aeac6c574428'
PROFILE='C:/BridgeExample/workspace/connection-run-r77/user-host.yaml'
CWD='C:/BridgeExample/workspace/connection-run-r77'
BINDING=ROOT/'revision-r9-review-repair-20261105-01/activation-24/FORMAL_LAUNCH_BINDING_01227_R4_NOT_EXECUTED.json'
BINDING_SHA='efbf3ab745f5f38f0bf7e7cadbbecf38b932a9bc646513c16185d5fd3f0b4253'
CLI_SHA='5be3eb6d7b8a8ebbd87bb5172f070a8b3f01825fb136f86f3257c04688c0ee46'
SID='S-1-5-21-111111111-222222222-333333333-1001'
NT_OFFSET=504911232000000000
def dotnet_iso(ticks):
    n=int(ticks);need(n>0,'TIMESTAMP_INVALID');seconds,fraction=divmod(n,10000000)
    d=datetime.datetime(1,1,1,tzinfo=datetime.timezone.utc)+datetime.timedelta(seconds=seconds)
    return f'{d.year:04d}-{d.month:02d}-{d.day:02d}T{d.hour:02d}:{d.minute:02d}:{d.second:02d}.{fraction//10000:03d}Z'
ALLOW_ENV=['SystemDrive','SystemRoot','WINDIR','ComSpec','COMPUTERNAME','USERPROFILE','HOME','APPDATA','LOCALAPPDATA','ProgramFiles','ProgramFiles(x86)','ProgramData','TEMP','TMP','PATHEXT','PATH','BROWSER_USE_ACCESS_EXECUTOR_ID','BROWSER_USE_ACCESS_PIPE_PATH','BROWSER_USE_ACCESS_VERIFYING_IDENTITY','CODEX_WINDOWS_REGISTERED_CORE','SANDBOX_PACKAGE_FAMILY','ELECTRON_RESOURCES_PATH']
CORE=['CODEX_WINDOWS_REGISTERED_CORE','SANDBOX_PACKAGE_FAMILY','ELECTRON_RESOURCES_PATH']
def environment(source,aux):
    drive=source.get('SystemDrive');need(isinstance(drive,str)and drive.strip()and '\0'not in drive,'SYSTEMDRIVE_INVALID_NOT_STARTED');drive.encode('utf-16-le',errors='strict')
    value={k:source[k]for k in ALLOW_ENV if k in source}
    value.update(CODEX_HOME='C:/Users/ExampleUser/.codex',TUNNEL_CLIENT_CODEX_APP_SERVER_CMD=aux['command'],TUNNEL_CLIENT_CODEX_APP_SERVER_ARGS=' '.join(aux['args']),TUNNEL_CLIENT_CODEX_APP_SERVER_CWD=aux['cwd'])
    for k in CORE:need((k in value)==(k in source)and value.get(k)==source.get(k),'CORE_MARKER_CHANGE')
    return value
class RedactedStream:
    TYPES=('Error','TypeError','RangeError','ReferenceError','SyntaxError')
    CODES={'EACCES','EPERM','ENOENT','EIO','ENOSPC','EPIPE','ECONNRESET','ETIMEDOUT','POWERSHELL_BINARY_CHANGED','DIRECT_CONNECTOR_MUST_BE_DISABLED','AUXILIARY_DECLARATION_POLICY_CHANGED'}
    def __init__(self):self.bytes=0;self.codes=set();self.types=set();self.eof=False;self.error_type=None;self._carry='';self._lock=threading.Lock()
    def feed(self,b):
        with self._lock:
            self.bytes+=len(b);s=self._carry+b.decode('utf-8','replace')
            words=set(re.findall(r'\b[A-Za-z_][A-Za-z0-9_]*\b',s));self.codes.update(words&self.CODES);self.types.update(words&set(self.TYPES));self._carry=s[-256:]
    def pump(self,stream):
        try:
            for b in iter(lambda:stream.read1(4096),b''):self.feed(b)
            self.eof=True
        except BaseException as e:self.error_type=type(e).__name__
        finally:self._carry=''
    def view(self):
        with self._lock:return{'bytes':self.bytes,'known_error_types':sorted(self.types),'known_codes':sorted(self.codes),'eof':self.eof,'read_error_type':self.error_type,'raw_content_stored':False,'raw_content_hash_stored':False,'arguments_environment_account_payload_stored':False}
class Windows:
    def __init__(self):
        need(os.name=='nt','WINDOWS_REQUIRED');self.k=trace_call('ctypes.WinDLL',['LOAD_RUNTIME_LIBRARY'],C.WinDLL,'kernel32',use_last_error=True,object_category='SYSTEM_RUNTIME');self.a=trace_call('ctypes.WinDLL',['LOAD_RUNTIME_LIBRARY'],C.WinDLL,'advapi32',use_last_error=True,object_category='SYSTEM_RUNTIME');self.nt=trace_call('ctypes.WinDLL',['LOAD_RUNTIME_LIBRARY'],C.WinDLL,'ntdll',object_category='SYSTEM_RUNTIME')
        k=self.k;a=self.a
        signatures=[(k,'OpenProcess',W.HANDLE,[W.DWORD,W.BOOL,W.DWORD]),(k,'CloseHandle',W.BOOL,[W.HANDLE]),(k,'WaitForSingleObject',W.DWORD,[W.HANDLE,W.DWORD]),(k,'GetProcessTimes',W.BOOL,[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)]),(k,'ProcessIdToSessionId',W.BOOL,[W.DWORD,C.POINTER(W.DWORD)]),(k,'QueryFullProcessImageNameW',W.BOOL,[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]),(a,'OpenProcessToken',W.BOOL,[W.HANDLE,W.DWORD,C.POINTER(W.HANDLE)]),(a,'GetTokenInformation',W.BOOL,[W.HANDLE,C.c_int,C.c_void_p,W.DWORD,C.POINTER(W.DWORD)]),(a,'ConvertSidToStringSidW',W.BOOL,[C.c_void_p,C.POINTER(W.LPWSTR)]),(k,'LocalFree',C.c_void_p,[C.c_void_p]),(k,'CreateMutexW',W.HANDLE,[C.c_void_p,W.BOOL,W.LPCWSTR]),(k,'ReleaseMutex',W.BOOL,[W.HANDLE]),(k,'CreateFileW',W.HANDLE,[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE]),(k,'MoveFileExW',W.BOOL,[W.LPCWSTR,W.LPCWSTR,W.DWORD]),(k,'CreateToolhelp32Snapshot',W.HANDLE,[W.DWORD,W.DWORD])]
        for lib,name,rest,args in signatures:getattr(lib,name).restype=rest;getattr(lib,name).argtypes=args
        self.k.GetComputerNameW.argtypes=[W.LPWSTR,C.POINTER(W.DWORD)];self.k.GetComputerNameW.restype=W.BOOL
        self.nt.NtQuerySystemInformation.argtypes=[C.c_int,C.c_void_p,W.ULONG,C.POINTER(W.ULONG)];self.nt.NtQuerySystemInformation.restype=C.c_long
        self.invalid=C.c_void_p(-1).value
    def process(self,pid,full=False):
        with diagnostic_scope(api='OpenProcess',object_category='PROCESS',pid=pid,requested_access=['PROCESS_QUERY_LIMITED_INFORMATION','SYNCHRONIZE'],access_mask=0x1000|0x100000):
            h=self.k.OpenProcess(0x1000|0x100000,False,pid)
            if not h:
                code=C.get_last_error()
                if code==87:return{'pid':pid,'state':'ABSENT'}
                raise C.WinError(code)
        try:
            times=[W.FILETIME()for _ in range(4)]
            with diagnostic_scope(api='GetProcessTimes',object_category='PROCESS',pid=pid,requested_access=['PROCESS_QUERY_LIMITED_INFORMATION']):
                if not self.k.GetProcessTimes(h,*[C.byref(x)for x in times]):raise C.WinError(C.get_last_error())
            t=times[0];ticks=str(((t.dwHighDateTime<<32)|t.dwLowDateTime)+NT_OFFSET);r={'pid':pid,'state':'PRESENT','started_ticks':ticks,'started_at':dotnet_iso(ticks),'exited':trace_call('WaitForSingleObject',['WAIT_SYNCHRONIZE'],self.k.WaitForSingleObject,h,0,object_category='PROCESS',pid=pid)==0}
            if full:
                buf=C.create_unicode_buffer(32768);n=W.DWORD(len(buf));session=W.DWORD()
                with diagnostic_scope(api='QueryFullProcessImageNameW',object_category='PROCESS',pid=pid,requested_access=['QUERY_IMAGE','PROCESS_QUERY_LIMITED_INFORMATION']):
                    if not self.k.QueryFullProcessImageNameW(h,0,buf,C.byref(n)):raise C.WinError(C.get_last_error())
                with diagnostic_scope(api='ProcessIdToSessionId',object_category='PROCESS',pid=pid,requested_access=['QUERY_SESSION']):
                    if not self.k.ProcessIdToSessionId(pid,C.byref(session)):raise C.WinError(C.get_last_error())
                token=W.HANDLE()
                with diagnostic_scope(api='OpenProcessToken',object_category='PROCESS_TOKEN',pid=pid,requested_access=['TOKEN_QUERY'],access_mask=8):
                    if not self.a.OpenProcessToken(h,8,C.byref(token)):raise C.WinError(C.get_last_error())
                try:
                    size=W.DWORD();trace_call('GetTokenInformation',['TOKEN_QUERY'],self.a.GetTokenInformation,token,1,None,0,C.byref(size),object_category='PROCESS_TOKEN',pid=pid);raw=C.create_string_buffer(size.value)
                    with diagnostic_scope(api='GetTokenInformation',object_category='PROCESS_TOKEN',pid=pid,requested_access=['TOKEN_QUERY']):
                        if not self.a.GetTokenInformation(token,1,raw,size,C.byref(size)):raise C.WinError(C.get_last_error())
                    text=W.LPWSTR();sid=C.cast(raw,C.POINTER(C.c_void_p))[0]
                    with diagnostic_scope(api='ConvertSidToStringSidW',object_category='PROCESS_TOKEN',pid=pid,requested_access=['TOKEN_QUERY']):
                        if not self.a.ConvertSidToStringSidW(sid,C.byref(text)):raise C.WinError(C.get_last_error())
                    try:owner=text.value
                    finally:self.k.LocalFree(C.cast(text,C.c_void_p))
                finally:self.k.CloseHandle(token)
                r.update(executable=buf.value,session_id=session.value,user_sid=owner)
            return r
        finally:self.k.CloseHandle(h)
    def actor(self):
        r=self.process(os.getpid(),True);need(r['user_sid']==SID and r['session_id']>0,'EXPECTED_INTERACTIVE_OWNER_REQUIRED')
        buf=C.create_unicode_buffer(256);n=W.DWORD(len(buf))
        with diagnostic_scope(api='GetComputerNameW',object_category='MACHINE_METADATA',requested_access=['READ_METADATA'])as d:
            ok=self.k.GetComputerNameW(buf,C.byref(n))
            if not ok:d['native_error']=C.get_last_error()
            need(ok and buf.value.casefold()=='EXAMPLE-DESKTOP'.casefold(),'WRONG_COMPUTER')
        return r
    def boot(self):
        class TOD(C.Structure):_fields_=[('BootTime',C.c_longlong),('CurrentTime',C.c_longlong),('TimeZoneBias',C.c_longlong),('TimeZoneId',W.ULONG),('Reserved',W.ULONG),('BootTimeBias',C.c_ulonglong),('SleepTimeBias',C.c_ulonglong)]
        v=TOD();n=W.ULONG()
        with diagnostic_scope(api='NtQuerySystemInformation',object_category='KERNEL_BOOT_INFO',requested_access=['QUERY_KERNEL_BOOT'])as d:
            status=self.nt.NtQuerySystemInformation(3,C.byref(v),C.sizeof(v),C.byref(n));d['native_status']=status
            need(status==0,'KERNEL_BOOT_QUERY_FAILED')
        return{'source':'NT_KERNEL_BOOT_PROCESS_TIMES','boot_ticks':str(v.BootTime+NT_OFFSET),'boot_at':dotnet_iso(v.BootTime+NT_OFFSET),'observed_ticks':str(v.CurrentTime+NT_OFFSET),'observed_at':dotnet_iso(v.CurrentTime+NT_OFFSET)}
    def table(self):
        class PE(C.Structure):_fields_=[('dwSize',W.DWORD),('cntUsage',W.DWORD),('th32ProcessID',W.DWORD),('th32DefaultHeapID',C.c_size_t),('th32ModuleID',W.DWORD),('cntThreads',W.DWORD),('th32ParentProcessID',W.DWORD),('pcPriClassBase',W.LONG),('dwFlags',W.DWORD),('szExeFile',W.WCHAR*260)]
        self.k.Process32FirstW.argtypes=[W.HANDLE,C.POINTER(PE)];self.k.Process32FirstW.restype=W.BOOL;self.k.Process32NextW.argtypes=[W.HANDLE,C.POINTER(PE)];self.k.Process32NextW.restype=W.BOOL
        with diagnostic_scope(api='CreateToolhelp32Snapshot',object_category='PROCESS_TABLE',requested_access=['ENUMERATE_PROCESSES'])as d:
            h=self.k.CreateToolhelp32Snapshot(2,0)
            if h==self.invalid:d['native_error']=C.get_last_error()
            need(h!=self.invalid,'PROCESS_TABLE_FAILED')
        out={}
        try:
            v=PE();v.dwSize=C.sizeof(v);api='Process32FirstW';ok=trace_call(api,['ENUMERATE_PROCESSES'],self.k.Process32FirstW,h,C.byref(v),object_category='PROCESS_TABLE')
            while ok:
                out[v.th32ProcessID]={'pid':v.th32ProcessID,'parent_pid':v.th32ParentProcessID,'name':v.szExeFile};api='Process32NextW';ok=trace_call(api,['ENUMERATE_PROCESSES'],self.k.Process32NextW,h,C.byref(v),object_category='PROCESS_TABLE')
            with diagnostic_scope(api=api,object_category='PROCESS_TABLE',requested_access=['ENUMERATE_PROCESSES'])as d:
                code=C.get_last_error();d['native_error']=code;need(code in[0,18],'PROCESS_TABLE_INCOMPLETE')
            return out
        finally:self.k.CloseHandle(h)
    def no_live_native(self):
        for pid,r in self.table().items():
            if r['name'].casefold()!='tunnel-client.exe':continue
            p=self.process(pid,True)
            if p['state']=='PRESENT'and p.get('executable','').replace('\\','/').casefold()==NATIVE.casefold():need(p['exited'],'LIVE_OTHER_DIRECT_NATIVE')
    @contextmanager
    def exclusive(self):
        actor=step('EXCLUSIVE_ACTOR_IDENTITY',self.actor);name='Local\\R131C45Recovery-'+hashlib.sha256((str(ROOT).casefold()+'|'+actor['user_sid']).encode()).hexdigest()[:32]
        with diagnostic_scope(substage='EXCLUSIVE_MUTEX',api='CreateMutexW',object_category='RECOVERY_MUTEX',requested_access=['CREATE_OR_OPEN_MUTEX'])as d:
            h=self.k.CreateMutexW(None,False,name)
            if not h:d['native_error']=C.get_last_error()
            need(h,'MUTEX_CREATE_FAILED')
        owned=False
        try:
            with diagnostic_scope(substage='EXCLUSIVE_MUTEX',api='WaitForSingleObject',object_category='RECOVERY_MUTEX',requested_access=['WAIT_SYNCHRONIZE'])as d:
                result=self.k.WaitForSingleObject(h,0);owned=result in[0,128];d['native_status']=result
                if result==0xFFFFFFFF:d['native_error']=C.get_last_error()
                need(result==0,'RECOVERY_MUTEX_BUSY_OR_ABANDONED')
            yield
        finally:
            selection=getattr(self,'_normal_selection',None)
            if selection is not None:selection.close();self._normal_selection=None
            if owned:self.k.ReleaseMutex(h)
            self.k.CloseHandle(h)
    @contextmanager
    def old_lock_lease(self,p):
        with diagnostic_scope(substage='OLD_LOCK_LEASE',object_category='ROOT_OWNER_LOCK'):
            safe(p)
            with diagnostic_scope(api='CreateFileW',object_category='ROOT_OWNER_LOCK',requested_access=['GENERIC_READ','OPEN_EXISTING','OPEN_REPARSE_POINT','FILE_SHARE_READ','FILE_SHARE_DELETE'],access_mask=0x80000000):
                h=self.k.CreateFileW(str(p),0x80000000,1|4,None,3,0x00200000,None)
                if h==self.invalid:raise C.WinError(C.get_last_error())
        try:yield
        finally:self.k.CloseHandle(h)
    def move_no_replace(self,a,b):
        safe(a);safe(b,True);need(not Path(b).exists(),'DESTINATION_EXISTS')
        if not self.k.MoveFileExW(str(a),str(b),8):raise C.WinError(C.get_last_error())
    def replace(self,a,b):safe(a);safe(b,True);os.replace(a,b)
    def profile_reference(self):
        with diagnostic_scope(object_category='PROFILE_METADATA'):
            f=safe(PROFILE);s=trace_call('pathlib.stat',['READ_METADATA'],f.stat);need(stat.S_ISREG(s.st_mode),'PROFILE_FILE_REQUIRED');return{'path':str(f),'file_id':str(s.st_ino),'bytes':s.st_size,'mtime_ns':s.st_mtime_ns,'content_read':False,'content_hashed':False}
    def registered_startup(self,owner):
        # Resolve original records at the actual window, then match the real root lock.
        # These pins identify metadata sources, never current process facts or permission.
        p=ROOT/'evidence/direct-c40-adoption-20261111-01'
        need(fingerprint(p/'EVIDENCE_MANIFEST.json')['sha256']=='352274e3dc37d3a2ec41f71eba8299e6d828bf5bec25d118131eee4bfa081d67','STARTUP_SOURCE_INDEX_CHANGED')
        need(fingerprint(p/'RECOVERY_READY.json')['sha256']=='89879aa574ff71b0a5e666fcfc252249ca4a42eca1159b1897bfc6daccffe482','REGISTERED_STARTUP_SOURCE_CHANGED')
        need(fingerprint(p/'START_SOURCE_IDENTITY.json')['sha256']=='21d8c2db8ade108cea06262c915be367d60feea4da2e264c4fde2ccd414bf65d','STARTUP_IDENTITY_SOURCE_CHANGED')
        ready=read_json(p/'RECOVERY_READY.json');source=read_json(p/'START_SOURCE_IDENTITY.json')
        need(ready['runtime_version']=='0.12.35-r131-system-powershell-compat-candidate.1'and ready['source_manifest_sha256']=='f3190e191055f2754dac0606096c7ecfb8632477329e645d5a34a7b5028ed1db','REGISTERED_STARTUP_VERSION_MISMATCH')
        need((ready['host']['pid'],ready['host']['started_ticks'])==(owner['pid'],owner['started_ticks']),'REGISTERED_OWNER_MISMATCH_NEEDS_ACTUAL_SOURCE')
        need(self.profile_reference()==source['profile_reference'],'REGISTERED_PROFILE_REFERENCE_CHANGED')
        return[{**ready[k],'source':'registered_startup.'+k}for k in ['native','launcher']]
    def node(self,mode,payload=None):
        need(fingerprint(NODE)['sha256']==NODE_SHA,'NODE_PIN_CHANGED')
        v=trace_call('subprocess.run',['EXECUTE_VALIDATOR'],subprocess.run,[NODE,str(HERE/'state_audit.mjs'),mode],input=json.dumps(payload).encode()if payload else None,capture_output=True,object_category='READONLY_NODE_VALIDATOR')
        # Raw stderr is never exposed or persisted by the wrapper.
        try:value=json.loads(v.stdout)
        except (ValueError,UnicodeError):raise Rejected('C45_VALIDATOR_REPLY_UNREADABLE')
        if v.returncode:
            code=value.get('code');raise Rejected('C45_VALIDATOR_'+code if isinstance(code,str)and re.fullmatch('[A-Z][A-Z0-9_]{0,99}',code)else'C45_NODE_VALIDATOR_REJECTED')
        need('error'not in value,'C45_NODE_VALIDATOR_FAILED');return value
    def audit_state(self,state):need(Path(state)==ROOT/'candidate/state','FIXED_STATE_ROOT_REQUIRED');return self.node('state')
    def validate_release(self,target,formal,installed):return self.node('validate',{'target':str(target),'formal':str(formal)})
    def start_role_precheck(self):
        from normal_launch import maintenance_roles
        return maintenance_roles(self)
    def start_preflight(self,formal,folder,baseline):
        need(fingerprint(BINDING)['sha256']==BINDING_SHA,'LAUNCH_DECLARATION_CHANGED');binding=read_json(BINDING)
        need(binding['program']==NATIVE and binding['cwd']==CWD,'FIXED_NATIVE_ENTRY_CHANGED')
        need(binding['argv'][binding['argv'].index('--profile-file')+1]==PROFILE,'FIXED_PROFILE_CHANGED')
        for path,pin in [(NATIVE,NATIVE_SHA),(NODE,NODE_SHA)]:need(fingerprint(path)['sha256']==pin,'EXECUTABLE_PIN_CHANGED')
        from cli_source import resolve_cli
        cli=resolve_cli(binding['auxiliary_cli']['command'])
        binding['auxiliary_cli']['command']=cli['executable']
        need(self.profile_reference()==baseline['profile_reference'],'PROFILE_METADATA_CHANGED')
        settings=read_json(formal/'host.settings.json');actor=self.actor();need(settings['user_sid']==actor['user_sid']and settings['machine_id']=='example-host'and settings['install_root'].casefold()==str(formal).replace('\\','/').casefold(),'FORMAL_SETTINGS_MISMATCH')
        # Retain the exact checked values for this one invocation, rather than rereading an unbound declaration at dispatch.
        self._binding_verified=json.loads(json.dumps(binding));self._env_verified=environment(os.environ,binding['auxiliary_cli'])
        argv=[NATIVE,*binding['argv']];argv[argv.index('--health.url-file')+1]=str(folder/'native-health.url')
        value={'cli_source':cli,'at':now(),'program':NATIVE,'program_sha256':NATIVE_SHA,'argv_nonsecret_fixed_projection':argv,'cwd':CWD,'binding_sha256':BINDING_SHA,'profile_reference':baseline['profile_reference'],'environment_names':sorted(self._env_verified),'environment_values_retained':False,'Core_markers_preserved':True,'business_dispatches':0}
        selected=getattr(self,'_normal_selection',None)
        if selected is not None:value['administrator_launch']={'mechanical_actor':selected.actor,'administrator_runtime':selected.runtime,'method':selected.mode,'administrator_handles_explicitly_passed':False,'python_identity':fingerprint(__import__('sys').executable)}
        return value
    def passive(self,file):
        need(Path(file).stat().st_size<=256,'HEALTH_FILE_LIMIT');url=Path(file).read_text().strip();u=urllib.parse.urlsplit(url)
        need(u.scheme=='http'and u.hostname=='127.0.0.1'and u.port and not(u.username or u.password or u.query or u.fragment or u.path),'EXACT_LOOPBACK_HEALTH_REQUIRED')
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*_a,**_k):raise Rejected('LOCAL_REDIRECT_DENIED')
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        with opener.open(url+'/api/status',timeout=5)as r:b=r.read(1048577);need(r.status==200 and len(b)<=1048576,'PASSIVE_STATUS_FAILED')
        channels=[x for x in json.loads(b).get('channels',[])if x.get('name')=='main'and x.get('transport_kind')=='stdio'];need(len(channels)==1,'MAIN_CHANNEL_NOT_READY');d={x['key']:x['value']for x in channels[0].get('details',[])}
        with opener.open(url+'/readyz',timeout=5)as r:need(r.status==200,'READINESS_HTTP_FAILED');r.read(65536)
        return{k:d.get(k)for k in ['pid','started_ticks','native_channel_state','exit_confirmed']}
    def start_once(self,formal,folder,baseline,preserve):
        from normal_launch import separated_start
        return separated_start(self,formal,folder,baseline,preserve)
    def run_owned_runtime(self,formal,folder,baseline,preserve):
        from runtime_identity import TokenAPI,administrator
        roles=TokenAPI();runtime=getattr(self,'_runtime_identity',None);need(runtime is not None,'ADMINISTRATOR_PIPE_OWNER_REQUIRED');administrator(roles.current(),runtime)
        need(hasattr(self,'_binding_verified')and hasattr(self,'_env_verified'),'START_PREFLIGHT_REQUIRED')
        binding=self._binding_verified;argv=[NATIVE,*binding['argv']];argv[argv.index('--health.url-file')+1]=str(folder/'native-health.url')
        env=self._env_verified.copy();si=subprocess.STARTUPINFO();si.dwFlags|=subprocess.STARTF_USESHOWWINDOW;si.wShowWindow=0
        streams={k:RedactedStream()for k in ['stdout','stderr']};proc=None;failure=None;ready=False;pumps=[];native_token=None
        observation={'creation_state':'NOT_ATTEMPTED','pid':None,'started_ticks':None,'exit_status':'UNKNOWN','exit_code':None,'owned_wait':False}
        try:
            # Exactly one Popen. Any error leaves native.dispatch.json and start.claim.json in place.
            observation['creation_state']='CALL_PENDING'
            proc=subprocess.Popen(argv,cwd=CWD,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,startupinfo=si,creationflags=subprocess.CREATE_NEW_CONSOLE)
            observation.update(creation_state='CREATED',pid=proc.pid)
            for k in streams:
                t=threading.Thread(target=streams[k].pump,args=(getattr(proc,k),),daemon=True);t.start();pumps.append(t)
            native_token=roles.owned_popen(proc);observation['started_ticks']=native_token.get('started_ticks');administrator(native_token,runtime)
            native=self.process(proc.pid,True);need(native['state']=='PRESENT'and native['user_sid']==baseline['actor_account']['user_sid']and native['session_id']==baseline['actor_account']['session_id']and native['executable'].replace('\\','/').casefold()==NATIVE.casefold(),'NATIVE_IDENTITY_UNPROVEN')
            from normal_launch import bind_process_role
            bind_process_role(native,native_token)
            need(self.table().get(proc.pid,{}).get('parent_pid')==os.getpid(),'NATIVE_OWNERSHIP_MISMATCH')
            write_new(folder/'NATIVE_CREATED.json',{'native':native,'native_token':native_token,'runtime_launcher':runtime,'at':now(),'owned_Popen':True,'create_calls':1,'environment_names':sorted(env),'environment_values_stored':False,'core_markers_preserved':True})
            deadline=time.monotonic()+180
            while time.monotonic()<deadline:
                need(proc.poll()is None,'NATIVE_EXITED_BEFORE_READY')
                if all((formal/'state'/x).exists()for x in ['sessions.lock','host.identity.json','mcp-channel.json'])and (folder/'native-health.url').exists():
                    lock=read_json(formal/'state/sessions.lock');host=read_json(formal/'state/host.identity.json')
                    if(host.get('pid'),host.get('started_ticks'))==(baseline['owner']['pid'],baseline['owner']['started_ticks']):time.sleep(.1);continue
                    need(lock.get('owner')==host,'NEW_LOCK_IDENTITY_MISMATCH');actual=self.process(host['pid'],True)
                    need(actual.get('started_ticks')==host['started_ticks']and actual.get('executable','').replace('\\','/').casefold()==NODE.casefold()and actual.get('user_sid')==native['user_sid']and actual.get('session_id')==native['session_id']and self.table().get(host['pid'],{}).get('parent_pid')==native['pid'],'HOST_OWNERSHIP_OR_BIRTH_MISMATCH')
                    host_token=roles.known_descendant(host['pid'],host['started_ticks']);administrator(host_token,runtime)
                    bind_process_role(host,host_token)
                    try:d=self.passive(folder/'native-health.url')
                    except (urllib.error.URLError,TimeoutError):time.sleep(.25);continue
                    if d.get('exit_confirmed')=='true':raise Rejected('HOST_EXITED_BEFORE_READY')
                    if d.get('pid')!=str(host['pid'])or d.get('started_ticks')!=host['started_ticks']or d.get('native_channel_state')!='ONLINE':time.sleep(.25);continue
                    need(self.profile_reference()==baseline['profile_reference'],'PROFILE_CHANGED_DURING_START');preserved=preserve(folder,baseline)
                    from normal_launch import publish_runtime_fact
                    publish_runtime_fact(folder,'STARTED_READY.json',{'status':'LOCAL_READY_MAIN_CALLER_NOT_YET_VERIFIED','at':now(),'native':native,'host':host,'version':TARGET_VERSION,'source_manifest_sha256':TARGET_SHA,'passive':d,'preservation':preserved,'business_calls':0,'profile_content_read':False,'runtime_launcher':runtime,'launch_id':self._launch_id,'native_token':native_token,'host_token':host_token,'pipe_owner':'ADMINISTRATOR_RUNTIME_LAUNCHER'});ready=True;break
                time.sleep(.1)
            need(ready,'START_READINESS_TIMEOUT_UNKNOWN_NO_RETRY')
        except BaseException as e:
            from adoption import error_projection
            from diagnostics import add_secondary
            failure=e;partial=getattr(e,'_c46_process_observed',{});observation['started_ticks']=observation['started_ticks']or partial.get('started_ticks');e._c46_native_observation=observation
            try:write_new(folder/'STARTUP_FAILURE.json',{'status':'UNKNOWN_STOP_NO_RETRY','at':now(),'error':error_projection(e),'native_pid':proc.pid if proc else None,'already_dispatched_not_cancelled':observation['creation_state']!='NOT_ATTEMPTED','automatic_stop':False})
            except BaseException as secondary:add_secondary(e,secondary,'NATIVE_START_RECORD')
        finally:
            if proc is not None:
                # Keep the owning launcher and pipe readers alive. No automatic cancellation/termination.
                from diagnostics import add_secondary
                try:
                    code=proc.wait();observation.update(exit_status='EXITED',exit_code=code,owned_wait=True)
                except BaseException as secondary:
                    if failure is None:failure=secondary;failure._c46_native_observation=observation
                    else:add_secondary(failure,secondary,'NATIVE_EXIT_OBSERVATION')
                for t in pumps:
                    try:t.join(5)
                    except BaseException as secondary:
                        if failure is None:failure=secondary;failure._c46_native_observation=observation
                        else:add_secondary(failure,secondary,'NATIVE_STREAM_JOIN')
                if observation['exit_status']=='EXITED':
                    try:write_new(folder/'NATIVE_EXIT_OBSERVED.json',{'at':now(),'pid':proc.pid,'exit_code':observation['exit_code'],'owned_wait':True,'forced':False,'log_projection':{k:v.view()for k,v in streams.items()},'business_outcome_not_inferred':True})
                    except BaseException as secondary:
                        if failure is None:failure=secondary;failure._c46_native_observation=observation
                        else:add_secondary(failure,secondary,'NATIVE_EXIT_RECORD')
        if failure:raise failure
        return{'status':'NATIVE_LIFECYCLE_OBSERVED','ready_previously':ready,'business_calls':0}
