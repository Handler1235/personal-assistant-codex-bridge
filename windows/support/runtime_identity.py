"""Current/owned process token facts and one fixed normal launcher creation.
No foreign-token discovery, credentials, privilege adjustment or API fallback.
"""
import ctypes as C,ctypes.wintypes as W,os,subprocess,re,copy
from pathlib import Path
from adoption import need,Rejected
from diagnostics import diagnostic_scope,clean_token_validation,trace_call

QUERY=8;DUPLICATE=2;ASSIGN=1;NT_OFFSET=504911232000000000
class LUID(C.Structure):_fields_=[('LowPart',W.DWORD),('HighPart',W.LONG)]
class STATS(C.Structure):
    _fields_=[('TokenId',LUID),('AuthenticationId',LUID),('ExpirationTime',C.c_longlong),('TokenType',W.DWORD),('ImpersonationLevel',W.DWORD),('DynamicCharged',W.DWORD),('DynamicAvailable',W.DWORD),('GroupCount',W.DWORD),('PrivilegeCount',W.DWORD),('ModifiedId',LUID)]
class SID_ATTR(C.Structure):_fields_=[('Sid',C.c_void_p),('Attributes',W.DWORD)]
class GROUPS(C.Structure):_fields_=[('GroupCount',W.DWORD),('Groups',SID_ATTR*1)]
class STARTUPINFO(C.Structure):
    _fields_=[('cb',W.DWORD),('lpReserved',W.LPWSTR),('lpDesktop',W.LPWSTR),('lpTitle',W.LPWSTR),('dwX',W.DWORD),('dwY',W.DWORD),('dwXSize',W.DWORD),('dwYSize',W.DWORD),('dwXCountChars',W.DWORD),('dwYCountChars',W.DWORD),('dwFillAttribute',W.DWORD),('dwFlags',W.DWORD),('wShowWindow',W.WORD),('cbReserved2',W.WORD),('lpReserved2',C.POINTER(W.BYTE)),('hStdInput',W.HANDLE),('hStdOutput',W.HANDLE),('hStdError',W.HANDLE)]
class PI(C.Structure):_fields_=[('hProcess',W.HANDLE),('hThread',W.HANDLE),('dwProcessId',W.DWORD),('dwThreadId',W.DWORD)]

def _role(f,expected,stage,source):
    predicates={'FACTS_OBJECT':type(f)is dict};facts=f if type(f)is dict else {}
    ints=all(type(facts.get(k))is int for k in ['session_id','token_type','elevation_type','integrity_rid'])
    bools=all(type(facts.get(k))is bool for k in ['elevated','administrators_enabled','appcontainer','ui_access'])
    predicates.update(INTEGER_TYPES=ints,BOOLEAN_TYPES=bools)
    if ints and bools:
        predicates.update(TOKEN_KIND=facts['token_type']in([1,2]if source else[1]),SESSION_POSITIVE=facts['session_id']>0,ELEVATION_TYPE=facts['elevation_type']in[1,3],NOT_ELEVATED=not facts['elevated'],NO_ENABLED_ADMIN=not facts['administrators_enabled'],MEDIUM=facts['integrity_rid']==8192,NOT_APPCONTAINER=not facts['appcontainer'],NOT_UIACCESS=not facts['ui_access'])
    predicates.update(USER_ID_FORMAT=type(facts.get('user_sid'))is str and re.fullmatch('S-1-[0-9]+(?:-[0-9]+)+',facts['user_sid'])is not None,LOGON_ID_FORMAT=type(facts.get('authentication_id'))is str and re.fullmatch('[0-9a-f]{16}',facts['authentication_id'])is not None)
    if expected is not None:
        for key,label in [('user_sid','SAME_USER'),('session_id','SAME_SESSION'),('authentication_id','SAME_LOGON')]:
            if source and key=='authentication_id':continue
            predicates[label]=type(expected)is dict and key in facts and key in expected and type(facts[key])is type(expected[key])and facts[key]==expected[key]
    def check(condition,code):
        if not condition:
            e=Rejected(code);e._c46_token_validation=clean_token_validation({'stage':stage,'facts':facts,'predicates':predicates});raise e
    check(predicates['FACTS_OBJECT'],'TOKEN_FACTS_REQUIRED');check(ints and bools,'TOKEN_FACT_TYPE')
    check(all(predicates[k]for k in ['TOKEN_KIND','SESSION_POSITIVE','ELEVATION_TYPE','NOT_ELEVATED','NO_ENABLED_ADMIN','MEDIUM','NOT_APPCONTAINER','NOT_UIACCESS']),'ORDINARY_RUNTIME_TOKEN_REQUIRED')
    check(predicates['USER_ID_FORMAT']and predicates['LOGON_ID_FORMAT'],'TOKEN_IDENTITY_REQUIRED')
    check(all(predicates.get(k,True)for k in ['SAME_USER','SAME_SESSION','SAME_LOGON']),'RUNTIME_TOKEN_IDENTITY_MISMATCH')
    return f

def ordinary(f,expected=None,*,stage='ORDINARY_PRIMARY'):return _role(f,expected,stage,False)
def source_ordinary(f,expected,*,stage='SOURCE_ATTRIBUTES'):return _role(f,expected,stage,True)

def administrator(f,expected=None,*,stage='ADMIN_PRIMARY'):
    # Current approved interactive administrator, never SYSTEM or a borrowed token.
    facts=f if type(f)is dict else {};predicates={'FACTS_OBJECT':type(f)is dict}
    ints=all(type(facts.get(k))is int for k in ['session_id','token_type','elevation_type','integrity_rid'])
    bools=all(type(facts.get(k))is bool for k in ['elevated','administrators_enabled','appcontainer','ui_access'])
    predicates.update(INTEGER_TYPES=ints,BOOLEAN_TYPES=bools)
    if ints and bools:
        predicates.update(TOKEN_KIND=facts['token_type']==1,SESSION_POSITIVE=facts['session_id']>0,ELEVATION_TYPE=facts['elevation_type']in[1,2,3],IS_ELEVATED=facts['elevated'],ENABLED_ADMIN=facts['administrators_enabled'],HIGH_OR_ABOVE=facts['integrity_rid']>=12288,NOT_APPCONTAINER=not facts['appcontainer'],NOT_UIACCESS=not facts['ui_access'])
    predicates.update(USER_ID_FORMAT=type(facts.get('user_sid'))is str and re.fullmatch('S-1-[0-9]+(?:-[0-9]+)+',facts['user_sid'])is not None,LOGON_ID_FORMAT=type(facts.get('authentication_id'))is str and re.fullmatch('[0-9a-f]{16}',facts['authentication_id'])is not None,NOT_SYSTEM=facts.get('user_sid')not in['S-1-5-18','S-1-5-19','S-1-5-20'])
    if expected is not None:
        for key,label in [('user_sid','SAME_USER'),('session_id','SAME_SESSION'),('authentication_id','SAME_LOGON')]:
            predicates[label]=type(expected)is dict and key in facts and key in expected and type(facts[key])is type(expected[key])and facts[key]==expected[key]
    good=all(predicates.values())
    if not good:
        e=Rejected('CURRENT_INTERACTIVE_ADMINISTRATOR_REQUIRED');e._c46_token_validation=clean_token_validation({'stage':stage,'facts':facts,'predicates':predicates});raise e
    return f

RUNTIME_SECURITY_FIELDS=('user_sid','session_id','token_type','authentication_id','elevation_type','elevated','integrity_rid','administrators_enabled','appcontainer','ui_access')
def runtime_security_attributes(f):
    """Inheritable security context, distinct from a particular process identity."""
    administrator(f)
    return {k:copy.deepcopy(f[k])for k in RUNTIME_SECURITY_FIELDS}

class TokenAPI:
    def __init__(self):
        need(os.name=='nt','WINDOWS_REQUIRED')
        self.creation_state='NOT_ATTEMPTED';self.created_pid=None;self.created_process=None;self.creation_winerror=None
        with diagnostic_scope(substage='RUNTIME_INITIALIZATION',object_category='SYSTEM_RUNTIME'):
            self.k=trace_call('ctypes.WinDLL',['LOAD_RUNTIME_LIBRARY'],C.WinDLL,'kernel32',use_last_error=True,object_category='SYSTEM_RUNTIME')
            self.a=trace_call('ctypes.WinDLL',['LOAD_RUNTIME_LIBRARY'],C.WinDLL,'advapi32',use_last_error=True,object_category='SYSTEM_RUNTIME')
        specs=[(self.k,'GetCurrentProcess',W.HANDLE,[]),(self.k,'CloseHandle',W.BOOL,[W.HANDLE]),(self.k,'GetProcessId',W.DWORD,[W.HANDLE]),(self.k,'GetProcessTimes',W.BOOL,[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)]),(self.k,'QueryFullProcessImageNameW',W.BOOL,[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]),(self.k,'WaitForSingleObject',W.DWORD,[W.HANDLE,W.DWORD]),(self.k,'GetExitCodeProcess',W.BOOL,[W.HANDLE,C.POINTER(W.DWORD)]),(self.k,'OpenProcess',W.HANDLE,[W.DWORD,W.BOOL,W.DWORD]),(self.k,'LocalFree',C.c_void_p,[C.c_void_p]),(self.a,'OpenProcessToken',W.BOOL,[W.HANDLE,W.DWORD,C.POINTER(W.HANDLE)]),(self.a,'GetTokenInformation',W.BOOL,[W.HANDLE,C.c_int,C.c_void_p,W.DWORD,C.POINTER(W.DWORD)]),(self.a,'ConvertSidToStringSidW',W.BOOL,[C.c_void_p,C.POINTER(W.LPWSTR)]),(self.a,'IsWellKnownSid',W.BOOL,[C.c_void_p,C.c_int])]
        for lib,n,ret,args in specs:getattr(lib,n).restype=ret;getattr(lib,n).argtypes=args
        self.k.IsProcessInJob.argtypes=[W.HANDLE,W.HANDLE,C.POINTER(W.BOOL)];self.k.IsProcessInJob.restype=W.BOOL
    def close(self,h):
        if h:self.k.CloseHandle(h)
    def buffer(self,h,kind):
        size=W.DWORD()
        with diagnostic_scope(substage='RUNTIME_TOKEN_FACTS',api='GetTokenInformation',object_category='OWN_OR_SELECTED_TOKEN',requested_access=['TOKEN_QUERY'],access_mask=QUERY):
            fixed={8:4,10:C.sizeof(STATS),12:4,18:4,20:4,26:4,29:4}
            if kind in fixed:
                size.value=fixed[kind];raw=C.create_string_buffer(size.value)
                if not self.a.GetTokenInformation(h,kind,raw,size,C.byref(size)):raise C.WinError(C.get_last_error())
                return raw
            ok=self.a.GetTokenInformation(h,kind,None,0,C.byref(size));code=C.get_last_error()
            if not ok and code!=122:raise C.WinError(code)
            need(0<size.value<=131072,'TOKEN_BUFFER_INVALID');raw=C.create_string_buffer(size.value)
            if not self.a.GetTokenInformation(h,kind,raw,size,C.byref(size)):raise C.WinError(C.get_last_error())
        return raw
    def sid(self,p):
        s=W.LPWSTR()
        with diagnostic_scope(api='ConvertSidToStringSidW',object_category='OWN_OR_SELECTED_TOKEN',requested_access=['TOKEN_QUERY']):
            if not self.a.ConvertSidToStringSidW(p,C.byref(s)):raise C.WinError(C.get_last_error())
        try:return s.value
        finally:self.k.LocalFree(C.cast(s,C.c_void_p))
    def token(self,h):
        user=self.buffer(h,1);sid=self.sid(C.cast(user,C.POINTER(C.c_void_p))[0]);groups=self.buffer(h,2);count=C.cast(groups,C.POINTER(W.DWORD))[0];need(count<=4096,'TOKEN_GROUP_COUNT');admin=False
        for i in range(count):
            g=SID_ATTR.from_address(C.addressof(groups)+GROUPS.Groups.offset+i*C.sizeof(SID_ATTR))
            if self.a.IsWellKnownSid(g.Sid,26):admin=bool(g.Attributes&4 and not g.Attributes&16)
        value=lambda n:int(C.cast(self.buffer(h,n),C.POINTER(W.DWORD))[0])
        stats=STATS.from_buffer_copy(self.buffer(h,10));level=self.buffer(h,25);rid=int(self.sid(C.cast(level,C.POINTER(C.c_void_p))[0]).split('-')[-1])
        return{'user_sid':sid,'session_id':value(12),'token_type':value(8),'authentication_id':f'{stats.AuthenticationId.HighPart&0xffffffff:08x}{stats.AuthenticationId.LowPart:08x}',
            'elevation_type':value(18),'elevated':bool(value(20)),'integrity_rid':rid,'administrators_enabled':admin,'appcontainer':bool(value(29)),'ui_access':bool(value(26))}
    def token_at(self,h,stage):
        try:return self.token(h)
        except BaseException as e:
            e._c46_token_validation={'stage':stage,'facts':{},'predicates':{}};raise
    def process(self,h):
        observed={}
        try:
            pid=self.k.GetProcessId(h);need(pid>0,'OWNED_PROCESS_HANDLE_REQUIRED');observed['pid']=pid;times=[W.FILETIME()for _ in range(4)]
            with diagnostic_scope(api='GetProcessTimes',object_category='OWNED_PROCESS_HANDLE',pid=pid,requested_access=['PROCESS_QUERY_LIMITED_INFORMATION']):
                if not self.k.GetProcessTimes(h,*[C.byref(t)for t in times]):raise C.WinError(C.get_last_error())
            observed['started_ticks']=str((times[0].dwHighDateTime<<32|times[0].dwLowDateTime)+NT_OFFSET)
            buf=C.create_unicode_buffer(32768);size=W.DWORD(len(buf))
            with diagnostic_scope(api='QueryFullProcessImageNameW',object_category='OWNED_PROCESS_HANDLE',pid=pid,requested_access=['PROCESS_QUERY_LIMITED_INFORMATION']):
                if not self.k.QueryFullProcessImageNameW(h,0,buf,C.byref(size)):raise C.WinError(C.get_last_error())
            observed['executable']=buf.value;token=W.HANDLE()
            with diagnostic_scope(api='OpenProcessToken',object_category='OWNED_PROCESS_HANDLE',pid=pid,requested_access=['TOKEN_QUERY'],access_mask=QUERY):
                if not self.a.OpenProcessToken(h,QUERY,C.byref(token)):raise C.WinError(C.get_last_error())
            try:f=self.token_at(token,'ACTUAL_PROCESS_READ')
            finally:self.close(token)
            f.update(observed);return f
        except BaseException as e:
            e._c46_process_observed=observed
            if getattr(e,'_c46_token_validation',None)is None:e._c46_token_validation={'stage':'ACTUAL_PROCESS_READ','facts':{},'predicates':{}}
            raise
    def current(self):return self.process(self.k.GetCurrentProcess())
    def in_job(self,h):
        value=W.BOOL()
        with diagnostic_scope(api='IsProcessInJob',object_category='CURRENT_OR_CREATED_PROCESS_HANDLE',requested_access=['PROCESS_QUERY_LIMITED_INFORMATION']):
            if not self.k.IsProcessInJob(h,None,C.byref(value)):raise C.WinError(C.get_last_error())
        return bool(value.value)
    def owned_popen(self,p):
        # Pinned local Python's Windows Popen stores the actual CreateProcess handle.
        # Confirm PID from that handle; do not open an arbitrary/reused PID.
        need(hasattr(p,'_handle')and p.pid,'OWNED_POPEN_HANDLE_REQUIRED');facts=self.process(int(p._handle));need(facts['pid']==p.pid,'OWNED_POPEN_PID_MISMATCH');return facts
    def known_descendant(self,pid,expected_birth):
        with diagnostic_scope(api='OpenProcess',object_category='VERIFIED_NEW_OWNED_DESCENDANT',pid=pid,requested_access=['PROCESS_QUERY_LIMITED_INFORMATION'],access_mask=0x1000):
            h=self.k.OpenProcess(0x1000,False,pid)
            if not h:raise C.WinError(C.get_last_error())
        try:f=self.process(h);need(f['started_ticks']==expected_birth,'NEW_DESCENDANT_BIRTH_CHANGED');return f
        finally:self.close(h)
    def select(self,*,maintenance):
        need(maintenance is True,'ADMINISTRATOR_RUNTIME_MODE_REQUIRED')
        try:own=self.current()
        except BaseException as e:e._c46_token_validation={'stage':'CURRENT_ACTOR_READ','facts':{},'predicates':{}};raise
        administrator(own,stage='ADMIN_CURRENT_ATTRIBUTES')
        return Selection(self,None,own,own,'CURRENT_ADMINISTRATOR_POPEN',source=own)
    def create(self,selection,argv,cwd,env,*,on_creation=None):
        need(getattr(self,'creation_state','NOT_ATTEMPTED')=='NOT_ATTEMPTED','CREATION_API_ALREADY_CLAIMED_NO_REPLAY')
        self.creation_state='NOT_ATTEMPTED';self.created_pid=None;self.created_process=None;self.creation_winerror=None
        need(selection.api is self,'TOKEN_SELECTION_SOURCE')
        need(selection.mode=='CURRENT_ADMINISTRATOR_POPEN'and selection.handle is None,'ADMINISTRATOR_RUNTIME_MODE_REQUIRED')
        administrator(selection.runtime,stage='ADMIN_PRIMARY')
        need(type(argv)is list and argv and Path(argv[0]).is_absolute(),'FIXED_RUNTIME_APPLICATION_REQUIRED')
        actual=self.current();administrator(actual,selection.runtime,stage='PREDISPATCH_ATTRIBUTES')
        if 'pid'in selection.actor and 'started_ticks'in selection.actor:
            need((actual.get('pid'),actual.get('started_ticks'))==(selection.actor['pid'],selection.actor['started_ticks']),'CURRENT_ACTOR_IDENTITY_CHANGED')
        si=subprocess.STARTUPINFO();si.dwFlags|=subprocess.STARTF_USESHOWWINDOW;si.wShowWindow=0
        if on_creation:on_creation('CALL_PENDING',{'api':'OWNED_POPEN_CREATEPROCESS'})
        self.creation_state='CALL_PENDING'
        # Failure without a returned Popen handle can be ambiguous; never replay.
        with diagnostic_scope(substage='CREATE_ADMINISTRATOR_LAUNCHER',api='subprocess.Popen',object_category='FIXED_RUNTIME_LAUNCHER',requested_access=['EXECUTE_FIXED_RUNTIME']):
            proc=subprocess.Popen(argv,cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True,startupinfo=si,creationflags=subprocess.CREATE_NEW_CONSOLE)
        self.creation_state='CREATED';self.created_pid=proc.pid
        self.created_process=Created(self,int(proc._handle),proc.pid,'OWNED_POPEN_CREATEPROCESS',proc)
        if on_creation:on_creation('RETURNED_CREATED',{'pid':proc.pid,'owned_handle_source':self.created_process.method,'owned_creation_handle':True})
        return self.created_process

class Selection:
    def __init__(self,api,handle,actor,runtime,mode,source=None):self.api=api;self.handle=handle;self.actor=copy.deepcopy(actor);self.runtime=runtime_security_attributes(runtime);self.mode=mode;self.source=copy.deepcopy(source)
    def close(self):self.api.close(self.handle);self.handle=None
class Created:
    def __init__(self,api,handle,pid,method,popen=None):self.api=api;self.handle=handle;self.pid=pid;self.method=method;self.popen=popen;self.last_observed={'pid':pid}
    def facts(self):
        try:
            f=self.api.process(self.handle);self.last_observed.update(f);need(f['pid']==self.pid,'CREATED_HANDLE_PID_MISMATCH');return f
        except BaseException as e:self.last_observed.update(getattr(e,'_c46_process_observed',{}));raise
    def poll(self):
        if self.popen is not None:return self.popen.poll()
        v=self.api.k.WaitForSingleObject(self.handle,0)
        if v==258:return None
        need(v==0,'OWNED_WORKER_WAIT_UNKNOWN');code=W.DWORD()
        if not self.api.k.GetExitCodeProcess(self.handle,C.byref(code)):raise C.WinError(C.get_last_error())
        return code.value
    def close(self):
        if self.popen is None:self.api.close(self.handle)
        self.handle=None
