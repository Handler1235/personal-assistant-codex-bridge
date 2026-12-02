"""In-memory exception location only. No I/O, probing, permission change or retry."""
from contextlib import contextmanager
import re

STEPS=set('RUNTIME_INITIALIZATION PREPARE_ENTRY EXCLUSIVE_ACTOR_IDENTITY EXCLUSIVE_MUTEX OLD_LOCK_LEASE SOFTWARE_VALIDATION STATE_INVENTORY ROOT_OWNER_READ HOST_IDENTITY_READ CHANNEL_STATE_READ ACTOR_IDENTITY KERNEL_BOOT STATE_AUDIT REGISTERED_STARTUP_SOURCES PROCESS_OBSERVATIONS LOCAL_ORIGIN_VALIDATION NO_OTHER_NATIVE PROFILE_REFERENCE STATE_WATERMARK_RECHECK SETTINGS_FINGERPRINT PREPARED_RECEIPT_WRITE PREPARE_RESERVATION_WRITE'.split())
APIS=set('ctypes.WinDLL pathlib.lstat pathlib.stat pathlib.resolve pathlib.open pathlib.read_bytes pathlib.iterdir pathlib.is_dir pathlib.mkdir file.read file.write file.flush os.fsync subprocess.run OpenProcess GetProcessTimes WaitForSingleObject QueryFullProcessImageNameW ProcessIdToSessionId OpenProcessToken GetTokenInformation ConvertSidToStringSidW GetComputerNameW NtQuerySystemInformation CreateToolhelp32Snapshot Process32FirstW Process32NextW CreateMutexW CreateFileW'.split())
OBJECTS=set('SOFTWARE_SOURCE SYSTEM_RUNTIME STATE_TREE ROOT_OWNER_LOCK HOST_IDENTITY CHANNEL_STATE PROCESS PROCESS_TOKEN MACHINE_METADATA KERNEL_BOOT_INFO PROCESS_TABLE RECOVERY_MUTEX REGISTERED_STARTUP_RECORD PROFILE_METADATA EVIDENCE_RECEIPT RUNTIME_SETTINGS READONLY_NODE_VALIDATOR'.split())
ACCESS=set('READ_DATA READ_METADATA CREATE_NEW WRITE_DATA FLUSH_DATA PROCESS_QUERY_LIMITED_INFORMATION SYNCHRONIZE TOKEN_QUERY QUERY_IMAGE QUERY_SESSION QUERY_KERNEL_BOOT ENUMERATE_PROCESSES CREATE_OR_OPEN_MUTEX WAIT_SYNCHRONIZE GENERIC_READ OPEN_EXISTING OPEN_REPARSE_POINT FILE_SHARE_READ FILE_SHARE_DELETE EXECUTE_VALIDATOR LOAD_RUNTIME_LIBRARY'.split())
TYPES=set('Rejected PermissionError OSError FileNotFoundError FileExistsError NotADirectoryError IsADirectoryError RuntimeError ValueError TypeError KeyError AssertionError TimeoutError JSONDecodeError KeyboardInterrupt SystemExit'.split())
# Exact values already supplied by the fixed startup call sites. This extends
# diagnostic projection only; unknown values and all error provenance rules stay closed.
STEPS.update({'START_ROLE_PREFLIGHT','PRIOR_EXACT_IDENTITY_PROOFS','RUNTIME_TOKEN_FACTS','RUNTIME_TOKEN_SELECTION','CREATE_ORDINARY_LAUNCHER'})
APIS.update({'CreateProcessWithTokenW','DuplicateTokenEx','IsProcessInJob','os.rename'})
OBJECTS.update({'CURRENT_AND_LINKED_RUNTIME_TOKEN','CURRENT_OR_CREATED_PROCESS_HANDLE','CURRENT_PROCESS_TOKEN','FIXED_RUNTIME_LAUNCHER','LINKED_ORDINARY_TOKEN','OWNED_PROCESS_HANDLE','OWN_OR_SELECTED_TOKEN','PREPARED_RECORD','RUNTIME_FACT_RECORD','VERIFIED_NEW_OWNED_DESCENDANT'})
ACCESS.update({'TOKEN_DUPLICATE','TOKEN_ASSIGN_PRIMARY','MOVE_NO_REPLACE'})
STEPS.update({'CREATE_ADMINISTRATOR_LAUNCHER'})
APIS.update({'subprocess.Popen'})
ACCESS.update({'EXECUTE_FIXED_RUNTIME'})
CALL_FIELDS=('api','pid','requested_access','access_mask','native_error','native_status')
TOKEN_STAGES=set('ORDINARY_PRIMARY CURRENT_ACTOR_READ SOURCE_READ SOURCE_ATTRIBUTES DUPLICATE_CALL PRIMARY_READ PRIMARY_ATTRIBUTES PRIMARY_SNAPSHOT PREDISPATCH_READ PREDISPATCH_ATTRIBUTES ACTUAL_PROCESS_READ ACTUAL_PROCESS_ATTRIBUTES RUNTIME_SELF_ATTRIBUTES'.split())
TOKEN_PREDICATES=set('FACTS_OBJECT INTEGER_TYPES BOOLEAN_TYPES TOKEN_KIND SESSION_POSITIVE ELEVATION_TYPE NOT_ELEVATED NO_ENABLED_ADMIN MEDIUM NOT_APPCONTAINER NOT_UIACCESS USER_ID_FORMAT LOGON_ID_FORMAT SAME_USER SAME_SESSION SAME_LOGON'.split())
TOKEN_INTS=('token_type','session_id','elevation_type','integrity_rid')
TOKEN_BOOLS=('elevated','administrators_enabled','appcontainer','ui_access')
TOKEN_STAGES.update({'ADMIN_PRIMARY','ADMIN_CURRENT_ATTRIBUTES'})
TOKEN_PREDICATES.update({'IS_ELEVATED','ENABLED_ADMIN','HIGH_OR_ABOVE','NOT_SYSTEM'})
SECONDARY_PHASES={'FACTS_RECORD','FAILURE_RECORD','MECHANICAL_RECORD','SECONDARY_QUERY','EXIT_OBSERVATION','CLOSE_CREATED','CLOSE_SELECTION','CLOSE_EVENT','NATIVE_START_RECORD','NATIVE_EXIT_RECORD','NATIVE_EXIT_OBSERVATION','NATIVE_STREAM_JOIN'}

def add_secondary(primary,secondary,phase):
    if primary is secondary or phase not in SECONDARY_PHASES:return
    # Only safe values survive; exception args/paths/handles are never retained.
    value={'phase':phase,'error':{'type':type(secondary).__name__ if type(secondary).__name__ in TYPES else 'OtherException','errno':_int(getattr(secondary,'errno',None),-2**31,2**31-1),'winerror':_int(getattr(secondary,'winerror',None),0,2**32-1),'diagnostic':location(secondary)}}
    token=clean_token_validation(getattr(secondary,'_c46_token_validation',None))
    if token is not None:value['error']['token_validation']=token
    prior=getattr(primary,'_c46_secondary_errors',[])
    primary._c46_secondary_errors=[*prior,value]

def clean_token_validation(raw):
    if type(raw)is not dict or type(raw.get('stage'))is not str or raw['stage']not in TOKEN_STAGES:return None
    facts=raw.get('facts');facts=facts if type(facts)is dict else {}
    predicates=raw.get('predicates');predicates=predicates if type(predicates)is dict else {}
    return {'stage':raw['stage'],'facts':{**{k:_int(facts.get(k),0,2**32-1)for k in TOKEN_INTS},**{k:facts.get(k)if type(facts.get(k))is bool else None for k in TOKEN_BOOLS}},
      'predicates':{k:v for k,v in predicates.items()if k in TOKEN_PREDICATES and type(v)in[bool,type(None)]},
      'failed_predicates':sorted(k for k,v in predicates.items()if k in TOKEN_PREDICATES and v is False),'raw_token_identity_retained':False}

def clean_creation(raw):
    if type(raw)is not dict:return None
    state=raw.get('creation_api_state');states={'NOT_ATTEMPTED','CALL_PENDING','API_RETURNED_FALSE','CREATED','UNKNOWN','PREEXISTING_UNKNOWN'}
    if type(state)is not str or state not in states:return None
    p=raw.get('process_observation');p=p if type(p)is dict else {};ticks=p.get('started_ticks')
    exited=raw.get('exit_observation');exited=exited if type(exited)is dict else {};status=exited.get('status')
    record_error=raw.get('record_write_error');record_error=record_error if type(record_error)is dict else None
    logger=None if record_error is None else {'type':record_error.get('type')if type(record_error.get('type'))is str and record_error['type']in TYPES else'OtherException','errno':_int(record_error.get('errno'),-2**31,2**31-1),'winerror':_int(record_error.get('winerror'),0,2**32-1),'diagnostic':clean(record_error.get('diagnostic'))}
    return {'creation_api_state':state,'runtime_launcher_created':raw.get('runtime_launcher_created')if type(raw.get('runtime_launcher_created'))is bool else None,
      'returned_pid':_int(raw.get('returned_pid'),1,2**31-1),'creation_api_winerror':_int(raw.get('creation_api_winerror'),0,2**32-1),
      'process_observation':{'pid':_int(p.get('pid'),1,2**31-1),'started_ticks':ticks if type(ticks)is str and re.fullmatch('[1-9][0-9]{0,23}',ticks)else None,'fixed_python_image':p.get('fixed_python_image')if type(p.get('fixed_python_image'))is bool else None,'query_complete':p.get('query_complete')is True,'token_attributes':clean_token_validation(p.get('token_attributes'))},
      'exit_observation':{'status':status if type(status)is str and status in {'EXITED','NOT_EXITED_AT_OBSERVATION','UNKNOWN'}else'UNKNOWN','code':_int(exited.get('code'),-2**31,2**32-1)},
      'record_write_failed':raw.get('record_write_failed')is True,'record_write_error':logger,'automatic_stop':False,'business_outcome_inferred':False}
def _int(v,lo,hi):return v if type(v)is int and lo<=v<=hi else None
def clean(v):
    v=v if type(v)is dict else {}
    select=lambda k,allowed:v.get(k)if type(v.get(k))is str and v[k]in allowed else None
    return {'substage':select('substage',STEPS),
      'api':select('api',APIS),'object_category':select('object_category',OBJECTS),
      'pid':_int(v.get('pid'),1,2**31-1),'requested_access':([x for x in v['requested_access']if type(x)is str and x in ACCESS]or None)if type(v.get('requested_access'))in[list,tuple]else None,
      'access_mask':_int(v.get('access_mask'),0,2**32-1),'native_error':_int(v.get('native_error'),0,2**32-1),'native_status':_int(v.get('native_status'),-2**31,2**32-1)}
def location(e):
    try:return clean(getattr(e,'_c46_location',None))
    except BaseException:return clean(None)
@contextmanager
def diagnostic_scope(**context):
    # Call fields are one provenance group, including unknown/null values.
    # Only logical stage/object context may compose around that failed call.
    # This scope must enclose a call/check, never a lease's yield lifetime.
    current=dict(context)
    try:yield current
    except BaseException as e:
        try:
            raw=getattr(e,'_c46_location',None)
            child,parent=location(e),clean(current)
            child_call=type(raw)is dict and(raw.get('_api_scope_captured')is True or child['api']is not None)
            parent_call='api'in current
            source=child if child_call else parent if parent_call else clean(None)
            merged={k:source[k]for k in CALL_FIELDS}
            merged['substage']=child['substage']or parent['substage']
            merged['object_category']=child['object_category']
            if merged['object_category']is None and(not parent_call or not child_call):
                merged['object_category']=parent['object_category']
            # Internal boundary marker is excluded by clean()/error_fields().
            # Even an unrecognized inner API must not borrow an outer API's data.
            merged['_api_scope_captured']=child_call or parent_call
            e._c46_location=merged
        except BaseException:pass
        raise
def trace_call(api,access,fn,*args,object_category=None,pid=None,access_mask=None,**kwargs):
    with diagnostic_scope(api=api,requested_access=access,object_category=object_category,pid=pid,access_mask=access_mask):return fn(*args,**kwargs)
def step(substage,fn,*args,object_category=None,**kwargs):
    with diagnostic_scope(substage=substage,object_category=object_category):return fn(*args,**kwargs)
def error_fields(e,rejected_type):
    code=e.args[0]if isinstance(e,rejected_type)and len(e.args)==1 and type(e.args[0])is str else None
    code=code if code is not None and re.fullmatch('[A-Z][A-Z0-9_]{0,99}',code)else None
    kind=type(e).__name__
    out={'type':kind if kind in TYPES else 'OtherException','code':code,'errno':_int(getattr(e,'errno',None),-2**31,2**31-1),
      'winerror':_int(getattr(e,'winerror',None),0,2**32-1),'message_retained':False,
      'diagnostic':{'schema':1,**location(e),'message_stack_filename_environment_retained':False}}
    token=clean_token_validation(getattr(e,'_c46_token_validation',None))
    if token is not None:out['token_validation']=token
    creation=clean_creation(getattr(e,'_c46_creation_observation',None))
    if creation is not None:out['creation_observation']=creation
    native=getattr(e,'_c46_native_observation',None)
    if type(native)is dict:
        ticks=native.get('started_ticks');state=native.get('creation_state');exited=native.get('exit_status')=='EXITED'
        out['native_observation']={'creation_state':state if type(state)is str and state in['NOT_ATTEMPTED','CALL_PENDING','CREATED']else'UNKNOWN','pid':_int(native.get('pid'),1,2**31-1),'started_ticks':ticks if type(ticks)is str and re.fullmatch('[1-9][0-9]{0,23}',ticks)else None,'exit_status':'EXITED'if exited else'UNKNOWN','exit_code':_int(native.get('exit_code'),-2**31,2**32-1)if exited else None,'owned_wait':native.get('owned_wait')is True and exited}
    secondary=getattr(e,'_c46_secondary_errors',[])
    if type(secondary)is list:
        values=[]
        for item in secondary:
            if type(item)is not dict or item.get('phase')not in SECONDARY_PHASES:continue
            v=item.get('error');v=v if type(v)is dict else {}
            value={'type':v.get('type')if type(v.get('type'))is str and v['type']in TYPES else'OtherException','errno':_int(v.get('errno'),-2**31,2**31-1),'winerror':_int(v.get('winerror'),0,2**32-1),'diagnostic':clean(v.get('diagnostic'))}
            token=clean_token_validation(v.get('token_validation'))
            if token is not None:value['token_validation']=token
            values.append({'phase':item['phase'],'error':value})
        if values:out['secondary_errors']=values
    return out
