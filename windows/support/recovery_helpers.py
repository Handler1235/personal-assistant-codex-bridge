# Byte-preserving definitions from the pinned M56.4 adopt.py.
import copy
from adoption import need

def scm_service_status(name):
    import ctypes as C, ctypes.wintypes as W
    adv=C.WinDLL('advapi32',use_last_error=True)
    adv.OpenSCManagerW.restype=W.HANDLE;adv.OpenSCManagerW.argtypes=[W.LPCWSTR,W.LPCWSTR,W.DWORD]
    adv.OpenServiceW.restype=W.HANDLE;adv.OpenServiceW.argtypes=[W.HANDLE,W.LPCWSTR,W.DWORD]
    adv.QueryServiceStatusEx.restype=W.BOOL;adv.QueryServiceStatusEx.argtypes=[W.HANDLE,C.c_int,C.c_void_p,W.DWORD,C.POINTER(W.DWORD)]
    adv.CloseServiceHandle.argtypes=[W.HANDLE]
    class Status(C.Structure):_fields_=[(n,W.DWORD)for n in ['type','state','controls','win32_exit','service_exit','checkpoint','wait_hint','pid','flags']]
    manager=adv.OpenSCManagerW(None,None,1);service=None
    try:
        if not manager:raise C.WinError(C.get_last_error())
        service=adv.OpenServiceW(manager,name,4)
        if not service:raise C.WinError(C.get_last_error())
        v=Status();size=W.DWORD()
        if not adv.QueryServiceStatusEx(service,0,C.byref(v),C.sizeof(v),C.byref(size)):raise C.WinError(C.get_last_error())
        return {'state':v.state,'pid':v.pid}
    finally:
        if service:adv.CloseServiceHandle(service)
        if manager:adv.CloseServiceHandle(manager)

def preservation(before, after):
    # SessionHub startup may only project unclosed instances as UNKNOWN_NO_AUTO_REATTACH.
    need(set(before) == set(after), 'ROOT_KEYS_CHANGED')
    for k in before:
        if k != 'instances': need(before[k] == after[k], 'ROOT_HISTORY_OR_REQUEST_CHANGED')
    need(set(before['instances']) == set(after['instances']), 'INSTANCE_SET_CHANGED')
    for i, row in before['instances'].items():
        expected = copy.deepcopy(row)
        if row['state'] not in ['CLOSED', 'BLOCKED', 'EXTERNALLY_SETTLED']: expected['state'] = 'UNKNOWN_NO_AUTO_REATTACH'
        need(after['instances'][i] == expected, 'UNEXPECTED_INSTANCE_REWRITE')
