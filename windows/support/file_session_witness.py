"""Read a File producer's immutable, live-held generation witness. No process control."""
import ctypes as C
from ctypes import wintypes as W
from contextlib import contextmanager, ExitStack
import json
import os
import re
from pathlib import Path

EPOCH = 504911232000000000
COPY_KEYS = ("service_id","installation_id","machine_id","startup_id","release_manifest_sha256",
             "config_sha256","os_boot_time","wrapper_pid","service_pid","tunnel_pid","readiness","ready_at")

def require(ok, code):
    if not ok:
        raise ValueError(code)

class UniqueProcess(C.Structure):
    _fields_ = [("pid",W.DWORD),("birth",W.FILETIME)]

class ProcessInfo(C.Structure):
    _fields_ = [("proc",UniqueProcess),("app_name",W.WCHAR*256),("service",W.WCHAR*64),
                ("kind",C.c_int),("status",W.ULONG),("session",W.DWORD),("restartable",W.BOOL)]

def file_users(path):
    # RmRegisterResources/RmGetList query only this new, fixed witness file.
    lib = C.WinDLL("rstrtmgr.dll",winmode=0x800)
    lib.RmStartSession.argtypes=[C.POINTER(W.DWORD),W.DWORD,W.LPWSTR]
    lib.RmEndSession.argtypes=[W.DWORD]
    lib.RmRegisterResources.argtypes=[W.DWORD,W.UINT,C.POINTER(W.LPCWSTR),W.UINT,
                                       C.POINTER(UniqueProcess),W.UINT,C.POINTER(W.LPCWSTR)]
    lib.RmGetList.argtypes=[W.DWORD,C.POINTER(W.UINT),C.POINTER(W.UINT),C.POINTER(ProcessInfo),C.POINTER(W.DWORD)]
    def ok(code):
        if code:
            raise C.WinError(code)
    handle=W.DWORD()
    key=C.create_unicode_buffer(33)
    ok(lib.RmStartSession(C.byref(handle),0,key))
    try:
        names=(W.LPCWSTR*1)(str(path))
        ok(lib.RmRegisterResources(handle,1,names,0,None,0,None))
        needed=W.UINT()
        count=W.UINT(32)
        rows=(ProcessInfo*count.value)()
        reason=W.DWORD()
        ok(lib.RmGetList(handle,C.byref(needed),C.byref(count),rows,C.byref(reason)))
        return {(r.proc.pid,str(EPOCH+(r.proc.birth.dwHighDateTime<<32)+r.proc.birth.dwLowDateTime),r.session)
                for r in rows[:count.value]}
    finally:
        ok(lib.RmEndSession(handle))

@contextmanager
def stable_read(path):
    # Pin ancestors against rename; unlike a hash-only read, bind the RM path to our open object.
    k=C.WinDLL("kernel32",use_last_error=True)
    k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE]
    k.CreateFileW.restype=W.HANDLE
    k.CloseHandle.argtypes=[W.HANDLE]
    k.GetFileAttributesW.argtypes=[W.LPCWSTR]
    k.GetFileAttributesW.restype=W.DWORD
    k.GetFileType.argtypes=[W.HANDLE]
    k.GetFileType.restype=W.DWORD
    import msvcrt
    with ExitStack() as stack:
        # The application uses an absolute fixed path on the local state volume.
        p=Path(path)
        require(p.is_absolute() and p.drive and not p.drive.startswith("\\\\"),"FILE_WITNESS_ROOT")
        for directory in reversed(p.parents):
            h=k.CreateFileW(str(directory),0x80,3,None,3,0x02200000,None)
            if h==C.c_void_p(-1).value:
                raise C.WinError(C.get_last_error())
            stack.callback(k.CloseHandle,h)
            attrs=k.GetFileAttributesW(str(directory))
            require(attrs!=0xffffffff and attrs&0x10 and not attrs&0x400,"FILE_WITNESS_DIRECTORY")
        h=k.CreateFileW(str(p),0x80000000,3,None,3,0x00200000,None)
        if h==C.c_void_p(-1).value:
            raise C.WinError(C.get_last_error())
        try:
            require(k.GetFileType(h)==1,"FILE_WITNESS_DISK_ONLY")
            fd=msvcrt.open_osfhandle(h,os.O_RDONLY|os.O_BINARY)
        except BaseException:
            k.CloseHandle(h)
            raise
        f=stack.enter_context(os.fdopen(fd,"rb"))
        meta=os.fstat(f.fileno())
        require(not meta.st_file_attributes&0x410 and meta.st_nlink==1 and 0<meta.st_size<=8192,
                "FILE_WITNESS_OBJECT")
        yield f

def parse(raw):
    def unique(pairs):
        d={}
        for key,value in pairs:
            require(key not in d,"FILE_WITNESS_DUPLICATE_FIELD")
            d[key]=value
        return d
    return json.loads(raw.decode("utf8"),object_pairs_hook=unique)

def verify_origin(proof, ready, holders):
    fields=set(COPY_KEYS)|{"schema","service_birth","tunnel_birth","tunnel_session","session_api_return"}
    require(type(proof) is dict and set(proof)==fields and type(proof["schema"]) is int
            and proof["schema"]==2,"FILE_WITNESS_FORMAT")
    require(proof["readiness"] == "READY_LOCAL_TUNNEL" and isinstance(proof["ready_at"],str)
            and proof["ready_at"].strip(), "FILE_WITNESS_NOT_READY")
    require(all(type(proof[k]) is type(ready[k]) and proof[k]==ready[k] for k in COPY_KEYS),
            "FILE_WITNESS_STARTUP_CHANGED")
    for k in ("service_birth","tunnel_birth"):
        require(isinstance(proof[k],str) and re.fullmatch(r"[1-9][0-9]{16,18}",proof[k]),
                "FILE_WITNESS_GENERATION")
    require(all(type(proof[k]) is int and proof[k]>0 for k in ("service_pid","wrapper_pid","tunnel_pid"))
            and len({proof[k] for k in ("service_pid","wrapper_pid","tunnel_pid")})==3
            and int(proof["tunnel_birth"])>=int(proof["service_birth"]),"FILE_WITNESS_LINEAGE")
    require(type(proof["tunnel_session"]) is int and 0<=proof["tunnel_session"]<0xffffffff
            and type(proof["session_api_return"]) is int and proof["session_api_return"]!=0,
            "FILE_WITNESS_SESSION_UNPROVEN")
    require((proof["service_pid"],proof["service_birth"],proof["tunnel_session"]) in holders,
            "FILE_WITNESS_WRITER_NOT_LIVE")
    require((proof["tunnel_pid"],proof["tunnel_birth"],proof["tunnel_session"]) in holders,
            "FILE_WITNESS_CHILD_NOT_LIVE")

def authenticate(proof, ready, holders):
    verify_origin(proof, ready, holders)
    require(proof["tunnel_session"]==0,"FILE_NATIVE_OUTSIDE_SERVICE_SESSION")

def read_service_witness(state, ready, validate_current_tree, image_generation):
    tag=ready.get("startup_id")
    require(isinstance(tag,str) and re.fullmatch(r"[0-9a-f]{32}",tag),"FILE_WITNESS_TAG")
    path=state/"startup"/(tag+".direct-session.json")
    with stable_read(path) as stream:
        proof=parse(stream.read(8193))
        require(validate_current_tree(),"FILE_WITNESS_TREE_CHANGED")
        authenticate(proof,ready,file_users(path))
        generation=image_generation(proof)
        require(validate_current_tree(),"FILE_WITNESS_TREE_CHANGED")
        authenticate(proof,ready,file_users(path))
        require(image_generation(proof)==generation, "FILE_WRAPPER_GENERATION_CHANGED")
    return True
