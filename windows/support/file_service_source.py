"""Read the SCM image and service account. Bind the two mapped files to this generation."""
import ctypes
from ctypes import wintypes as W
from pathlib import Path

ROOT = Path(r"C:\Program Files\ExampleBridge LocalFile MCP")
WRAPPER = ROOT / "service/LocalFileMCPExampleBridge.exe"
TUNNEL = ROOT / "release/runtime/tunnel-client.exe"
ACCOUNT = r"NT SERVICE\LocalFileMCPExampleBridge"

class ServiceConfig(ctypes.Structure):
    _fields_ = [("kind",W.DWORD),("start",W.DWORD),("error",W.DWORD),("image",W.LPWSTR),
                ("group",W.LPWSTR),("tag",W.DWORD),("dependencies",W.LPWSTR),
                ("account",W.LPWSTR),("display",W.LPWSTR)]

def scm_source():
    api = ctypes.WinDLL("advapi32.dll", winmode=0x800, use_last_error=True)
    api.OpenSCManagerW.argtypes=[W.LPCWSTR,W.LPCWSTR,W.DWORD]
    api.OpenSCManagerW.restype=W.HANDLE
    api.OpenServiceW.argtypes=[W.HANDLE,W.LPCWSTR,W.DWORD]
    api.OpenServiceW.restype=W.HANDLE
    api.QueryServiceConfigW.argtypes=[W.HANDLE,ctypes.c_void_p,W.DWORD,ctypes.POINTER(W.DWORD)]
    api.CloseServiceHandle.argtypes=[W.HANDLE]
    manager=api.OpenSCManagerW(None,None,1)
    if not manager:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        service=api.OpenServiceW(manager,"LocalFileMCPExampleBridge",1)
        if not service:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            need=W.DWORD()
            ok=api.QueryServiceConfigW(service,None,0,ctypes.byref(need))
            error=ctypes.get_last_error()
            if ok or error!=122 or not 0<need.value<=8192:
                raise OSError(error,"FILE_SCM_CONFIG_SIZE")
            buf=ctypes.create_string_buffer(need.value)
            if not api.QueryServiceConfigW(service,buf,len(buf),ctypes.byref(need)):
                raise ctypes.WinError(ctypes.get_last_error())
            cfg=ServiceConfig.from_buffer(buf)
            return cfg.image, cfg.account, cfg.kind
        finally:
            api.CloseServiceHandle(service)
    finally:
        api.CloseServiceHandle(manager)

def live_generation(proof,config,users,boot_ticks):
    image,account,kind=config()
    if (image or "").casefold()!=('"'+str(WRAPPER)+'"').casefold() or (account or "").casefold()!=ACCOUNT.casefold() or kind!=16:
        raise ValueError("FILE_SCM_PROTECTED_SOURCE_REQUIRED")
    matches=[birth for pid,birth,session in users(WRAPPER)
             if pid==proof["wrapper_pid"] and session==0]
    if len(matches)!=1 or not int(boot_ticks)<=int(matches[0])<=int(proof["service_birth"]):
        raise ValueError("FILE_WRAPPER_GENERATION_UNPROVEN")
    if (proof["tunnel_pid"],proof["tunnel_birth"],0) not in users(TUNNEL):
        raise ValueError("FILE_TUNNEL_IMAGE_UNPROVEN")
    return matches[0]
