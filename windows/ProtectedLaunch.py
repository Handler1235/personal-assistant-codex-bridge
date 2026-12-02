"""Windows binding and one logon attempt for the existing R131 host."""

import base64
import ctypes
import datetime
import hashlib
import json
import os
import re
import subprocess
import struct
import sys
import time
import xml.etree.ElementTree as ET
from contextlib import ExitStack, contextmanager
from ctypes import wintypes
from pathlib import Path


ROOT = Path(r"C:\BridgeExample\project")
INSTALL = Path(r"C:\Program Files\ExampleBridge Direct Codex")
RUNS = Path(r"C:\ProgramData\ExampleBridge Direct Codex\Startup\runs")
ARCHIVES = ROOT / "evidence" / "ExampleBridge-direct-logon-runtime" / "runs"
FORMAL = ROOT / "candidate"
STATE = FORMAL / "state"
FILE_STATE = Path(r"C:\Users\ExampleUser\Documents\LocalFileMCP-Nodes\example-host\state")
BOOT_READY = RUNS.parent / "last-ready.json"
PRIOR_OWNER = RUNS.parent / "prior-boot-owner.json"
SHARED_PRESERVATION = RUNS.parent / "shared-precli-preservation.json"
PREDISPATCH_PRESERVATION = RUNS.parent / "shared-predispatch-preservation.json"
PROFILE = ROOT.parent / "connection-run-r77" / "user-host.yaml"
NATIVE = INSTALL / "runtime" / "tunnel-client.exe"
ORIGINAL_NATIVE = ROOT.parent / "user-host" / "runtime-r130-recovery" / "tunnel-client.exe"
NODE = Path(r"C:\Program Files\nodejs\node.exe")
CLI = INSTALL / "runtime" / "codex" / "bin" / "codex.exe"
SHELL = INSTALL / "runtime" / "powershell" / "pwsh.exe"
SYSTEM_PS = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
SID = "S-1-5-21-111111111-222222222-333333333-1001"
VERSION = '0.12.50-r131-project-scope-registry.r1.2'
PREVIOUS_VERSION = "0.12.49-r131-cli-selection-isolated.5"
LEGACY_VERSION = "0.12.49-r131-cli-selection-isolated.2"

MANIFEST = '00270df17bfc645419bcba73fde5b52a5aacfbf054a604efebf7caffa3ff001a'
FORWARD_PREDECESSOR = ('0.12.50-r131-project-scope-registry.r1.1', 'cf99a9edc324e810949f372506a77e87332d80b57c70af7f4df2da8b28627f8d')
PREVIOUS_MANIFEST = "d7c38b0d9c9c11b71a2c040788c1a9314c6233fab1be16c32ef19ab1a261e214"
LEGACY_MANIFEST = "e2f807070cc9a73ffcd4ea93387dfbec985c322f5cc3b1b38f9ca0ac69a88a69"
ASSET_MANIFEST = "bcc65b696b296228221979edf5e587f57a9a4096da98536727a78428d658cbc1"
NATIVE_HASH = '29906f1e01caa245b7ed0bb35792db431d10f9104db20c3d9d16f244c2525395'
WORKER = INSTALL / "runtime" / "workload" / "DirectWorkload.exe"
WORKER_HASH = "797144526df515713dffa6bed3e19f5d7804b3735cd3c55b497eb99345810858"
NODE_HASH = "b90faa38e59a7382777e8a246f9279e5a2f0580b30c4388b257aca35af696379"
PREVIOUS_NODE_HASH = "5baa14736f1fe5942ec6ef4fa8d0cfa372e953f54283d0231cd6c507016f8aa2"
CLI_HASH = "2b4599512048add5cbdbac0f3e17910c53bbe9417c3c629d042c525606513d68"
SHELL_HASH = "fbd5841c5b83786c2e525c68d20e3ab657009eb0b01ebd6360169d5fd938f6d9"
FILE_SERVICE = "LocalFileMCPExampleBridge"
FILE_INSTALLATION = "84a86b34-8652-5eff-b455-0e3a31fe1034"
RETIRED = {"CLOSED", "BLOCKED", "EXTERNALLY_SETTLED"}
UNIX_TO_DOTNET = 621355968000000000
ROOT_NAMES = ("sessions.lock", "sessions.json", "host.identity.json", "mcp-channel.json")

FILM_CASE_ID = 'fixture-5ed2cd864d72d64'
FILM_REQUEST_ID = 'fixture-3d428dc9290fa4e'
FILM_REQUEST_HASH = '24ac0b1508027139899d007477ed24fdc40a2864c2242e34a097e0df4e13c2a4'
FILM_OWNER = {'pid': 5680, 'started_ticks': '639305022980293147'}
FILM_GENERATION = 'g-dfca7567-a35b-57e0-af6b-9a0659db0fc1'
FILM_PIDS = [15492]
FILM_SOURCE_PROGRAM_SHA = '27841b83236f83ba9d8572c57893dccfaed1bce7e7d8e81b81e9728707328a68'
FILM_SOURCE_MANIFEST = '66647c3bbb55ed6da7b84df07707d2c4a0b652dcf085ed0bd7385d072d8e0056'
FILM_BOOT_EVENT = [25472, 12, 639305020265000000]
FILM_ORIGINALS = {'shared-initial.claim.json': {'bytes': 1178, 'sha256': '199ff3b86bef5611a388877be67fbfd8d33ec18776c2c55c352458ed11f13a38'}, 'generations/g-dfca7567-a35b-57e0-af6b-9a0659db0fc1/backend.launch.json': {'bytes': 885, 'sha256': 'b39a0ba8ed6cf5a9e6521bc8ed0d98cbcc9f9c6bf3903008438e6903696f3682'}, 'generations/g-dfca7567-a35b-57e0-af6b-9a0659db0fc1/connection.json': {'bytes': 1281, 'sha256': '834bb5c960783897ac0b6ef6628733ee010329f5bc3fdb12881ae7dab8487d3c'}, 'generations/g-dfca7567-a35b-57e0-af6b-9a0659db0fc1/helper-1786d617-9cde-5d31-ac21-5dbace9bce20.dispatch.json': {'bytes': 1034, 'sha256': '6318acb413286ab07acd4769cb51e337db4faec52535831f4f504ace22d33e18'}, 'generations/g-dfca7567-a35b-57e0-af6b-9a0659db0fc1/helper-1786d617-9cde-5d31-ac21-5dbace9bce20.result.json': {'bytes': 1574, 'sha256': 'bf31e6f5438521cf5e7e5ec82c72eee9d898f0ee62330542833128fde014fa59'}}
FILM_HELPER_ORIGINAL_TIME = '2026-11-27T10:44:19.7127289Z'
FILM_HELPER_EVENT = {'record_id': 499635, 'time': '2026-11-27T10:44:19.7509746Z', 'xml_sha256': '9946a1001a6419135f076e767e7c9e5344cb4f273c51beb235e82e725df4ff92'}


FILM_SOURCE_VERSION = '0.12.49-r131-cli-selection-isolated.6-text.4'
PREVIOUS_WORKER_HASH = 'a872cb43c685d2fb238a2dcc8d779d30da6bd2f0a725da425a3c26ba5f3ae5a1'
PROBE_SOURCE = ('0.12.49-r131-cli-selection-isolated.6-text.5', '94a0eda1eb63d01d46f37e5d5e56d32239ddb71e75d09be132275d1dea4dce18')
PROBE_CASE = 'fixture-20b27e07e142fca'
PROBE_GENERATION = 'g-6b5bf40d-216e-56c3-91f9-8a997d96b001'
PROBE_OWNER = {'pid': 14180, 'started_ticks': '639305944729571140'}
PROBE_REQUEST_HASH = 'd8ad79236d07ac3be9f81f53cf0dc66a1de9a840a0227f166d79563f464129cd'
PROBE_BOOT_EVENT = [25813, 12, 639305926985000000]
PROBE_READY_SHA256 = '1a4881831aee11db5817decea3fa9dcd748848e743ca455d59b291b57f4225e9'
PROBE_FILES = {'shared-initial.claim.json': (1265, 'c0f22864d2739f150c5a1c4176dfb5a23741f0d8e773c6b5c1d3221f9cc190f1'), 'generations/g-6b5bf40d-216e-56c3-91f9-8a997d96b001/backend.launch.json': (971, 'e7fdc4f6e6a83f621e6d1ce6c857ac92a120be182093d457ec62d5a0b323b68d'), 'generations/g-6b5bf40d-216e-56c3-91f9-8a997d96b001/connection.json': (1367, '93c71180b372be81c6af924a8cf1b6868ce2e7efe65aec338f838ee97d54d502'), 'generations/g-6b5bf40d-216e-56c3-91f9-8a997d96b001/helper-d0897314-5d6b-596c-a13f-d0746adc2002.dispatch.json': (1120, '5503762c3e9f009825ef38684c436a192aee8b4ca4a1ad2f3480fa6ef89b7845'), 'generations/g-6b5bf40d-216e-56c3-91f9-8a997d96b001/helper-d0897314-5d6b-596c-a13f-d0746adc2002.result.json': (1691, '789377bdff236de82b2c4c192ffe477db2e8571b350c97951586b03994b7217e')}


class _DirectoryIO(ctypes.Structure):
    _fields_ = [("internal",ctypes.c_size_t),("information",ctypes.c_size_t),
                ("offset",wintypes.DWORD),("high",wintypes.DWORD),("event",wintypes.HANDLE)]


@contextmanager
def _capture_read_oplock(path, *, directory):
    """Keep the original name open and latch any Windows read-oplock break, even after bytes are restored."""
    import msvcrt
    import stat

    api = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)
    h, p, d, b = wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL
    overlapped = ctypes.POINTER(_DirectoryIO)
    for name, result, args in (
        ("CreateFileW", h, [wintypes.LPCWSTR, d, d, p, d, d, h]),
        ("CreateEventW", h, [p, b, b, wintypes.LPCWSTR]),
        ("DeviceIoControl", b, [h, d, p, d, p, d, ctypes.POINTER(d), overlapped]),
        ("WaitForSingleObject", d, [h, d]),
        ("CancelIoEx", b, [h, overlapped]),
        ("GetOverlappedResult", b, [h, overlapped, ctypes.POINTER(d), b]),
        ("CloseHandle", b, [h]),
    ):
        fn = getattr(api, name)
        fn.restype, fn.argtypes = result, args

    # Both handles allow the existing writer to remain open and deny delete sharing.
    # FILE_FLAG_OPEN_REPARSE_POINT ensures the named object itself is inspected.
    flags = 0x40000000 | 0x00200000
    if directory:
        flags |= 0x02000000
    handle = api.CreateFileW(str(path), 1 if directory else 0x80000000, 3, None, 3, flags, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        api.CloseHandle(handle)
        raise
    with ExitStack() as resources:
        resources.callback(os.close, fd)
        info = os.fstat(fd)
        if (info.st_file_attributes & 0x400 or not os.path.samestat(info, path.lstat())
                or (directory and not stat.S_ISDIR(info.st_mode))
                or (not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1))):
            raise ValueError("SHARED_LIVE_LOCK_IDENTITY_CHANGED")
        event = api.CreateEventW(None, True, False, None)  # manual reset, deliberately never reset
        if not event:
            raise ctypes.WinError(ctypes.get_last_error())
        resources.callback(api.CloseHandle, event)
        io = _DirectoryIO(event=event)
        request = struct.pack("<HHII", 1, 12, 1, 1)  # version, length, CACHE_READ, REQUEST
        output = ctypes.create_string_buffer(24)
        # FSCTL_REQUEST_OPLOCK. Only ERROR_IO_PENDING means the read oplock was actually granted.
        done = api.DeviceIoControl(handle, 0x90240, request, len(request), output, len(output), None, ctypes.byref(io))
        error = ctypes.get_last_error()
        if done or error != 997:
            if done:
                raise ValueError("SHARED_LIVE_LOCK_OPLOCK_NOT_GRANTED")
            raise ctypes.WinError(error)

        def check():
            status = api.WaitForSingleObject(event, 0)
            if status == 0xFFFFFFFF:
                raise ctypes.WinError(ctypes.get_last_error())
            if status != 258:
                raise ValueError("SHARED_LIVE_NAMESPACE_CHANGED" if directory else "SHARED_LIVE_LOCK_WRITTEN")

        try:
            check()
            yield check
        finally:
            # The OVERLAPPED and both buffers must outlive the request, including its cancellation.
            api.CancelIoEx(handle, ctypes.byref(io))
            size = d()
            api.GetOverlappedResult(handle, ctypes.byref(io), ctypes.byref(size), True)


class WriterInterval:
    """Deny new ledger enumerations and account for every root-lock name up to the selected Host's identity commit."""
    def __init__(self, state):
        self.state, self.handle, self.event, self.pending = state, None, None, False
        self.buffer = ctypes.create_string_buffer(32768)
        self.api = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)
        h, p, d, b = wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL
        io = ctypes.POINTER(_DirectoryIO)
        for name, result, args in [
            ("CreateFileW",h,[wintypes.LPCWSTR,d,d,p,d,d,h]), ("CreateEventW",h,[p,b,b,wintypes.LPCWSTR]),
            ("ReadDirectoryChangesW",b,[h,p,d,b,d,ctypes.POINTER(d),io,p]), ("ResetEvent",b,[h]),
            ("WaitForSingleObject",d,[h,d]), ("GetOverlappedResult",b,[h,io,ctypes.POINTER(d),b]),
            ("CancelIoEx",b,[h,io]), ("CloseHandle",b,[h])]:
            fn = getattr(self.api,name)
            fn.restype, fn.argtypes = result, args

    def __enter__(self):
        # FILE_LIST_DIRECTORY; share write/delete but not read. Named child operations still work.
        handle = self.api.CreateFileW(str(self.state),1,6,None,3,0x42200000,None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        self.handle = handle
        try:
            self.event = self.api.CreateEventW(None,True,False,None)
            if not self.event:
                raise ctypes.WinError(ctypes.get_last_error())
            self.arm()
            return self
        except BaseException:
            self.close()
            raise

    def arm(self):
        if not self.api.ResetEvent(self.event):
            raise ctypes.WinError(ctypes.get_last_error())
        self.io = _DirectoryIO(event=self.event)
        if not self.api.ReadDirectoryChangesW(self.handle,self.buffer,len(self.buffer),False,1,None,
                                               ctypes.byref(self.io),None) and ctypes.get_last_error()!=997:
            raise ctypes.WinError(ctypes.get_last_error())
        self.pending = True

    def records(self, limit):
        timeout = max(0,int((limit-time.monotonic())*1000))
        if self.api.WaitForSingleObject(self.event,timeout)!=0:
            raise ValueError("WRITER_INTERVAL_INCOMPLETE")
        count = wintypes.DWORD()
        if not self.api.GetOverlappedResult(self.handle,ctypes.byref(self.io),ctypes.byref(count),False):
            raise ctypes.WinError(ctypes.get_last_error())
        self.pending = False
        raw = self.buffer.raw[:count.value]
        self.arm()
        i = 0
        while i+12<=len(raw):
            step, action, size = struct.unpack_from("<III",raw,i)
            end=i+12+size
            if action not in (1,2,3,4,5) or not size or size%2 or end>len(raw):
                break
            yield action,raw[i+12:end].decode("utf-16-le").casefold()
            if not step:
                return
            if step%4 or step<12+size:
                break
            i+=step
        raise ValueError("WRITER_INTERVAL_INCOMPLETE")

    def verify(self, had_old_lock):
        expected = [2,1] if had_old_lock else [1]
        actions = []
        identity_staged = False
        deadline = time.monotonic()+5
        while time.monotonic()<deadline:
            for action,name in self.records(deadline):
                if name=="sessions.lock":
                    actions.append(action)
                    if actions!=expected[:len(actions)]:
                        raise ValueError("UNEXPECTED_WRITER_DURING_HANDOFF")
                elif name=="host.identity.json.next" and action==1:
                    identity_staged=True
                elif name=="host.identity.json" and action in (1,5):
                    if not identity_staged or actions!=expected:
                        raise ValueError("WRITER_INTERVAL_INCOMPLETE")
                    return
        raise ValueError("WRITER_INTERVAL_INCOMPLETE")

    def close(self):
        if self.pending:
            self.api.CancelIoEx(self.handle,ctypes.byref(self.io))
            n=wintypes.DWORD()
            self.api.GetOverlappedResult(self.handle,ctypes.byref(self.io),ctypes.byref(n),True)
            self.pending=False
        if self.event:
            self.api.CloseHandle(self.event)
            self.event=None
        if self.handle:
            self.api.CloseHandle(self.handle)
            self.handle=None

    def __exit__(self,*exc):
        self.close()
BOOT_PATH = r"C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0;C:\Program Files\nodejs"


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def utc_ticks(value):
    """Parse a time with an explicit UTC offset, retaining all seven FILETIME digits."""
    if not isinstance(value, str):
        raise ValueError("BOOT_CLOCK_TIMESTAMP_INVALID")
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,7}))?(Z|[+-]\d\d:\d\d)", value)
    if not match:
        raise ValueError("BOOT_CLOCK_TIMESTAMP_INVALID")
    second, fraction, offset = match.groups()
    point = datetime.datetime.fromisoformat(second + ("+00:00" if offset == "Z" else offset))
    delta = point - datetime.datetime(1, 1, 1, tzinfo=datetime.timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 10_000_000 + int((fraction or "").ljust(7, "0"))


def boot_clock_events(starts=1):
    """Read local kernel start/time-change events in reverse record order, through this boot's start."""
    if type(starts) is not int or starts not in (1,2):
        raise ValueError("KERNEL_START_COUNT")
    api = ctypes.WinDLL("wevtapi.dll", use_last_error=True, winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    handle = wintypes.HANDLE
    dword = wintypes.DWORD
    api.EvtQuery.argtypes = [handle, wintypes.LPCWSTR, wintypes.LPCWSTR, dword]
    api.EvtQuery.restype = handle
    api.EvtNext.argtypes = [handle, dword, ctypes.POINTER(handle), dword, dword, ctypes.POINTER(dword)]
    api.EvtRender.argtypes = [handle, handle, dword, dword, wintypes.LPVOID, ctypes.POINTER(dword), ctypes.POINTER(dword)]
    api.EvtClose.argtypes = [handle]
    query = "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and (EventID=12 or EventID=1)]]"
    result = api.EvtQuery(None, "System", query, 0x201)
    if not result:
        raise ctypes.WinError(ctypes.get_last_error())
    records = []
    ns = {"e": "https://example.invalid"}
    try:
        while True:
            event, returned = handle(), dword()
            if not api.EvtNext(result, 1, ctypes.byref(event), 5000, 0, ctypes.byref(returned)):
                code = ctypes.get_last_error()
                if code == 259:
                    raise ValueError("KERNEL_START_EVENT_MISSING")
                raise ctypes.WinError(code)
            try:
                used, fields = dword(), dword()
                if api.EvtRender(None, event, 1, 0, None, ctypes.byref(used), ctypes.byref(fields)) or ctypes.get_last_error() != 122:
                    raise ValueError("KERNEL_EVENT_SIZE_UNPROVEN")
                if not 0 < used.value <= 65536:
                    raise ValueError("KERNEL_EVENT_SIZE_INVALID")
                buf = ctypes.create_unicode_buffer((used.value+1)//2)
                if not api.EvtRender(None, event, 1, ctypes.sizeof(buf), buf, ctypes.byref(used), ctypes.byref(fields)):
                    raise ctypes.WinError(ctypes.get_last_error())
                xml = ET.fromstring(buf.value)
                provider = xml.find("e:System/e:Provider", ns)
                if provider is None or provider.get("Name") != "Microsoft-Windows-Kernel-General" or xml.findtext("e:System/e:Channel", namespaces=ns) != "System":
                    raise ValueError("KERNEL_EVENT_SOURCE_UNPROVEN")
                kind = int(xml.findtext("e:System/e:EventID", namespaces=ns))
                rid = int(xml.findtext("e:System/e:EventRecordID", namespaces=ns))
                args = {n.get("Name"): n.text for n in xml.findall("e:EventData/e:Data", ns)}
                if kind == 12:
                    records.append((rid, kind, utc_ticks(args["StartTime"]), None))
                    starts -= 1
                    if not starts:
                        return list(reversed(records))
                    continue
                if kind != 1:
                    raise ValueError("KERNEL_EVENT_TYPE_UNKNOWN")
                records.append((rid, kind, utc_ticks(args["OldTime"]), utc_ticks(args["NewTime"])))
            finally:
                api.EvtClose(event)
    finally:
        api.EvtClose(result)


def boot_epochs(records, kernel_ticks, observed_ticks):
    """Express the same NT boot time at each recorded clock setting. Require exact closure."""
    if not records or records[0][1] != 12:
        raise ValueError("KERNEL_START_EVENT_MISSING")
    rid, _, epoch, _ = records[0]
    since = epoch
    intervals = []
    for next_id, kind, old, new in records[1:]:
        if kind != 1 or next_id <= rid or old < since or new is None:
            raise ValueError("BOOT_CLOCK_HISTORY_UNPROVEN")
        intervals.append((epoch, since, old))
        epoch += new-old
        since, rid = new, next_id
    if epoch != kernel_ticks or observed_ticks < since:
        raise ValueError("BOOT_CLOCK_HISTORY_UNPROVEN")
    intervals.append((epoch, since, observed_ticks))
    return intervals


def file_boot_matches(receipt, intervals):
    boot = utc_ticks(receipt["os_boot_time"])
    start, ready = utc_ticks(receipt["service_start_time"]), utc_ticks(receipt["ready_at"])
    if start > ready or ready > intervals[-1][2]:
        return False
    # Win32_OperatingSystem.LastBootUpTime is a CIM datetime, with six fractional digits.
    # Intersect the clock settings that existed while this exact service was starting.
    return any(boot == epoch//10*10 and max(start, low) <= min(ready, high)
               for epoch, low, high in intervals)


def norm(path):
    return os.path.normcase(os.path.normpath(str(path)))


def same_generation(one, two):
    return all(one.get(k) == two.get(k) and one.get(k) is not None for k in ("pid", "started_ticks"))


def optional_protected(path, safe):
    """Both production callers use fixed files in the administrator-owned Startup directory."""
    path = safe(path, True)
    try:
        stream = path.open("rb")
    except FileNotFoundError:
        return None
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("DUPLICATE_OWNER_FIELD")
            result[key] = value
        return result
    with stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("OWNER_RECORD_TOO_LARGE")
    value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if type(value) is not dict:
        raise ValueError("OWNER_RECORD_SHAPE")
    return value


def prior_for_archive(core, proof, owner, root_hashes, cutoff):
    """A separately verified historical observation can authorize only old-lock classification."""
    need = core.require
    need(type(proof) is dict and set(proof) == {
        "schema", "version", "manifest_sha256", "old_boot_ticks", "roles",
        "parents", "root_sha256", "witness_sha256", "ready_sha256"
    } and proof["schema"] == "r131-verified-prior-boot-owner/1", "HISTORICAL_OWNER_SHAPE")
    need((proof["version"], proof["manifest_sha256"]) == (PREVIOUS_VERSION, PREVIOUS_MANIFEST),
         "HISTORICAL_RELEASE_MISMATCH")
    need(all(isinstance(proof[k], str) and re.fullmatch(r"[0-9a-f]{64}", proof[k])
             for k in ("witness_sha256", "ready_sha256")) and proof["witness_sha256"] != proof["ready_sha256"],
         "INDEPENDENT_HISTORY_REQUIRED")
    need(set(ROOT_NAMES) <= set(root_hashes) <= {*ROOT_NAMES, "mcp-metadata.ndjson"}
         and proof["root_sha256"] == root_hashes, "HISTORICAL_ROOT_WATERMARK_MISMATCH")
    start = proof["old_boot_ticks"]
    need(isinstance(start, str) and re.fullmatch(r"[1-9][0-9]{0,18}", start)
         and 0 < int(start) < cutoff, "HISTORICAL_BOOT_MISMATCH")
    roles = proof["roles"]
    images = {"pipe_owner": "python.exe", "native": "tunnel-client.exe", "host": "node.exe"}
    need(type(roles) is dict and set(roles) == set(images), "HISTORICAL_ROLE_SET")
    need(type(owner) is dict and owner.get("user_sid") == SID and type(owner.get("session_id")) is int
         and owner["session_id"] > 0, "HISTORICAL_OWNER_ACCOUNT")
    for name, image in images.items():
        item = roles[name]
        need(type(item) is dict and set(item) == {"pid", "started_ticks", "image", "session_id", "user_sid"}
             and type(item["pid"]) is int and item["pid"] > 0 and item["image"] == image
             and item["user_sid"] == SID and type(item["session_id"]) is int
             and item["session_id"] == owner["session_id"] and type(item["started_ticks"]) is str
             and re.fullmatch(r"[1-9][0-9]{0,18}", item["started_ticks"])
             and int(start) <= int(item["started_ticks"]) < cutoff, "HISTORICAL_ROLE_IDENTITY")
    pipe, native, host = (roles[k] for k in ("pipe_owner", "native", "host"))
    need(len({pipe["pid"], native["pid"], host["pid"]}) == 3 and same_generation(owner, host)
         and int(pipe["started_ticks"]) <= int(native["started_ticks"]) <= int(host["started_ticks"])
         and proof["parents"] == {"native": pipe["pid"], "host": native["pid"]}, "HISTORICAL_CHAIN_MISMATCH")
    return {"host": owner, "native": native, "pipe_owner": pipe}


def require_old_generation_gone(core, old, live, cutoff):
    core.require(type(live) is dict and live.get("pid") == old["pid"], "PROCESS_OBSERVATION_UNKNOWN")
    if live.get("state") == "ABSENT":
        return
    birth = live.get("started_ticks")
    core.require(live.get("state") == "PRESENT" and type(live.get("exited")) is bool
                 and isinstance(birth, str) and re.fullmatch(r"[1-9][0-9]{0,18}", birth),
                 "PROCESS_OBSERVATION_UNKNOWN")
    core.require(live["exited"] or (birth != old["started_ticks"] and int(birth) >= cutoff),
                 "PREVIOUS_RESOURCE_STILL_LIVE")


def require_preflight_old_generation_gone(site, old):
    """The old-generation census needs birth identity, not a process wait handle."""
    from diagnostics import diagnostic_scope

    need = site.core.require
    pid, prior_birth = old["pid"], str(old["started_ticks"])
    cutoff = site.resource_cutoff
    need(type(pid) is int and 0 < pid < 2**32 and prior_birth.isdecimal()
         and 0 < int(prior_birth) < cutoff, "RESOURCE_NOT_FROM_PREVIOUS_BOOT")
    kernel = site.windows.k
    birth = None
    access = 0x1000  # PROCESS_QUERY_LIMITED_INFORMATION
    with diagnostic_scope(api="OpenProcess", object_category="PROCESS", pid=pid,
                          requested_access=["PROCESS_QUERY_LIMITED_INFORMATION"], access_mask=access):
        handle = kernel.OpenProcess(access, False, pid)
        error = ctypes.get_last_error()
        if not handle and error != 87:  # ERROR_INVALID_PARAMETER is the original absent-PID result.
            raise ctypes.WinError(error)
    if handle:
        try:
            times = [wintypes.FILETIME() for _ in range(4)]
            with diagnostic_scope(api="GetProcessTimes", object_category="PROCESS", pid=pid,
                                  requested_access=["PROCESS_QUERY_LIMITED_INFORMATION"]):
                if not kernel.GetProcessTimes(handle, *map(ctypes.byref, times)):
                    raise ctypes.WinError(ctypes.get_last_error())
            birth = ((times[0].dwHighDateTime << 32) | times[0].dwLowDateTime) + 504911232000000000
        finally:
            kernel.CloseHandle(handle)
    now = site.windows.boot()
    need(now["boot_ticks"] == site.boot["boot_ticks"], "BOOT_IDENTITY_CHANGED")
    if birth is not None:
        # An unchanged or ambiguous birth may still be live. Exit FILETIME is
        # deliberately unused, even if the API populated it.
        need(cutoff <= birth <= int(now["observed_ticks"]), "PREVIOUS_RESOURCE_STILL_LIVE")


def content_digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()


def helper_failure_event(record_id, helper_pid):
    """Read only the specified PowerShell Operational failure for this helper."""
    if any(type(v) is not int or v <= 0 for v in (record_id,helper_pid)):
        raise ValueError("SHARED_HELPER_EVENT_IDENTITY")
    channel = "Microsoft-Windows-PowerShell/Operational"
    query = (f"*[System[Provider[@Name='Microsoft-Windows-PowerShell'] and EventID=4100 and "
             f"EventRecordID={record_id} and Execution[@ProcessID='{helper_pid}']]]")
    api = ctypes.WinDLL("wevtapi.dll", use_last_error=True, winmode=0x800)
    h, d = wintypes.HANDLE, wintypes.DWORD
    api.EvtQuery.argtypes = [h,wintypes.LPCWSTR,wintypes.LPCWSTR,d]
    api.EvtQuery.restype = h
    api.EvtNext.argtypes = [h,d,ctypes.POINTER(h),d,d,ctypes.POINTER(d)]
    api.EvtRender.argtypes = [h,h,d,d,wintypes.LPVOID,ctypes.POINTER(d),ctypes.POINTER(d)]
    api.EvtClose.argtypes = [h]
    with ExitStack() as opened:
        result = api.EvtQuery(None,channel,query,0x201)
        if not result:
            raise ctypes.WinError(ctypes.get_last_error())
        opened.callback(api.EvtClose,result)
        event, returned = h(),d()
        if not api.EvtNext(result,1,ctypes.byref(event),5000,0,ctypes.byref(returned)):
            raise ctypes.WinError(ctypes.get_last_error())
        opened.callback(api.EvtClose,event)
        used, fields = d(),d()
        if api.EvtRender(None,event,1,0,None,ctypes.byref(used),ctypes.byref(fields)) or ctypes.get_last_error()!=122:
            raise ValueError("SHARED_HELPER_EVENT_SIZE")
        if not 0 < used.value <= 65536:
            raise ValueError("SHARED_HELPER_EVENT_SIZE")
        buf = ctypes.create_unicode_buffer((used.value+1)//2)
        if not api.EvtRender(None,event,1,ctypes.sizeof(buf),buf,ctypes.byref(used),ctypes.byref(fields)):
            raise ctypes.WinError(ctypes.get_last_error())
        return buf.value


def helper_event_proof(core, xml, case, rid):
    ns = {"e":"https://example.invalid"}
    root = ET.fromstring(xml)
    sysrow = root.find("e:System",ns)
    need = core.require
    need(sysrow is not None and all(sysrow.find(n,ns) is not None for n in ("e:Provider","e:Execution","e:TimeCreated"))
         and sysrow.findtext("e:Channel",namespaces=ns)=="Microsoft-Windows-PowerShell/Operational"
         and sysrow.find("e:Provider",ns).get("Name")=="Microsoft-Windows-PowerShell"
         and sysrow.findtext("e:EventID",namespaces=ns)=="4100"
         and sysrow.findtext("e:EventRecordID",namespaces=ns)==str(rid)
         and sysrow.find("e:Execution",ns).get("ProcessID")==str(case["old_pids"][0]), "SHARED_HELPER_EVENT_SOURCE")
    fields = root.findall("e:EventData/e:Data",ns)
    data = {f.get("Name"):f.text or "" for f in fields}
    need(len(data)==len(fields) and "FIXED_NATIVE_HELPER_FAILED_SEE_STAGE_METADATA" in data.get("Payload",""),
         "SHARED_HELPER_EVENT_FAILURE")
    args = [str(SYSTEM_PS),"-NoProfile","-NonInteractive","-ExecutionPolicy","RemoteSigned","-File",
            str(FORMAL/"Start-NativeConsole.ps1"),"-Kind","backend","-InstanceId",case["instance_id"],
            "-RequestId","native-backend-"+case["generation"],"-GenerationId",case["generation"]]
    def token(i,a):
        value=re.escape(a)
        if i <= 6 or i in (7,9,11,13):
            value="(?i:"+value+")"
        return '(?:'+value+'|"'+value+'")'
    form = r"\s+".join(token(i,a) for i,a in enumerate(args))
    need(sum(bool(re.fullmatch(r"\s*[^=\r\n]+=\s*"+form+r"\s*",line))
             for line in data.get("ContextInfo","").splitlines())==1, "SHARED_HELPER_EVENT_ARGUMENTS")
    return {"record_id":rid,"time":sysrow.find("e:TimeCreated",ns).get("SystemTime"),
            "xml_sha256":hashlib.sha256(xml.encode("utf-8")).hexdigest()}


def original_helper_association(site, case, binding, event=None, *, predispatch=False, film=False):
    """Only a match to the old producer's exact bytes binds the helper and supervisor."""
    need = site.core.require
    need(not film or (predispatch and case["instance_id"] == FILM_CASE_ID), "FILM_PREDISPATCH_WRONG_CASE")
    fields = {"request_id", "request_hash", "originals_sha256", "helper_time", "event_record_id"}
    if not predispatch:
        fields.add("supervisor_exit_code")
    need(type(binding) is dict and set(binding) == fields, "SHARED_ORIGINAL_PARENT_BINDING_UNAVAILABLE")
    originals = {n:fact["sha256"] for n,fact in case["originals"].items()}
    need(binding["request_id"]==case["request_id"] and binding["request_hash"]==case["request_hash"]
         and binding["originals_sha256"]==content_digest(originals), "SHARED_INDEPENDENT_WATERMARK_MISMATCH")
    need(len(case["old_pids"]) == (1 if predispatch else 2), "SHARED_ORIGINAL_PROCESS_COUNT")
    helper = case["old_pids"][0]
    supervisor = None if predispatch else case["old_pids"][1]
    stamp = binding["helper_time"]
    exit_code = binding.get("supervisor_exit_code")
    rid = binding["event_record_id"]
    need(isinstance(stamp,str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z",stamp)
         and (exit_code is None or type(exit_code) is int and -2147483648<=exit_code<=4294967295)
         and type(rid) is int and 0<rid<2**64, "SHARED_HELPER_PROJECTION_INVALID")
    from adoption import read_json
    def original(suffix):
        names = [n for n in originals if n.endswith(suffix)]
        need(len(names)==1,"SHARED_PROJECTION_LAYOUT")
        target = site.safe(site.state/case["instance_id"]/names[0])
        before = site.fingerprint(target)
        need(before==case["originals"][names[0]],"SHARED_ORIGINAL_CHANGED")
        value=read_json(target,unique=True)
        need(site.fingerprint(target)==before,"SHARED_ORIGINAL_CHANGED")
        return value
    diag = original(".result.json")["diagnostic"]
    if predispatch:
        start_time = original(".dispatch.json")["at"]
        stage, code = "PREFLIGHT", "NODE_PIN_REQUIRED" if film else "NORMAL_OWNER_SESSION1_REQUIRED"
    else:
        failure = original(".failure.json")
        need(failure["pid"] == supervisor, "SHARED_WRONG_SUPERVISOR")
        start_time = failure["at"]
        stage, code = "WAIT_FOR_BACKEND", "NATIVE_SUPERVISOR_EXIT_BEFORE_BIND"
    projection = dict(at=stamp,revision="R131-G2",stage=stage,
        fixed_code=code,exception_type="System.Management.Automation.RuntimeException",
        native_error_code=None,supervisor_pid=supervisor,supervisor_exited=None if predispatch else True,supervisor_exit_code=exit_code,
        raw_error_not_saved=True)
    raw = (json.dumps(projection,separators=(",",":"))+"\r\n").encode("ascii")
    need(diag["helper_pid"]==helper and (diag["stage"], diag["fixed_code"]) == (stage, code) and len(raw)==diag["stdout_bytes"]
         and hashlib.sha256(raw).hexdigest()==diag["stdout_sha256"], "SHARED_ORIGINAL_HELPER_SHA_MISMATCH")
    if event is None:
        xml = helper_failure_event(rid, helper)
        if predispatch:
            security = ET.fromstring(xml).find("{*}System/{*}Security")
            need(security is not None and security.get("UserID") == SID, "SHARED_HELPER_EVENT_USER")
        event=helper_event_proof(site.core,xml,case,rid)
    need(type(event) is dict and set(event)=={"record_id","time","xml_sha256"} and type(event["record_id"]) is int
         and event["record_id"]==rid and isinstance(event["xml_sha256"],str) and isinstance(event["time"],str)
         and re.fullmatch("[0-9a-f]{64}",event["xml_sha256"]) and utc_ticks(start_time)<=utc_ticks(stamp)
         <=utc_ticks(event["time"])<utc_ticks(diag["at"])+10000, "SHARED_HELPER_EVENT_TIME")
    return {"input":dict(binding),"operational_event":event}


def entry_present(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def consecutive_starts(core, previous, current):
    starts = [list(row[:3]) for row in boot_clock_events(2) if row[1] == 12]
    core.require(starts == [previous,current] and previous[0] < current[0],
                 "SHARED_KERNEL_START_NOT_ADJACENT")


def shared_preservation_snapshot(site, hub, instance_id, *, predispatch=False, film=False, window_probe=False):
    """Read the exact first-generation layout. It carries no authority to close or retry."""
    need = site.core.require
    machine = "example-host"
    need(not film or (predispatch and instance_id == FILM_CASE_ID), "FILM_PREDISPATCH_WRONG_CASE")
    need(not window_probe or (predispatch and not film and instance_id == PROBE_CASE), "WINDOW_PROBE_WRONG_CASE")
    id_pattern = r"[A-Za-z0-9_-]{1,128}"
    uuid = "[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
    def valid_id(value):
        return (isinstance(value, str) and re.fullmatch(id_pattern, value)
                and value not in ("__proto__", "constructor", "prototype"))
    need(valid_id(instance_id) and hub.get("format") == 2 and hub.get("machine_id") == machine
         and hub.get("authorization_contract") == "r131-general-occupancy-v1"
         and not entry_present(site.state/"sessions.json.next"), "SHARED_ROOT_UNPROVEN")
    row = hub["instances"].get(instance_id)
    need(type(row) is dict and set(row) == {
        "machine_id", "instance_id", "state", "reason", "cwd", "window", "process",
        "resource_scope_complete", "resource_domains"}, "SHARED_INSTANCE_LAYOUT")
    cwd = row["cwd"]
    need(row["machine_id"] == machine and row["instance_id"] == instance_id
         and row["state"] in ("UNKNOWN", "UNKNOWN_NO_AUTO_REATTACH")
         and row["process"] is None and row["window"] is None and row["resource_scope_complete"] is True
         and row["reason"] == "FIXED_CONSOLE_HELPER_FAILED_NO_CONTENT" and isinstance(cwd, str)
         and re.match(r"^[A-Za-z]:[\\/]", cwd) and "\0" not in cwd and ":" not in cwd[2:]
         and all(bit not in (".", "..") and not bit.endswith((".", " ")) for bit in re.split(r"[\\/]", cwd))
         and row["resource_domains"] == [cwd], "SHARED_RESOURCE_OR_SCOPE_CHANGED")
    linked = [(k, v) for k, v in hub["requests"].items() if v.get("instance_id") == instance_id]
    need(len(linked) == 1 and not any(v.get("instance_id") == instance_id
         or k == instance_id or k.startswith(instance_id+"/")
         for group in ("bindings", "windows", "previews") for k, v in hub[group].items()),
         "SHARED_OTHER_REQUEST_OR_BINDING")
    rid, req = linked[0]
    args = {"cwd": cwd, "machine_id": machine, "instance_id": instance_id, "request_id": rid}
    owner = req.get("owner_host")
    need(valid_id(rid) and set(req) == {"state", "kind", "owner_host", "hash", "instance_id"}
         and req["state"] == "UNKNOWN_NO_REPLAY" and req["kind"] == "instance_create"
         and req["hash"] == content_digest({"kind": "instance_create", "args": args})
         and type(owner) is dict and set(owner) == {"pid", "started_ticks"}
         and type(owner["pid"]) is int and owner["pid"] > 0 and isinstance(owner["started_ticks"], str)
         and re.fullmatch("[1-9][0-9]{0,18}", owner["started_ticks"]), "SHARED_CREATE_OR_OWNER_CHANGED")

    root = site.safe(site.state/instance_id)
    def names(folder):
        return {site.safe(p).name for p in folder.iterdir()}
    need(names(root) == {"shared-initial.claim.json", "generations"}, "SHARED_EXTRA_INSTANCE_MEMBER")
    folder = site.safe(root/"generations")
    generations = names(folder)
    need(len(generations) == 1, "SHARED_GENERATION_COUNT")
    generation = next(iter(generations))
    need(re.fullmatch("g-"+uuid, generation), "SHARED_GENERATION_NAME")
    folder = site.safe(folder/generation)
    files = names(folder)
    dispatches = [n for n in files if re.fullmatch("helper-"+uuid+r"\.dispatch\.json", n)]
    failures = [n for n in files if re.fullmatch(r"native-entry-[1-9][0-9]{0,9}\.failure\.json", n)]
    need(len(dispatches) == 1 and len(failures) == (0 if predispatch else 1), "SHARED_HELPER_OR_SUPERVISOR_COUNT")
    dispatch = dispatches[0]
    result = dispatch.replace(".dispatch.", ".result.")
    need(files == {dispatch, result, *failures, "backend.launch.json", "connection.json"},
         "SHARED_EXTRA_GENERATION_MEMBER")
    originals = {}
    def original(path):
        from adoption import read_json
        fp = site.fingerprint(path)
        need(fp["bytes"] <= 65536, "SHARED_ORIGINAL_TOO_LARGE")
        data = read_json(site.safe(path), unique=True)
        need(type(data) is dict and site.fingerprint(path) == fp, "SHARED_ORIGINAL_CHANGED")
        originals[path.relative_to(root).as_posix()] = fp
        return data
    claim = original(root/"shared-initial.claim.json")
    launch, conn, sent, returned = (
        original(folder/n) for n in ("backend.launch.json", "connection.json", dispatch, result))
    connection = claim.get("connection_id")
    need(isinstance(connection, str) and re.fullmatch(uuid, connection), "SHARED_CONNECTION_ID")
    token = base64.urlsafe_b64encode(hashlib.sha256(f"{machine}/{instance_id}".encode()).digest()[:12]).decode()
    endpoint = site.safe(FORMAL/"ipc-r88"/("b-"+token), True)
    try:
        endpoint.lstat()
    except FileNotFoundError:
        site.safe(endpoint.parent)
    else:
        need(False, "SHARED_ENDPOINT_OCCUPIED")
    ticket = dict(schema_version=2, layout="r131-shared-generation-v2", bridge_version=(FILM_SOURCE_VERSION if film else PROBE_SOURCE[0] if window_probe else PREVIOUS_VERSION) if predispatch else LEGACY_VERSION,
                  machine_id=machine, instance_id=instance_id, cwd=cwd, connection_id=connection,
                  generation_id=generation, previous_generation_id=None, request_id="native-backend-"+generation,
                  endpoint=str(FORMAL/"ipc-r88"/("b-"+token)),
                  cli_pin={"path": CLI.as_posix(), "version":"0.171.0", "sha256": CLI_HASH})
    def body(doc):
        need(all(k in doc for k in ticket) and content_digest({k:doc[k] for k in ticket}) == content_digest(ticket),
             "SHARED_GENERATION_BINDING")
        return {k:v for k,v in doc.items() if k not in ticket}
    claim, launch, conn, sent, returned = map(body, (claim, launch, conn, sent, returned))
    if film or window_probe:
        writer = claim.pop("writer", None)
        need(type(writer) is dict and set(writer) == {"pid","started_ticks","started_at","user_sid","session_id"}
             and same_generation(writer,PROBE_OWNER if window_probe else FILM_OWNER) and writer["user_sid"]==SID
             and writer["session_id"]==(2 if window_probe else 1)
             and utc_ticks(writer["started_at"])==int((PROBE_OWNER if window_probe else FILM_OWNER)["started_ticks"]),
             "FILM_PREDISPATCH_CLAIM_WRITER_CHANGED")
    need(claim == dict(kind="backend", phase="CLAIMED", at=claim.get("at"), no_replay=True)
         and claim["no_replay"] is True and launch == {"kind":"backend"}, "SHARED_INITIAL_CLAIM_CHANGED")
    helper = "Start-NativeConsole.ps1"
    need(sent == dict(helper=helper, action=generation, at=sent.get("at"), state="DISPATCH_CLAIMED_NO_REPLAY")
         and set(returned) == {"diagnostic"}, "SHARED_HELPER_DISPATCH")
    diag = returned["diagnostic"]
    expected = dict(native_exit_code=1, transport_error_code=None, signal=None, helper_process_kill_reported=False,
                    operation_cancelled=False, outcome="UNKNOWN_NO_REPLAY", stage="START_NODE" if window_probe else "PREFLIGHT" if predispatch else "WAIT_FOR_BACKEND",
                    fixed_code=("NORMAL_SUPERVISOR_HANDOFF_UNCONFIRMED_NO_REPLAY" if window_probe else
                      ("NODE_PIN_REQUIRED" if film else "NORMAL_OWNER_SESSION1_REQUIRED") if predispatch
                      else "NATIVE_SUPERVISOR_EXIT_BEFORE_BIND"), control_attempted=None, confirmation_reply=None,
                    raw_output_retained=False, helper=helper)
    need(type(diag) is dict and set(diag) == set(expected)|{
        "at","helper_pid","stdout_bytes","stderr_bytes","stdout_sha256","stderr_sha256"}
         and content_digest({k:diag[k] for k in expected}) == content_digest(expected)
         and all(type(diag[k+"_bytes"]) is int and diag[k+"_bytes"] >= 0
                 and re.fullmatch("[0-9a-f]{64}", diag[k+"_sha256"]) for k in ("stdout","stderr")),
         "SHARED_HELPER_EXIT_UNPROVEN")
    for stream in ("stdout","stderr"):
        if diag[stream+"_bytes"] == 0:
            need(diag[stream+"_sha256"] == hashlib.sha256(b"").hexdigest(), "SHARED_EMPTY_STREAM_DIGEST")
    times = [claim["at"], sent["at"]]
    pids = [diag["helper_pid"]]
    if not predispatch:
        supervisor = int(failures[0].split("-")[2].split(".")[0])
        pids.append(supervisor)
        stopped = body(original(folder/failures[0]))
        need(stopped == dict(pid=supervisor, at=stopped.get("at"), stage="CHECK_OWNER", error_code="ENOENT",
                        error_details=dict(error_type="Error", system_code="ENOENT", bridge_code=None, errno=-4058,
                                           syscall=None, native_rpc_code=None),
                        native_spawn_attempted=False, raw_error_not_saved=True)
         and stopped["native_spawn_attempted"] is False and stopped["raw_error_not_saved"] is True,
         "SHARED_PRECLI_FAILURE_UNPROVEN")
        times.append(stopped["at"])
    need(all(type(pid) is int and 0 < pid <= 2147483647 for pid in pids)
         and len({owner["pid"], *pids}) == len(pids)+1, "SHARED_ROLE_PID")
    empty = dict.fromkeys(("persistence_failure","exit_invalid","backend","configuration","proxy","proxy_exit",
                           "backend_exit","wire","normal_close"))
    need(conn == dict(empty, at=conn.get("at"), phase="UNKNOWN_NO_REPLAY",
                      failure=dict(code=row["reason"], at=conn.get("at"), outcome="UNKNOWN_NO_REPLAY")),
         "SHARED_CONNECTION_HAS_ACTIVITY")
    event_times = list(map(utc_ticks, [*times, diag["at"], conn["at"]]))
    need(event_times == sorted(event_times) and int(owner["started_ticks"]) <= event_times[0],
         "SHARED_EVENT_ORDER")
    return dict(instance_id=instance_id, request_id=rid, owner_host=owner, request_hash=req["hash"],
                preserved_row=content_digest({k:v for k,v in row.items() if k != "state"}),
                generation=generation, connection=connection, old_pids=pids, originals=originals,
                last_event_ticks=event_times[-1])


def observe_preserved_pids(site, pids, new_boot_cutoff=None, last_event=None):
    reused = {}
    monotonic = all(x[0] <= y[0] for x,y in zip(site.epochs,site.epochs[1:]))
    ceiling = int(site.windows.boot()["observed_ticks"])
    for pid in pids:
        obs = site.windows.process(pid)
        site.core.require(obs.get("pid") == pid, "SHARED_PID_OBSERVATION_UNKNOWN")
        if obs.get("state") == "ABSENT":
            continue
        birth = obs.get("started_ticks")
        site.core.require(obs.get("state") == "PRESENT" and type(obs.get("exited")) is bool
                          and isinstance(birth,str) and re.fullmatch("[1-9][0-9]{0,18}",birth)
                          and 0 < int(birth) <= ceiling, "SHARED_PRIOR_PROCESS_LIVE_OR_UNKNOWN")
        if obs["exited"]:
            continue
        if new_boot_cutoff is not None:
            site.core.require(int(birth)>=new_boot_cutoff,"SHARED_PRIOR_PROCESS_LIVE_OR_UNKNOWN")
        else:
            # JS completion timestamps have millisecond precision. There is no historical birth to fill in.
            site.core.require(last_event is not None and monotonic and int(birth)>=last_event+10000,
                              "SHARED_PRIOR_PROCESS_LIVE_OR_UNKNOWN")
            reused[pid]=int(birth)
    if new_boot_cutoff is None:
        table=site.windows.table()
        for pid,birth in reused.items():
            again=site.windows.process(pid)
            site.core.require(pid in table and again.get("pid")==pid and again.get("state")=="PRESENT"
                              and again.get("exited") is False and again.get("started_ticks")==str(birth),
                              "SHARED_REUSED_GENERATION_CHANGED")
        for child,row in table.items():
            parent=row["parent_pid"]
            if parent in pids:
                site.core.require(parent in reused,"SHARED_DESCENDANT_PRESENT")
                fact=site.windows.process(child)
                tick=fact.get("started_ticks")
                site.core.require(fact.get("pid")==child and fact.get("state")=="PRESENT"
                                  and isinstance(tick,str) and re.fullmatch("[1-9][0-9]{0,18}",tick)
                                  and reused[parent] < int(tick) <= ceiling,"SHARED_DESCENDANT_PRESENT")


def film_predispatch_case(site, hub):
    """Qualify the frozen NODE_PIN_REQUIRED case with its original evidence."""
    case = shared_preservation_snapshot(site, hub, FILM_CASE_ID, predispatch=True, film=True)
    originals = {name: {k: value[k] for k in ("bytes", "sha256")} for name, value in case["originals"].items()}
    site.core.require(case["owner_host"] == FILM_OWNER and case["request_id"] == FILM_REQUEST_ID
                      and case["request_hash"] == FILM_REQUEST_HASH and case["generation"] == FILM_GENERATION
                      and case["old_pids"] == FILM_PIDS and originals == FILM_ORIGINALS,
                      "FILM_PREDISPATCH_ORIGINALS_CHANGED")
    return case


def film_helper_binding(case):
    return {"request_id": FILM_REQUEST_ID, "request_hash": FILM_REQUEST_HASH,
            "originals_sha256": content_digest({n: f["sha256"] for n, f in case["originals"].items()}),
            "helper_time": FILM_HELPER_ORIGINAL_TIME, "event_record_id": FILM_HELPER_EVENT["record_id"]}


def capture_film_predispatch(site, hub, events):
    prior = site.previous or {}
    old_source = (prior.get("version"), prior.get("manifest_sha256"))
    site.core.require(old_source == (FILM_SOURCE_VERSION, FILM_SOURCE_MANIFEST)
                      and list(events[0][:3]) == FILM_BOOT_EVENT
                      and prior["boot_ticks"] == str(FILM_BOOT_EVENT[2])
                      and same_generation(prior["host"], FILM_OWNER)
                      and hub["instances"].get(FILM_CASE_ID, {}).get("state") == "UNKNOWN",
                      "FILM_PREDISPATCH_OLD_HOST_OR_BOOT_CHANGED")
    source = site.fingerprint(site.safe(FORMAL / "Start-NativeConsole.ps1"))
    site.core.require(source["sha256"] == FILM_SOURCE_PROGRAM_SHA, "FILM_PREDISPATCH_OLD_PROGRAM_CHANGED")
    case = film_predispatch_case(site, hub)
    origin = original_helper_association(site, case, film_helper_binding(case), predispatch=True, film=True)
    site.core.require(origin["operational_event"] == FILM_HELPER_EVENT, "FILM_PREDISPATCH_WINDOWS_EVENT_CHANGED")
    observe_preserved_pids(site, case["old_pids"], last_event=case["last_event_ticks"])
    return {"schema": "r131-film-node-pin-predispatch/1", "case": case, "original_helper": origin,
            "source": {"version": old_source[0], "manifest": old_source[1], "program": source["sha256"]},
            "boot_event": FILM_BOOT_EVENT, "ready_sha256": site.fingerprint(BOOT_READY)["sha256"]}


def retained_film_predispatch(site, hub, events):
    """Recheck the protected maintenance proof. Never reattach or release the case."""
    c = site.core
    record = site.binding.get("film_predispatch")
    c.require(type(record) is dict and set(record) == {"proof", "sha256"}, "FILM_PREDISPATCH_RECEIPT_REQUIRED")
    proof = record["proof"]
    digest = record["sha256"]
    c.require(type(proof) is dict and set(proof) == {"schema", "case", "original_helper", "source", "boot_event", "ready_sha256"}
              and isinstance(digest, str) and re.fullmatch("[a-f0-9]{64}", digest)
              and content_digest(proof) == digest and proof["schema"] == "r131-film-node-pin-predispatch/1"
              and proof["source"] == {"version": FILM_SOURCE_VERSION, "manifest": FILM_SOURCE_MANIFEST, "program": FILM_SOURCE_PROGRAM_SHA}
              and proof["boot_event"] == FILM_BOOT_EVENT and isinstance(proof["ready_sha256"], str)
              and re.fullmatch("[a-f0-9]{64}", proof["ready_sha256"]), "FILM_PREDISPATCH_RECEIPT_CHANGED")
    case = film_predispatch_case(site, hub)
    expected = {"input": film_helper_binding(case), "operational_event": FILM_HELPER_EVENT}
    c.require(case == proof["case"] and proof["original_helper"] == expected
              and original_helper_association(site, case, expected["input"], expected["operational_event"],
                                              predispatch=True, film=True) == expected,
              "FILM_PREDISPATCH_RECEIPT_SCOPE_CHANGED")
    c.require(FILM_BOOT_EVENT[2] < int(FILM_OWNER["started_ticks"]) <= case["last_event_ticks"] < site.resource_cutoff,
              "FILM_PREDISPATCH_DISTINCT_BOOT_REQUIRED")
    prior = site.previous or {}
    prior_release = prior.get("version"), prior.get("manifest_sha256")
    if prior_release == (FILM_SOURCE_VERSION, FILM_SOURCE_MANIFEST):
        c.require(prior.get("boot_ticks") == str(FILM_BOOT_EVENT[2])
                  and same_generation(prior["host"], FILM_OWNER)
                  and site.fingerprint(BOOT_READY)["sha256"] == proof["ready_sha256"]
                  and hub["instances"][FILM_CASE_ID]["state"] == "UNKNOWN",
                  "FILM_PREDISPATCH_FIRST_HANDOVER_CHANGED")
        boot = FILM_BOOT_EVENT
    else:
        c.require(prior_release in ((VERSION, MANIFEST), PROBE_SOURCE, INGRESS_SOURCE, FORWARD_PREDECESSOR) and prior.get("film_predispatch_sha256") == digest
                  and hub["instances"][FILM_CASE_ID]["state"] == "UNKNOWN_NO_AUTO_REATTACH",
                  "FILM_PREDISPATCH_PRIOR_HANDOVER_UNPROVEN")
        boot = prior["film_predispatch_boot_event"]
    _r1_failed_retained_adjacency(site,boot,list(events[0][:3]))
    observe_preserved_pids(site, case["old_pids"], site.resource_cutoff)
    return digest, case


def window_probe_case(site, hub):
    case = shared_preservation_snapshot(site, hub, PROBE_CASE, predispatch=True, window_probe=True)
    site.core.require(case["request_id"] == PROBE_CASE + "-create" and case["owner_host"] == PROBE_OWNER
                      and case["request_hash"] == PROBE_REQUEST_HASH and case["generation"] == PROBE_GENERATION
                      and case["old_pids"] == [26044]
                      and {n: (f["bytes"], f["sha256"]) for n,f in case["originals"].items()} == PROBE_FILES,
                      "WINDOW_PROBE_ORIGINALS_CHANGED")
    return case


def capture_window_probe(site, hub, events):
    """Bind an unresolved create at the live predecessor; the next boot retires its local resources."""
    prior = site.previous or {}
    c = site.core
    c.require((prior.get("version"), prior.get("manifest_sha256")) == PROBE_SOURCE
              and list(events[0][:3]) == PROBE_BOOT_EVENT and prior.get("boot_ticks") == str(PROBE_BOOT_EVENT[2])
              and same_generation(prior.get("host", {}), PROBE_OWNER)
              and site.current_owner() == prior["host"] and site.fingerprint(BOOT_READY)["sha256"] == PROBE_READY_SHA256
              and utc_ticks(prior["at"]) >= int(PROBE_OWNER["started_ticks"])
              and hub["instances"].get(PROBE_CASE, {}).get("state") == "UNKNOWN", "WINDOW_PROBE_PREDECESSOR_CHANGED")
    case = window_probe_case(site, hub)
    observe_preserved_pids(site, case["old_pids"], last_event=case["last_event_ticks"])
    return {"schema":"r131-window-probe-cold-preservation/1", "source":list(PROBE_SOURCE),
            "boot_event":PROBE_BOOT_EVENT, "ready_sha256":PROBE_READY_SHA256, "case":case}


def retained_window_probe(site, hub, events):
    c = site.core
    record = site.binding.get("window_probe_preservation")
    c.require(type(record) is dict and set(record) == {"proof","sha256"}, "WINDOW_PROBE_PROTECTED_WITNESS_REQUIRED")
    case = window_probe_case(site, hub)
    proof = {"schema":"r131-window-probe-cold-preservation/1", "source":list(PROBE_SOURCE),
             "boot_event":PROBE_BOOT_EVENT, "ready_sha256":PROBE_READY_SHA256, "case":case}
    digest = record["sha256"]
    c.require(record["proof"] == proof and content_digest(proof) == digest
              and PROBE_BOOT_EVENT[2] < int(PROBE_OWNER["started_ticks"]) <= case["last_event_ticks"] < site.resource_cutoff,
              "WINDOW_PROBE_PROTECTED_WITNESS_CHANGED")
    prior = site.previous or {}
    previous = prior.get("version"), prior.get("manifest_sha256")
    state = hub["instances"][PROBE_CASE]["state"]
    if previous == PROBE_SOURCE and same_generation(prior.get("host", {}), PROBE_OWNER):
        c.require(prior.get("boot_ticks") == str(PROBE_BOOT_EVENT[2])
                  and site.fingerprint(BOOT_READY)["sha256"] == PROBE_READY_SHA256 and state == "UNKNOWN",
                  "WINDOW_PROBE_FIRST_HANDOVER_CHANGED")
        boot = PROBE_BOOT_EVENT
    else:
        c.require(previous in ((VERSION, MANIFEST), INGRESS_SOURCE, FORWARD_PREDECESSOR) and prior.get("window_probe_preservation_sha256") == digest
                  and state == "UNKNOWN_NO_AUTO_REATTACH", "WINDOW_PROBE_SUBSEQUENT_HANDOVER_UNPROVEN")
        boot = prior["window_probe_preservation_boot_event"]
    _r1_failed_retained_adjacency(site,boot,list(events[0][:3]))
    observe_preserved_pids(site, case["old_pids"], site.resource_cutoff)
    return digest, case


def read_existing(site, core):
    """Verify known live ownership by the current kernel and loopback status."""
    ready = site.previous
    identity = site.current_owner()
    if not ready or not identity or not same_generation(identity, ready["host"]):
        return False
    if not site.kernel_live(ready):
        return False
    release = ready["version"], ready["manifest_sha256"]
    core.require(release in ((VERSION, MANIFEST), (PREVIOUS_VERSION, PREVIOUS_MANIFEST), FORWARD_PREDECESSOR),
                 "OWNER_RELEASE_MISMATCH")
    if release in ((VERSION,MANIFEST),(PREVIOUS_VERSION,PREVIOUS_MANIFEST),FORWARD_PREDECESSOR):
        boot=ready.get("boot_ticks","")
        core.require(isinstance(boot,str) and re.fullmatch(r"[1-9][0-9]{16,18}",boot),"READY_BOOT_INVALID")
        operation=RUNS/boot
        complete=read(site.safe(operation/"READY.json"))
        core.require(complete.get("identity")=={k:v for k,v in ready.items() if k!="at"}
            and not entry_present(operation/"START_OBSERVATION_STOP.json"),"READY_PUBLICATION_INCOMPLETE")
        channel=read(site.safe(site.state/"mcp-channel.json"))
        core.require(channel.get("state")=="ONLINE" and channel.get("host_identity")==identity,"HOST_CHANNEL_NOT_READY")
    site.check_health(ready["health_file"], identity)
    return True


def _require_forward(test, label):
    if not test:
        raise ValueError(label)

def forward_inventory(state,safe,fingerprint,root_names=None):
    """Record names including empty directories. The caller can reuse the existing root directory handle."""
    names=set();files={}
    def visit(root, supplied=None):
        entries=sorted(supplied if supplied is not None else (p.name for p in safe(root).iterdir()))
        for name in entries:
            _require_forward(name not in (".","..") and Path(name).name==name,"STATE_NAME_INVALID")
            p=safe(root/name);rel=p.relative_to(state).as_posix();names.add(rel)
            if p.is_dir():
                visit(p)
            else:
                files[rel]=fingerprint(p)
        if supplied is None:
            _require_forward(entries==sorted(p.name for p in root.iterdir()),"STATE_NAMESPACE_CHANGED")
    visit(state,root_names)
    return {"names":sorted(names),"files":files}

def forward_directory_names(handle):
    """Read the original exclusive FILE_LIST_DIRECTORY handle without opening a second handle."""
    api=ctypes.WinDLL("kernel32",use_last_error=True,winmode=0x800)
    info=api.GetFileInformationByHandleEx
    info.argtypes=[wintypes.HANDLE,ctypes.c_int,wintypes.LPVOID,wintypes.DWORD]
    info.restype=wintypes.BOOL
    buf=ctypes.create_string_buffer(64*1024)
    names=set()
    mode=15 # FileFullDirectoryRestartInfo, followed by FileFullDirectoryInfo
    while info(handle,mode,buf,ctypes.sizeof(buf)):
        mode=14;raw=buf.raw;offset=0
        while True:
            _require_forward(offset+68<=len(raw),"DIRECTORY_ENTRY_INVALID")
            step=struct.unpack_from("<I",raw,offset)[0]
            length=struct.unpack_from("<I",raw,offset+60)[0]
            _require_forward(length%2==0 and 0<length<=len(raw)-offset-68,"DIRECTORY_ENTRY_INVALID")
            name=raw[offset+68:offset+68+length].decode("utf-16-le")
            if name not in (".",".."):
                _require_forward(name not in names,"DIRECTORY_ENTRY_DUPLICATE");names.add(name)
            if not step:break
            _require_forward(step>=68 and step%8==0,"DIRECTORY_ENTRY_INVALID")
            offset+=step
    error=ctypes.get_last_error()
    if error!=18:raise ctypes.WinError(error)
    return names

def compare_forward_inventory(actual,prepared,*,archived_old_lock=False):
    names=set(prepared["names"]);files=dict(prepared["files"])
    if archived_old_lock:
        _require_forward("sessions.lock" in files,"ARCHIVED_OLD_LOCK_REQUIRED")
        names.remove("sessions.lock");files.pop("sessions.lock")
    _require_forward(actual["names"]==sorted(names) and actual["files"]==files,"COMPLETE_STATE_WATERMARK_CHANGED")


def forward_state_sha256(snapshot):
    encoded = json.dumps(snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def first_forward_state(core, site):
    """Bind the first no-ACK handover to the original protected maintenance snapshot."""
    prior = site.previous or {}
    archive_subject=_r1_failed_archive_host(site)
    if not same_generation(archive_subject,site.binding.get("maintenance_package",{}).get("from_host",{})):
        return None
    core.require(getattr(site, "predispatch", None) and getattr(site, "precli", None),
                 "FORWARD_BOTH_EXISTING_HOLDS_REQUIRED")
    # This retained generation requires its protected preimage even if a
    # mutable channel file subsequently claims to have delivered an ACK.
    digest = site.binding.get("first_forward_state_sha256")
    core.require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest), "FORWARD_PREPARED_STATE_DIGEST_REQUIRED")
    installed_file = site.binding.get("first_forward_file_generation_sha256")
    core.require(isinstance(installed_file, str) and re.fullmatch(r"[0-9a-f]{64}", installed_file)
                 and getattr(site, "file_generation", None) == installed_file, "FORWARD_INSTALLED_FILE_GENERATION_CHANGED")
    snapshot = forward_inventory(site.state, site.safe, site.fingerprint)
    core.require("sessions.lock" in snapshot["files"] and forward_state_sha256(snapshot) == digest,
                 "FORWARD_PREPARED_STATE_CHANGED")
    return snapshot


def verify_archived_forward_state(core, site, interval, prepared):
    names = forward_directory_names(interval.handle)
    current = forward_inventory(site.state, site.safe, site.fingerprint, names)
    core.require(names == forward_directory_names(interval.handle), "ROOT_NAME_SET_DRIFT")
    compare_forward_inventory(current, prepared, archived_old_lock=True)


INGRESS_OPERATION = 'r131-49ft7r2-20261129-efdad9c127cc'
INGRESS_SOURCE = ('0.12.49-r131-cli-selection-isolated.6-text.6', '6c8f935b78ffa09008badc96771f1b43e38ed8173c359c931aeee84bd2868a2f')
INGRESS_TARGET_MANIFEST = '8cea9d69c858012a660527fc318871fd641815ff3b1d9d70a1d513fd45726494'
INGRESS_INSTANCES = ('fixture-2181319989b7b7e', 'fixture-ef0bd7bcb37bfdb', 'fixture-4303befb7ba3f8a', 'fixture-63f39587243e283', 'fixture-3ecaa19ddca0766', 'fixture-b6d68e58c7c459f', 'fixture-bd3f1472d0c25b8')
INGRESS_SHARED = 'fixture-bd3f1472d0c25b8'
INGRESS_PREVIEW_OWNERS = ('fixture-84f850b595b0ed6', 'fixture-bd3f1472d0c25b8')
INGRESS_CLOSED_PREVIEW = 'fixture-84f850b595b0ed6'
INGRESS_WINDOW = '788364'
INGRESS_UNKNOWNS = ('fixture-64f040a40a7da7b', 'fixture-df093606e6b03d7', 'fixture-15134a4fb3cc61c', 'fixture-3d428dc9290fa4e', 'fixture-df1ac0ddc6fa7be', 'fixture-e06ae57a7093f95', 'fixture-53a492cd7040d39', 'fixture-8c5f6b483e66bd6')
INGRESS_OLD_BOOT = [26106, 12, 639305997465000000]
INGRESS_OLD_HOST = {'pid': 26344, 'started_ticks': '639306007163784573'}

def ingress_acl(path):
    api=ctypes.WinDLL("advapi32",use_last_error=True,winmode=0x800)
    query=api.GetFileSecurityW
    query.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)]
    query.restype=wintypes.BOOL
    needed=wintypes.DWORD()
    if query(str(path),7,None,0,ctypes.byref(needed)) or ctypes.get_last_error()!=122:
        raise ctypes.WinError(ctypes.get_last_error())
    buf=ctypes.create_string_buffer(needed.value)
    if not query(str(path),7,buf,len(buf),ctypes.byref(needed)):
        raise ctypes.WinError(ctypes.get_last_error())
    return hashlib.sha256(buf.raw[:needed.value]).hexdigest()

# Embedded into the fixed protected adapter. It has no CLI and performs no control operation.
def ingress_require(ok, code):
    if not ok:
        raise ValueError(code)


def ingress_hash(value):
    return hashlib.sha256(json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode("utf-8")).hexdigest()


def ingress_file(site, path):
    path = site.safe(path)
    with path.open("rb") as reader:
        return hashlib.file_digest(reader, "sha256").hexdigest()

def ingress_lock_owners(site):
    import msvcrt
    lock=site.safe(site.state/"sessions.lock")
    kernel=ctypes.WinDLL("kernel32",use_last_error=True,winmode=0x800)
    kernel.CreateFileW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
    kernel.CreateFileW.restype=wintypes.HANDLE
    h=kernel.CreateFileW(str(lock),0x80000000,7,None,3,0x00200000,None)
    if h==ctypes.c_void_p(-1).value:raise ctypes.WinError(ctypes.get_last_error())
    try:fd=msvcrt.open_osfhandle(h,os.O_RDONLY|os.O_BINARY)
    except BaseException:
        kernel.CloseHandle.argtypes=[wintypes.HANDLE];kernel.CloseHandle(h);raise
    class Io(ctypes.Structure):_fields_=[('status',ctypes.c_void_p),('info',ctypes.c_size_t)]
    class List(ctypes.Structure):_fields_=[('count',wintypes.ULONG),('ids',ctypes.c_size_t*1)]
    with os.fdopen(fd,'rb') as file:
        ingress_require(os.path.samestat(os.fstat(file.fileno()),lock.stat()),"CASE_NAMED_LOCK_CHANGED")
        api=ctypes.WinDLL("ntdll",winmode=0x800).NtQueryInformationFile
        api.argtypes=[wintypes.HANDLE,ctypes.POINTER(Io),ctypes.c_void_p,wintypes.ULONG,ctypes.c_int];api.restype=ctypes.c_long
        out=ctypes.create_string_buffer(16384);io=Io()
        ingress_require(api(h,ctypes.byref(io),out,len(out),47)>=0,"CASE_LOCK_HOLDERS_UNPROVEN")
        size=wintypes.ULONG.from_buffer(out).value;offset=List.ids.offset
        ingress_require(offset+size*ctypes.sizeof(ctypes.c_size_t)<=len(out),"CASE_LOCK_HOLDER_COUNT_INVALID")
        return set((ctypes.c_size_t*size).from_buffer(out,offset))-{os.getpid()}


def ingress_member_reads(site, hub):
    """Project the same per-instance reads as SessionHub; incomplete historical files retain their identity."""
    result = {}
    for iid in hub["instances"]:
        ingress_require(re.fullmatch(r"[A-Za-z0-9_-]{1,128}",iid), "CASE_INSTANCE_NAME_INVALID")
        directory = site.state/iid
        if not entry_present(directory):
            result[iid] = {"state":"MISSING_DIRECTORY"}
            continue
        site.safe(directory)
        source = directory/"state.json"
        if entry_present(directory/"state.json.next"):
            result[iid] = {"state":"UNREADABLE_LEDGER"}
        elif not entry_present(source):
            result[iid] = {"state":"MISSING_LEDGER"}
        else:
            result[iid] = {"state":"COMPLETE","sha256":ingress_file(site,source)}
    return result


def ingress_scope(site, hub, *, initial):
    need=ingress_require
    group=INGRESS_INSTANCES
    window=hub["windows"].get(INGRESS_WINDOW)
    if initial:
        need(set(hub["windows"])=={INGRESS_WINDOW} and len(hub["previews"])==2,
             "CASE_WINDOW_OR_PREVIEW_SET_CHANGED")
        need({k for k,v in hub["instances"].items() if v["state"]=="READY"}==set(group),"CASE_ACTIVE_SCOPE_CHANGED")
        need(all(r["state"] in ("RETURNED","UNKNOWN_NO_REPLAY") for r in hub["requests"].values()),"CASE_INFLIGHT_ROOT_REQUEST")
    need(window is not None and window["instance_id"]==INGRESS_SHARED and window["state"]=="BOUND_AT_OBSERVATION",
         "CASE_WINDOW_RECORD_MISSING_OR_CHANGED")
    user32=ctypes.WinDLL("user32",use_last_error=True,winmode=0x800)
    user32.IsWindow.argtypes=[wintypes.HWND];user32.IsWindow.restype=wintypes.BOOL
    need(not user32.IsWindow(int(INGRESS_WINDOW)),"CASE_OLD_WINDOW_PRESENT_OR_RECYCLED")
    retained_previews={k:v for k,v in hub["previews"].items() if v.get("instance_id") in INGRESS_PREVIEW_OWNERS}
    need(len(retained_previews)==2 and {v["instance_id"] for v in retained_previews.values()}==set(INGRESS_PREVIEW_OWNERS)
         and all(v.get("unsaved_state")=="UNKNOWN" for v in retained_previews.values()),"CASE_PREVIEW_BINDING_CHANGED")
    unknown={key:hub["requests"].get(key) for key in INGRESS_UNKNOWNS}
    need(all(v and v.get("state")=="UNKNOWN_NO_REPLAY" and re.fullmatch(r"[0-9a-f]{64}",v["hash"]) for v in unknown.values()), "CASE_HISTORIC_UNKNOWN_CHANGED")
    if initial:need(set(unknown)=={k for k,v in hub["requests"].items() if v["state"]=="UNKNOWN_NO_REPLAY"},"CASE_ADDITIONAL_UNKNOWN")
    records={}; originals={}; roles=[]
    def pin(path):
        path=site.safe(path)
        need(path.is_file() and path.stat().st_nlink==1,"CASE_ORIGINAL_NOT_PLAIN")
        rel=path.relative_to(site.state).as_posix()
        first=site.fingerprint(path)
        acl=ingress_acl(path)
        need(site.fingerprint(path)==first,"CASE_ORIGINAL_CHANGED_DURING_CAPTURE")
        originals[rel]={**first,"volume":str(path.stat().st_dev),"owner_group_dacl_sha256":acl}
        return path
    def identity(obj):
        need(isinstance(obj,dict) and type(obj.get("pid")) is int and obj["pid"]>0
             and isinstance(obj.get("started_ticks"),str) and re.fullmatch(r"[1-9][0-9]{15,18}",obj["started_ticks"])
             and type(obj.get("session_id")) is int and obj["session_id"]>0 and obj.get("user_sid")==SID,"CASE_PROCESS_IDENTITY_INCOMPLETE")
        return {"pid":obj["pid"],"started_ticks":obj["started_ticks"]}
    for iid in (*group,INGRESS_CLOSED_PREVIEW):
        row=hub["instances"].get(iid)
        need(row and row["instance_id"]==iid and row["machine_id"]=="example-host","CASE_REGISTERED_INSTANCE_CHANGED")
        if iid==INGRESS_CLOSED_PREVIEW:
            need(row["state"]=="CLOSED","CASE_CLOSED_PREVIEW_OWNER_CHANGED")
        else:
            need(row["state"] in (("READY",) if initial else ("READY","UNKNOWN_NO_AUTO_REATTACH")),"CASE_OWNER_STATE_CHANGED")
            proc=row["process"]
            need(proc["transport_kind"]==("registered_unix_websocket" if iid==INGRESS_SHARED else "task_scoped_stdio")
                 and proc["user_sid"]==SID and proc["session_id"]>0, "CASE_PROCESS_KIND_OR_ACCOUNT_CHANGED")
            roles.append(identity(proc))
        dirp=site.safe(site.state/iid)
        need(not entry_present(dirp/"state.json.next"),"CASE_PENDING_INSTANCE_COMMIT")
        data=read(pin(dirp/"state.json"))
        need(data.get("format")==3 and isinstance(data.get("tasks"),dict) and isinstance(data.get("requests"),dict),"CASE_TASK_INVENTORY_MISSING")
        inputs=list(data.get("pending_inputs",{}).values())
        for t in data["tasks"].values():
            need(t.get("state") in ("COMPLETED","CANCELLED","FAILED") and not t.get("storage_halted")
                 and all(o.get("state") in ("ACKNOWLEDGED","NOT_SENT","REJECTED") for o in t.get("operations",[])),
                 "CASE_TASK_OR_NATIVE_OPERATION_UNSETTLED")
            inputs.extend(t.get("approvals",{}).values())
        need(all(v.get("state") in ("ANSWERED","RESOLVED") for v in inputs)
             and all(v.get("state")=="RETURNED" for v in data["requests"].values()),"CASE_INPUT_OR_REQUEST_UNSETTLED")
        records[iid]=ingress_hash({k:v for k,v in row.items() if k!="state"})
    row=hub["instances"][INGRESS_SHARED]; proc=row["process"]; gid=proc["generation_id"]; connid=row["connection_id"]
    need(re.fullmatch(r"[A-Za-z0-9_-]{1,128}",gid) and connid==proc["connection_id"],"CASE_SHARED_BINDING_INVALID")
    d=site.safe(site.state/INGRESS_SHARED/"generations"/gid)
    names=sorted(p.name for p in d.iterdir())
    for name in names:
        need(Path(name).name==name and name.endswith(".json"), "CASE_GENERATION_EXTRA_OR_PENDING_FILE")
        pin(d/name)
    req={"backend.claim.json","backend.launch.json","backend.runtime.json","connection.json","proxy.identity.json"}
    windows=[n for n in names if n.startswith("tui-") and n.endswith(".window.json")]
    need(req.issubset(names) and len(windows)==1,"CASE_GENERATION_INCOMPLETE")
    first=windows[0][:-len(".window.json")]
    need({first+s for s in (".claim.json",".launch.json",".runtime.json",".window.json")}.issubset(names),"CASE_TUI_ORIGINAL_MISSING")
    c=read(d/"connection.json"); b=read(d/"backend.runtime.json"); proxy=read(d/"proxy.identity.json"); tui=read(d/(first+".runtime.json"))
    for obj in (c,b,proxy,tui):
        need(obj["machine_id"]=="example-host" and obj["instance_id"]==INGRESS_SHARED and obj["generation_id"]==gid
             and obj["connection_id"]==connid,"CASE_GENERATION_OR_CONNECTION_CHANGED")
    same=lambda a,b:identity(a)==identity(b)
    need(same(proc,b["child"]) and same(proc,c["backend"]) and same(proc["supervisor"],b["supervisor"])
         and same(proxy["proxy"],c["proxy"]) and proxy["phase"]=="PROXY_BOUND" and proxy["source"]=="OWNED_SPAWN_PROCESS_METADATA"
         and same(tui["backend"],proc) and identity(tui["child"])=={"pid":window["pid"],"started_ticks":window["started_ticks"]}
         and (window["backend_pid"],window["backend_started_ticks"])==(proc["pid"],proc["started_ticks"]) and
         read(d/windows[0])==window and tui.get("exit") is None, "CASE_SHARED_RESOURCE_OR_EXIT_CHANGED")
    roles.extend(identity(x) for x in (b["supervisor"],proxy["proxy"],tui["child"],tui["supervisor"]))
    need(len({(v["pid"],v["started_ticks"]) for v in roles})==len(roles),"CASE_RESOURCE_COLLISION")
    return dict(instance_rows=records,window=ingress_hash(window),previews={k:ingress_hash(v) for k,v in retained_previews.items()},
                unknowns={k:ingress_hash(v) for k,v in unknown.items()},originals=originals,roles=roles)


def ingress_preboot(site, hub, events):
    prev=site.previous or {}
    ingress_require((prev.get("version"),prev.get("manifest_sha256"))==INGRESS_SOURCE and
                    list(events[0][:3])==INGRESS_OLD_BOOT and same_generation(prev.get("host",{}),INGRESS_OLD_HOST)
                    and same_generation(site.current_owner() or {},INGRESS_OLD_HOST),"CASE_PREDECESSOR_CHANGED")
    shape=ingress_scope(site,hub,initial=True)
    return dict(schema="r131-case-carry/1",operation=INGRESS_OPERATION,source=list(INGRESS_SOURCE),
                boot_event=list(events[0][:3]),host=prev["host"],file_generation=site.file_generation,
                root_sha256=ingress_file(site,site.state/"sessions.json"),scope=shape)


def ingress_postboot(site, hub, events):
    binding=site.binding
    package=binding.get("maintenance_package")
    ingress_require(isinstance(package,dict) and package.get("operation")==INGRESS_OPERATION and
                    isinstance(package.get("manifest"),str) and re.fullmatch(r"[0-9a-f]{64}",package["manifest"]) and
                    isinstance(package.get("proof"),str) and re.fullmatch(r"[0-9a-f]{64}",package["proof"]),"CASE_PROTECTED_BINDING_MISSING")
    directory=RUNS.parent/INGRESS_OPERATION
    # The registered table and proof are only read from the original protected maintenance store.
    ingress_require(ingress_file(site,directory/"files.json")==package["manifest"],"CASE_REGISTERED_MANIFEST_CHANGED")
    table=read(site.safe(directory/"files.json"))
    ingress_require(table.get("operation")==INGRESS_OPERATION and table.get("target_manifest")==INGRESS_TARGET_MANIFEST,"CASE_REGISTRATION_TARGET_CHANGED")
    proof_file=site.safe(directory/"CASE_PRESERVATION.json")
    ingress_require(ingress_file(site,proof_file)==package["proof"],"CASE_PROTECTED_ORIGINAL_CHANGED")
    proof=read(proof_file);current=ingress_scope(site,hub,initial=False); prior=site.previous or {}
    ingress_require(proof.get("schema")=="r131-case-carry/1" and proof.get("operation")==INGRESS_OPERATION
                    and tuple(proof.get("source",()))==INGRESS_SOURCE and proof.get("boot_event")==INGRESS_OLD_BOOT
                    and same_generation(proof.get("host",{}),INGRESS_OLD_HOST) and site.shutdown_four.scope_ok(site,proof,current),"CASE_CONTINUITY_NOT_PROVEN")
    first=same_generation(prior.get("host",{}),package.get("from_host",{}))
    if first:
        ingress_require(ingress_file(site,site.state/"sessions.json")==package["from_root"]
                        and prior.get("file_generation_sha256")==package["from_file"]
                        and site.file_generation!=package["from_file"],"CASE_FIRST_ROOT_OR_FILE_CHANGED")
        before=package['from_boot']
    else:
        ingress_require(prior.get("ingress_case_sha256")==package["proof"] and prior.get("ingress_operation")==INGRESS_OPERATION
                        and (prior.get("version"),prior.get("manifest_sha256")) in (INGRESS_SOURCE,(VERSION,MANIFEST)),
                        "CASE_LAST_READY_OR_OWNER_UNPROVEN")
        before=prior["ingress_last_boot_event"]
    consecutive_starts(site.core,before,list(events[0][:3]))
    return {"scope":current,"proof":package["proof"],"package":package["manifest"]}


def ingress_inventory(site, selected):
    ingress_require(ingress_lock_owners(site)=={selected['host']['pid']},"CASE_SELECTED_WRITER_NOT_EXCLUSIVE")
    hub=read(site.safe(site.state/"sessions.json"))
    result={"operation":R12_OPERATION,"package_sha256":site.ingress_case["package"],"case_sha256":site.ingress_case["proof"],
            "root":ingress_file(site,site.state/"sessions.json"),"members":ingress_member_reads(site,hub)}
    ingress_require(hub==site.before_hub and result["root"]==site.ingress_initial_reads["root"] and
                    result["members"]==site.ingress_initial_reads["members"] and selected.get("file_generation_sha256")==site.file_generation,
                    "CASE_CHANGED_AT_WRITER_VERIFICATION")
    return result

R01_NATIVE_MUTEX = r"Global\ExampleBridge.Direct.B.NativeStart.R01.C02"
R01_B_RELATIVE = "b-tunnel-persistence-20261128-03"
# Sealed only after the B build is independently byte-verified.
R01_B_MANIFEST_SHA256 = "2e3226d14c2ea3f195757dc27255e28d085a39c4bdeae7be0ce5a2f1a436639b"
R01_B_NATIVE_SHA256 = "fa915b9fb6d470672546cb9457bc4d0bd9d5c5197b1ed25432425ce0ec23a64d"
R01_B_POWERSHELL = Path(r"C:\Users\ExampleUser\AppData\Local\Programs\PowerShell\7\pwsh.exe")
R01_B_POWERSHELL_SHA256 = "fbd5841c5b83786c2e525c68d20e3ab657009eb0b01ebd6360169d5fd938f6d9"
R01_B_STATUS = Path(r"C:\Users\ExampleUser\AppData\Local\ExampleBridge-BTunnel-20261128-03\status.json")


@contextmanager
def r01_native_start_gate():
    k = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)
    k.CreateMutexExW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD)
    k.CreateMutexExW.restype = wintypes.HANDLE
    k.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    k.WaitForSingleObject.restype = wintypes.DWORD
    k.ReleaseMutex.argtypes = (wintypes.HANDLE,)
    k.ReleaseMutex.restype = wintypes.BOOL
    k.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = k.CreateMutexExW(None, R01_NATIVE_MUTEX, 0, 0x00100001)  # SYNCHRONIZE | MUTEX_MODIFY_STATE
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    acquired = False
    try:
        result = k.WaitForSingleObject(handle, 0)
        if result == 258:
            yield False
            return
        if result not in (0, 128):
            raise ctypes.WinError(ctypes.get_last_error())
        acquired = True
        if result == 128:
            raise ValueError("C02_NATIVE_START_GATE_ABANDONED")
        yield True
    finally:
        try:
            if acquired and not k.ReleaseMutex(handle):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            k.CloseHandle(handle)


def r01_remaining(site, maximum=None):
    budget = getattr(site, "startup_budget", None)
    return maximum if budget is None else budget.remaining(maximum)


def r01_wait(site, probe, **options):
    budget = getattr(site, "startup_budget", None)
    if budget is not None:
        options["budget"] = budget
    return site.core.wait_dependencies(probe, **options)


def r01_hold_start_gate(site,reservation):
    # The original waiting ceiling is shared by File, a credible B hint and the gate.
    def acquire_and_check():
        with ExitStack() as attempt:
            if not attempt.enter_context(r01_native_start_gate()):
                return False
            site.core.require(not entry_present(R01_B_STATUS.with_name("native-start-intent.json")),
                              "C02_B_NATIVE_START_INTENT_UNRESOLVED")
            if not site.no_other_native(set(),wait_for_file=True,wait_for_b=True):
                return False
            reservation.enter_context(attempt.pop_all())
            return True
    r01_wait(site,acquire_and_check)


def r01_pin_b_startup_package(site,reservation):
    root = FORMAL / R01_B_RELATIVE
    manifest = site.safe(root / "SHA256SUMS.json")
    reservation.enter_context(site.core.lease_pinned_file(manifest,R01_B_MANIFEST_SHA256))
    body = read(manifest)
    files = body.get("files")
    site.core.require(body.get("version")==R01_B_RELATIVE and isinstance(files,dict),"R01_B_STARTUP_PACKAGE_CHANGED")
    required = {"B-Tunnel.ps1", "B-Tunnel.Windows.ps1", "runtime/native-start-gate.node", "native-start-gate.mjs",
                "profile.json", "run.mjs", "supervisor.mjs", "runtime/tunnel-client.exe"}
    site.core.require(required <= files.keys(),"R01_B_STARTUP_PACKAGE_CHANGED")
    # The exact manifest is a release pin. Keep the matching launch inputs resident through READY.
    for leaf,digest in files.items():
        site.core.require(re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*",leaf)
                          and all(part not in (".","..") for part in leaf.split("/"))
                          and re.fullmatch(r"[A-Fa-f0-9]{64}",digest),"R01_B_STARTUP_PACKAGE_CHANGED")
        reservation.enter_context(site.core.lease_pinned_file(site.safe(root / leaf),digest.lower()))
    site.r01_bound_package = True


def r01_native_census(site,table):
    rows = {}
    for pid, entry in sorted(table.items()):
        if entry["name"].casefold() != "tunnel-client.exe":
            continue
        try:
            generation = site.windows.process(pid)
        except OSError as error:
            if getattr(error,"winerror",None) != 5:
                raise
            # Only the independently authenticated File witness can resolve this birth.
            birth = None
        else:
            birth = generation.get("started_ticks") if generation.get("state")=="PRESENT" and generation.get("exited") is False else None
        rows[pid] = (entry["parent_pid"],birth)
    return rows


def r01_b_status(site):
    if not entry_present(R01_B_STATUS):
        return {}
    status_file = site.safe(R01_B_STATUS)
    with status_file.open("rb") as stream:
        raw = stream.read(4097)
    site.core.require(0<len(raw)<=4096,"R01_B_STARTUP_STATUS_INVALID")
    status = decode(raw)
    site.core.require(isinstance(status,dict),"R01_B_STARTUP_STATUS_INVALID")
    return status


def r01_pending_b(site,table,candidates):
    """Recognize only a narrowly relevant wait hint. Never grant admission."""
    status = r01_b_status(site)
    known = []
    for pid in sorted(candidates):
        parent = table[pid]["parent_pid"]
        supervisor = table.get(parent)
        if not supervisor or supervisor["name"].casefold() != "node.exe":
            continue
        launcher_pid = supervisor["parent_pid"]
        launcher = table.get(launcher_pid)
        if not launcher or launcher["name"].casefold() != "pwsh.exe":
            continue
        if status.get("supervisor_pid")==parent and status.get("phase") not in ("STARTING","CONNECTING","DISCONNECTED"):
            continue
        roles = ((pid, FORMAL / R01_B_RELATIVE / "runtime/tunnel-client.exe", R01_B_NATIVE_SHA256),
                 (parent,NODE,NODE_HASH),(launcher_pid,R01_B_POWERSHELL,R01_B_POWERSHELL_SHA256))
        births = []
        for who,dest,pin in roles:
            try:
                row = site.windows.process(who,True)
            except OSError as error:
                if getattr(error,"winerror",None) != 5:
                    raise
                break
            if not (row.get("state")=="PRESENT" and row.get("exited") is False
                    and row.get("session_id")==site.actor["session_id"] and row.get("user_sid")==SID
                    and norm(row.get("executable",""))==norm(dest) and ingress_file(site,dest)==pin):
                break
            births.append(row["started_ticks"])
        if len(births)!=3 or not int(births[0])>=int(births[1])>=int(births[2])>=int(site.boot["boot_ticks"]):
            continue
        if status.get("supervisor_pid")==parent:
            try:
                observed=utc_ticks(status["utc"])
            except (KeyError,TypeError,ValueError):
                continue
            phase=status.get("phase")
            if observed+10000<int(births[1]) or (phase!="STARTING" and (status.get("child_pid")!=pid or observed+10000<int(births[0]))):
                continue
        known.append((pid,*births,parent,launcher_pid))
    return known[0] if len(known)==1 else None


SYSTEM_PS_SHA256 = "8fd4b8fa8d390ab1f7da8143290886a9de4ba6d3350a0b6dfe88920fcdaa843f"

@contextmanager
def c01_system_ps_lease(site, binding):
    """Expose only the fixed scheduler image whilst its authenticated native lease is held."""
    need = site.core.require
    files = binding.get("files") if type(binding) is dict else None
    need(type(files) is dict and binding.get("schema") == "r131-qualified-logon-binding/1"
         and site.core.SYSTEM_PROBE == SYSTEM_PS and files.get(str(SYSTEM_PS)) == SYSTEM_PS_SHA256,
         "C01_SYSTEM_PS_BINDING_CHANGED")
    need(getattr(site, "_c01_system_ps_lease", None) is None, "C01_SYSTEM_PS_LEASE_ALREADY_HELD")
    with site.core.lease_pinned_file(SYSTEM_PS, SYSTEM_PS_SHA256):
        site._c01_system_ps_lease = (SYSTEM_PS, SYSTEM_PS_SHA256)
        try:
            yield
        finally:
            del site._c01_system_ps_lease


def r01_scheduler_instance(site,launcher_pid):
    """Project selected Task Scheduler metadata from the protected system shell."""
    query = r"""
$ErrorActionPreference='Stop'
$scheduler=New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
$task=$scheduler.GetFolder('\').GetTask('ExampleBridge B Tunnel Persistence 20261128-03')
if (!$task.Enabled -or $task.Definition.Actions.Count -ne 1) { exit 11 }
$action=$task.Definition.Actions.Item(1)
if ($action.Type -ne 0) { exit 11 }
$instances=@($scheduler.GetRunningTasks(1) | Where-Object {$_.Path -ceq $task.Path} | ForEach-Object {
    @{pid=[int]$_.EnginePID; guid=[string]$_.InstanceGuid; state=[int]$_.State}
})
@{image=[string]$action.Path; cwd=[string]$action.WorkingDirectory; instances=$instances} |
    ConvertTo-Json -Compress -Depth 4
"""
    need=site.core.require
    need(getattr(site, "_c01_system_ps_lease", None) == (SYSTEM_PS, SYSTEM_PS_SHA256)
         and site.core.SYSTEM_PROBE == SYSTEM_PS, "C01_SYSTEM_PS_LEASE_REQUIRED")
    try:
        result=subprocess.run(
            [str(SYSTEM_PS),"-NoLogo","-NoProfile","-NonInteractive","-Command",query],
            cwd=str(INSTALL),env={"SystemRoot":r"C:\Windows","WINDIR":r"C:\Windows"},
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,timeout=r01_remaining(site,3),check=False,
        )
        need(result.returncode==0 and 0<len(result.stdout)<=4096,"R01_B_TASK_SOURCE_UNPROVEN")
        task=decode(result.stdout)
    except (OSError,subprocess.TimeoutExpired,ValueError):
        raise ValueError("R01_B_TASK_SOURCE_UNPROVEN") from None
    instances=task.get("instances")
    need(norm(task["image"])==norm(R01_B_POWERSHELL)
         and norm(task["cwd"])==norm(FORMAL/R01_B_RELATIVE)
         and isinstance(instances,list) and len(instances)==1
         and instances[0]["pid"]==launcher_pid and instances[0]["state"]==4
         and re.fullmatch(r"\{[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}\}",instances[0]["guid"]),
         "R01_B_TASK_SOURCE_UNPROVEN")
    return instances[0]["guid"].casefold()


def r01_ready_b_origin(site,table,supervisor_pid,supervisor):
    """Bind the scheduler running instance to the live launcher, then its child."""
    need=site.core.require
    parent=table.get(supervisor_pid,{})
    launcher_pid=parent.get("parent_pid")
    launcher=table.get(launcher_pid,{})
    service=site.scm_status("Schedule")
    need(launcher.get("name","").casefold()=="pwsh.exe" and service["state"]==4
         and service["pid"]==launcher.get("parent_pid") and service["pid"] in table,
         "R01_B_TASK_SOURCE_UNPROVEN")
    row=site.windows.process(launcher_pid,True)
    need(row.get("state")=="PRESENT" and row.get("exited") is False
         and row.get("session_id")==site.actor["session_id"] and row.get("user_sid")==SID
         and norm(row.get("executable",""))==norm(R01_B_POWERSHELL)
         and ingress_file(site,R01_B_POWERSHELL)==R01_B_POWERSHELL_SHA256
         and int(supervisor["started_ticks"])>=int(row["started_ticks"])>=int(site.boot["boot_ticks"]),
         "R01_B_TASK_SOURCE_UNPROVEN")
    return (launcher_pid,row["started_ticks"],service["pid"],r01_scheduler_instance(site,launcher_pid))


def ingress_b_neighbor(site,table,candidates,prior_ready=None):
    """Identify the already owned, separate R3 tunnel. Do not start it or use any credential."""
    from runtime_identity import ordinary
    import http.client
    import socket
    status=r01_b_status(site);pid=status.get("child_pid");parent=status.get("supervisor_pid")
    phase=status.get("phase")
    disconnected=phase=="DISCONNECTED" and prior_ready is not None and pid==prior_ready[0] and parent==prior_ready[2]
    if (phase!="READY" and not disconnected) or type(pid) is not int or pid not in candidates:return None
    need=site.core.require
    origin=None
    if getattr(site,"r01_bound_package",False):
        need(status.get("startup_protocol")=="R01-C02","R01_B_STARTUP_PROTOCOL_UNPROVEN")
    need(type(pid) is int and type(parent) is int and table[pid]["parent_pid"]==parent and parent in table,"B_NEIGHBOR_OWNER_CHANGED")
    cp=site.windows.process(pid,True);pp=site.windows.process(parent,True)
    fixed=FORMAL/"b-tunnel-persistence-20261128-03"/"runtime"/"tunnel-client.exe"
    for rid,row,dest,pin in [(pid,cp,fixed,"fa915b9fb6d470672546cb9457bc4d0bd9d5c5197b1ed25432425ce0ec23a64d"),(parent,pp,NODE,NODE_HASH)]:
        need(row.get("state")=="PRESENT" and row.get("exited") is False and norm(row["executable"])==norm(dest)
             and row["session_id"]==site.actor["session_id"] and ingress_file(site,dest)==pin,"B_NEIGHBOR_IMAGE_OR_SESSION_CHANGED")
        facts=ordinary(site.api.known_descendant(rid,row["started_ticks"]))
        need(facts["user_sid"]==SID and facts["session_id"]==row["session_id"],"B_NEIGHBOR_TOKEN_CHANGED")
    if getattr(site,"r01_bound_package",False):
        try:
            observed=utc_ticks(status["utc"])
        except (KeyError,TypeError,ValueError):
            observed=0
        need(type(status.get("attempt")) is int and status["attempt"]>0 and
             int(cp["started_ticks"])>=int(pp["started_ticks"])>=int(site.boot["boot_ticks"]) and
             observed+10000>=int(cp["started_ticks"]),"R01_B_STARTUP_STATUS_INVALID")
        origin=r01_ready_b_origin(site,table,parent,pp)
    fn=ctypes.WinDLL("iphlpapi",use_last_error=True,winmode=0x800).GetExtendedTcpTable
    d=wintypes.DWORD;fn.argtypes=[ctypes.c_void_p,ctypes.POINTER(d),wintypes.BOOL,d,d,d];fn.restype=d
    n=d();code=fn(None,ctypes.byref(n),False,2,3,0)
    need(code==122 and 4<=n.value<=8*1024*1024,"B_NEIGHBOR_LISTENER_UNPROVEN")
    buf=ctypes.create_string_buffer(n.value);code=fn(buf,ctypes.byref(n),False,2,3,0)
    need(code==0,"B_NEIGHBOR_LISTENER_UNPROVEN");count,=struct.unpack_from("<I",buf)
    need(4+24*count<=n.value,"B_NEIGHBOR_LISTENER_UNPROVEN")
    ports=[socket.ntohs(row[2]&65535) for i in range(count) if (row:=struct.unpack_from("<6I",buf,4+24*i))[5]==pid
           and row[0]==2 and struct.pack("<I",row[1])==socket.inet_aton("127.0.0.1")]
    need(len(ports)==1,"B_NEIGHBOR_LISTENER_UNPROVEN")
    budget = getattr(site,"startup_budget",None)
    if budget is None:
        con=http.client.HTTPConnection("127.0.0.1",ports[0],timeout=3)
        try:
            con.request("GET","/api/status");response=con.getresponse();raw=response.read(1048577)
            code=response.status
        finally:con.close()
    else:
        code,raw=site.core.loopback_get(ports[0],"/api/status",seconds=3,limit=1048576,budget=budget)
    need(code==200 and 0<len(raw)<=1048576,"B_NEIGHBOR_STATUS_UNPROVEN");public=json.loads(raw)
    need(public.get("control_plane_tunnel_id")=="tunnel_example_fixture" and public.get("control_plane_base_url")=="https://example.invalid" and
         public.get("health_listen_addr")==f"127.0.0.1:{ports[0]}" and re.fullmatch("[a-f0-9]{32}",str(public.get("client_instance_id",""))) and
         0<=utc_ticks(public["started_at"])-int(cp["started_ticks"])<=300000000,"B_NEIGHBOR_CHANNEL_UNPROVEN")
    latest=site.windows.table()
    after_origin=r01_ready_b_origin(site,latest,parent,pp) if origin is not None else None
    again=r01_b_status(site)
    need(same_generation(site.windows.process(pid),cp) and same_generation(site.windows.process(parent),pp)
         and latest.get(pid,{}).get("parent_pid")==parent and origin==after_origin and
         all(again.get(k)==status.get(k) for k in ("phase","child_pid","supervisor_pid","attempt","utc","startup_protocol")),"B_NEIGHBOR_CHANGED")
    identity=(pid,cp["started_ticks"],parent,pp["started_ticks"],ports[0],public["client_instance_id"],origin)
    need(not disconnected or identity==prior_ready,"B_NEIGHBOR_CHANGED")
    return identity


def run_cycle(core, site):
    """Keep dependency handles through native exit; serialize admission to one attempt."""
    with ExitStack() as handles, ExitStack() as reservation, ExitStack() as native_gate:
        r01_remaining(site)
        reservation.enter_context(site.exclusive())
        if read_existing(site, core):
            return "ALREADY_RUNNING"
        site.owner_phase = "WAIT_FIXED_PATHS"
        site.wait_dependencies()
        site.owner_phase = "VERIFY_DEPENDENCIES"
        site.open_dependencies(handles)
        site.owner_phase = "PREFLIGHT"
        before = site.preflight(reservation,native_gate)
        first_four=site.shutdown_four.is_first_login()
        if first_four:site.shutdown_four.start_login(site,fresh_api(),handles)
        forward_before = first_forward_state(core, site)
        site.owner_phase = "ADMISSION_AND_DISPATCH"
        current = site.current_owner()
        reference = site.previous if site.previous is not None else getattr(site, "verified_prior", None)
        interval = handles.enter_context(WriterInterval(site.safe(site.state)))
        core.require(site.current_owner()==current and
                     all(site.fingerprint(p)==fp for p,fp in before.items()), "ROOT_CHANGED_BEFORE_HANDOFF")
        archive_subject=(reference or {}).get("host")
        if getattr(site,"_r1_failed_source",None) is not None:
            archive_subject=_r1_failed_archive_host(site)
        action = core.classify_owner(site.boot["boot_ticks"], archive_subject,
                                     current, "NO_LIVE_DIRECT_OWNER", site.claimed(),
                                     entry_present(site.state / "sessions.json.next"))
        operation, archive = site.operation_paths()
        site.no_other_native(site.previous_pids)
        r01_remaining(site)
        operation.mkdir()
        core.record(operation, "PREPARED", admission=action, boot_ticks=site.boot["boot_ticks"])
        try:
            if action == "PREVIOUS_BOOT_ARCHIVE":
                archive.mkdir(parents=True)
                core.archive_owner(site.state, archive, {n: before[site.state/n]["sha256"] for n in ROOT_NAMES}, site.windows)
            site.assert_before_dispatch(before)
            if forward_before is not None:
                core.require(action == "PREVIOUS_BOOT_ARCHIVE", "FORWARD_OLD_LOCK_MISSING")
                verify_archived_forward_state(core, site, interval, forward_before)
            if first_four:site.shutdown_four.after_archive()
            argv, cwd, env = site.launch_plan(operation)

            selected = None
            verified_writer = False
            writer_file = None
            def ready(proc):
                nonlocal selected, verified_writer, writer_file
                if selected is None:
                    selected=site.select_writer(proc,operation)
                    return None
                if not verified_writer:
                    observed=read(site.safe(site.state/"host.identity.json"))
                    if not same_generation(observed,selected["host"]):
                        return None
                    core.require(site.current_owner()==observed,"WRITER_LOCK_CHANGED")
                    writer_file=site.fingerprint(site.state/"sessions.lock")
                    try:
                        interval.verify(action=="PREVIOUS_BOOT_ARCHIVE")
                    except ValueError as exc:
                        if str(exc) in {"UNEXPECTED_WRITER_DURING_HANDOFF","WRITER_INTERVAL_INCOMPLETE"}:
                            raise core.Blocked(str(exc)) from exc
                        raise
                    site.check_selection(proc,operation,selected)
                    interval.close()
                    inventory=ingress_inventory(site,selected)
                    if first_four:site.shutdown_four.before_visibility(core,site,fresh_api(),selected,False)
                    inventory.update(site.shutdown_four.readback_binding())
                    core.record(operation,"WRITER_VERIFIED",selection=selected,lock=writer_file,inventory=inventory)
                    verified_writer=True
                    return None
                return site.verify_ready(proc, operation, before, selected)

            def publish(proc, fact):
                # The previous boot's pointer remains authoritative until all checks pass.
                loaded=read(site.safe(site.state/"sessions.json"))
                site.scoped_preservation(site.before_hub,loaded)
                core.require(ingress_member_reads(site,loaded)==site.ingress_initial_reads["members"],"CASE_BEFORE_READY_MEMBER_CHANGED")
                fact={**fact,**site.shutdown_four.readback_binding()}
                core.record(operation, "last-ready.next", **fact)
                site.check_selection(proc,operation,selected)
                core.require(site.current_owner()==fact["host"] and
                             site.fingerprint(site.state/"sessions.lock")==writer_file,"WRITER_LOCK_CHANGED")
                if first_four:site.shutdown_four.before_visibility(core,site,fresh_api(),selected,True)
                r01_remaining(site)
                core.record(operation,"READY",identity=fact)
                site.check_selection(proc,operation,selected)
                core.require(site.current_owner()==fact["host"] and
                             site.fingerprint(site.state/"sessions.lock")==writer_file,"WRITER_LOCK_CHANGED")
                if first_four:site.shutdown_four.before_pointer(core)
                r01_remaining(site)
                os.replace(operation/"last-ready.next.json", BOOT_READY)
                if first_four:site.shutdown_four.release_login_leases()
                native_gate.close()
                reservation.close()
            core.launch_owned(operation, argv, cwd, env, ready, site.drain, site.readiness_limit, publish,
                              budget=site.startup_budget, observation_stopped=native_gate.close)
        except BaseException:
            try:
                restore_unlaunched_lock(core, site, before, operation, archive, interval, forward_before)
            except Exception as rollback:
                core.record(operation, "ROLLBACK_BLOCKED", error_type=type(rollback).__name__,
                            error_code=str(rollback) if isinstance(rollback, core.Blocked) else None)
            raise
    return "OWNED_NATIVE_EXIT_OBSERVED"


def restore_unlaunched_lock(core, site, before, operation, archive, interval=None, forward_before=None):
    original = site.state / "sessions.lock"
    archived = archive / "sessions.lock.original"
    if (operation / "NATIVE_CREATE_CLAIM.json").exists() or not archived.exists():
        return
    site.assert_before_dispatch(before)
    core.require(not original.exists() and site.fingerprint(archived) == before[original],
                 "ARCHIVED_LOCK_NOT_EXACT")
    with site.windows.old_lock_lease(archived):
        core.require(site.fingerprint(archived) == before[original] and not original.exists(),
                     "ARCHIVED_LOCK_CHANGED_WHILE_HELD")
        if forward_before is not None:
            verify_archived_forward_state(core, site, interval, forward_before)
        core.record(operation, "LOCK_RESTORE_CLAIM", exact_archive=str(archived))
        site.windows.move_no_replace(archived, original)
        core.require(site.fingerprint(original) == before[original], "RESTORE_READBACK_MISMATCH")
    core.record(operation, "LOCK_RESTORED_BEFORE_NATIVE_CREATE", unchanged=True)


def validate_runtime_assets(core, install, expected_sha256, fingerprint, inventory):
    manifest = install / "runtime-assets.json"
    core.require(fingerprint(manifest)["sha256"] == expected_sha256, "RUNTIME_ASSET_MANIFEST_CHANGED")
    descriptor = read(manifest)
    core.require(descriptor["schema"] == "r131-protected-runtime-assets/1",
                 "RUNTIME_ASSET_MANIFEST_SCHEMA")
    actual = {}
    for directory in ("runtime/codex", "runtime/powershell"):
        for name, info in inventory(install / directory).items():
            actual[f"{directory}/{name}"] = {key: info[key] for key in ("sha256", "bytes")}
    core.require(actual == descriptor["files"], "RUNTIME_ASSETS_CHANGED")


FILE_LOAD_MEMBERS = frozenset((
    "deploy/Start-Node.ps1", "deploy/Common.ps1", "deploy/Startup-Helpers.ps1",
    "deploy/File-SessionProof.ps1", "deploy/FileSessionNative.dll",
    "runtime/tunnel-client.exe", "runtime/node.exe", "bin/file-worker.exe",
))


def file_load_pins(core, release_root, members):
    verified = {}
    for row in members:
        name = row["relative_path"]
        if name in FILE_LOAD_MEMBERS:
            path = release_root / name
            digest = row.get("sha256")
            core.require(path not in verified and isinstance(digest, str) and
                         re.fullmatch("[0-9a-f]{64}", digest), "FILE_LOAD_MEMBER_INVALID")
            verified[path] = digest
    core.require(len(verified) == len(FILE_LOAD_MEMBERS), "FILE_LOAD_MEMBER_MISSING")
    return verified


def bind_file_sources(core, held, route, pins):
    from file_service_source import ROOT as file_program, WRAPPER
    release_root = file_program / "release"
    manifest = release_root / "RELEASE_MANIFEST.json"
    release = "607bf76cbde11f2579b24285222317a564306734608d076b607f9b7963640248"
    fixed = {
        WRAPPER: "4d2284a2a4d46db287c9bb86fbe5a2bf6aa80ce70eaa5912e404338dba074790",
        file_program / "service/LocalFileMCPExampleBridge.xml": "845e562592a8c7e4a1a88e088d8b758f6d3960916abc909b65c2e88bfa7fa470",
        manifest: release,
        file_program / "config/installation-virtual.json": route["config_sha256"],
    }
    configuration = {file_program / "CURRENT_INSTALLATION.json", file_program / "config/activation-order.json",
                     file_program / "config/tunnel-binding.json"}
    core.require(route["release_sha256"] == release and fixed.items() <= pins.items()
                 and configuration <= pins.keys(), "FILE_PROTECTED_BINDING_INCOMPLETE")
    held.enter_context(core.lease_pinned_file(manifest, release))
    expected = file_load_pins(core, release_root, read(manifest)["files"])
    core.require(expected.items() <= pins.items(), "FILE_LOAD_PIN_MISSING")
    return manifest


"""Exact, read-only reconciliation of one shutdown. No live entry point."""


import copy
import hashlib
import json

OPERATION = "r131-ingress-49ft7-20261128-1b6b75542a12"
PREVIOUS_RECORD = 26106
TARGET_RECORD = 26427
INSTANCES = ("fixture-2181319989b7b7e", "fixture-ef0bd7bcb37bfdb")
STATES = tuple(name + "/state.json" for name in INSTANCES)
LOGS = tuple(name + "/transport-diagnostics.ndjson" for name in INSTANCES)
FIELDS = {"file_id", "mtime_ns", "bytes", "sha256"}


class Refusal(ValueError):
    def __init__(self, code, path=None):
        super().__init__(code)
        self.code = code
        self.path = path


def require(condition, code, path=None):
    if not condition:
        raise Refusal(code, path)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def semantic(value):
    return sha(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def fingerprint_valid(row):
    return (isinstance(row, dict) and set(row) == FIELDS and
            type(row["bytes"]) is int and row["bytes"] > 0 and
            type(row["mtime_ns"]) is int and row["mtime_ns"] > 0 and
            isinstance(row["file_id"], str) and row["file_id"].isdigit() and row["file_id"] != "0" and
            isinstance(row["sha256"], str) and len(row["sha256"]) == 64 and
            all(c in "0123456789abcdef" for c in row["sha256"]))


def first_difference(expected, actual):
    if set(expected) != {"names", "files"} or set(actual) != set(expected):
        return "<inventory>"
    if expected["names"] != actual["names"]:
        changed = set(expected["names"]).symmetric_difference(actual["names"])
        return min(changed) if changed else "<namespace order or duplicate>"
    for key in sorted(set(expected["files"]) | set(actual["files"])):
        if expected["files"].get(key) != actual["files"].get(key):
            return key
    return None


class FourChanges:
    """The fixed input digest and the independent caller context must both match.

    Field and fixture witnesses are produced separately. Neither this class nor
    a verifier can learn acceptable values from the directory it is checking.
    """
    def __init__(self, raw, trusted_sha256, original_inventory, context):
        require(sha(raw) == trusted_sha256, "FOUR_WITNESS_DIGEST")
        w = json.loads(raw)
        require(w["schema"] == "r131-four-shutdown-changes/1" and
                w["operation"] == OPERATION and w["before_boot"][0] == PREVIOUS_RECORD and
                w["boot"][:2] == [TARGET_RECORD, 12], "FOUR_WRONG_OPERATION_OR_BOOT")
        self.w = w
        self.pin = trusted_sha256
        self.bind(context)
        original = original_inventory
        require(sha(encoded(original)) == w["original_inventory_sha256"] and
                semantic(original) == w["prepared_watermark"], "FOUR_PREIMAGE_CHANGED")
        require(set(w["rows"]) == set(STATES + LOGS), "FOUR_UNEXPECTED_CASE_PATH")
        files = dict(original["files"])
        require(original["names"] == sorted(set(original["names"])), "FOUR_PREIMAGE_NAMESPACE")
        names = set(original["names"])
        for name in STATES + LOGS:
            change = w["rows"][name]
            require(set(change) == {"before", "after"} and fingerprint_valid(change["after"]),
                    "FOUR_WRONG_FINGERPRINT", name)
            after = change["after"]
            if name in STATES:
                before = change["before"]
                require(fingerprint_valid(before) and name in names and files.get(name) == before,
                        "FOUR_PREIMAGE_CHANGED", name)
                require(after["bytes"] == before["bytes"] and after["sha256"] == before["sha256"] and
                        after["file_id"] != before["file_id"] and after["mtime_ns"] > before["mtime_ns"],
                        "FOUR_STATE_NOT_SAME_BYTE_REPLACEMENT", name)
            else:
                require(change["before"] is None and name not in names and name not in files,
                        "FOUR_DIAGNOSTIC_ALREADY_PRESENT", name)
                names.add(name)
            files[name] = {k: after[k] for k in ("bytes", "sha256", "file_id", "mtime_ns")}
        # Match forward_inventory's sorted, depth-first traversal for the raw
        # receipt SHA, including files inserted inside an existing directory.
        self.expected = {"names": sorted(names),
                         "files": {n: files[n] for n in sorted(files, key=lambda n: n.split("/"))}}
        require(semantic(self.expected) == w["accepted_watermark"] and
                sha(encoded(self.expected)) == w["accepted_inventory_sha256"],
                "FOUR_PROJECTED_INVENTORY_CHANGED")
        require(files["sessions.json"]["sha256"] == w["root"], "FOUR_ROOT_CHANGED")

    def bind(self, observed):
        keys = ("profile", "operation", "before_boot", "boot", "previous_host", "prepared_sha256",
                "stop_sha256", "software_manifest", "target_host_manifest", "case_proof_sha256")
        for key in keys:
            require(key in observed and observed[key] == self.w[key], "FOUR_AUTHORITY_CHANGED", key)

    def allow_full(self, actual):
        path = first_difference(self.expected, actual)
        require(path is None, "FOUR_INVENTORY_CHANGED", path)

    def preserved_scope(self, original, current):
        # The original case includes the volume and security descriptor as well
        # as the file fingerprint. Only two pinned fields may move.
        projected = copy.deepcopy(original)
        for name in STATES:
            row = projected["originals"][name]
            change = self.w["rows"][name]
            require({k: row[k] for k in FIELDS} == change["before"], "FOUR_PREPARED_SCOPE_CHANGED", name)
            row["mtime_ns"] = change["after"]["mtime_ns"]
            row["file_id"] = change["after"]["file_id"]
        require(projected == current, "FOUR_CASE_SCOPE_CHANGED")

    def allow_login(self, actual, owned):
        # Only the caller-proved login writes in this phase replace their
        # pre-launch fingerprints. All named shutdown artifacts remain exact.
        require(set(owned) in ({"sessions.lock", "host.identity.json"},
                               {"sessions.lock", "host.identity.json", "sessions.json", "mcp-channel.json"}),
                "FOUR_LOGIN_ROLE_SET")
        expected = {"names": self.expected["names"], "files": {**self.expected["files"], **owned}}
        path = first_difference(expected, actual)
        require(path is None, "FOUR_LOGIN_INVENTORY_CHANGED", path)

    def four_on_disk(self, site):
        for name in STATES + LOGS:
            path = site.safe(site.state / name)
            require(path.is_file() and path.stat().st_nlink == 1 and
                    site.fingerprint(path) == self.w["rows"][name]["after"],
                    "FOUR_FILE_ID_OR_BYTES_CHANGED", name)

    def hold_four(self, stack, site, lease):
        for name in STATES + LOGS:
            path = site.safe(site.state / name)
            stack.enter_context(lease(path, self.w["rows"][name]["after"]["sha256"]))
        self.four_on_disk(site)

"""Candidate hooks for the two original gates; exercised only in private Windows trees."""
from contextlib import ExitStack, contextmanager
import copy
import ctypes
import os
import time




class StateWatch:
    """Use the original NTFS notification reader on the parent of the ledger.

    This leaves the original exclusive root-lock watcher free to open its own
    directory handle. An incomplete kernel buffer is always a refusal.
    """
    def __init__(self, launch, site):
        parent = site.safe(site.state.parent)
        self.prefix = site.state.name.casefold()
        class Interval(launch.WriterInterval):
            def __enter__(self):
                self.handle = self.api.CreateFileW(str(self.state),1,7,None,3,0x42200000,None)
                if self.handle == ctypes.c_void_p(-1).value:
                    self.handle = None
                    raise ctypes.WinError(ctypes.get_last_error())
                try:
                    self.event = self.api.CreateEventW(None,True,False,None)
                    if not self.event:raise ctypes.WinError(ctypes.get_last_error())
                    self.arm()
                    return self
                except BaseException:
                    self.close()
                    raise
            def arm(self):
                if not self.api.ResetEvent(self.event):raise ctypes.WinError(ctypes.get_last_error())
                self.io = launch._DirectoryIO(event=self.event)
                mask = 1 | 2 | 4 | 8 | 16 | 64 | 256
                ok = self.api.ReadDirectoryChangesW(self.handle,self.buffer,len(self.buffer),True,mask,None,
                                                    ctypes.byref(self.io),None)
                if not ok and ctypes.get_last_error()!=997:raise ctypes.WinError(ctypes.get_last_error())
                self.pending = True
        self.io = Interval(parent)
        self.changes = []

    def __enter__(self):
        self.io.__enter__()
        return self

    def __exit__(self,*exc):
        self.io.close()

    def drain(self):
        limit = time.monotonic()+3
        while True:
            status = self.io.api.WaitForSingleObject(self.io.event,0)
            if status==258:return
            require(status==0 and time.monotonic()<limit,"FOUR_WATCH_INCOMPLETE")
            for action,name in self.io.records(limit):
                name=name.replace("\\","/")
                if name==self.prefix:
                    require(action==3,"FOUR_STATE_DIRECTORY_CHANGED",name)
                elif name.startswith(self.prefix+"/"):
                    self.changes.append((action,name[len(self.prefix)+1:]))

    def check(self, stage):
        self.drain()
        if stage=="quiet":
            if self.changes:raise Refusal("FOUR_UNEXPECTED_WRITE",self.changes[0][1])
            return
        files = {"sessions.lock", "host.identity.json", "host.identity.json.next"}
        if stage=="publish":
            files.update(("sessions.json","sessions.json.next","mcp-channel.json","mcp-channel.json.next"))
        for action,name in self.changes:
            require(name in files,"FOUR_UNEXPECTED_WRITE",name)
        # These names are the existing cold handoff, never extra discretionary
        # writes: move old lock out, exclusively create new one; each retained
        # journal is replaced once, from its own .next. Truncate/in-place writes
        # to a pre-existing final journal remain forbidden.
        locks=[a for a,n in self.changes if n=="sessions.lock" and a!=3]
        require(locks==[2,1],"FOUR_NEW_WRITER_TRANSITION","sessions.lock")
        journals=["host.identity.json"]
        if stage=="publish":journals.extend(("sessions.json","mcp-channel.json"))
        for name in journals:
            observed=[(a,n) for a,n in self.changes if n in (name,name+".next") and a!=3]
            expected=[(1,name+".next"),(2,name),(4,name+".next"),(5,name)]
            require(observed==expected,"FOUR_EXTRA_LOGIN_REPLACEMENT",name)
            require(not any(a==3 and n==name for a,n in self.changes),
                    "FOUR_FINAL_JOURNAL_WRITTEN_IN_PLACE",name)


class Gates:
    def __init__(self, trusted_pin, witness_reader, original_reader, context_reader, record=lambda *args:None):
        self.pin=trusted_pin
        self.witness_reader=witness_reader
        self.original_reader=original_reader
        self.context_reader=context_reader
        self.record=record
        self.selected_files=None

    def evidence(self):
        return FourChanges(self.witness_reader(),self.pin,self.original_reader(),self.context_reader())

    def full(self,site,launch,stage):
        case=self.evidence()
        actual=launch.forward_inventory(site.state,site.safe,site.fingerprint)
        case.allow_full(actual)
        case.four_on_disk(site)
        self.report(stage,case,actual)
        return case.expected

    def report(self,stage,case,actual):
        self.record(stage,{"witness":case.pin,"boot":case.w["boot"],"root":case.w["root"],
                           "inventory_digest":semantic(actual),"names":len(actual["names"]),"files":len(actual["files"]),
                           "four":{k:actual["files"][k] for k in STATES+LOGS}})

    @contextmanager
    def audit_fence(self,site,launch):
        with ExitStack() as held:
            case=self.evidence()
            watch=held.enter_context(StateWatch(launch,site))
            case.allow_full(launch.forward_inventory(site.state,site.safe,site.fingerprint))
            case.hold_four(held,site,site.core.lease_pinned_file)
            watch.check("quiet")
            yield watch

    def start_login(self,site,launch,handles):
        self.login_lease=handles.enter_context(ExitStack())
        self.watch=self.login_lease.enter_context(StateWatch(launch,site))
        case=self.evidence()
        case.allow_full(launch.forward_inventory(site.state,site.safe,site.fingerprint))
        # The original file lease holds a LIST handle on every ancestor. Release
        # that handle before the original exclusive WriterInterval takes the
        # state directory. The parent's recursive watcher spans this entire gap.
        with ExitStack() as before_interval:
            case.hold_four(before_interval,site,site.core.lease_pinned_file)
            self.full(site,launch,"LOGIN_PREFLIGHT")
        self.watch.check("quiet")

    def after_archive(self):
        self.watch.drain()
        require(self.watch.changes==[(2,"sessions.lock")],"FOUR_UNEXPECTED_ARCHIVE_WRITE")

    def bind_qualified(self,binding):
        case=self.evidence()
        binding["first_forward_state_sha256"]=case.w["accepted_watermark"]
        binding["maintenance_package"]["four_changes"]={
            "sha256":case.pin,"prepared":case.w["prepared_sha256"],"first_stop":case.w["stop_sha256"],
            "boot":case.w["boot"],"original":case.w["prepared_watermark"],"effective":case.w["accepted_watermark"]}
        return binding

    def readback_binding(self):
        case=self.evidence()
        return {"four_witness_sha256":case.pin,"four_prepared_sha256":case.w["prepared_sha256"],
                "four_original_stop_sha256":case.w["stop_sha256"],"four_target_boot":case.w["boot"],
                "four_effective_watermark":case.w["accepted_watermark"]}

    def finish_audit(self,phase,facts,watch,write_receipt):
        pending=phase/"POSTBOOT_ADMISSION_FOUR.pending.json"
        final=phase/"POSTBOOT_ADMISSION.json"
        require(not final.exists() and not pending.exists(),"FOUR_EXISTING_AUDIT_RESULT")
        pin=write_receipt(phase,"POSTBOOT_ADMISSION_FOUR.pending",facts)
        watch.check("quiet")
        os.rename(pending,final)  # NTFS, fails when the existing audit would be replaced
        require(sha(final.read_bytes())==pin,"FOUR_AUDIT_READBACK")
        watch.check("quiet")
        return pin

    def scope_ok(self,site,proof,current):
        case=self.evidence()
        package=site.binding["maintenance_package"]
        require(package["four_changes"]=={
            "sha256":case.pin,"prepared":case.w["prepared_sha256"],"first_stop":case.w["stop_sha256"],
            "boot":case.w["boot"],"original":case.w["prepared_watermark"],"effective":case.w["accepted_watermark"]} and
            site.binding["first_forward_state_sha256"]==case.w["accepted_watermark"] and
            package["proof"]==case.w["case_proof_sha256"] and package["manifest"]==case.w["software_manifest"] and
            package["from_root"]==case.w["root"],"FOUR_LOGIN_BINDING_CHANGED")
        case.preserved_scope(proof["scope"],current)
        return True

    def at_writer(self,site,launch,selected,publish=False):
        case=self.evidence()
        root=site.state
        if not publish:
            # The exclusive root interval has now proved the handoff and closed.
            case.hold_four(self.login_lease,site,site.core.lease_pinned_file)
        holder=selected["host"]
        require(launch.ingress_lock_owners(site)=={holder["pid"]},"FOUR_ACTUAL_WRITER_CHANGED")
        identity=launch.read(site.safe(root/"host.identity.json"))
        lock=launch.read(site.safe(root/"sessions.lock"))
        require(lock.get("format")==1 and lock.get("owner")==identity and
                all(identity[k]==holder[k] for k in ("pid","started_ticks","user_sid","session_id")),
                "FOUR_LOGIN_IDENTITY_CHANGED")
        owned={name:site.fingerprint(root/name) for name in ("host.identity.json","sessions.lock")}
        if publish:
            require(owned==self.selected_files,"FOUR_LOGIN_FILE_REPLACED")
            expected_root=copy.deepcopy(site.before_hub)
            for entry in expected_root["instances"].values():
                if entry["state"] not in ("CLOSED","BLOCKED","EXTERNALLY_SETTLED"):
                    entry["state"]="UNKNOWN_NO_AUTO_REATTACH"
            require(launch.read(site.safe(root/"sessions.json"))==expected_root,"FOUR_LOGIN_ROOT_CHANGED")
            channel=launch.read(site.safe(root/"mcp-channel.json"))
            require(channel.get("state")=="STARTING" and channel.get("reason")=="HOST_AWAITING_PROTECTED_READY" and
                    channel.get("host_identity")==identity and channel.get("pending_requests")==channel.get("pending_writes")==0
                    and channel.get("shutdown_ack_delivered") is False,"FOUR_LOGIN_CHANNEL_CHANGED")
            owned.update({name:site.fingerprint(root/name) for name in ("sessions.json","mcp-channel.json")})
        else:
            self.selected_files=owned
        actual=launch.forward_inventory(root,site.safe,site.fingerprint)
        case.allow_login(actual,owned)
        case.four_on_disk(site)
        self.watch.check("publish" if publish else "writer")
        self.report("BEFORE_READY" if publish else "WRITER_LOCKED",case,actual)

    def final_publication(self):
        self.watch.check("publish")

    def before_visibility(self,core,site,launch,selected,publish):
        try:
            self.at_writer(site,launch,selected,publish)
        except (ValueError,OSError) as error:
            self.record("LOGIN_REFUSED",{"code":str(error),"path":getattr(error,"path",None)})
            raise core.Blocked(str(error)) from error

    def before_pointer(self,core):
        try:
            self.final_publication()
        except (ValueError,OSError) as error:
            self.record("LOGIN_REFUSED",{"code":str(error),"path":getattr(error,"path",None)})
            raise core.Blocked(str(error)) from error

    def release_login_leases(self):
        self.login_lease.close()

"""Admission contract for one independent ExampleBridge operation.

A worker consumes protected registration and PREPARED originals. This module
cannot register a publisher, elevate, enable a task or create a live admission.
"""


import hashlib
import json
import re
from typing import NamedTuple

ACTIVE_ADMISSION_OPERATION = "r131-49ft7r2-20261129-efdad9c127cc"
OLD_OPERATION = "r131-ingress-49ft7-20261128-1b6b75542a12"
BOOT = [26427, 12, 639306870335000000]
HISTORICAL_PREPARED = "72dd51e98194ed051ffa419778bc0b134f3ecf601a9433a4e0767437f2b793b2"
HISTORICAL_STOP = "ac327c7cc10026d580144a3664edee4f15bcb027d5a2f59b27b186395ee9fd43"
HISTORICAL_TABLE = "a80f5a4126ade4e7ad8cf7326aa0aedf229cc4ad9f5226dad0bd3509a77eefaa"
PARENT_SUPPLEMENT = "18a22f0eb58448afecb624adf6df48768cf56fc8642b8618757a21c91d1e6aec"
PARENT_WORKER = "2797ed075fa41d80e599ce39b6797d3c5ff30a7bff5f2d6ab053a28ad8df83a2"
FOUR_WITNESS = "ca2c13c4e46262acf19db6fba6bb09ff4d838a33ae65e5be3ad33159efe94968"
HISTORICAL_CASE = "dcbc4151f76e5187f3805e14b8eda54b7f7a87f4ddb8ee020ce32a93feed112f"
ORIGINAL_REGISTRATION = "00c9fe4b40722b2f1056a93308b77141e8fc5407648fa7e17adfaf6caf62689c"


class AdmissionError(ValueError):
    pass


def need(condition, code):
    if not condition:
        raise AdmissionError(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def is_digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def unique(pairs):
    value = dict(pairs)
    need(len(value) == len(pairs), "DUPLICATE_ADMISSION_FIELD")
    return value


def decode(raw):
    value = json.loads(raw, object_pairs_hook=unique)
    need(isinstance(value, dict), "ADMISSION_OBJECT_REQUIRED")
    return value


def canonical(value):
    return digest(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode())


def history_identity():
    return {
        "operation": OLD_OPERATION, "prepared_sha256": HISTORICAL_PREPARED, "first_stop_sha256": HISTORICAL_STOP,
        "registration_sha256": ORIGINAL_REGISTRATION, "case_proof_sha256": HISTORICAL_CASE, "four_witness_sha256": FOUR_WITNESS,
        "source_supplement_sha256": PARENT_SUPPLEMENT, "source_worker_sha256": PARENT_WORKER,
    }


class Checked(NamedTuple):
    operation: str
    direction: str
    manifest: str
    registration: str
    prepared: str
    nonce: str
    file_generation: str
    root: str
    watermark: str
    backup: str
    reverse_plan: str

    def receipt_fields(self):
        return {
            "operation": self.operation, "manifest": self.manifest, "registration_sha256": self.registration,
            "prepared": self.prepared, "admission_nonce": self.nonce, "direction": self.direction,
            "file_generation": self.file_generation, "root": self.root, "whole_state": self.watermark,
            "full_backup": self.backup, "rollback_plan_sha256": self.reverse_plan,
        }


def registration(manifest_raw, registration_raw, worker_sha, owner_raw):
    """Inputs to this consumer belong to the authenticated publisher's fixed operation store."""
    m, reg = decode(manifest_raw), decode(registration_raw)
    need(m.get("operation") == reg.get("operation") == ACTIVE_ADMISSION_OPERATION and ACTIVE_ADMISSION_OPERATION != OLD_OPERATION, "WRONG_REGISTRATION_OPERATION")
    need(m.get("schema") == "r131-independent-software/1" and m.get("boot") == BOOT and m.get("historical") == history_identity(),
         "WRONG_REGISTERED_RELEASE")
    # The managed registration pairs the worker with the manifest. Keeping the
    # file's own digest outside the manifest avoids a self-referential hash.
    need(is_digest(worker_sha) and reg.get("worker_sha256") == worker_sha and
         worker_sha != PARENT_WORKER, "WRONG_REGISTERED_WORKER")
    grant = decode(owner_raw)
    need(grant.get("schema") == "r131-software-registration/1" and grant.get("operation") == ACTIVE_ADMISSION_OPERATION and
         grant.get("approved_action") == "REGISTER_ONLY" and grant.get("issuer") == "ExampleBridge_OWNER_MAINTENANCE" and
         grant.get("manifest_sha256") == digest(manifest_raw) and grant.get("release_manifest") == m.get("target_host_manifest") and
         isinstance(grant.get("authorization_reference"),str) and bool(grant["authorization_reference"].strip()) and
         grant.get("decision_sha256") == m.get("owner_decision_sha256") and is_digest(grant.get("decision_sha256")),
         "REGISTRATION_OWNER_DECISION_CHANGED")
    need(reg.get("status") == "REGISTERED" and reg.get("manifest") == digest(manifest_raw) and
         reg.get("target_manifest") == m.get("target_host_manifest") and reg.get("owner_authorization_sha256") == digest(owner_raw) and
         reg.get("formal_window_approved") is False and type(reg.get("native_dispatches")) is int and reg["native_dispatches"] == 0,
         "REGISTRATION_RECEIPT_NOT_BOUND")
    for key in ("target_host_manifest", "rollback_host_manifest", "install_plan_sha256", "rollback_plan_sha256",
                "accepted_inventory_sha256", "accepted_watermark", "source_root_sha256"):
        need(is_digest(m.get(key)), "INCOMPLETE_REGISTERED_PLAN")
    return m


def consume(*, manifest_raw, registration_raw, worker_sha, owner_raw, prepared_raw, supplied_prepared,
            direction, boot, file_generation, live_inventory, inventory_raw, software_backup_raw,
            state_backup_raw, case_raw, task_paused_sha256, install_plan_raw, rollback_plan_raw,
            original_prepared_raw, original_stop_raw, prior_install=None):
    """Validate the distinct active credential before any mutating phase.

    No caller-selected alternate operation/root, checksum regeneration, or
    fallback to an original PREPARED exists. Historical evidence is checked
    independently of both forward and reversal admission.
    """
    need(direction in ("install","rollback"), "UNKNOWN_DIRECTION")
    need(boot == BOOT, "ADMISSION_BOOT_CHANGED")
    need(digest(original_prepared_raw) == HISTORICAL_PREPARED and digest(original_stop_raw) == HISTORICAL_STOP,
         "ORIGINAL_EVIDENCE_CHANGED")
    m = registration(manifest_raw, registration_raw, worker_sha, owner_raw)
    manifest_pin, reg_pin = digest(manifest_raw), digest(registration_raw)
    need(is_digest(supplied_prepared) and supplied_prepared != HISTORICAL_PREPARED and
         digest(prepared_raw) == supplied_prepared, "FRESH_PREPARED_DIGEST_REQUIRED")
    p = decode(prepared_raw)
    need(p.get("schema") == "r131-independent-prepared/1" and p.get("operation") == ACTIVE_ADMISSION_OPERATION and
         p.get("direction") == direction and p.get("status") == "PREPARED", "WRONG_PREPARED_FOR_OPERATION")
    need(p.get("registration_sha256") == reg_pin and p.get("manifest") == manifest_pin and
         p.get("worker_sha256") == worker_sha and p.get("kernel_event") == boot, "PREPARED_REGISTRATION_CHANGED")
    nonce = p.get("admission_nonce")
    need(isinstance(nonce,str) and re.fullmatch(r"[0-9a-f]{32}",nonce) is not None, "FRESH_ISSUANCE_MISSING")
    need(p.get("historical") == history_identity() and type(p.get("remaining_restarts")) is int and p["remaining_restarts"] == 0 and
         type(p.get("native_dispatches")) is int and p["native_dispatches"] == 0 and p.get("task_enabled") is False, "ADMISSION_SCOPE_CHANGED")
    for k, raw in (("inventory",inventory_raw),("full_software",software_backup_raw),
                   ("state_backup",state_backup_raw),("case_proof",case_raw),
                   ("install_plan_sha256",install_plan_raw),("rollback_plan_sha256",rollback_plan_raw)):
        need(p.get(k)==digest(raw), "PREPARED_MEMBER_DIGEST_CHANGED")
    need(p["install_plan_sha256"] == m["install_plan_sha256"] and p["rollback_plan_sha256"] == m["rollback_plan_sha256"] and
         p["inventory"] == m["accepted_inventory_sha256"], "PREPARED_DERIVATION_MISMATCH")
    snapshot = decode(inventory_raw)
    need(set(snapshot)=={"names","files"} and set(live_inventory)==set(snapshot) and live_inventory==snapshot and
         canonical(snapshot)==m["accepted_watermark"]==p.get("whole_state") and
         snapshot["files"]["sessions.json"]["sha256"]==m["source_root_sha256"]==p.get("root"),
         "FRESH_INVENTORY_CHANGED")
    need(is_digest(file_generation) and p.get("file_generation")==file_generation and
         p.get("task_paused")==task_paused_sha256 and is_digest(task_paused_sha256),
         "FILE_GENERATION_OR_PAUSED_TASK_CHANGED")
    if direction=="rollback":
        need(isinstance(prior_install,dict) and prior_install.get("operation")==ACTIVE_ADMISSION_OPERATION and
             prior_install.get("status")=="INSTALLED_PAUSED" and prior_install.get("manifest")==manifest_pin and
             prior_install.get("registration_sha256")==reg_pin and is_digest(prior_install.get("prepared")) and
             prior_install["prepared"] not in (supplied_prepared,HISTORICAL_PREPARED) and
             p.get("forward_prepared_sha256")==prior_install["prepared"] and p.get("forward_install_sha256")==canonical(prior_install),
             "ROLLBACK_REQUIRES_ITS_OWN_ADMISSION")
    else:
        need("forward_prepared_sha256" not in p and "forward_install_sha256" not in p,"WRONG_DIRECTION_BINDING")
    return Checked(ACTIVE_ADMISSION_OPERATION,direction,manifest_pin,reg_pin,supplied_prepared,nonce,file_generation,p["root"],
                   p["whole_state"],p["full_software"],p["rollback_plan_sha256"])

"""Fixed fresh-operation adapter for the protected publisher. Contains no issuer or process launcher."""
# Embedded after the immutable four-change verifier and the independent admission consumer.
from pathlib import Path
from types import SimpleNamespace

NEW_OPERATION = "r131-49ft7r2-20261129-efdad9c127cc"
PAST_OPERATION = "r131-ingress-49ft7-20261128-1b6b75542a12"
OLD_START = [26106, 12, 639305997465000000]
FRESH_BOOT = [26427, 12, 639306870335000000]
PREDECESSOR = {"pid":26344,"started_ticks":"639306007163784573"}


def signed_read(site,path,expected):
    source = site.safe(path)
    require(source.is_file() and source.stat().st_nlink == 1 and is_digest(expected), "ORIGINAL_FILE_REQUIRED")
    raw=source.read_bytes()
    require(sha(raw)==expected,"ORIGINAL_BYTES_CHANGED",source.name)
    return raw


class FreshFieldGates(Gates):
    """Only fixed protected paths reach this constructor. It never creates a receipt."""
    def __init__(self, site, launch):
        self.site=site
        self.launch=launch
        self.stage=RUNS.parent/NEW_OPERATION
        self.old=RUNS.parent/PAST_OPERATION
        self.owner_input=ROOT/"evidence/direct-ingress-recovery-20261128-01/maintenance-revision-02/operation/OWNER_REGISTRATION.json"
        self.read_registration()
        self.previous=site.previous or {}
        old=self.previous.get("host",{})
        self.first=old.get("pid")==PREDECESSOR["pid"] and old.get("started_ticks")==PREDECESSOR["started_ticks"]
        super().__init__(FOUR_WITNESS, self.witness, self.historical_inventory, self.history_context)

    def read_registration(self):
        site=self.site
        path=self.stage.parent/(NEW_OPERATION+".registration.json")
        self.reg_raw=site.safe(path).read_bytes()
        self.reg=decode(self.reg_raw)
        self.table_raw=signed_read(site,self.stage/"files.json",self.reg["manifest"])
        self.owner_raw=signed_read(site,self.owner_input,self.reg["owner_authorization_sha256"])
        self.worker_sha=sha(signed_read(site,self.stage/"forward.py",self.reg["worker_sha256"]))
        self.table=registration(self.table_raw,self.reg_raw,self.worker_sha,self.owner_raw)
        require(self.table["target_manifest"]==self.table["target_host_manifest"] and
                self.table["base_manifest"]==self.table["rollback_host_manifest"],"FRESH_RELEASE_TUPLE")

    def historical_prepared(self):
        return signed_read(self.site,self.old/"PREPARED.json",HISTORICAL_PREPARED)

    def historical_stop(self):
        # The historical native failure is data pinned by the qualified release.
        return signed_read(self.site,ROOT/"evidence/direct-ingress-recovery-20261128-01/maintenance-package-01/operation/uac-audit/SYSTEM_RESULT.json",HISTORICAL_STOP)

    def historical_inventory(self):
        old=decode(self.historical_prepared())
        return decode(signed_read(self.site,self.old/"STATE_INVENTORY.json",old["inventory"]))

    def original_case(self):
        return decode(signed_read(self.site,self.old/"CASE_PRESERVATION.json",HISTORICAL_CASE))

    def witness(self):
        raw=encoded(self.table["historical_four_witness"])
        require(sha(raw)==FOUR_WITNESS,"HISTORICAL_WITNESS_CHANGED")
        return raw

    def history_context(self):
        prep=decode(self.historical_prepared())
        failure=decode(self.historical_stop())
        original=decode(signed_read(self.site,self.old.parent/(PAST_OPERATION+".registration.json"),ORIGINAL_REGISTRATION))
        table=decode(signed_read(self.site,self.old/"files.json",HISTORICAL_TABLE))
        require(prep["operation"]==failure["operation"]==original["operation"]==table["operation"]==PAST_OPERATION and
                prep["kernel_event"]==OLD_START and prep["status"]=="PREPARED" and original["status"]=="REGISTERED" and
                prep["manifest"]==original["manifest"]==HISTORICAL_TABLE and
                prep["case_proof"]==HISTORICAL_CASE and prep["unknowns"]==8 and prep["published_old_ack"] is None and
                failure["status"]=="STOP" and failure["state_result"]["code"]=="COMPLETE_STATE_WATERMARK_CHANGED",
                "HISTORICAL_EVIDENCE_CHANGED")
        old={k:prep["roles"]["host"][k] for k in ("pid","started_ticks")}
        require(old==PREDECESSOR,"ORIGINAL_HOST_CHANGED")
        if self.first:
            starts=[list(r[:3]) for r in self.launch.boot_clock_events(2) if r[1]==12]
            require(starts==[OLD_START,FRESH_BOOT] and self.previous.get("manifest_sha256")==table["base_manifest"],
                    "FRESH_KERNEL_OR_PREDECESSOR_CHANGED")
        else:
            last=self.previous
            require(last.get("maintenance_operation")==NEW_OPERATION and last.get("fresh_registration_sha256")==sha(self.reg_raw)
                    and is_digest(last.get("fresh_prepared_sha256")) and last["fresh_prepared_sha256"]!=HISTORICAL_PREPARED and
                    last.get("four_witness_sha256")==FOUR_WITNESS and last.get("historical_origin_boot")==FRESH_BOOT,
                    "PREVIOUS_READY_HAS_NO_FRESH_ADMISSION")
        return {"profile":"ARCHIVED_ExampleBridge_FIELD","operation":PAST_OPERATION,"boot":FRESH_BOOT,"before_boot":OLD_START,
                "previous_host":old,"prepared_sha256":HISTORICAL_PREPARED,"stop_sha256":HISTORICAL_STOP,
                "software_manifest":HISTORICAL_TABLE,"target_host_manifest":table["target_manifest"],
                "case_proof_sha256":HISTORICAL_CASE}

    def is_first_login(self):
        self.history_context()
        return self.first

    def consume_prepared(self,phase,supplied,direction,boot,file_generation,snapshot,*,prior_install=None):
        require(phase==self.stage if direction=="install" else phase==self.stage/"reverse","FRESH_STAGE_PATH_CHANGED")
        self.read_registration()
        load=lambda name,pin:signed_read(self.site,phase/name,pin)
        raw=load("PREPARED.json",supplied)
        p=decode(raw)
        case_raw=signed_read(self.site,self.stage/"CASE_PRESERVATION.json",p["case_proof"])
        checked=consume(manifest_raw=self.table_raw,registration_raw=self.reg_raw,worker_sha=self.worker_sha,
                        owner_raw=self.owner_raw,prepared_raw=raw,supplied_prepared=supplied,direction=direction,
                        boot=boot,file_generation=file_generation,live_inventory=snapshot,inventory_raw=load("STATE_INVENTORY.json",p["inventory"]),
                        software_backup_raw=load("FULL_SOFTWARE_BACKUP.json",p["full_software"]),
                        state_backup_raw=load("STATE_BACKUP.json",p["state_backup"]),case_raw=case_raw,
                        task_paused_sha256=sha(load("TASK_PAUSED.xml",p["task_paused"])),
                        install_plan_raw=encoded(self.table["install_plan"]),rollback_plan_raw=encoded(self.table["rollback_plan"]),
                        original_prepared_raw=self.historical_prepared(),original_stop_raw=self.historical_stop(),prior_install=prior_install)
        case=decode(case_raw)
        require(case.get("operation")==NEW_OPERATION and case.get("historical")==history_identity()
                and case["root_sha256"]==checked.root,"FRESH_CASE_PROOF_CHANGED")
        self.evidence().preserved_scope(self.original_case()["scope"],case["scope"])
        return checked

    def load_binding(self,binding):
        package=binding["maintenance_package"]
        require(package["operation"]==NEW_OPERATION and package["manifest"]==self.reg["manifest"] and
                package["fresh_registration_sha256"]==sha(self.reg_raw),"FRESH_INSTALLED_REGISTRATION_CHANGED")
        direction=package["direction"]
        require(direction in ("install","rollback"),"FRESH_DIRECTION")
        phase=self.stage if direction=="install" else self.stage/"reverse"
        pin=package["fresh_prepared_sha256"]
        require(is_digest(pin) and pin!=HISTORICAL_PREPARED,"FRESH_PREPARED_DIGEST_REQUIRED")
        p=decode(signed_read(self.site,phase/"PREPARED.json",pin))
        require(p["operation"]==NEW_OPERATION and p["manifest"]==self.reg["manifest"] and
                p["registration_sha256"]==sha(self.reg_raw) and p["worker_sha256"]==self.worker_sha and
                p["direction"]==direction and p["admission_nonce"]==package["admission_nonce"] and
                p["historical"]==history_identity() and p["case_proof"]==package["proof"] and
                p["status"]=="PREPARED" and p["schema"]=="r131-independent-prepared/1" and
                p["kernel_event"]==FRESH_BOOT and p["full_software"]==package["backup_index_sha256"],"FRESH_INSTALLED_PREPARE_CHANGED")
        return p,pin

    def scope_ok(self,site,proof,current):
        p,pin=self.load_binding(site.binding)
        require(proof["operation"]==NEW_OPERATION and proof.get("historical")==history_identity() and
                proof["scope"]==current,"FRESH_CASE_SCOPE_CHANGED")
        self.evidence().preserved_scope(self.original_case()["scope"],current)
        self.evidence().four_on_disk(site)
        return True

    def readback_binding(self):
        p,pin=self.load_binding(self.site.binding)
        return {"maintenance_operation":NEW_OPERATION,"fresh_prepared_sha256":pin,"fresh_registration_sha256":sha(self.reg_raw),
                "fresh_manifest_sha256":self.reg["manifest"],"fresh_admission_nonce":p["admission_nonce"],
                "four_witness_sha256":FOUR_WITNESS,"historical_origin_boot":FRESH_BOOT,
                "historical_prepared_sha256":HISTORICAL_PREPARED,"historical_stop_sha256":HISTORICAL_STOP}


def fresh_api():
    from types import SimpleNamespace
    return SimpleNamespace(WriterInterval=WriterInterval,_DirectoryIO=_DirectoryIO,forward_inventory=forward_inventory,
                           ingress_lock_owners=ingress_lock_owners,boot_clock_events=boot_clock_events,read=read)

# R1 direction-specific startup composition. Template is embedded by
# compile_launchers.py into the original pinned ProtectedLaunch.py.
_R1_QUALIFIED_DIRECTION = 'install'
_R1_RECEIPTS_SOURCE = b'"""R1 receipt consumer for the original protected launcher.\n\nThe enclosing original launcher still authenticates the actor, File generation,\nwriter fence and legacy carry proof. This component checks the R1 registration\nand installed PREPARED/Audit ancestry. It does not issue any of those receipts.\n"""\nimport hashlib\nimport json\nfrom pathlib import Path\nimport re\n\nOP = "r131-project-scope-registry-20261130-r1"\nBASE = ("0.12.49-r131-cli-selection-isolated.6-text.7",\n        "8cea9d69c858012a660527fc318871fd641815ff3b1d9d70a1d513fd45726494")\nTARGETS = {\n    "install": ("0.12.50-r131-project-scope-registry.r1.1",\n                "cf99a9edc324e810949f372506a77e87332d80b57c70af7f4df2da8b28627f8d"),\n    "rollback": ("0.12.49-r131-cli-selection-isolated.6-text.7-r1history.1",\n                 "1b3bc40acc3096a9c6be5e41c17f7ea03bcbbc6da811678c5db3262c43506a1c"),\n}\nPIN = re.compile(r"[a-f0-9]{64}\\Z")\nNONCE = re.compile(r"[a-f0-9]{32}\\Z")\n\ndef need(ok, code):\n    if not ok:\n        raise ValueError(code)\n\ndef pin(s):\n    return isinstance(s, str) and PIN.fullmatch(s) is not None\n\ndef sha(data):\n    return hashlib.sha256(data).hexdigest()\n\ndef decode(data):\n    def unique(items):\n        v = dict(items)\n        need(len(v) == len(items), "R1_LAUNCH_DUPLICATE_RECEIPT_KEY")\n        return v\n    return json.loads(data, object_pairs_hook=unique)\n\ndef exact_bytes(safe, path, expected):\n    need(pin(expected), "R1_LAUNCH_DIGEST_REQUIRED:" + path.name)\n    p = safe(path)\n    b = p.read_bytes()\n    need(sha(b) == expected, "R1_LAUNCH_PROTECTED_BYTES_CHANGED:" + path.name)\n    return b\n\ndef kernel_event(v):\n    return (type(v) is list and len(v) == 3 and all(type(i) is int for i in v)\n            and v[0] > 0 and v[1] == 12 and v[2] > 0)\n\ndef host_generation(v):\n    return (isinstance(v, dict) and type(v.get("pid")) is int and v["pid"] > 0\n            and isinstance(v.get("started_ticks"), str)\n            and re.fullmatch(r"[1-9][0-9]{15,18}", v["started_ticks"]) is not None)\n\ndef load_receipts(startup, safe, binding, runtime_target):\n    """Use the caller\'s canonical, protected Startup root and trusted binding."""\n    package = binding["maintenance_package"]\n    direction = package.get("direction")\n    need(package.get("operation") == OP and direction in TARGETS and runtime_target == TARGETS[direction]\n         and binding.get("host_manifest_sha256") == runtime_target[1], "R1_LAUNCH_TARGET_OR_DIRECTION_CHANGED")\n    stage = Path(startup) / OP\n    phase = stage if direction == "install" else stage / "reverse"\n    stream_sha = package.get("manifest")\n    reg_sha = package.get("fresh_registration_sha256")\n    prepared_sha = package.get("fresh_prepared_sha256")\n    reg = decode(exact_bytes(safe, stage.parent / (OP + ".registration.json"), reg_sha))\n    table = decode(exact_bytes(safe, stage / "files.json", stream_sha))\n    need(reg.get("operation") == table.get("operation") == OP and reg.get("status") == "REGISTERED"\n         and reg.get("manifest") == stream_sha and reg.get("formal_window_approved") is False,\n         "R1_LAUNCH_REGISTRATION_CHANGED")\n    worker = reg.get("worker_sha256")\n    exact_bytes(safe, stage / "forward.py", worker)\n    # Explicit per-direction target descriptors are supplied by the fixed R1 worker table.\n    image_edge = table["directions"][direction]\n    target = image_edge["target"]\n    source = image_edge["source"]\n    need((target.get("version"),target.get("manifest_sha256")) == runtime_target, "R1_LAUNCH_TABLE_TARGET_CHANGED")\n    need((source.get("version"),source.get("manifest_sha256")) ==\n         (BASE if direction == "install" else TARGETS["install"]), "R1_LAUNCH_TABLE_SOURCE_CHANGED")\n    prepared = decode(exact_bytes(safe, phase / "PREPARED.json", prepared_sha))\n    nonce = package.get("admission_nonce")\n    need(isinstance(nonce, str) and NONCE.fullmatch(nonce) is not None\n         and prepared.get("admission_nonce") == nonce and prepared.get("registration_sha256") == reg_sha\n         and prepared.get("operation") == OP and prepared.get("manifest") == stream_sha\n         and prepared.get("status") == "PREPARED" and prepared.get("direction") == direction\n         and prepared.get("worker_sha256") == worker,\n         "R1_LAUNCH_PREPARED_BINDING_CHANGED")\n    need(host_generation(package.get("from_host"))\n         and prepared.get("roles",{}).get("host") == package.get("from_host")\n         and kernel_event(prepared.get("kernel_event"))\n         and prepared.get("kernel_event") == package.get("from_boot")\n         and pin(prepared.get("root")) and prepared["root"] == package.get("from_root")\n         and pin(prepared.get("file_before")) and prepared["file_before"] == package.get("from_file")\n         and pin(prepared.get("case_proof")) and prepared["case_proof"] == package.get("proof")\n         and pin(prepared.get("full_software")) and prepared["full_software"] == package.get("backup_index_sha256")\n         and pin(prepared.get("whole_state")) and prepared["whole_state"] == binding.get("first_forward_state_sha256"),\n         "R1_LAUNCH_PREPARED_SOURCE_CHANGED")\n    case_proof = exact_bytes(safe, phase / "CASE_PRESERVATION.json", package["proof"])\n    audit = decode(exact_bytes(safe, phase / "POSTBOOT_ADMISSION.json", package.get("audit_sha256")))\n    need(audit.get("operation") == OP and audit.get("manifest") == stream_sha\n         and audit.get("prepared") == prepared_sha and audit.get("status") == "POSTBOOT_CLEARED"\n         and audit.get("direction") is (direction == "rollback") and audit.get("registration_sha256") == reg_sha\n         and audit.get("admission_nonce") == nonce and audit.get("root") == prepared["root"]\n         and audit.get("whole_state") == prepared["whole_state"]\n         and kernel_event(audit.get("kernel_event")) and audit["kernel_event"][0] > prepared["kernel_event"][0]\n         and audit["kernel_event"][2] > prepared["kernel_event"][2]\n         and pin(audit.get("file_generation")) and audit["file_generation"] != prepared["file_before"]\n         and audit["file_generation"] == binding.get("first_forward_file_generation_sha256"),\n         "R1_LAUNCH_AUDIT_CHANGED")\n    return {\n        "direction": direction, "case_proof_bytes": case_proof, "prior_source": source,\n        "prepared": prepared, "audit": audit,\n        "host_readback": {"maintenance_operation":OP, "fresh_manifest_sha256":stream_sha,\n                          "fresh_registration_sha256":reg_sha,"fresh_prepared_sha256":prepared_sha,\n                          "fresh_admission_nonce":nonce},\n    }\n'
_R1_RECEIPTS_SHA256 = "357315a04b084df72ea50ce55bc2f84c908b7f26bb79824ecaaf63acc2f44698"
R1_OPERATION = "r131-project-scope-registry-20261130-r1"
R1_LEGACY_READY = "LEGACY_READY_ORIGINAL.json"
R1_OLD_RELEASE = ("0.12.49-r131-cli-selection-isolated.6-text.7", INGRESS_TARGET_MANIFEST)
R1_FORWARD_RELEASE = ("0.12.50-r131-project-scope-registry.r1.1",
    "cf99a9edc324e810949f372506a77e87332d80b57c70af7f4df2da8b28627f8d")
R1_OLD_BINDING = "abbd900f0d38c7d15c78407a5ba620a26988843b60c6d7e116d0aaa4edaf966f"
R1_OLD_LAUNCHER = "acd34030c1ea6f7b74ccd62f6f4815c583f630f0cde875e520de3efe92ef8bf3"

# Execute only the previously reviewed, digest-fixed embedded source in its own
# namespace. Its local need/decode/sha must not shadow original gate symbols.
require(hashlib.sha256(_R1_RECEIPTS_SOURCE).hexdigest()==_R1_RECEIPTS_SHA256,
        "R1_EMBEDDED_RECEIPT_CONSUMER_CHANGED")
_r1_receipt_api={"__name__":"_embedded_r1_startup_receipts"}
exec(compile(_R1_RECEIPTS_SOURCE,"<pinned-r1_startup_receipts.py>","exec"),_r1_receipt_api)


class _R1LegacySite:
    """Keep old proof inputs distinct; all actual ledger/disk reads remain live."""
    def __init__(self, site, binding, previous):
        self._live=site
        self.binding=binding
        self.previous=previous

    def __getattr__(self,name):
        return getattr(self._live,name)


class _R1StartupEvidence:
    """R1 source inventory for login; original four-file ACL/leases unchanged."""
    def __init__(self, legacy, inventory, expected_root):
        self._legacy=legacy
        self.pin=legacy.pin
        self.w=legacy.w
        self.inventory=inventory
        self.expected=self.inventory
        self.root=expected_root
        require(inventory["files"]["sessions.json"]["sha256"]==expected_root,
                "R1_PREPARED_INVENTORY_ROOT_CHANGED")
        for name in STATES+LOGS:
            require(inventory["files"][name]==legacy.expected["files"][name],
                    "R1_PREPARED_HISTORICAL_FILE_CHANGED",name)

    def hold_four(self, stack, site, lease):
        self._legacy.hold_four(stack,site,lease)

    def four_on_disk(self,site):
        self._legacy.four_on_disk(site)

    def allow_full(self,actual):
        path=first_difference(self.inventory,actual)
        require(path is None,"R1_PREPARED_INVENTORY_CHANGED",path)

    def allow_login(self,actual,owned):
        require(set(owned) in ({"sessions.lock","host.identity.json"},
                               {"sessions.lock","host.identity.json","sessions.json","mcp-channel.json"}),
                "R1_LOGIN_ROLE_SET")
        expected={"names":self.inventory["names"],"files":{**self.inventory["files"],**owned}}
        path=first_difference(expected,actual)
        require(path is None,"R1_LOGIN_INVENTORY_CHANGED",path)


# Embedded only in the isolated, exact R1 forward-launcher candidate.
_R1_FAILED_KIND = "failed-27149"
_R1_FAILED_LEAF = "FAILED_SOURCE_LINEAGE.json"
_R1_FAILED_BOOT = [27149, 12, 639308578605000000]
_R1_PRIOR_READY_BOOT = [26693, 12, 639307405795000000]
_R1_PRIOR_READY_SHA = "f60e79d2f319477ac9ceb053f1dcb3c45fb292e9eb4bfa74ea81010a252c469e"
_R1_PRIOR_READY_HOST = (15540, "639307407838526568")
_R1_FAILED_ROLES = {
    "failed_owner": (5820, "639308579439902296"),
    "failed_native": (17164, "639308581005228624"),
    "failed_host": (9948, "639308581007161310"),
}
_R1_FAILED_LEDGER = "183cab932d72bedd2ce1c15a72e48ff24a090034ed79c4b84eac6de19acccb36"
_R1_FAILED_ROOTS = {
    "sessions.lock": "99cd7254a3aa69d2ff8650bf87d41ae86b1caf6cfd88d1cb8d3b16ee067328bd",
    "host.identity.json": "2ebed72eb6aab9a97715dcd2bc8d6ad15b35c847c89bb7613d2087ab88e7130c",
    "mcp-channel.json": "06266727a5fa267f8700fcb1ab6ca086f56424315924fe80998823a695f86556",
}
_R1_FAILED_B_DELAYS = (0, 5, 10, 15, 20, 30, 35, 35, 40)
_R1_FAILED_SHORT_HANDOFF = 600


def _r1_failed_role(value):
    if type(value) is not dict or type(value.get("pid")) is not int:
        return None
    return value.get("pid"), value.get("started_ticks")


def _r1_failed_scope(package, prepared, audit, case):
    rows = (package, prepared, audit, case)
    if not any("source_kind" in r or "failed_source_lineage_sha256" in r for r in rows):
        return None
    digest = package.get("failed_source_lineage_sha256")
    require(is_digest(digest) and package.get("direction") == "install"
            and all(r.get("source_kind") == _R1_FAILED_KIND and r.get("failed_source_lineage_sha256") == digest
                    for r in rows), "R1_FAILED_SOURCE_BINDING_CHANGED")
    return digest


def _r1_failed_source_before_ready(gates, receipts, case, events):
    site = gates.site
    package = site.binding["maintenance_package"]
    p, audit = receipts["prepared"], receipts["audit"]
    digest = _r1_failed_scope(package, p, audit, case)
    if digest is None:
        return None
    prior = site.previous or {}
    if (prior.get("version"), prior.get("manifest_sha256")) == (VERSION, MANIFEST):
        # A later genuinely ready R1 is adjudicated by the unchanged R1 path.
        return None
    now = list(events[0][:3])
    proof = decode(signed_read(site, gates.stage / _R1_FAILED_LEAF, digest))
    require(proof.get("schema") == "r131-r1-failed-source-27149/1"
            and proof.get("operation") == R1_OPERATION
            and proof.get("failed_kernel_event") == _R1_FAILED_BOOT
            and proof.get("prior_ready_kernel_event") == _R1_PRIOR_READY_BOOT
            and proof.get("prior_ready_sha256") == _R1_PRIOR_READY_SHA
            and all(_r1_failed_role(proof.get(role)) == expected for role, expected in _R1_FAILED_ROLES.items()),
            "R1_FAILED_SOURCE_ORIGINAL_LINEAGE_CHANGED")
    require((prior.get("version"), prior.get("manifest_sha256")) == R1_OLD_RELEASE
            and _r1_failed_role(prior.get("host")) == _R1_PRIOR_READY_HOST
            and prior.get("ingress_last_boot_event") == _R1_PRIOR_READY_BOOT
            and prior.get("boot_ticks") == str(_R1_PRIOR_READY_BOOT[2])
            and prior == decode(signed_read(site, BOOT_READY, _R1_PRIOR_READY_SHA))
            and prior == decode(signed_read(site, gates.stage / R1_LEGACY_READY, _R1_PRIOR_READY_SHA))
            and case["legacy"].get("kernel_event") == _R1_PRIOR_READY_BOOT
            and case["legacy"].get("source_host") == prior["host"]
            and case["legacy"].get("source_ready_sha256") == _R1_PRIOR_READY_SHA,
            "R1_FAILED_SOURCE_26693_READY_CHANGED")
    file = proof.get("failed_file_generation_sha256")
    require(is_digest(file) and file != prior.get("file_generation_sha256")
            and p["file_before"] == package.get("from_file") == file
            and is_digest(audit.get("file_generation")) and audit["file_generation"] != file
            and site.file_generation == audit["file_generation"]
            and p["kernel_event"] == package.get("from_boot") == _R1_FAILED_BOOT
            and audit.get("kernel_event") == now and now[0] > _R1_FAILED_BOOT[0] and now[2] > _R1_FAILED_BOOT[2]
            and p["roles"]["host"] == package.get("from_host") == case.get("source_host") == proof["failed_host"],
            "R1_FAILED_SOURCE_FILE_OR_BOOT_CHANGED")
    require(p["root"] == package.get("from_root") == proof.get("root_sha256") == _R1_FAILED_LEDGER
            and proof.get("root_member_sha256") == _R1_FAILED_ROOTS
            and ingress_file(site, site.state / "sessions.json") == _R1_FAILED_LEDGER,
            "R1_FAILED_SOURCE_ROOT_CHANGED")
    _r1_failed_original_records(site, proof)
    consecutive_starts(site.core, _R1_FAILED_BOOT, now)
    for role in ("host", "native", "pipe_owner"):
        require_preflight_old_generation_gone(site, prior[role])
    for role in _R1_FAILED_ROLES:
        require_preflight_old_generation_gone(site, proof[role])
    require(not ingress_lock_owners(site), "R1_FAILED_SOURCE_LIVE_WRITER")
    _r1_failed_root_state(site, proof, allow_archive=False)
    if getattr(site, "_r1_failed_source", None) is not None:
        require(site._r1_failed_source == proof, "R1_FAILED_SOURCE_CONTEXT_CHANGED")
    site._r1_failed_source = proof
    return proof


def _r1_failed_retired_health_missing(site, proof, paths, pins):
    run = RUNS / str(_R1_FAILED_BOOT[2])
    path = paths["native_health_file"]
    require(path == run / "native-health.url", "R1_FAILED_RETIRED_HEALTH_PATH_CHANGED")
    site.safe(run)
    if entry_present(path):
        return False
    stage = RUNS.parent / R1_OPERATION
    lineage = decode(signed_read(site, stage / _R1_FAILED_LEAF, "2317ea135528ecb837cd2c23161e58904e472c28cc6e0cad3c91eb0fff904e24"))
    retired = decode(signed_read(site, stage / "FAILED_SOURCE_NATIVE_RETIRED.json", "27853636d39b30ddffd178ab3e25482e7938cad101a574544f9b56f57cf99e6f"))
    terminal = decode(signed_read(site, run / "NATIVE_EXIT.json", "338a2c0bc68f79e95010d29730ae1c3454d5cd7792fb341d5a752033327d4a58"))
    require(lineage == proof and lineage.get("operation") == retired.get("operation") == R1_OPERATION
            and lineage.get("schema") == "r131-r1-failed-source-27149/1"
            and lineage.get("failed_kernel_event") == _R1_FAILED_BOOT
            and lineage.get("original_pins") == pins and pins["native_health_file"] == "7d7ee64084c5680ae4c39b348d184ec6883a9c5377b3a6870a739f603e178e00"
            and lineage.get("native_host_exit_confirmed") is True
            and _r1_failed_role(lineage.get("failed_native")) == _R1_FAILED_ROLES["failed_native"]
            and retired.get("status") == "FAILED_NATIVE_EXIT_VERIFIED"
            and retired.get("lineage_sha256") == "2317ea135528ecb837cd2c23161e58904e472c28cc6e0cad3c91eb0fff904e24"
            and retired.get("native_exit_sha256") == "338a2c0bc68f79e95010d29730ae1c3454d5cd7792fb341d5a752033327d4a58"
            and terminal.get("pid") == _R1_FAILED_ROLES["failed_native"][0]
            and terminal.get("observed_ready") is False
            and type(terminal.get("code")) is int and terminal["code"] == 0
            and type(retired.get("native_exit_code")) is int and retired["native_exit_code"] == 0,
            "R1_FAILED_RETIRED_HEALTH_EXIT_UNPROVEN")
    require(not entry_present(path), "R1_FAILED_RETIRED_HEALTH_PATH_CHANGED")
    return True


def _r1_failed_original_records(site, proof):
    run = RUNS / str(_R1_FAILED_BOOT[2])
    entry = RUNS.parent / "entries" / f"{_R1_FAILED_BOOT[0]}-{_R1_FAILED_BOOT[2]}"
    require(not entry_present(run / "READY.json") and not entry_present(entry / "HANDOFF_CONFIRMED.json"),
            "R1_FAILED_SOURCE_UNEXPECTED_READY_OR_HANDOFF")
    pins = proof.get("original_pins")
    paths = {
        "last_ready": BOOT_READY,
        "owner_intent": entry / "OWNER_CREATE_INTENT.json",
        "owner_created": entry / "OWNER_CREATED.json",
        "inspect_only": entry / "INSPECT_ONLY.json",
        "native_claim": run / "NATIVE_CREATE_CLAIM.json",
        "native_created": run / "NATIVE_CREATED.json",
        "writer_selected": run / "WRITER_SELECTED.json",
        "native_stop": run / "START_OBSERVATION_STOP.json",
        "native_health_file": run / "native-health.url",
    }
    require(type(pins) is dict and set(pins) == set(paths) and pins["last_ready"] == _R1_PRIOR_READY_SHA,
            "R1_FAILED_SOURCE_ORIGINAL_PIN_SET_CHANGED")
    omit_health = _r1_failed_retired_health_missing(site, proof, paths, pins)
    raw = {name: signed_read(site,path,pins[name]) for name,path in paths.items()
           if name != "native_health_file" or not omit_health}
    docs = {name: decode(data) for name,data in raw.items() if name != "native_health_file"}
    stop = docs["inspect_only"]
    require(stop.get("stage") == "VERIFY_HANDOFF" and stop.get("owner_exit_code") is None
            and stop.get("error") == "READINESS_UNCERTAIN_INSPECT"
            and docs["owner_intent"].get("limit") == 1
            and _r1_failed_role(docs["owner_created"]) == _R1_FAILED_ROLES["failed_owner"]
            and docs["native_claim"].get("create_limit") == 1
            and docs["native_claim"].get("stage") == "MAY_HAVE_DISPATCHED"
            and docs["native_created"].get("pid") == _R1_FAILED_ROLES["failed_native"][0],
            "R1_FAILED_SOURCE_ORIGINAL_DISPATCH_CHANGED")
    selection = docs["writer_selected"]["selection"]
    require(all(_r1_failed_role(selection[field]) == _R1_FAILED_ROLES[name]
                for field, name in (("pipe_owner","failed_owner"),("native","failed_native"),("host","failed_host")))
            and selection.get("file_generation_sha256") == proof["failed_file_generation_sha256"]
            and docs["native_stop"].get("code") == "ANOTHER_OR_UNPROVEN_NATIVE_PRESENT"
            and docs["native_stop"].get("native_pid") == _R1_FAILED_ROLES["failed_native"][0],
            "R1_FAILED_SOURCE_ORIGINAL_WRITER_CHANGED")


def _r1_failed_root_state(site, proof, *, allow_archive):
    root = site.state
    members = proof["root_member_sha256"]
    identity = decode(signed_read(site, root / "host.identity.json", members["host.identity.json"]))
    channel = decode(signed_read(site, root / "mcp-channel.json", members["mcp-channel.json"]))
    require(identity == proof["failed_host"]
            and _r1_failed_role(channel.get("host_identity")) == _R1_PRIOR_READY_HOST
            and all(type(channel.get(k)) is int and channel[k] == 0 for k in ("pending_requests","pending_writes")),
            "R1_FAILED_SOURCE_STALE_CHANNEL_CHANGED")
    lock = root / "sessions.lock"
    if not entry_present(lock):
        require(allow_archive and site.current_owner() is None, "R1_FAILED_SOURCE_LOCK_MISSING")
        lock = ARCHIVES / site.boot["boot_ticks"] / "sessions.lock.original"
    archived_lock = decode(signed_read(site, lock, members["sessions.lock"]))
    require(archived_lock.get("owner") == identity and archived_lock.get("format") == 1,
            "R1_FAILED_SOURCE_LOCK_OWNER_CHANGED")


def _r1_failed_archive_host(site):
    proof = getattr(site, "_r1_failed_source", None)
    if proof is not None:
        return proof["failed_host"]
    return (site.previous or {}).get("host", {})


def _r1_failed_retained_adjacency(site, previous, current):
    proof = getattr(site, "_r1_failed_source", None)
    if proof is not None:
        require(previous == _R1_PRIOR_READY_BOOT, "R1_FAILED_SOURCE_RETAINED_BOOT_CHANGED")
        previous = _R1_FAILED_BOOT
    consecutive_starts(site.core, previous, current)


def _r1_failed_wait_for_b(site):
    package = site.binding.get("maintenance_package", {})
    prior = site.previous or {}
    if package.get("source_kind") != _R1_FAILED_KIND or prior.get("ingress_last_boot_event") != _R1_PRIOR_READY_BOOT:
        return
    require(is_digest(package.get("failed_source_lineage_sha256"))
            and package.get("direction") == "install"
            and package.get("from_boot") == _R1_FAILED_BOOT, "R1_FAILED_SOURCE_B_ORDER_SCOPE_CHANGED")

    def verified_ready():
        table = site.windows.table()
        candidates = {pid for pid, row in table.items() if row["name"].casefold() == "tunnel-client.exe"}
        return ingress_b_neighbor(site,table,candidates) is not None

    # Until the existing full B verifier passes, no candidate is exempted.
    r01_wait(site,verified_ready,delays=_R1_FAILED_B_DELAYS)


def _r1_failed_short_timeout(site):
    """Use the longer parent observer only for this admitted first R1 start."""
    prior = site.previous or {}
    if ((prior.get("version"), prior.get("manifest_sha256")) != R1_OLD_RELEASE
            or _r1_failed_role(prior.get("host")) != _R1_PRIOR_READY_HOST
            or prior.get("ingress_last_boot_event") != _R1_PRIOR_READY_BOOT):
        return 260
    binding = read(site.safe(INSTALL / "qualified-binding.json"))
    package = binding.get("maintenance_package", {})
    if package.get("source_kind") != _R1_FAILED_KIND:
        return 260
    stage = RUNS.parent / R1_OPERATION
    receipts = _r1_receipt_api["load_receipts"](RUNS.parent,site.safe,binding,(VERSION,MANIFEST))
    prepared, audit, case = receipts["prepared"], receipts["audit"], decode(receipts["case_proof_bytes"])
    lineage = _r1_failed_scope(package,prepared,audit,case)
    proof = decode(signed_read(site,stage / _R1_FAILED_LEAF,lineage))
    now = list(boot_clock_events()[0][:3])
    require(proof.get("schema") == "r131-r1-failed-source-27149/1" and proof.get("operation") == R1_OPERATION
            and proof.get("failed_kernel_event") == package.get("from_boot") == prepared.get("kernel_event") == _R1_FAILED_BOOT
            and proof.get("prior_ready_kernel_event") == _R1_PRIOR_READY_BOOT
            and proof.get("prior_ready_sha256") == _R1_PRIOR_READY_SHA
            and prior == decode(signed_read(site,BOOT_READY,_R1_PRIOR_READY_SHA))
            and audit.get("kernel_event") == now, "R1_FAILED_SOURCE_SHORT_HANDOFF_SCOPE_CHANGED")
    consecutive_starts(site.core,_R1_FAILED_BOOT,now)
    return _R1_FAILED_SHORT_HANDOFF


class R1StartupGates(Gates):
    """Direction-specific protected originals; retain the original watcher path."""
    def __init__(self, site, launch):
        self.site=site
        self.launch=launch
        self.stage=RUNS.parent/R1_OPERATION
        self.first=None
        self.selected_files=None
        self.record=lambda *args:None
        self._validated_evidence=None

    def _registered_receipts(self):
        require(isinstance(self.site.binding,dict),"R1_QUALIFIED_BINDING_REQUIRED")
        receipts=_r1_receipt_api["load_receipts"](RUNS.parent,self.site.safe,self.site.binding,(VERSION,MANIFEST))
        require(receipts["direction"]==_R1_QUALIFIED_DIRECTION,"R1_LAUNCH_COMPILED_DIRECTION_MISMATCH")
        package=self.site.binding["maintenance_package"]
        continuation=package.get("continuation_registration_sha256")
        require(is_digest(continuation) and package.get("preparation_kind")=="retired-prepare-continuation",
                "R1_CONTINUATION_ACTUAL_LAUNCH_AUTHORITY_MISSING")
        annex=decode(signed_read(self.site,self.stage/"retired-continuation/REGISTERED.json",continuation))
        worker=annex.get("continuation_worker_sha256")
        require(annex.get("schema")=="r131-r1-retired-prepare-continuation/1"
                and annex.get("status")=="RETIRED_PREPARE_CONTINUATION_REGISTERED"
                and annex.get("operation")==R1_OPERATION
                and annex.get("manifest")==package["manifest"]
                and annex.get("original_registration_sha256")==package["fresh_registration_sha256"]
                and annex.get("original_worker_sha256")==receipts["prepared"]["worker_sha256"]
                and annex.get("native_exit_sha256")=="338a2c0bc68f79e95010d29730ae1c3454d5cd7792fb341d5a752033327d4a58"
                and annex.get("retired_sha256")=="27853636d39b30ddffd178ab3e25482e7938cad101a574544f9b56f57cf99e6f"
                and annex.get("console_signal_requested") is False
                and is_digest(worker)
                and all(record.get("preparation_kind")=="retired-prepare-continuation"
                        and record.get("continuation_registration_sha256")==continuation
                        and record.get("executing_worker_sha256")==worker
                        for record in (package,receipts["prepared"],receipts["audit"])),
                "R1_CONTINUATION_LAUNCH_LINEAGE_CHANGED")
        signed_read(self.site,self.stage/"retired-continuation/executor.py",worker)
        expected=annex["continuation_forward_launcher_sha256" if receipts["direction"]=="install" else "continuation_recovery_launcher_sha256"]
        signed_read(self.site,INSTALL/"ProtectedLaunch.py",expected)
        return receipts

    def _carry(self, receipts):
        prepared=receipts["prepared"]
        case=_r1_receipt_api["decode"](receipts["case_proof_bytes"])
        source=receipts["prior_source"]
        require(case.get("schema")=="r131-r1-case-carry/1"
                and case.get("operation")==R1_OPERATION and case.get("direction")==receipts["direction"]
                and tuple(case.get("source",()))==(source["version"],source["manifest_sha256"])
                and case.get("source_boot")==prepared["kernel_event"] and case.get("source_host")==prepared["roles"]["host"]
                and case.get("root_sha256")==prepared["root"],"R1_CASE_PREPARED_DISAGREES")
        return case

    def _install_case_from_prior(self,prior):
        """First recovery uses the actual old R1 installed READY proof."""
        require((prior.get("version"),prior.get("manifest_sha256"))==R1_FORWARD_RELEASE
                and prior.get("maintenance_operation")==R1_OPERATION
                and prior.get("ingress_operation")==R1_OPERATION,"R1_RECOVERY_PREDECESSOR_CHANGED")
        binding=self.site.binding["maintenance_package"]
        require(prior.get("fresh_manifest_sha256")==binding["manifest"]
                and prior.get("ingress_package_sha256")==binding["manifest"]
                and prior.get("fresh_registration_sha256")==binding["fresh_registration_sha256"]
                and is_digest(prior.get("fresh_prepared_sha256"))
                and prior["fresh_prepared_sha256"]!=binding["fresh_prepared_sha256"],
                "R1_RECOVERY_INSTALL_ANCESTRY_CHANGED")
        install=decode(signed_read(self.site,self.stage/"PREPARED.json",prior["fresh_prepared_sha256"]))
        require(install.get("operation")==R1_OPERATION and install.get("direction")=="install"
                and install.get("status")=="PREPARED" and install.get("manifest")==binding["manifest"]
                and install.get("registration_sha256")==prior["fresh_registration_sha256"]
                and install.get("admission_nonce")==prior.get("fresh_admission_nonce")
                and install.get("case_proof")==prior.get("ingress_case_sha256"),
                "R1_RECOVERY_INSTALL_PREPARED_CHANGED")
        return decode(signed_read(self.site,self.stage/"CASE_PRESERVATION.json",install["case_proof"]))

    def _legacy(self, lineage, current_scope):
        """Re-use the archived old registered gate on its exact old inputs."""
        require(isinstance(lineage,dict) and lineage.get("schema")=="r131-r1-legacy-lineage-observation/1"
                and lineage.get("operation")==R1_OPERATION and tuple(lineage.get("source",()))==R1_OLD_RELEASE
                and lineage.get("protected_admission") is False and is_digest(lineage.get("source_root_sha256")),
                "R1_LEGACY_OBSERVATION_CHANGED")
        pins=lineage["legacy"]
        require(pins.get("operation")==INGRESS_OPERATION and pins.get("launcher_sha256")==R1_OLD_LAUNCHER
                and pins.get("qualified_binding_sha256")==R1_OLD_BINDING,
                "R1_LEGACY_QUALIFIED_SOURCE_CHANGED")
        old_binding=decode(signed_read(self.site,self.stage/"before-binding.json",R1_OLD_BINDING))
        old_ready=decode(signed_read(self.site,self.stage/R1_LEGACY_READY,lineage["source_ready_sha256"]))
        require((old_ready.get("version"),old_ready.get("manifest_sha256"))==R1_OLD_RELEASE
                and old_ready.get("host")==lineage["source_host"]
                and old_ready.get("ingress_last_boot_event")==lineage["kernel_event"]
                and old_ready.get("ingress_package_sha256")==pins["manifest_sha256"]
                and old_ready.get("ingress_case_sha256")==pins["case_proof_sha256"]
                and old_ready.get("fresh_registration_sha256")==pins["registration_sha256"],
                "R1_LEGACY_OLD_READY_CHANGED")
        legacy_package=old_binding["maintenance_package"]
        require(legacy_package.get("operation")==INGRESS_OPERATION and legacy_package.get("manifest")==pins["manifest_sha256"]
                and legacy_package.get("proof")==pins["case_proof_sha256"]
                and legacy_package.get("fresh_registration_sha256")==pins["registration_sha256"],
                "R1_LEGACY_PROTECTED_BINDING_CHANGED")
        legacy_case=decode(signed_read(self.site,RUNS.parent/INGRESS_OPERATION/"CASE_PRESERVATION.json",pins["case_proof_sha256"]))
        require(legacy_case.get("operation")==INGRESS_OPERATION
                and legacy_case.get("schema")=="r131-case-carry/1" and tuple(legacy_case.get("source",()))==INGRESS_SOURCE
                and legacy_case.get("boot_event")==INGRESS_OLD_BOOT and same_generation(legacy_case.get("host",{}),INGRESS_OLD_HOST),
                "R1_LEGACY_CASE_CHANGED")
        require(ingress_hash(current_scope)==pins["scope_sha256"],"R1_LEGACY_SCOPE_CHANGED")
        view=_R1LegacySite(self.site,old_binding,old_ready)
        gate=FreshFieldGates(view,self.launch)
        require(sha(gate.reg_raw)==pins["registration_sha256"] and gate.scope_ok(view,legacy_case,current_scope),
                "R1_LEGACY_ORIGINAL_GATE_CHANGED")
        return gate.evidence()

    def _readback(self,receipts):
        return {**receipts["host_readback"],"four_witness_sha256":FOUR_WITNESS,
            "historical_origin_boot":FRESH_BOOT,"historical_prepared_sha256":HISTORICAL_PREPARED,
            "historical_stop_sha256":HISTORICAL_STOP}

    def _bound_ready(self, prior, receipts):
        need=self.site.core.require
        need((prior.get("version"),prior.get("manifest_sha256"))==(VERSION,MANIFEST)
             and prior.get("ingress_operation")==R1_OPERATION
             and prior.get("ingress_package_sha256")==receipts["prepared"]["manifest"]
             and prior.get("ingress_case_sha256")==receipts["prepared"]["case_proof"]
             and all(prior.get(k)==v for k,v in self._readback(receipts).items()),
             "R1_PREVIOUS_READY_ADMISSION_CHANGED")

    def read_r1_legacy_for_capture(self, hub, events):
        """Read a live .r1.1 source for original cold recovery, without issuance."""
        receipts=self._registered_receipts()
        require(receipts["direction"]=="install","R1_CAPTURE_INSTALL_SOURCE_REQUIRED")
        prior=self.site.previous or {}
        self._bound_ready(prior,receipts)
        require(bool(events) and prior.get("ingress_last_boot_event")==list(events[0][:3])
                and prior.get("boot_ticks")==str(events[0][2]),"R1_CAPTURE_CURRENT_BOOT_CHANGED")
        case=self._carry(receipts)
        current=ingress_scope(self.site,hub,initial=False)
        self._legacy(case["legacy"],current)
        return copy.deepcopy(case["legacy"])

    def postboot(self, hub, events):
        site=self.site
        receipts=self._registered_receipts()
        case=self._carry(receipts)
        prepared=receipts["prepared"]
        prior=site.previous or {}
        package=site.binding["maintenance_package"]
        first=same_generation(prior.get("host",{}),package["from_host"])
        now=list(events[0][:3])
        failed=_r1_failed_source_before_ready(self,receipts,case,events)
        if failed is not None:
            first=True
            before=failed["failed_kernel_event"]
        elif first:
            source=receipts["prior_source"]
            require((prior.get("version"),prior.get("manifest_sha256"))==(source["version"],source["manifest_sha256"])
                    and prior.get("host")==package["from_host"]
                    and prior.get("ingress_last_boot_event")==package["from_boot"]
                    and prior.get("file_generation_sha256")==package["from_file"]
                    and site.file_generation==receipts["audit"]["file_generation"]
                    and receipts["audit"]["kernel_event"]==now
                    and ingress_file(site,site.state/"sessions.json")==package["from_root"],
                    "R1_FIRST_BOOT_OWNER_ROOT_OR_FILE_CHANGED")
            before=package["from_boot"]
            if receipts["direction"]=="install":
                require(case["legacy"]["source_host"]==package["from_host"]
                        and case["legacy"]["kernel_event"]==package["from_boot"]
                        and case["legacy"]["source_root_sha256"]==package["from_root"],
                        "R1_INSTALL_LEGACY_PREDECESSOR_CHANGED")
            else:
                original_case=self._install_case_from_prior(prior)
                require(original_case.get("operation")==R1_OPERATION and original_case.get("direction")=="install"
                        and original_case.get("schema")=="r131-r1-case-carry/1"
                        and original_case.get("legacy")==case["legacy"],
                        "R1_RECOVERY_LEGACY_CARRY_CHANGED")
        else:
            self._bound_ready(prior,receipts)
            require(prior.get("file_generation_sha256")!=site.file_generation,
                    "R1_NEW_FILE_GENERATION_UNPROVEN")
            before=prior["ingress_last_boot_event"]
        consecutive_starts(site.core,before,now)
        current=ingress_scope(site,hub,initial=False)
        legacy=self._legacy(case["legacy"],current)
        if first:
            phase=self.stage if receipts["direction"]=="install" else self.stage/"reverse"
            inventory=decode(signed_read(site,phase/"STATE_INVENTORY.json",prepared["inventory"]))
            require(forward_state_sha256(inventory)==prepared["whole_state"],"R1_PREPARED_INVENTORY_DIGEST_CHANGED")
            self._validated_evidence=_R1StartupEvidence(legacy,inventory,prepared["root"])
        self.first=first
        return {"scope":current,"proof":prepared["case_proof"],"package":prepared["manifest"]}

    def is_first_login(self):
        require(type(self.first) is bool,"R1_STARTUP_PREFLIGHT_REQUIRED")
        return self.first

    def evidence(self):
        require(self._validated_evidence is not None,"R1_FIRST_BOOT_INVENTORY_UNVERIFIED")
        return self._validated_evidence

    def readback_binding(self):
        require(type(self.first) is bool,"R1_STARTUP_PREFLIGHT_REQUIRED")
        return self._readback(self._registered_receipts())


# Exact R1.2 publication edge. The preceding R1 classes and receipt consumer
# are retained for verified historical ancestry only.
R12_OPERATION = 'r131-project-continuity-20261201-r1'
R12_BASE = ('0.12.50-r131-project-scope-registry.r1.1', 'cf99a9edc324e810949f372506a77e87332d80b57c70af7f4df2da8b28627f8d')
R12_FORWARD = ('0.12.50-r131-project-scope-registry.r1.2', '00270df17bfc645419bcba73fde5b52a5aacfbf054a604efebf7caffa3ff001a')
R12_DIRECTION = 'install'
R12_BASE_LAUNCHER = 'f14d1f1d5e661ed769928a3d705023d937a42cdb022854e4bdccfa5c4589aefb'
R12_BASE_BINDING = '1ca8d452394e802eb170fabe90b2c84b9374d44363f4bd253b28fcc68353bd16'
R12_BASE_READY = '066f1e9b172f773e37483a31d4cbf45bde06b0f19c026313a5050c256a40f16b'
R12_SUCCESSOR_READY = 'e841670046a0abd4c6d164239e7fc9824069d13aa1a0d9b8f472409badf395ce'
R12_SUCCESSOR_HANDOFF = 'c5e3bfa34a662278ea25d136596a8d11009742c15d53bb94ecc562fbb100874e'
R12_SUCCESSOR_LAUNCHER = 'ee5a0a0aca8a724c3738056a37b4d40c25015317742c7d11e920f8505d68daf7'
R12_BASE_BOOT = [27375, 12, 639308981765000000]
_R12_RECEIPT_SOURCE = b'"""R1 receipt consumer for the original protected launcher.\n\nThe enclosing original launcher still authenticates the actor, File generation,\nwriter fence and legacy carry proof. This component checks the R1 registration\nand installed PREPARED/Audit ancestry. It does not issue any of those receipts.\n"""\nimport hashlib\nimport json\nfrom pathlib import Path\nimport re\n\nOP = \'r131-project-continuity-20261201-r1\'\nBASE = (\'0.12.50-r131-project-scope-registry.r1.1\', \'cf99a9edc324e810949f372506a77e87332d80b57c70af7f4df2da8b28627f8d\')\nTARGETS = {\'install\': (\'0.12.50-r131-project-scope-registry.r1.2\', \'00270df17bfc645419bcba73fde5b52a5aacfbf054a604efebf7caffa3ff001a\'), \'rollback\': (\'0.12.50-r131-project-scope-registry.r1.1-r1history.1\', \'265057c178d3b71f606420d9685f649c2e7e38a9be9789a71deb823eff4a8f58\')}\nPIN = re.compile(r"[a-f0-9]{64}\\Z")\nNONCE = re.compile(r"[a-f0-9]{32}\\Z")\n\ndef need(ok, code):\n    if not ok:\n        raise ValueError(code)\n\ndef pin(s):\n    return isinstance(s, str) and PIN.fullmatch(s) is not None\n\ndef sha(data):\n    return hashlib.sha256(data).hexdigest()\n\ndef decode(data):\n    def unique(items):\n        v = dict(items)\n        need(len(v) == len(items), "R1_LAUNCH_DUPLICATE_RECEIPT_KEY")\n        return v\n    return json.loads(data, object_pairs_hook=unique)\n\ndef exact_bytes(safe, path, expected):\n    need(pin(expected), "R1_LAUNCH_DIGEST_REQUIRED:" + path.name)\n    p = safe(path)\n    b = p.read_bytes()\n    need(sha(b) == expected, "R1_LAUNCH_PROTECTED_BYTES_CHANGED:" + path.name)\n    return b\n\ndef kernel_event(v):\n    return (type(v) is list and len(v) == 3 and all(type(i) is int for i in v)\n            and v[0] > 0 and v[1] == 12 and v[2] > 0)\n\ndef host_generation(v):\n    return (isinstance(v, dict) and type(v.get("pid")) is int and v["pid"] > 0\n            and isinstance(v.get("started_ticks"), str)\n            and re.fullmatch(r"[1-9][0-9]{15,18}", v["started_ticks"]) is not None)\n\ndef load_receipts(startup, safe, binding, runtime_target):\n    """Use the caller\'s canonical, protected Startup root and trusted binding."""\n    package = binding["maintenance_package"]\n    direction = package.get("direction")\n    need(package.get("operation") == OP and direction in TARGETS and runtime_target == TARGETS[direction]\n         and binding.get("host_manifest_sha256") == runtime_target[1], "R1_LAUNCH_TARGET_OR_DIRECTION_CHANGED")\n    stage = Path(startup) / OP\n    phase = stage if direction == "install" else stage / "reverse"\n    stream_sha = package.get("manifest")\n    reg_sha = package.get("fresh_registration_sha256")\n    prepared_sha = package.get("fresh_prepared_sha256")\n    reg = decode(exact_bytes(safe, stage.parent / (OP + ".registration.json"), reg_sha))\n    table = decode(exact_bytes(safe, stage / "files.json", stream_sha))\n    need(reg.get("operation") == table.get("operation") == OP and reg.get("status") == "REGISTERED"\n         and reg.get("manifest") == stream_sha and reg.get("formal_window_approved") is False,\n         "R1_LAUNCH_REGISTRATION_CHANGED")\n    worker = reg.get("worker_sha256")\n    exact_bytes(safe, stage / "forward.py", worker)\n    # Explicit per-direction target descriptors are supplied by the fixed R1 worker table.\n    image_edge = table["directions"][direction]\n    target = image_edge["target"]\n    source = image_edge["source"]\n    need((target.get("version"),target.get("manifest_sha256")) == runtime_target, "R1_LAUNCH_TABLE_TARGET_CHANGED")\n    need((source.get("version"),source.get("manifest_sha256")) ==\n         (BASE if direction == "install" else TARGETS["install"]), "R1_LAUNCH_TABLE_SOURCE_CHANGED")\n    need(target == RELEASES[direction]["target"] and source == RELEASES[direction]["source"], "R12_RELEASE_DESCRIPTOR_CHANGED")\n    prepared = decode(exact_bytes(safe, phase / "PREPARED.json", prepared_sha))\n    nonce = package.get("admission_nonce")\n    need(isinstance(nonce, str) and NONCE.fullmatch(nonce) is not None\n         and prepared.get("admission_nonce") == nonce and prepared.get("registration_sha256") == reg_sha\n         and prepared.get("operation") == OP and prepared.get("manifest") == stream_sha\n         and prepared.get("status") == "PREPARED" and prepared.get("direction") == direction\n         and prepared.get("worker_sha256") == worker,\n         "R1_LAUNCH_PREPARED_BINDING_CHANGED")\n    need(host_generation(package.get("from_host"))\n         and prepared.get("roles",{}).get("host") == package.get("from_host")\n         and kernel_event(prepared.get("kernel_event"))\n         and prepared.get("kernel_event") == package.get("from_boot")\n         and pin(prepared.get("root")) and prepared["root"] == package.get("from_root")\n         and pin(prepared.get("file_before")) and prepared["file_before"] == package.get("from_file")\n         and pin(prepared.get("case_proof")) and prepared["case_proof"] == package.get("proof")\n         and pin(prepared.get("full_software")) and prepared["full_software"] == package.get("backup_index_sha256")\n         and pin(prepared.get("whole_state")) and prepared["whole_state"] == binding.get("first_forward_state_sha256"),\n         "R1_LAUNCH_PREPARED_SOURCE_CHANGED")\n    case_proof = exact_bytes(safe, phase / "CASE_PRESERVATION.json", package["proof"])\n    audit = decode(exact_bytes(safe, phase / "POSTBOOT_ADMISSION.json", package.get("audit_sha256")))\n    need(audit.get("operation") == OP and audit.get("manifest") == stream_sha\n         and audit.get("prepared") == prepared_sha and audit.get("status") == "POSTBOOT_CLEARED"\n         and audit.get("direction") is (direction == "rollback") and audit.get("registration_sha256") == reg_sha\n         and audit.get("admission_nonce") == nonce and audit.get("root") == prepared["root"]\n         and audit.get("whole_state") == prepared["whole_state"]\n         and kernel_event(audit.get("kernel_event")) and audit["kernel_event"][0] > prepared["kernel_event"][0]\n         and audit["kernel_event"][2] > prepared["kernel_event"][2]\n         and pin(audit.get("file_generation")) and audit["file_generation"] != prepared["file_before"]\n         and audit["file_generation"] == binding.get("first_forward_file_generation_sha256"),\n         "R1_LAUNCH_AUDIT_CHANGED")\n    return {\n        "direction": direction, "case_proof_bytes": case_proof, "prior_source": source,\n        "prepared": prepared, "audit": audit,\n        "host_readback": {"maintenance_operation":OP, "fresh_manifest_sha256":stream_sha,\n                          "fresh_registration_sha256":reg_sha,"fresh_prepared_sha256":prepared_sha,\n                          "fresh_admission_nonce":nonce},\n    }\n\nRELEASES = {\'install\': {\'source\': {\'protocol\': 1, \'release_id\': \'r131-project-scope-registry-20261130-r1-rev02\', \'version\': \'0.12.50-r131-project-scope-registry.r1.1\', \'manifest_sha256\': \'cf99a9edc324e810949f372506a77e87332d80b57c70af7f4df2da8b28627f8d\', \'scoped_threads\': True}, \'target\': {\'protocol\': 1, \'release_id\': \'r131-project-continuity-20261201-r1-forward\', \'version\': \'0.12.50-r131-project-scope-registry.r1.2\', \'manifest_sha256\': \'00270df17bfc645419bcba73fde5b52a5aacfbf054a604efebf7caffa3ff001a\', \'scoped_threads\': True}}, \'rollback\': {\'source\': {\'protocol\': 1, \'release_id\': \'r131-project-continuity-20261201-r1-forward\', \'version\': \'0.12.50-r131-project-scope-registry.r1.2\', \'manifest_sha256\': \'00270df17bfc645419bcba73fde5b52a5aacfbf054a604efebf7caffa3ff001a\', \'scoped_threads\': True}, \'target\': {\'protocol\': 1, \'release_id\': \'r131-project-continuity-20261201-r1-recovery\', \'version\': \'0.12.50-r131-project-scope-registry.r1.1-r1history.1\', \'manifest_sha256\': \'265057c178d3b71f606420d9685f649c2e7e38a9be9789a71deb823eff4a8f58\', \'scoped_threads\': True}}}\n'
_R12_RECEIPT_SHA = '0a2eca66740736d409e3bb245d82699bb4b1448030cc663e6909cb9cd564ff49'
require(sha(_R12_RECEIPT_SOURCE) == _R12_RECEIPT_SHA, "R12_RECEIPT_CONSUMER_CHANGED")
_r12_receipt_api = {"__name__": "_embedded_r12_receipts"}
exec(compile(_R12_RECEIPT_SOURCE, "<pinned-r12-startup-receipts>", "exec"), _r12_receipt_api)


C02_SUCCESSOR_OPERATION = "c02-successor-27642"
C02_SUCCESSOR_BOOT = [27642, 12, 639309273425000000]
C02_LOGON_START_SHA256 = "b04fc07e9d0fc26d62dfb2e5f018b2c5f337754a2b44a91970eabe98a7a13a39"
C02_SHORT_HANDOFF_SHA256 = "871a00d7dec055b0ea72b335ee6bd5af4acb52a3e0fd0d1b2398554b14ab4410"
C02_PRE_DIRECT_HASHES = {
    "ProtectedLaunch.py": "4fb226675d7041cdc5c3dfc8c9801fcb9e3fba9378f02d8c9625787d8517b805",
    "LogonStart.py": "d9347fb4ad6bdbe614dee1fd06515c123cc47149326c764fef1b2d5a19df565e",
    "ShortHandoff.py": "bc748819e958fcda618dce148dfeaf6423a06b585b22149a81406bfac44b7fda",
}
C02_PRE_B_MANIFEST_SHA256 = "8c337354989af82ade01e8bcc1483aac7087bb447e4b426f5a6876901ad0ac38"
C02_FAILED_27642_SLOT = "27642-639309273425000000"
C02_FAILED_27642_FILES = {
    "INSPECT_ONLY.json": "f05261ef6f02a7c92dd95978a73910a54c3aa59d4778a906ea41ee9ffee7342a",
    "OWNER_CREATE_INTENT.json": "21a0e94fcd4e0fdeb773d757d2c239bf01abb986406dd15e9be93d74cfd478a5",
    "OWNER_CREATED.json": "9edc412dd95c385c4279a726263f57103690a80fc06ca8c64d230d2d26124311",
    "OWNER_FAILURE.json": "d33d47c2a8b0874a677eece466a6a9d973d0a92c17ce6618a3e113750300e29e",
}


class R12StartupGates(R1StartupGates):
    def __init__(self, site, launch):
        super().__init__(site, launch)
        self.stage = RUNS.parent / R12_OPERATION

    def _c02_pair_receipts(self, receipts, package):
        require(
            package.get("c02_successor_operation") == C02_SUCCESSOR_OPERATION
            and is_digest(package.get("c02_successor_registration_sha256"))
            and is_digest(package.get("c02_pair_manifest_sha256")),
            "C02_SUCCESSOR_REGISTRATION_REQUIRED",
        )
        c02_dir = self.stage / C02_SUCCESSOR_OPERATION
        reg = decode(signed_read(self.site, c02_dir / "REGISTERED.json", package["c02_successor_registration_sha256"]))
        direct = reg.get("direct_target_hashes")
        require(
            reg.get("schema") == "r131-c02-boot-27642-successor-registration/1"
            and reg.get("status") == "REGISTERED"
            and reg.get("operation") == R12_OPERATION
            and reg.get("successor_operation") == C02_SUCCESSOR_OPERATION
            and reg.get("direction") == R12_DIRECTION
            and reg.get("registered_for_boot") == C02_SUCCESSOR_BOOT
            and reg.get("successor_owner_limit") == 1
            and reg.get("r12_registration_sha256") == package.get("fresh_registration_sha256")
            and reg.get("r12_prepared_sha256") == package.get("fresh_prepared_sha256")
            and reg.get("r12_audit_sha256") == package.get("audit_sha256")
            and reg.get("source_manifest_sha256") == package["c02_pair_manifest_sha256"]
            and reg.get("b_manifest_sha256") == R01_B_MANIFEST_SHA256
            and reg.get("pre_b_manifest_sha256") == C02_PRE_B_MANIFEST_SHA256
            and reg.get("pre_c02_direct_hashes") == C02_PRE_DIRECT_HASHES
            and reg.get("preserved_failed_slot") == C02_FAILED_27642_SLOT
            and reg.get("preserved_failed_files") == C02_FAILED_27642_FILES
            and isinstance(direct, dict)
            and set(direct) == {"ProtectedLaunch.py", "LogonStart.py", "ShortHandoff.py"}
            and is_digest(direct.get("ProtectedLaunch.py"))
            and direct.get("LogonStart.py") == C02_LOGON_START_SHA256
            and direct.get("ShortHandoff.py") == C02_SHORT_HANDOFF_SHA256
            and is_digest(reg.get("logon_successor_sha256"))
            and is_digest(reg.get("pair_commit_sha256")),
            "C02_SUCCESSOR_REGISTRATION_CHANGED",
        )
        signed_read(self.site, c02_dir / "LogonSuccessor.py", reg["logon_successor_sha256"])
        pair = decode(signed_read(self.site, c02_dir / "PAIR_COMMIT.json", reg["pair_commit_sha256"]))
        require(
            pair.get("schema") == "r131-c02-pair-commit/1"
            and pair.get("status") == "COMMITTED_PAIR"
            and pair.get("operation") == R12_OPERATION
            and pair.get("successor_operation") == C02_SUCCESSOR_OPERATION
            and pair.get("direction") == R12_DIRECTION
            and pair.get("source_manifest_sha256") == reg["source_manifest_sha256"]
            and pair.get("b_manifest_sha256") == R01_B_MANIFEST_SHA256
            and pair.get("pre_b_manifest_sha256") == C02_PRE_B_MANIFEST_SHA256
            and pair.get("pre_direct_hashes") == C02_PRE_DIRECT_HASHES
            and pair.get("direct_target_hashes") == direct
            and pair.get("native_intent_absent_before_commit") is True,
            "C02_PAIR_COMMIT_CHANGED",
        )
        manifest = decode(signed_read(self.site, c02_dir / "SOURCE_MANIFEST.json", reg["source_manifest_sha256"]))
        require(
            len(manifest) == 23
            and manifest.get("direct/ProtectedLaunch.py") == direct["ProtectedLaunch.py"]
            and manifest.get("direct/LogonStart.py") == C02_LOGON_START_SHA256
            and manifest.get("direct/ShortHandoff.py") == C02_SHORT_HANDOFF_SHA256
            and manifest.get("b/SHA256SUMS.json") == R01_B_MANIFEST_SHA256,
            "C02_PAIR_MANIFEST_CHANGED",
        )
        for leaf, expected_sha in direct.items():
            if leaf != "ProtectedLaunch.py":
                signed_read(self.site, INSTALL / leaf, expected_sha)
        receipts["c01_delta"] = c01_delta_receipts(self.site, package, reg, manifest)
        b_root = FORMAL / R01_B_RELATIVE
        b_manifest = decode(signed_read(self.site, b_root / "SHA256SUMS.json", R01_B_MANIFEST_SHA256))
        b_files = b_manifest.get("files")
        require(
            b_manifest.get("version") == R01_B_RELATIVE and isinstance(b_files, dict) and len(b_files) == 19,
            "R01_B_STARTUP_PACKAGE_CHANGED",
        )
        for leaf, digest_hex in b_files.items():
            low = digest_hex.lower() if isinstance(digest_hex, str) else ""
            require(
                is_digest(low) and manifest.get(f"b/{leaf}") == low,
                "C02_PAIR_B_MEMBER_MISMATCH:" + leaf,
            )
            signed_read(self.site, b_root / leaf, low)
        failed_dir = RUNS.parent / "entries" / C02_FAILED_27642_SLOT
        for leaf, expected_sha in C02_FAILED_27642_FILES.items():
            signed_read(self.site, failed_dir / leaf, expected_sha)
        require(
            not entry_present(R01_B_STATUS.with_name("native-start-intent.json")),
            "C02_B_NATIVE_START_INTENT_UNRESOLVED",
        )
        receipts["c02_successor_reg"] = reg
        receipts["c02_readback"] = {
            "c02_successor_operation": C02_SUCCESSOR_OPERATION,
            "c02_successor_registration_sha256": package["c02_successor_registration_sha256"],
            "c02_pair_manifest_sha256": reg["source_manifest_sha256"],
            "c02_pair_commit_sha256": reg["pair_commit_sha256"],
            "c02_protected_launch_sha256": direct["ProtectedLaunch.py"],
            "c02_logon_start_sha256": C02_LOGON_START_SHA256,
            "c02_short_handoff_sha256": C02_SHORT_HANDOFF_SHA256,
            "c02_b_manifest_sha256": R01_B_MANIFEST_SHA256,
        }

    def _registered_receipts(self):
        require(isinstance(self.site.binding, dict), "R12_QUALIFIED_BINDING_REQUIRED")
        receipts = _r12_receipt_api["load_receipts"](RUNS.parent, self.site.safe, self.site.binding, (VERSION, MANIFEST))
        require(receipts["direction"] == R12_DIRECTION, "R12_LAUNCH_COMPILED_DIRECTION_MISMATCH")
        package = self.site.binding["maintenance_package"]
        require(
            package.get("source_kind") != _R1_FAILED_KIND
            and not package.get("failed_source_lineage_sha256")
            and not package.get("continuation_registration_sha256"),
            "R12_HISTORICAL_EXCEPTION_NOT_AUTHORITY",
        )
        table = decode(signed_read(self.site, self.stage / "files.json", receipts["prepared"]["manifest"]))
        edges = table["directions"]
        change = edges[receipts["direction"]]["protected_changes"]
        require(
            isinstance(change, list)
            and len(change) == 1
            and change[0]["name"] == "ProtectedLaunch.py"
            and is_digest(change[0]["before"])
            and is_digest(change[0]["after"]),
            "R12_PROTECTED_MEMBER_SET_CHANGED",
        )
        before = R12_BASE_LAUNCHER if receipts["direction"] == "install" else edges["install"]["protected_changes"][0]["after"]
        require(change[0]["before"] == before, "R12_PROTECTED_PREIMAGE_CHANGED")
        signed_read(self.site, self.stage / "after-protected-launcher.py", change[0]["after"])
        self._c02_pair_receipts(receipts, package)
        return receipts

    def _readback(self, receipts):
        historical = {**super()._readback(receipts), **receipts.get("c02_readback", {})}
        delta = receipts.get("c01_delta")
        return {**historical, **c01_delta_readback(delta)} if delta is not None else historical

    def _carry(self, receipts):
        case = _r12_receipt_api["decode"](receipts["case_proof_bytes"])
        prepared, source = receipts["prepared"], receipts["prior_source"]
        require(
            case.get("schema") == "r131-r1-case-carry/1"
            and case.get("operation") == R12_OPERATION
            and case.get("direction") == R12_DIRECTION
            and tuple(case.get("source", ())) == (source["version"], source["manifest_sha256"])
            and case.get("source_boot") == prepared["kernel_event"]
            and case.get("source_host") == prepared["roles"]["host"]
            and case.get("root_sha256") == prepared["root"],
            "R12_CASE_PREPARED_DISAGREES",
        )
        return case

    def _legacy(self, lineage, current_scope):
        return R1StartupGates(self.site, self.launch)._legacy(lineage, current_scope)

    def _old_case(self, prior):
        site = self.site
        require(prior == decode(signed_read(site, BOOT_READY, R12_BASE_READY)), "R12_BASE_READY_CHANGED")
        before_binding = decode(signed_read(site, self.stage / "before-binding.json", R12_BASE_BINDING))
        receipts = _r1_receipt_api["load_receipts"](RUNS.parent, site.safe, before_binding, R12_BASE)
        prepared = receipts["prepared"]
        require(
            receipts["direction"] == "install"
            and prior.get("ingress_last_boot_event") == R12_BASE_BOOT
            and (prior.get("version"), prior.get("manifest_sha256")) == R12_BASE
            and prior.get("maintenance_operation") == prior.get("ingress_operation") == R1_OPERATION
            and prior.get("ingress_package_sha256") == prepared["manifest"]
            and prior.get("ingress_case_sha256") == prepared["case_proof"]
            and all(prior.get(key) == value for key, value in self._readback(receipts).items()),
            "R12_BASE_RECEIPT_ANCESTRY_CHANGED",
        )
        archive = RUNS.parent / R1_OPERATION / "post-enable-successor-01" / "owner-entry"
        successor = decode(signed_read(site, archive / "CONTINUATION_READY.json", R12_SUCCESSOR_READY))
        handoff = decode(signed_read(site, archive / "HANDOFF_CONFIRMED.json", R12_SUCCESSOR_HANDOFF))
        require(
            successor.get("operation") == R1_OPERATION
            and successor.get("fixed_launcher_sha256") == R12_SUCCESSOR_LAUNCHER
            and successor.get("handoff_sha256") == R12_SUCCESSOR_HANDOFF
            and _r1_receipt_api["kernel_event"](successor.get("kernel_event"))
            and successor.get("kernel_event") == R12_BASE_BOOT
            and successor.get("file_generation_sha256") == prior.get("file_generation_sha256")
            and (successor.get("version"), successor.get("manifest_sha256")) == R12_BASE,
            "R12_BASE_SUCCESSOR_CHANGED",
        )
        for field, role in (("host", "host"), ("native", "native"), ("pipe_owner", "owner")):
            require(
                same_generation(successor.get(role, {}), prior[field])
                and handoff.get(field) == [prior[field]["pid"], prior[field]["started_ticks"]],
                "R12_BASE_SUCCESSOR_PROCESS_CHANGED",
                field,
            )
        case = _r1_receipt_api["decode"](receipts["case_proof_bytes"])
        require(
            case.get("schema") == "r131-r1-case-carry/1" and case.get("operation") == R1_OPERATION and case.get("direction") == "install",
            "R12_BASE_LEGACY_CARRY_CHANGED",
        )
        return case

    def _install_case_from_prior(self, prior):
        require(
            (prior.get("version"), prior.get("manifest_sha256")) == R12_FORWARD
            and prior.get("maintenance_operation") == prior.get("ingress_operation") == R12_OPERATION,
            "R12_RECOVERY_PREDECESSOR_CHANGED",
        )
        binding = self.site.binding["maintenance_package"]
        require(
            prior.get("fresh_manifest_sha256") == prior.get("ingress_package_sha256") == binding["manifest"]
            and prior.get("fresh_registration_sha256") == binding["fresh_registration_sha256"]
            and is_digest(prior.get("fresh_prepared_sha256"))
            and prior["fresh_prepared_sha256"] != binding["fresh_prepared_sha256"],
            "R12_RECOVERY_INSTALL_ANCESTRY_CHANGED",
        )
        install = decode(signed_read(self.site, self.stage / "PREPARED.json", prior["fresh_prepared_sha256"]))
        require(
            install.get("operation") == R12_OPERATION
            and install.get("direction") == "install"
            and install.get("status") == "PREPARED"
            and install.get("manifest") == binding["manifest"]
            and install.get("registration_sha256") == prior["fresh_registration_sha256"]
            and install.get("admission_nonce") == prior.get("fresh_admission_nonce")
            and install.get("case_proof") == prior.get("ingress_case_sha256"),
            "R12_RECOVERY_INSTALL_PREPARED_CHANGED",
        )
        case = decode(signed_read(self.site, self.stage / "CASE_PRESERVATION.json", install["case_proof"]))
        require(
            case.get("schema") == "r131-r1-case-carry/1" and case.get("operation") == R12_OPERATION and case.get("direction") == "install",
            "R12_RECOVERY_INSTALL_CASE_CHANGED",
        )
        return case

    def _bound_ready(self, prior, receipts):
        self.site.core.require(
            (prior.get("version"), prior.get("manifest_sha256")) == (VERSION, MANIFEST)
            and prior.get("ingress_operation") == R12_OPERATION
            and prior.get("ingress_package_sha256") == receipts["prepared"]["manifest"]
            and prior.get("ingress_case_sha256") == receipts["prepared"]["case_proof"]
            and all(prior.get(k) == v for k, v in self._readback(receipts).items()),
            "R12_PREVIOUS_READY_ADMISSION_CHANGED",
        )

    def postboot(self, hub, events, *, before_owner=False):
        site = self.site
        receipts = self._registered_receipts()
        case, prepared = self._carry(receipts), receipts["prepared"]
        prior, package = site.previous or {}, site.binding["maintenance_package"]
        first = same_generation(prior.get("host", {}), package["from_host"])
        now = list(events[0][:3])
        delta = receipts["c01_delta"]
        slot = delta["stage"] / "owner-entry"
        if first:
            require(now == C02_SUCCESSOR_BOOT, "C02_SUCCESSOR_WRONG_BOOT")
            c01_fix_intent(site, delta, slot, before_owner)
            source = receipts["prior_source"]
            require(
                (prior.get("version"), prior.get("manifest_sha256")) == (source["version"], source["manifest_sha256"])
                and prior.get("host") == package["from_host"]
                and prior.get("ingress_last_boot_event") == package["from_boot"]
                and prior.get("file_generation_sha256") == package["from_file"]
                and site.file_generation == receipts["audit"]["file_generation"]
                and receipts["audit"]["kernel_event"] == now
                and ingress_file(site, site.state / "sessions.json") == package["from_root"],
                "R12_FIRST_BOOT_OWNER_ROOT_OR_FILE_CHANGED",
            )
            before = package["from_boot"]
            original_case = self._old_case(prior) if R12_DIRECTION == "install" else self._install_case_from_prior(prior)
            require(original_case.get("legacy") == case["legacy"], "R12_LEGACY_CARRY_CHANGED")
        else:
            self._bound_ready(prior, receipts)
            require(not before_owner, "C01_FIX_NOT_FIRST_SUCCESSOR")
            c01_verify_continuation(site, prior, delta, slot)
            require(prior.get("file_generation_sha256") != site.file_generation, "R12_NEW_FILE_GENERATION_UNPROVEN")
            before = prior["ingress_last_boot_event"]
        consecutive_starts(site.core, before, now)
        current = ingress_scope(site, hub, initial=False)
        legacy = self._legacy(case["legacy"], current)
        if first:
            phase = self.stage if R12_DIRECTION == "install" else self.stage / "reverse"
            inventory = decode(signed_read(site, phase / "STATE_INVENTORY.json", prepared["inventory"]))
            require(forward_state_sha256(inventory) == prepared["whole_state"], "R12_PREPARED_INVENTORY_DIGEST_CHANGED")
            self._validated_evidence = _R1StartupEvidence(legacy, inventory, prepared["root"])
        self.first = first
        return {"scope": current, "proof": prepared["case_proof"], "package": prepared["manifest"]}

class WindowsLaunch:
    def __init__(self, core):
        self.core = core
        self.state = STATE
        self.readiness_limit = 180
        sys.path.insert(0, str(INSTALL / "support"))
        import windows_runtime
        import runtime_identity
        import recovery_helpers as previous_maintenance
        from adoption import fingerprint, inventory, safe

        # Reuse the existing mutex identity for the original D: host root.
        windows_runtime.ROOT = ROOT
        self.windows = windows_runtime.Windows()
        self.api = runtime_identity.TokenAPI()
        self.admin = runtime_identity.administrator
        self.drain = windows_runtime.RedactedStream
        self.environment = windows_runtime.environment
        self.scoped_preservation = previous_maintenance.preservation
        self.scm_status = previous_maintenance.scm_service_status
        self.fingerprint = fingerprint
        self.safe = safe
        self.inventory = inventory
        self.actor = self.api.current()
        probe = self.windows.actor()
        self.admin(self.actor)
        core.require(probe["session_id"] == self.actor["session_id"] and self.actor["user_sid"] == SID,
                     "REQUESTED_INTERACTIVE_OWNER_REQUIRED")
        self.boot = self.windows.boot()
        self.previous = optional_protected(BOOT_READY, self.safe)
        self.verified_prior = None
        self.operation = RUNS / self.boot["boot_ticks"]
        self.binding = None
        self.before_hub = None
        self.shutdown_four = R12StartupGates(self,fresh_api())

    def exclusive(self):
        return self.windows.exclusive()

    def current_owner(self):
        lock = self.state / "sessions.lock"
        if not entry_present(lock):
            return None
        owner = read(self.safe(lock))
        self.core.require(owner.get("format") == 1 and isinstance(owner.get("owner"), dict),
                          "OWNER_LOCK_UNKNOWN")
        return owner["owner"]

    def kernel_live(self, ready):
        entries = [ready[k] for k in ("pipe_owner", "native", "host")]
        table = self.windows.table()
        for item in entries:
            observed = self.windows.process(item["pid"])
            if observed["state"] != "PRESENT" or observed["exited"] or not same_generation(observed, item):
                return False
        owner, native, host = entries
        if table[native["pid"]]["parent_pid"] != owner["pid"] or table[host["pid"]]["parent_pid"] != native["pid"]:
            return False
        actual_native = self.api.known_descendant(native["pid"], native["started_ticks"])
        actual_host = self.api.known_descendant(host["pid"], host["started_ticks"])
        if ready.get("mode") == "original_46_ordinary_rollback":
            from runtime_identity import ordinary
            self.core.require((ready.get("version"),ready.get("manifest_sha256")) ==
                              ("0.12.46-r131-shell-node-candidate.1","3149ac94700c35d409f3e30de4a87e9e8e411c082241d3a4fad7444c8536e158"),"ORDINARY_ONLY_FOR_ORIGINAL_46")
            actual_owner=self.api.known_descendant(owner["pid"],owner["started_ticks"])
            gate=ready["management_observer"]
            protected=self.api.known_descendant(gate["pid"],gate["started_ticks"])
            self.admin(protected,self.actor)
            self.core.require(norm(protected["executable"])==norm(self.core.PROTECTED_PYTHON)
                              and actual_owner["user_sid"]==SID
                              and actual_owner["session_id"]==self.actor["session_id"]
                              and norm(actual_owner["executable"])==norm(Path(r"C:\Users\ExampleUser\AppData\Local\Programs\Python\Python311\python.exe"))
                              and norm(actual_native["executable"])==norm(ORIGINAL_NATIVE),"WRONG_46_MANAGED_CHAIN")
            ordinary(actual_owner)
            ordinary(actual_native,actual_owner)
            ordinary(actual_host,actual_owner)
        else:
            self.admin(actual_native, self.actor)
            self.admin(actual_host, self.actor)
        return norm(actual_native["executable"]) in (norm(NATIVE), norm(ORIGINAL_NATIVE)) and norm(actual_host["executable"]) == norm(NODE)

    def startup_passive(self, file):
        file=self.safe(Path(file))
        budget=getattr(self,"startup_budget",None)
        if budget is None:
            return self.windows.passive(file)
        return self.core.passive_health(file,budget)

    def check_health(self, file, identity):
        passive = self.startup_passive(file)
        self.core.require(passive["native_channel_state"] == "ONLINE" and passive["exit_confirmed"] == "false"
                          and passive["pid"] == str(identity["pid"])
                          and passive["started_ticks"] == identity["started_ticks"], "KNOWN_HOST_NOT_ONLINE")
        return passive

    def claimed(self):
        return any((self.operation / name).exists() for name in
                   ("PREPARED.json", "NATIVE_CREATE_CLAIM.json", "NATIVE_CREATED.json", "READY.json"))

    def boot_attempt_exists(self):
        # Also recognize an earlier R3 attempt from before a clock step this same boot.
        # Protected entries with an ambiguous name or creation time must never permit a replay.
        for child in self.operation.parent.iterdir():
            self.safe(child)
            if not child.is_dir() or not re.fullmatch(r"[0-9]+", child.name):
                raise ValueError("UNRECOGNIZED_PROTECTED_RUN")
            stat = child.stat()
            created_ns = getattr(stat, "st_birthtime_ns", stat.st_ctime_ns)  # Windows Python 3.11
            if int(child.name) >= self.resource_cutoff or created_ns//100 + UNIX_TO_DOTNET >= self.resource_cutoff:
                return True
        return False

    def wait_dependencies(self):
        # Restrict retry to a known dependency whose path is not present yet.
        r01_wait(self,lambda: FORMAL.is_dir() and PROFILE.is_file())

    def open_dependencies(self, held):
        self.core.require(not self.claimed(), "SAME_BOOT_ATTEMPT_EXISTS_INSPECT_ORIGINAL")
        proposal_path = INSTALL / "qualified-binding.json"
        self.core.require(proposal_path.is_file(), "QUALIFIED_PROTECTED_BINDING_REQUIRED")
        binding = read(self.safe(proposal_path))
        self.core.require(binding.get("schema") == "r131-qualified-logon-binding/1"
                          and binding.get("host_manifest_sha256") == MANIFEST
                          and binding.get("production_late_load_review") == "APPROVED"
                          and binding.get("startup_profile_sha256")
                          and binding.get("runtime_asset_manifest_sha256") == ASSET_MANIFEST,
                          "QUALIFIED_PROTECTED_BINDING_REQUIRED")
        self.core.require("preserved_shared_receipt_sha256" in binding, "SHARED_BINDING_UNREVIEWED")
        expected_shared = binding["preserved_shared_receipt_sha256"]
        if expected_shared is not None:
            self.core.require(isinstance(expected_shared,str) and re.fullmatch("[0-9a-f]{64}",expected_shared)
                              and not entry_present(SHARED_PRESERVATION.with_suffix(".pending")),
                              "SHARED_PROTECTED_DIGEST_REQUIRED")
            held.enter_context(self.core.lease_pinned_file(self.safe(SHARED_PRESERVATION),expected_shared))
        pending = PREDISPATCH_PRESERVATION.with_suffix(".pending")
        value = binding.get("preserved_predispatch_receipt_sha256")
        self.core.require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}",value)
                          and not entry_present(pending), "PREDISPATCH_BOUND_WITNESS_REQUIRED")
        held.enter_context(self.core.lease_pinned_file(self.safe(PREDISPATCH_PRESERVATION), value))
        validate_runtime_assets(self.core, INSTALL, ASSET_MANIFEST, self.fingerprint, self.inventory)
        fixed = {
            NATIVE: NATIVE_HASH, NODE: NODE_HASH, CLI: CLI_HASH, SHELL: SHELL_HASH, WORKER: WORKER_HASH,
            FORMAL/"source-manifest.json": MANIFEST, PROFILE: binding["startup_profile_sha256"],
        }
        pins = {Path(path): digest for path, digest in binding["files"].items()}
        file_manifest = bind_file_sources(self.core, held, binding["local_file_route"], pins)
        self.core.require(fixed.items() <= pins.items()
                          and {FORMAL/"release.json", FORMAL/"host.settings.json", SYSTEM_PS} <= set(pins),
                          "FIXED_DEPENDENCY_PINS_INCOMPLETE")
        # Lease the trusted manifest first. All production executable names are fixed below.
        held.enter_context(self.core.lease_pinned_file(FORMAL/"source-manifest.json", MANIFEST))
        source = read(FORMAL/"source-manifest.json")
        notice_members = {
            "notice-b-projection.mjs": "e1d31704f51e340653ca31533abd84cbd9cd02308ec4845520b739bd0e1ca9df",
            "notice-b-readback.mjs": "44c32ca90f9463c955e4845abb66387be690cd5bbec1f8e0a5d296c32acf89a6",
        }
        self.core.require(len(source) == 65 and "workload-launch.mjs" in source
                          and notice_members.items() <= source.items()
                          and all(re.fullmatch(r"[A-Za-z0-9_.-]+", n) and
                                  pins.get(FORMAL/n) == digest for n, digest in source.items()),
                          "FORMAL_MANIFEST_MEMBERS_CHANGED")
        for p, digest in pins.items():
            self.core.require(p.is_absolute() and re.fullmatch("[0-9a-f]{64}", digest), "UNQUALIFIED_DEPENDENCY_PIN")
            if p == SYSTEM_PS:
                self.core.require(digest == SYSTEM_PS_SHA256, "C01_SYSTEM_PS_BINDING_CHANGED")
                held.enter_context(c01_system_ps_lease(self, binding))
            elif p not in (FORMAL/"source-manifest.json",file_manifest):
                held.enter_context(self.core.lease_pinned_file(p, digest))
        self.binding = binding

    def no_other_native(self, tracked, *, wait_for_file=False, wait_for_b=False, during_capture=False, new_native=None):
        table = self.windows.table()
        candidates = {pid for pid, row in table.items() if row["name"].casefold() == "tunnel-client.exe"}
        expected_names=set(candidates)
        census = r01_native_census(self,table)
        self.r01_native_observation = {"candidates":[{"pid":pid,"parent_pid":parent,"started_ticks":birth}
                  for pid,(parent,birth) in census.items()],"remaining":sorted(candidates),"pending_b":None}
        file_birth = {}

        def stable_census(publishing_file=None):
            latest = self.windows.table()
            seen = r01_native_census(self,latest)
            self.core.require(set(seen)==expected_names and all(seen[p][0]==census[p][0] for p in seen),
                              "R01_NATIVE_CENSUS_CHANGED")
            for pid,(_,before) in census.items():
                after=seen[pid][1]
                if pid in file_birth:
                    expected=file_birth[pid]
                    self.core.require(before in (None,expected) and after in (None,expected),"R01_NATIVE_CENSUS_CHANGED")
                elif pid==publishing_file:
                    # This path can only ask for another sample and cannot authorize dispatch.
                    self.core.require(before==after,"R01_NATIVE_CENSUS_CHANGED")
                else:
                    self.core.require(before is not None and before==after,"R01_NATIVE_CENSUS_CHANGED")
            return latest

        carried = getattr(self,"r01_ready_b",None)
        independent_b=ingress_b_neighbor(self,table,candidates,carried)
        if independent_b:candidates.remove(independent_b[0])
        if new_native is not None:
            observed=self.api.owned_popen(new_native)
            self.admin(observed,self.actor)
            self.core.require(new_native.poll() is None and observed["pid"]==new_native.pid
                and norm(observed["executable"])==norm(NATIVE) and new_native.pid in candidates
                and table[new_native.pid]["parent_pid"]==self.actor["pid"],"NEW_NATIVE_IDENTITY_CHANGED")
            candidates.remove(new_native.pid)
        if during_capture:
            self.core.require(self.previous and self.kernel_live(self.previous)
                              and self.previous["native"]["pid"] in candidates, "SHARED_OLD_CHAIN_CHANGED")
            candidates.remove(self.previous["native"]["pid"])
        if not candidates:
            if wait_for_file:
                stable_census()
                return False
            self.core.require(False,"FILE_GENERATION_UNVERIFIED")
        pending = r01_pending_b(self,table,candidates) if (wait_for_b and independent_b is None) else None
        if pending is not None:
            self.r01_native_observation["pending_b"] = pending[0]
        svc = self.scm_status(FILE_SERVICE)
        if svc["state"] == 4:
            sample = self.windows.boot()
            self.core.require(sample["boot_ticks"] == self.boot["boot_ticks"], "BOOT_IDENTITY_CHANGED")
            # The file client can finish initialization after Direct first sampled the clock.
            last, low, _ = self.epochs[-1]
            epochs = [*self.epochs[:-1], (last, low, int(sample["observed_ticks"]))]
            ready = read(self.safe(FILE_STATE / "LAST_READY.json"))
            tag = ready.get("startup_id", "")
            self.core.require(re.fullmatch("[0-9a-f]{32}", tag), "FILE_START_ID_INVALID")
            detail = read(self.safe(FILE_STATE / "startup" / (tag + ".json")))
            keys = ("service_id", "startup_id", "wrapper_pid", "service_pid", "tunnel_pid", "os_boot_time", "service_start_time", "ready_at",
                    "machine_id", "installation_id", "release_manifest_sha256", "config_sha256")
            expected = self.binding["local_file_route"]
            file_pid, service_pid, wrapper_pid = (ready[k] for k in ("tunnel_pid", "service_pid", "wrapper_pid"))
            file_candidates = candidates - ({pending[0]} if pending else set())
            if wait_for_file and self.file_receipt_is_publishing(
                    table, file_candidates, tracked, svc, ready, detail, keys, expected, epochs):
                stable_census(next(iter(file_candidates)))
                return False
            current_ready = all(
                record.get("stage") == "READY" and record.get("readiness") == "READY_LOCAL_TUNNEL"
                and "direct_proof" not in record
                for record in (ready, detail)
            )
            self.core.require(current_ready and all(ready[k] == detail[k] for k in keys)
                              and file_boot_matches(ready, epochs)
                              and ready["service_id"] == FILE_SERVICE and ready["machine_id"] == "example-host"
                              and ready["installation_id"] == FILE_INSTALLATION and svc["pid"] == wrapper_pid
                              and ready["release_manifest_sha256"] == expected["release_sha256"]
                              and ready["config_sha256"] == expected["config_sha256"]
                              and file_pid not in tracked and file_pid in candidates
                              and table[wrapper_pid]["name"].casefold() == "localfilemcpExampleBridge.exe"
                              and table[service_pid]["parent_pid"] == wrapper_pid
                              and table[service_pid]["name"].casefold() == "powershell.exe"
                              and table[file_pid]["parent_pid"] == service_pid, "FILE_NATIVE_ROLE_UNPROVEN")
            from file_session_witness import read_service_witness
            self.core.require(expected["release_sha256"] == "607bf76cbde11f2579b24285222317a564306734608d076b607f9b7963640248", "FILE_WITNESS_RELEASE_UNBOUND")
            def same_tree():
                latest = self.windows.table()
                names = {p for p,r in latest.items() if r["name"].casefold()=="tunnel-client.exe"}
                return (names == expected_names and self.scm_status(FILE_SERVICE) == svc and
                        self.windows.boot()["boot_ticks"] == sample["boot_ticks"] and
                        all(latest.get(p)==table.get(p) for p in (wrapper_pid,service_pid,file_pid)) and
                        read(self.safe(FILE_STATE/"LAST_READY.json")) == ready and
                        read(self.safe(FILE_STATE/"startup"/(tag+".json"))) == detail)
            from file_service_source import live_generation, scm_source
            from file_session_witness import file_users
            witnessed=[]
            def observe(proof):
                birth=live_generation(proof,scm_source,file_users,sample["boot_ticks"])
                file_birth[file_pid] = proof["tunnel_birth"]
                witnessed.append(content_digest({"proof":proof,"wrapper_birth":birth}))
                return birth
            read_service_witness(FILE_STATE,ready,same_tree,observe)
            self.core.require(len(witnessed)==2 and witnessed[0]==witnessed[1],"FILE_GENERATION_UNVERIFIED")
            previous=getattr(self,"file_generation",None)
            self.core.require(previous is None or previous==witnessed[0],"FILE_GENERATION_CHANGED")
            self.file_generation=witnessed[0]
            candidates.remove(file_pid)
        self.r01_native_observation["remaining"] = sorted(candidates)
        if pending and candidates=={pending[0]}:
            self.core.require(census[pending[0]][1]==pending[1],"R01_NATIVE_CENSUS_CHANGED")
            stable_census()
            # This condition is sufficient to wait before dispatch, never to remove B.
            return False
        self.core.require(not candidates,"ANOTHER_OR_UNPROVEN_NATIVE_PRESENT")
        latest=stable_census()
        self.core.require(ingress_b_neighbor(self,latest,expected_names,independent_b)==independent_b,
                          "ANOTHER_OR_UNPROVEN_NATIVE_PRESENT")
        if independent_b is not None:
            stable_census()  # The local identity probe must not hide a new candidate.
        self.r01_ready_b=independent_b
        return True

    def file_receipt_is_publishing(self, table, candidates, tracked, svc, ready, detail, keys, expected, epochs):
        # Only wait on an identified service tree which still publishes its prior boot receipt.
        # The full admission check runs again after every wait.
        if len(candidates) != 1 or candidates & tracked:
            return False
        pid = next(iter(candidates))
        service = table.get(table[pid]["parent_pid"], {})
        wrapper = table.get(svc["pid"], {})
        if (service.get("name", "").casefold() != "powershell.exe"
                or service.get("parent_pid") != svc["pid"]
                or wrapper.get("name", "").casefold() != "localfilemcpExampleBridge.exe"):
            return False
        if (ready.get("stage") != "READY" or detail.get("stage") != "READY"
                or ready.get("readiness") != "READY_LOCAL_TUNNEL"
                or detail.get("readiness") != "READY_LOCAL_TUNNEL"
                or ready.get("service_id") != FILE_SERVICE or ready.get("machine_id") != "example-host"
                or ready.get("installation_id") != FILE_INSTALLATION
                or ready.get("release_manifest_sha256") != expected["release_sha256"]
                or ready.get("config_sha256") != expected["config_sha256"]
                or any(ready[k] != detail[k] for k in keys)):
            return False
        old_boot = utc_ticks(ready["os_boot_time"])
        start = utc_ticks(ready["service_start_time"])
        last_ready = utc_ticks(ready["ready_at"])
        if not old_boot <= start <= last_ready < min(epoch for epoch, _, _ in epochs):
            return False
        # A stale READY can only return dependency-not-ready. No process is excluded here.
        # Current READY and the live generation witness are both mandatory before dispatch.
        return True

    def historical_owner(self):
        return optional_protected(PRIOR_OWNER,self.safe)

    def assess_precli(self, instance_id):
        """Read-only examination of the old boot; never issues a maintenance witness."""
        return self._old_precli(instance_id, None)

    def lease_original_producers(self, held):
        """Use the protected .49.2 binding and its source manifest, not a supplied producer."""
        manifest=FORMAL/"source-manifest.json"
        held.enter_context(self.core.lease_pinned_file(manifest,PREVIOUS_MANIFEST))
        files=read(manifest)
        protected={Path(p):digest for p,digest in self.binding["files"].items()}
        expected={manifest:PREVIOUS_MANIFEST,WORKER:PREVIOUS_WORKER_HASH,NODE:PREVIOUS_NODE_HASH}
        for name in ("sessions.mjs","controller.mjs","generation-store.mjs","shared-channel.mjs","workload-launch.mjs",
                     "native-console.mjs","Start-NativeConsole.ps1"):
            expected[FORMAL/name]=files[name]
        expected[SYSTEM_PS]=protected[SYSTEM_PS]
        self.core.require(all(protected.get(p)==s and isinstance(s,str) and re.fullmatch("[0-9a-f]{64}",s)
                              for p,s in expected.items()), "SHARED_OLD_RELEASE_MISMATCH")
        for path,digest in expected.items():
            if path!=manifest:
                held.enter_context(self.core.lease_pinned_file(path,digest))

    def _old_precli(self, instance_id, origin):
        from adoption import read_json
        with self.exclusive(), ExitStack() as held:
            c = self.core
            need = c.require
            need(optional_protected(PREDISPATCH_PRESERVATION, self.safe) is None, "SHARED_WITNESS_ALREADY_EXISTS")
            pending = PREDISPATCH_PRESERVATION.with_suffix(".pending")
            need(not entry_present(pending),"SHARED_WITNESS_PUBLICATION_INCOMPLETE")
            ready = self.previous
            original_ready = self.fingerprint(BOOT_READY)
            need(ready is not None and optional_protected(BOOT_READY, self.safe) == ready
                 and (ready.get("version"), ready.get("manifest_sha256")) == (PREVIOUS_VERSION, PREVIOUS_MANIFEST)
                 and ready["boot_ticks"] == self.boot["boot_ticks"], "SHARED_OLD_READY_UNPROVEN")
            def check_host():
                need(self.current_owner() == ready["host"] and read(self.safe(self.state/"host.identity.json")) == ready["host"]
                     and self.kernel_live(ready), "SHARED_OLD_CHAIN_CHANGED")
                pipe = ready["pipe_owner"]
                exact = self.api.known_descendant(pipe["pid"],pipe["started_ticks"])
                self.admin(exact,self.actor)
                need(norm(exact["executable"]) == norm(c.PROTECTED_PYTHON), "SHARED_PIPE_OWNER_SOURCE")
                channel = read_json(self.state/"mcp-channel.json", unique=True)
                need(same_generation(channel.get("host_identity", {}), ready["host"]) and channel["state"] == "ONLINE"
                     and channel["pending_requests"] == channel["pending_writes"] == 0,
                     "SHARED_OLD_CHANNEL_NOT_IDLE")
                self.check_health(ready["health_file"], ready["host"])
            check_host()
            events = boot_clock_events()
            self.epochs = boot_epochs(events,int(self.boot["boot_ticks"]),int(self.boot["observed_ticks"]))
            source_binding=INSTALL/"qualified-binding.json"
            if origin is not None:
                held.enter_context(c.lease_pinned_file(self.safe(source_binding),self.fingerprint(source_binding)["sha256"]))
            self.binding = read_json(source_binding, unique=True)
            need(self.binding["schema"] == "r131-qualified-logon-binding/1"
                 and self.binding["production_late_load_review"] == "APPROVED"
                 and self.binding["host_manifest_sha256"] == PREVIOUS_MANIFEST
                 and self.fingerprint(FORMAL/"source-manifest.json")["sha256"] == PREVIOUS_MANIFEST,
                 "SHARED_OLD_RELEASE_MISMATCH")
            old_host = ready["host"]
            p = self.state/"sessions.json"
            hub_fp = self.fingerprint(p)
            if origin is not None:
                # The strict journal lease pins every ancestor of the registered root before either watch.
                held.enter_context(c.lease_pinned_file(p, hub_fp["sha256"]))
                lock = self.safe(self.state/"sessions.lock")
                namespace_intact = held.enter_context(_capture_read_oplock(self.state, directory=True))
                lock_intact = held.enter_context(_capture_read_oplock(lock, directory=False))
                lock_start = self.fingerprint(lock)
                def check_live_lock():
                    need(self.fingerprint(lock) == lock_start and self.current_owner() == old_host,
                         "SHARED_LIVE_LOCK_IDENTITY_CHANGED")
                    namespace_intact()
                    lock_intact()
                check_live_lock()
            def inspect():
                hub = read_json(p, unique=True)
                need(not hub["windows"] and not any(v["state"]=="CLAIMED" for v in hub["requests"].values()),
                     "SHARED_PENDING_ROOT_WORK")
                need(hub["instances"][instance_id]["state"]=="UNKNOWN", "SHARED_INITIAL_STATE_REQUIRED")
                snap = shared_preservation_snapshot(self, hub, instance_id, predispatch=True)
                need(same_generation(snap["owner_host"],old_host), "SHARED_REQUEST_OWNER_MISMATCH")
                observe_preserved_pids(self,snap["old_pids"],last_event=snap["last_event_ticks"])
                self.no_other_native({ready["native"]["pid"]}, during_capture=True)
                return snap
            snap = inspect()
            if origin is not None:
                self.lease_original_producers(held)
                stable={self.state/instance_id/n:fp for n,fp in snap["originals"].items()}
                stable.update({p:hub_fp,BOOT_READY:original_ready})
                for name in ("sessions.lock","host.identity.json","mcp-channel.json"):
                    path=self.state/name
                    stable[path]=self.fingerprint(path)
                for path,fp in stable.items():
                    if path == lock:
                        need(fp == lock_start, "SHARED_LIVE_LOCK_IDENTITY_CHANGED")
                    elif path != p:
                        held.enter_context(c.lease_pinned_file(self.safe(path),fp["sha256"]))
                check_live_lock()
                relation=original_helper_association(self,snap,origin,predispatch=True)
            check_host()
            need(inspect() == snap and self.fingerprint(p) == hub_fp and self.fingerprint(BOOT_READY) == original_ready,
                 "SHARED_CAPTURE_WATERMARK_CHANGED")
            end_boot = self.windows.boot()
            end_events = boot_clock_events()
            boot_epochs(end_events,int(end_boot["boot_ticks"]),int(end_boot["observed_ticks"]))
            need(end_boot["boot_ticks"] == self.boot["boot_ticks"] and events == end_events
                 and int(self.boot["boot_ticks"]) <= int(old_host["started_ticks"]) <= snap["last_event_ticks"]
                 <= int(end_boot["observed_ticks"]), "SHARED_OLD_BOOT_CHANGED")
            proof = dict(schema="r131-shared-prespawn-preserved/1", source_version=PREVIOUS_VERSION,
                         source_manifest=PREVIOUS_MANIFEST, boot_ticks=self.boot["boot_ticks"],
                         boot_event=list(events[0][:3]), observed_ticks=end_boot["observed_ticks"],
                         ready_sha256=original_ready["sha256"], sessions=hub_fp, case=snap)
            if origin is None:
                return proof
            proof.update(at=c.now(),schema="r131-shared-predispatch-preserved/1",original_helper=relation)
            raw=(json.dumps(proof,ensure_ascii=False,indent=2)+"\n").encode("utf-8")
            need(len(raw)<=65536,"SHARED_PROTECTED_WITNESS_INVALID")
            with self.safe(pending,True).open("xb") as f:
                f.write(raw);f.flush();os.fsync(f.fileno())
            need(pending.read_bytes()==raw,"SHARED_WITNESS_STAGING_CHANGED")
            # The same mutex and exact file leases cover checking, staging and the exclusive rename.
            check_host()
            need(inspect()==snap and self.windows.boot()["boot_ticks"]==self.boot["boot_ticks"]
                 and boot_clock_events()==events and all(self.fingerprint(path)==fp for path,fp in stable.items()),
                 "SHARED_CAPTURE_WATERMARK_CHANGED")
            def check_members():
                need(shared_preservation_snapshot(self,read_json(p,unique=True),instance_id,predispatch=True)==snap,
                     "SHARED_CAPTURE_WATERMARK_CHANGED")
            check_members()
            check_live_lock()
            target = self.safe(PREDISPATCH_PRESERVATION,True)
            digest=hashlib.sha256(raw).hexdigest()
            # Keep the already recognised pending barrier through publication and readback.
            # Startup rejects even a complete witness while this barrier is present.
            with target.open("xb") as f:
                f.write(raw);f.flush();os.fsync(f.fileno())
            need(self.fingerprint(target)["sha256"]==digest,"SHARED_WITNESS_READBACK_CHANGED")
            check_members()
            check_live_lock()
            pending.unlink()
            try:
                check_live_lock()
            except BaseException:
                # Under the same exclusive maintenance mutex, preserve the failed original as pending.
                os.rename(target, self.safe(pending, True))
                raise
            return digest

    def capture_precli(self, instance_id, origin=None):
        """Called by protected maintenance with independently bound outer request and historical hashes."""
        self.core.require(isinstance(origin,dict), "SHARED_ORIGINAL_PARENT_BINDING_UNAVAILABLE")
        return self._old_precli(instance_id,origin)

    def retained_precli(self, hub, events, *, predispatch=False):
        source = PREDISPATCH_PRESERVATION if predispatch else SHARED_PRESERVATION
        self.core.require(not entry_present(source.with_suffix(".pending")),
                          "SHARED_WITNESS_PUBLICATION_INCOMPLETE")
        return self.audit_retained_precli(hub,events,original_required=True,predispatch=predispatch)

    def audit_retained_precli(self, hub, events, *, original_required=False, predispatch=False):
        """The old read-only assessment can read /1. Only a protected /2 can admit startup."""
        key = "preserved_predispatch_receipt_sha256" if predispatch else "preserved_shared_receipt_sha256"
        source = PREDISPATCH_PRESERVATION if predispatch else SHARED_PRESERVATION
        ready_key = "preserved_predispatch_sha256" if predispatch else "preserved_precli_sha256"
        boot_key = "preserved_predispatch_boot_event" if predispatch else "preserved_precli_boot_event"
        release = (PREVIOUS_VERSION, PREVIOUS_MANIFEST) if predispatch else (LEGACY_VERSION, LEGACY_MANIFEST)
        self.core.require(type(self.binding) is dict and key in self.binding,
                          "SHARED_BINDING_UNREVIEWED")
        required = self.binding[key]
        proof = optional_protected(source,self.safe)
        if proof is None:
            self.core.require(required is None and not (self.previous or {}).get(ready_key),
                              "SHARED_WITNESS_MISSING")
            return None
        c = self.core
        expected = {"at","schema","source_version","source_manifest","boot_ticks","boot_event",
                    "observed_ticks","ready_sha256","sessions","case"}
        schema = "r131-shared-prespawn-preserved/1"
        if original_required:
            schema = "r131-shared-predispatch-preserved/1" if predispatch else "r131-shared-prespawn-preserved/2"
            c.require(proof.get("schema")==schema,"SHARED_COLD_HANDOVER_NOT_QUALIFIED")
            expected.add("original_helper")
        c.require(set(proof) == expected and proof["schema"] == schema
                  and (proof["source_version"],proof["source_manifest"]) == release,
                  "SHARED_PROTECTED_WITNESS_INVALID")
        receipt_sha = self.fingerprint(source)["sha256"]
        c.require(required == receipt_sha, "SHARED_BOUND_WITNESS_CHANGED")
        prior = self.previous
        c.require(prior and type(proof["boot_event"]) is list and len(proof["boot_event"]) == 3
                  and proof["boot_event"][1] == 12 and 0 < proof["boot_event"][0] < events[0][0]
                  and 0 < proof["boot_event"][2] < self.resource_cutoff
                  and 0 < int(proof["boot_ticks"]) <= int(proof["case"]["owner_host"]["started_ticks"])
                  <= proof["case"]["last_event_ticks"] <= int(proof["observed_ticks"]) < self.resource_cutoff
                  and int(prior["boot_ticks"]) < self.resource_cutoff, "SHARED_DISTINCT_KERNEL_BOOT_REQUIRED")
        iid = proof["case"]["instance_id"]
        snap = shared_preservation_snapshot(self, hub, iid, predispatch=predispatch)
        c.require(snap == proof["case"], "SHARED_WITNESS_SCOPE_OR_WATERMARK_CHANGED")
        if original_required:
            original=proof["original_helper"]
            c.require(type(original) is dict and set(original)=={"input","operational_event"}
                      and type(original["operational_event"]) is dict and
                      original_helper_association(self,snap,original["input"],original["operational_event"],predispatch=predispatch)==original,
                      "SHARED_PROTECTED_WITNESS_INVALID")
        old_host = prior["host"]
        channel = read(self.safe(self.state/"mcp-channel.json"))
        failed=getattr(self,"_r1_failed_source",None)
        if failed is None:
            c.require(read(self.safe(self.state/"host.identity.json")) == old_host
                      and same_generation(channel.get("host_identity",{}),old_host)
                      and all(type(channel.get(k)) is int and channel[k] == 0 for k in ("pending_requests","pending_writes")),
                      "SHARED_LAST_OWNER_OR_CHANNEL_NOT_IDLE")
        else:
            _r1_failed_root_state(self,failed,allow_archive=True)
        for role in ("host","native","pipe_owner"):
            item=prior[role]
            c.require(type(item["pid"]) is int and item["pid"]>0 and isinstance(item["started_ticks"],str)
                      and re.fullmatch("[1-9][0-9]{0,18}",item["started_ticks"])
                      and int(prior["boot_ticks"]) <= int(item["started_ticks"]) < self.resource_cutoff,
                      "SHARED_PREVIOUS_ROLE_UNPROVEN")
            require_old_generation_gone(c,item,self.windows.process(item["pid"]),self.resource_cutoff)
        prior_release = prior.get("version"), prior.get("manifest_sha256")
        if prior_release == release:
            consecutive_starts(c,proof["boot_event"],list(events[0][:3]))
            c.require(self.fingerprint(BOOT_READY)["sha256"] == proof["ready_sha256"]
                      and prior["boot_ticks"] == proof["boot_ticks"] and same_generation(prior["host"], snap["owner_host"])
                      and read(self.safe(self.state/"host.identity.json")) == prior["host"]
                      and same_generation(read(self.safe(self.state/"mcp-channel.json"))["host_identity"],prior["host"])
                      and hub["instances"][iid]["state"] == "UNKNOWN"
                      and self.fingerprint(self.state/"sessions.json") == proof["sessions"], "SHARED_FIRST_HANDOVER_CHANGED")
        else:
            permitted = {(VERSION, MANIFEST), FORWARD_PREDECESSOR}
            if not predispatch:
                permitted.add((PREVIOUS_VERSION, PREVIOUS_MANIFEST))
            c.require(prior_release in permitted
                      and prior.get(ready_key) == receipt_sha
                      and int(proof["observed_ticks"]) < int(prior["boot_ticks"])
                      and hub["instances"][iid]["state"] == "UNKNOWN_NO_AUTO_REATTACH",
                      "SHARED_PREVIOUS_HANDOVER_UNPROVEN")
            _r1_failed_retained_adjacency(self,prior.get(boot_key),list(events[0][:3]))
        observe_preserved_pids(self,snap["old_pids"],self.resource_cutoff)
        return receipt_sha, snap

    def preflight(self,native_reservation=None,native_gate=None,*,before_owner=False):
        c = self.core
        events = boot_clock_events()
        after = self.windows.boot()
        c.require(after["boot_ticks"] == self.boot["boot_ticks"], "BOOT_CHANGED_DURING_SNAPSHOT")
        self.epochs = boot_epochs(events, int(after["boot_ticks"]), int(after["observed_ticks"]))
        self.resource_cutoff = min(epoch for epoch, _, _ in self.epochs)
        c.require(not self.boot_attempt_exists(), "SAME_BOOT_ATTEMPT_EXISTS_INSPECT_ORIGINAL")
        c.require(not entry_present(self.state/"sessions.json.next"), "ROOT_COMMIT_UNKNOWN")
        hub = read(self.safe(self.state/"sessions.json"))
        _r1_failed_wait_for_b(self)
        if native_reservation is None:
            r01_wait(self,lambda: self.no_other_native(set(), wait_for_file=True))
        else:
            r01_pin_b_startup_package(self,native_reservation)
            r01_hold_start_gate(self,native_gate)
        self.ingress_case=self.shutdown_four.postboot(hub,events,before_owner=before_owner)
        self.ingress_initial_reads={"root":ingress_file(self,self.state/"sessions.json"),"members":ingress_member_reads(self,hub)}
        c.require(hub.get("format") == 2 and hub.get("machine_id") == "example-host"
                  and hub.get("authorization_contract") == "r131-general-occupancy-v1"
                  and (not hub["windows"] or self.ingress_case), "ROOT_OR_WINDOW_LAYOUT_UNPROVEN")
        owner = self.current_owner()
        roots = [self.state/n for n in ROOT_NAMES]
        ids = []
        history = None
        if self.previous is None:
            history = self.historical_owner()
            c.require(history is None or owner, "HISTORICAL_LOCK_MISSING")
        reference = self.previous
        if owner:
            c.require(owner.get("user_sid") == SID and owner == read(self.safe(self.state/"host.identity.json")),
                      "PREVIOUS_VERIFIED_LOCK_OWNER_REQUIRED")
            channel = read(self.safe(self.state/"mcp-channel.json"))
            failed=getattr(self,"_r1_failed_source",None)
            if failed is None:
                c.require(same_generation(owner, channel.get("host_identity", {})), "CHANNEL_OWNER_MISMATCH")
            else:
                _r1_failed_root_state(self,failed,allow_archive=False)
            if reference is not None:
                c.require((reference.get("version"), reference.get("manifest_sha256"))
                          in ((VERSION, MANIFEST), (PREVIOUS_VERSION, PREVIOUS_MANIFEST), FORWARD_PREDECESSOR)
                          and _r1_failed_archive_host(self) == owner, "PREVIOUS_VERIFIED_LOCK_OWNER_REQUIRED")
            else:
                c.require(history is not None, "PREVIOUS_VERIFIED_LOCK_OWNER_REQUIRED")
                names = [*ROOT_NAMES]
                if (self.state/"mcp-metadata.ndjson").exists():
                    names.append("mcp-metadata.ndjson")
                hashes = {n: self.fingerprint(self.state/n)["sha256"] for n in names}
                reference = prior_for_archive(c, history, owner, hashes, self.resource_cutoff)
            ids.extend([owner, reference["native"], reference["pipe_owner"]])
            if failed is not None:
                ids.extend([reference["host"],failed["failed_native"],failed["failed_owner"]])
        else:
            roots.remove(self.state/"sessions.lock")
        metadata = self.state/"mcp-metadata.ndjson"
        if metadata.exists():
            roots.append(metadata)
        self.precli = self.retained_precli(hub,events)
        self.predispatch = self.retained_precli(hub,events,predispatch=True)
        self.film_predispatch = retained_film_predispatch(self, hub, events)
        self.window_probe_preservation = retained_window_probe(self, hub, events)
        retained_ids = set()
        for witness in (self.precli,self.predispatch,self.film_predispatch,self.window_probe_preservation):
            if witness is None:
                continue
            _, retained = witness
            c.require(retained["instance_id"] not in retained_ids, "SHARED_WITNESS_IDENTITY_COLLISION")
            retained_ids.add(retained["instance_id"])
            roots.extend(self.state/retained["instance_id"]/name for name in retained["originals"])
        for key, row in hub["instances"].items():
            if row["state"] in RETIRED:
                continue
            c.require(re.fullmatch("[A-Za-z0-9_-]{1,128}", key) and row["instance_id"] == key
                      and not row.get("window") and not entry_present(self.state/key/"state.json.next"),
                      "INSTANCE_LAYOUT_UNPROVEN")
            if key in retained_ids:
                continue
            proc = row.get("process") or {}
            c.require(proc.get("user_sid") == SID and (proc.get("transport_kind") == "task_scoped_stdio" or
                          (key==INGRESS_SHARED and proc.get("transport_kind")=="registered_unix_websocket")),
                      "INSTANCE_PROCESS_UNPROVEN")
            ids.append(proc)
            ledger = self.state/key/"state.json"
            c.require(read(self.safe(ledger)).get("format") == 3, "INSTANCE_JOURNAL_UNPROVEN")
            roots.append(ledger)
            if (self.state/key/"writer.lock").exists():
                roots.append(self.state/key/"writer.lock")
        ids.extend(self.ingress_case["scope"]["roles"])
        for row in hub["requests"].values():
            c.require(row["state"] != "CLAIMED", "ROOT_DISPATCH_UNRESOLVED")
            if row["state"] == "UNKNOWN_NO_REPLAY":
                c.require(row["instance_id"] in hub["instances"] and isinstance(row.get("owner_host"), dict),
                          "UNKNOWN_REQUEST_OWNER_UNPROVEN")
                ids.append(row["owner_host"])
        for proc in ids:
            require_preflight_old_generation_gone(self, proc)
        result = {p: self.fingerprint(p) for p in roots}
        if history is not None:
            final = {p.name: info["sha256"] for p, info in result.items() if p.parent == self.state}
            c.require(final == history["root_sha256"], "HISTORICAL_ROOT_WATERMARK_MISMATCH")
        c.require(all(info["mtime_ns"]//100 + UNIX_TO_DOTNET < self.resource_cutoff
                      for info in result.values()), "STATE_CHANGED_THIS_BOOT")
        tracked = {p["pid"] for p in ids}
        r01_wait(self,lambda: self.no_other_native(tracked, wait_for_file=True))
        c.require(read(self.safe(self.state/"sessions.json")) == hub and self.current_owner() == owner,
                  "ROOT_SNAPSHOT_CHANGED")
        c.require(self.retained_precli(hub,events) == self.precli, "SHARED_PREFLIGHT_CHANGED")
        c.require(self.retained_precli(hub,events,predispatch=True) == self.predispatch, "PREDISPATCH_PREFLIGHT_CHANGED")
        c.require(retained_film_predispatch(self,hub,events) == self.film_predispatch,
                  "FILM_PREDISPATCH_PREFLIGHT_CHANGED")
        c.require(retained_window_probe(self,hub,events) == self.window_probe_preservation,
                  "WINDOW_PROBE_PREFLIGHT_CHANGED")
        c.require(self.shutdown_four.postboot(hub,events,before_owner=before_owner)==self.ingress_case,"CASE_CHANGED_DURING_PREFLIGHT")
        self.before_hub = hub
        self.previous_pids = {p["pid"] for p in ids}
        self.verified_prior = reference if history is not None else None
        return result

    def operation_paths(self):
        return self.safe(self.operation, True), self.safe(ARCHIVES / self.boot["boot_ticks"], True)

    def assert_before_dispatch(self, before):
        c = self.core
        c.require(not entry_present(self.state/"sessions.lock") and not entry_present(self.state/"sessions.json.next"),
                  "NEW_OWNER_OR_ROOT_COMMIT")
        c.require(self.windows.boot()["boot_ticks"] == self.boot["boot_ticks"], "BOOT_IDENTITY_CHANGED")
        c.require(all(self.fingerprint(p) == fp for p, fp in before.items() if p != self.state/"sessions.lock"),
                  "PRE_DISPATCH_STATE_CHANGED")
        self.no_other_native(self.previous_pids)
        c.require(self.retained_precli(self.before_hub,boot_clock_events()) == self.precli,
                  "SHARED_PRE_DISPATCH_CHANGED")
        c.require(self.retained_precli(self.before_hub,boot_clock_events(),predispatch=True) == self.predispatch,
                  "PREDISPATCH_ORIGINAL_CHANGED")
        c.require(retained_film_predispatch(self,self.before_hub,boot_clock_events()) == self.film_predispatch,
                  "FILM_PREDISPATCH_BEFORE_DISPATCH_CHANGED")
        c.require(retained_window_probe(self,self.before_hub,boot_clock_events()) == self.window_probe_preservation,
                  "WINDOW_PROBE_BEFORE_DISPATCH_CHANGED")
        c.require(not entry_present(self.state/"sessions.json.next")
                  and self.fingerprint(self.state/"sessions.json") == before[self.state/"sessions.json"]
                  and self.current_owner() is None, "PRE_DISPATCH_STATE_CHANGED")

    def launch_plan(self, operation):
        raw = self.binding["auxiliary_cli"]
        self.core.require(norm(raw["command"]) == norm(CLI) and norm(raw["cwd"]) == norm(ROOT)
                          and raw["args"] == raw["argv"], "AUXILIARY_BINDING_CHANGED")
        env = self.environment(os.environ, {**raw, "command": str(CLI)})
        env["PATH"] = str(SHELL.parent) + ";" + BOOT_PATH
        return self.core.native_argv(operation/"native-health.url"), NATIVE.parent, env

    def candidate_roles(self, proc, operation):
        c=self.core
        health=operation/"native-health.url"
        if not entry_present(health):
            return None
        try:
            status=self.startup_passive(health)
        except (OSError,TimeoutError):
            return None
        if status.get("native_channel_state")!="ONLINE" or status.get("exit_confirmed")!="false":
            return None
        pid,birth=status.get("pid"),status.get("started_ticks")
        c.require(isinstance(pid,str) and pid.isdecimal() and int(pid)>0 and
                  isinstance(birth,str) and birth.isdecimal(),"NEW_HOST_IDENTITY_INVALID")
        host=self.api.known_descendant(int(pid),birth)
        native=self.api.owned_popen(proc)
        self.admin(native,self.actor)
        self.admin(host,self.actor)
        table=self.windows.table()
        c.require(proc.poll() is None and native["pid"]==proc.pid and host["pid"]==int(pid)
            and host["started_ticks"]==birth and norm(host["executable"])==norm(NODE)
            and norm(native["executable"])==norm(NATIVE) and table[host["pid"]]["parent_pid"]==native["pid"]
            and table[native["pid"]]["parent_pid"]==self.actor["pid"],"NEW_PIPE_CHAIN_MISMATCH")
        return native,host

    def select_writer(self, proc, operation):
        roles=self.candidate_roles(proc,operation)
        if roles is None:
            return None
        native,host=roles
        self.no_other_native(self.previous_pids,new_native=proc)
        ident=lambda row:{k:row[k] for k in ("pid","started_ticks","user_sid","session_id")}
        selection=dict(version=VERSION,manifest_sha256=MANIFEST,boot_ticks=self.boot["boot_ticks"],
            pipe_owner=ident(self.actor),native=ident(native),host=ident(host),file_generation_sha256=self.file_generation,
            ingress_operation=R12_OPERATION,package_sha256=self.ingress_case["package"],case_sha256=self.ingress_case["proof"])
        selection.update(self.shutdown_four.readback_binding())
        self.core.record(operation,"WRITER_SELECTED",selection=selection)
        self.core.record(operation,"writer-selection.next",selection=selection)
        os.replace(operation/"writer-selection.next.json",RUNS.parent/"writer-selection.json")
        return selection

    def check_selection(self, proc, operation, selection):
        roles=self.candidate_roles(proc,operation)
        self.core.require(roles and same_generation(roles[0],selection["native"]) and
                          same_generation(roles[1],selection["host"]),"SELECTED_PROCESS_CHANGED")
        self.no_other_native(self.previous_pids,new_native=proc)
        self.core.require(self.file_generation==selection["file_generation_sha256"],"FILE_GENERATION_CHANGED")

    def verify_ready(self, proc, operation, before, selected):
        health = operation/"native-health.url"
        lock = self.current_owner()
        if not health.exists() or not lock:
            return None
        current = read(self.safe(self.state/"host.identity.json"))
        c = self.core
        if not same_generation(current, lock):
            return None
        channel=read(self.safe(self.state/"mcp-channel.json"))
        if channel.get("state")!="STARTING" or channel.get("reason")!="HOST_AWAITING_PROTECTED_READY" or channel.get("host_identity")!=lock:
            return None
        self.check_selection(proc,operation,selected)
        native = self.api.owned_popen(proc)
        host = self.api.known_descendant(lock["pid"], lock["started_ticks"])
        self.admin(native, self.actor)
        self.admin(host, self.actor)
        table = self.windows.table()
        c.require(norm(native["executable"]) == norm(NATIVE) and norm(host["executable"]) == norm(NODE)
                  and table[host["pid"]]["parent_pid"] == native["pid"]
                  and table[native["pid"]]["parent_pid"] == self.actor["pid"], "NEW_PIPE_CHAIN_MISMATCH")
        try:
            status = self.startup_passive(health)
        except (OSError, TimeoutError):
            return None
        if status["native_channel_state"] != "ONLINE":
            return None
        self.check_health(health, lock)
        after_hub = read(self.state/"sessions.json")
        self.scoped_preservation(self.before_hub, after_hub)
        c.require(all(self.fingerprint(p) == prior for p, prior in before.items() if p.parent != self.state),
                  "PREEXISTING_INSTANCE_FILES_CHANGED")
        witness = {"version":VERSION, "manifest_sha256":MANIFEST, "boot_ticks":self.boot["boot_ticks"],
                   "pipe_owner":self.actor, "native":native, "host":lock, "health_file":str(health),
                   "file_generation_sha256":self.file_generation}
        witness.update(ingress_package_sha256=self.ingress_case["package"],ingress_operation=R12_OPERATION,ingress_case_sha256=self.ingress_case["proof"],ingress_last_boot_event=list(boot_clock_events()[0][:3]))
        if self.precli:
            sha, preserved = self.precli
            c.require(self.fingerprint(SHARED_PRESERVATION)["sha256"] == sha
                      and shared_preservation_snapshot(self, after_hub, preserved["instance_id"]) == preserved,
                      "SHARED_POST_INITIALIZATION_CHANGED")
            witness["preserved_precli_sha256"] = sha
            witness["preserved_precli_boot_event"] = list(boot_clock_events()[0][:3])
        if self.predispatch:
            sha, preserved = self.predispatch
            c.require(self.fingerprint(PREDISPATCH_PRESERVATION)["sha256"] == sha
                      and shared_preservation_snapshot(self, after_hub, preserved["instance_id"],predispatch=True) == preserved,
                      "PREDISPATCH_POST_INITIALIZATION_CHANGED")
            witness["preserved_predispatch_sha256"] = sha
            witness["preserved_predispatch_boot_event"] = list(boot_clock_events()[0][:3])
        digest, preserved = self.film_predispatch
        c.require(content_digest(self.binding["film_predispatch"]["proof"]) == digest
                  and film_predispatch_case(self,after_hub) == preserved, "FILM_PREDISPATCH_AFTER_START_CHANGED")
        witness["film_predispatch_sha256"] = digest
        witness["film_predispatch_boot_event"] = list(boot_clock_events()[0][:3])
        digest, preserved = self.window_probe_preservation
        c.require(content_digest(self.binding["window_probe_preservation"]["proof"]) == digest
                  and window_probe_case(self,after_hub) == preserved, "WINDOW_PROBE_AFTER_START_CHANGED")
        witness["window_probe_preservation_sha256"] = digest
        witness["window_probe_preservation_boot_event"] = list(boot_clock_events()[0][:3])
        return witness


def stable_entry(site):
    events=boot_clock_events()
    current=site.windows.boot()
    boot_epochs(events,int(current["boot_ticks"]),int(current["observed_ticks"]))
    rid,kind,start_tick,_=events[0]
    site.core.require(kind==12 and rid>0 and start_tick>0,"KERNEL_START_EVENT_REQUIRED")
    parent=site.safe(RUNS.parent/"entries")
    return site.safe(parent/f"{rid}-{start_tick}",True)


def check_starter(core,site,entry):
    intent=read(site.safe(entry/"OWNER_CREATE_INTENT.json"))
    starter=intent.get("starter") or {}
    parent_pid=site.windows.table()[site.actor["pid"]]["parent_pid"]
    core.require(intent.get("limit")==1 and parent_pid==starter.get("pid")
                 and parent_pid!=site.actor["pid"],"UNCLAIMED_PIPE_OWNER")
    parent=site.api.known_descendant(parent_pid,starter["started_ticks"])
    site.admin(parent,site.actor)
    core.require(norm(parent["executable"])==norm(core.PROTECTED_PYTHON),"WRONG_STARTER_IMAGE")
    return intent


def short_launch(core,site,entry,handoff):
    if read_existing(site,core):return "ALREADY_RUNNING"
    def spawn_owner():
        # A standard hidden, independently-lived console. The caller has no pipe to this owner.
        si=subprocess.STARTUPINFO();si.dwFlags|=subprocess.STARTF_USESHOWWINDOW;si.wShowWindow=0
        argv=[str(core.PROTECTED_PYTHON),"-I","-B","-S",str(INSTALL/"LogonStart.py"),"--own-pipe"]
        return subprocess.Popen(argv,cwd=INSTALL,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,close_fds=True,startupinfo=si,
                                creationflags=subprocess.CREATE_NEW_CONSOLE)
    def identify(proc):
        actor=site.api.owned_popen(proc);site.admin(actor,site.actor)
        core.require(norm(actor["executable"])==norm(core.PROTECTED_PYTHON),"WRONG_PIPE_OWNER_IMAGE")
        return actor
    def observe():
        ready=optional_protected(BOOT_READY,site.safe)
        if not ready or (ready.get("version"),ready.get("manifest_sha256"))!=(VERSION,MANIFEST):
            return None
        if not site.kernel_live(ready):return None
        owner,native,host=(ready[k] for k in ("pipe_owner","native","host"))
        core.require(site.current_owner()==host,"READY_LOCK_IDENTITY_CHANGED")
        channel=read(site.safe(site.state/"mcp-channel.json"))
        if channel.get("state")!="ONLINE" or channel.get("host_identity")!=host:
            return None
        return dict(pipe_owner=owner,native=native,host=host,native_parent=owner["pid"],host_parent=native["pid"],
                    passive=site.check_health(ready["health_file"],host))
    me={k:site.actor[k] for k in ("pid","started_ticks")}
    def set_deadline(started_ns,deadline_ns):
        site.startup_budget=core.StartupBudget(started_ns,deadline_ns)
    handoff.launch_once(entry,spawn_owner,identify,observe,timeout=_r1_failed_short_timeout(site),initiator=me,
                        set_deadline=set_deadline)
    return "SHORT_ENTRY_CONFIRMED_PIPE_OWNER_READY"


_OWNER_PHASES = frozenset(("VERIFY_OWNER", "WAIT_FIXED_PATHS", "VERIFY_DEPENDENCIES", "PREFLIGHT", "ADMISSION_AND_DISPATCH"))


def _owner_frame_module(core, site, frame):
    if frame.f_globals is globals():
        return "ProtectedLaunch.py"
    if frame.f_globals is vars(core):
        return "LogonStart.py"
    if frame.f_globals is _r1_receipt_api:
        return "r1-startup-receipts"
    if frame.f_globals is _r12_receipt_api:
        return "r12-startup-receipts"
    name = frame.f_globals.get("__name__")
    if type(name) is str and name in _OWNER_FILE_SUPPORT_SHA:
        module = sys.modules.get(name)
        filename = name + ".py"
        expected = norm(INSTALL / "support" / filename)
        binding = getattr(site, "binding", {})
        pins = binding.get("files", {}) if type(binding) is dict else {}
        if (module is not None and frame.f_globals is vars(module)
                and norm(frame.f_code.co_filename) == expected):
            expected_pin = _OWNER_FILE_SUPPORT_SHA[name]
            if type(pins) is dict and any(type(path) is str and norm(path) == expected and digest == expected_pin
                                          for path, digest in pins.items()):
                return filename
            # VERIFY_DEPENDENCIES may fail before site.binding can be published.
            # Only the fixed local support file can authenticate an adoption frame.
            if name == "adoption":
                try:
                    source = INSTALL / "support" / filename
                    with core.lease_pinned_file(source, expected_pin):
                        return filename
                except (OSError, core.Blocked):
                    pass
    return None


def _owner_fixed_code(core, site, exc, frames):
    rejected = getattr(sys.modules.get("adoption"), "Rejected", None)
    if not frames or type(exc) not in (Refusal, core.Blocked, AdmissionError, ValueError, RuntimeError, rejected):
        return None, None, False
    if len(exc.args) != 1 or type(exc.args[0]) is not str:
        return None, None, False
    leaf = frames[-1]
    module = _owner_frame_module(core, site, leaf.tb_frame)
    namespace = leaf.tb_frame.f_globals
    guard = leaf.tb_frame.f_code.co_name
    if module and guard in ("require", "need", "ingress_require", "_require_forward") and len(frames) > 1:
        if getattr(namespace.get(guard), "__code__", None) is not leaf.tb_frame.f_code:
            return None, None, False
        origin = frames[-2]
    else:
        guard = None
        origin = leaf
    origin_module = _owner_frame_module(core, site, origin.tb_frame)
    if not module or not origin_module:
        return None, None, False
    for code, redact, expected_guard in _OWNER_REJECT_SITES[origin_module].get(origin.tb_lineno, ()):
        matches_guard = guard == expected_guard or expected_guard == "need" and guard in ("require", "ingress_require")
        if matches_guard and (exc.args[0] == code or redact and exc.args[0].startswith(code + ":")):
            return code, origin, redact
    return None, None, False


def _owner_numeric(value, limit=2**32):
    return value if type(value) is int and 0 <= value < limit else None


def _owner_native_census(value):
    if type(value) is not dict:
        return None
    candidates = []
    rows = value.get("candidates")
    for row in rows if type(rows) is list else ():
        if type(row) is not dict:
            continue
        pid, parent = _owner_numeric(row.get("pid")), _owner_numeric(row.get("parent_pid"))
        ticks = row.get("started_ticks")
        if pid is not None and parent is not None:
            birth = ticks if type(ticks) is str and re.fullmatch(r"[1-9][0-9]{15,18}", ticks) else None
            candidates.append({"pid": pid, "parent_pid": parent, "started_ticks": birth})
    remaining = value.get("remaining")
    return {"candidates": candidates,
            "remaining": [pid for pid in remaining if _owner_numeric(pid) is not None] if type(remaining) is list else [],
            "pending_b": _owner_numeric(value.get("pending_b"))}


def _owner_exception_facts(core, site, exc):
    frames = []
    trace = exc.__traceback__
    while trace is not None:
        frames.append(trace)
        trace = trace.tb_next
    code, origin, redacted = _owner_fixed_code(core, site, exc, frames)
    if origin is None:
        origin = next((frame for frame in reversed(frames) if _owner_frame_module(core, site, frame.tb_frame)), None)
    location = None
    if origin is not None:
        location = {"module": _owner_frame_module(core, site, origin.tb_frame), "line": origin.tb_lineno,
                    "function": origin.tb_frame.f_code.co_name,
                    "kind": "FIXED_REJECTION_SITE" if code else "TRUSTED_TRACE_SITE"}
    recognized = (core.Blocked, Refusal, AdmissionError, OSError, PermissionError, FileNotFoundError,
                  FileExistsError, IsADirectoryError, NotADirectoryError, TimeoutError,
                  ValueError, KeyError, RuntimeError, TypeError)
    trusted_rejected = (location is not None and location["module"] == "adoption.py"
                        and type(exc) is getattr(sys.modules.get("adoption"), "Rejected", None))
    facts = {"error_type": type(exc).__name__ if type(exc) in recognized or trusted_rejected else "UnclassifiedException",
             "code": code, "winerror": _owner_numeric(getattr(exc, "winerror", None)) if isinstance(exc, OSError) else None,
             "location": location, "code_detail_redacted": redacted}
    if isinstance(exc, OSError) and getattr(exc, "session_query_api", None) == "ProcessIdToSessionId":
        facts.update(api="ProcessIdToSessionId", pid=_owner_numeric(getattr(exc, "session_query_pid", None)),
                     returned_session=_owner_numeric(getattr(exc, "observed_session", None)))
    return facts


def _owner_failure_facts(core, site, exc):
    # Preserve the earliest visible failure and the outer exception independently.
    # An explicit translation can intentionally suppress its underlying context.
    outer = _owner_exception_facts(core, site, exc)
    first = exc
    seen = {id(exc)}
    while not first.__suppress_context__ and first.__context__ is not None and id(first.__context__) not in seen:
        first = first.__context__
        seen.add(id(first))
    facts = outer if first is exc else _owner_exception_facts(core, site, first)
    if first is not exc:
        facts["outer_failure"] = outer
    phase = getattr(site, "owner_phase", None)
    facts["phase"] = phase if type(phase) is str and phase in _OWNER_PHASES else "UNKNOWN"
    census = _owner_native_census(getattr(site, "r01_native_observation", None))
    if census is not None:
        facts["native_census"] = census
    return facts


def run_bound_owner(core, site, entry):
    intent=check_starter(core,site,entry)
    site.owner_phase = "VERIFY_OWNER"
    try:
        with core.startup_owner_budget(intent) as budget:
            site.startup_budget=budget
            c01_check_started_owner(site, entry, intent)
            return run_cycle(core,site)
    except Exception as exc:
        try:
            core.record(entry, "OWNER_FAILURE", **_owner_failure_facts(core, site, exc))
        except Exception:
            # The receipt uses exclusive creation. Retain any earlier receipt and the failure.
            pass
        raise



def start(core,short_entry):
    # LogonStart.py supplies the byte-identical core that was exercised in isolation.
    core.require(Path(__file__).resolve() == INSTALL/"ProtectedLaunch.py" and os.name == "nt",
                 "PROTECTED_INSTALL_REQUIRED")
    try:
        site = WindowsLaunch(core)
        entry=stable_entry(site)
        if short_entry:
            import importlib.util
            spec=importlib.util.spec_from_file_location("fixed_short_handoff",site.safe(INSTALL/"ShortHandoff.py"))
            handoff=importlib.util.module_from_spec(spec);spec.loader.exec_module(handoff)
            outcome=short_launch(core,site,entry,handoff)
        else:
            outcome=run_bound_owner(core,site,entry)
        print(outcome)
        return 0
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(str(exc) if isinstance(exc, core.Blocked) else type(exc).__name__, file=sys.stderr)
        return 2


# Generated from the exact source inputs by build_observability.py.
_OWNER_FILE_SUPPORT_SHA = {'adoption': '8f67a62388ddbf5b0f335763a724b55339fbaf298150b4a24a836e19b2515ffa',
 'file_service_source': 'e3b82aab258808892b4cd98a575d67865b0c64d4266bbe28b13783f6a68082ca',
 'file_session_witness': '8264380ffbfcd565526ad6fe507d873241e0be37535bbafe0d75a3f289235244'}


C01_FIX = "c01-system-ps-lease-27642"
C01_BOOT_TICKS = "639309273435900946"
C01_OLD_STARTER = {"pid": 30640, "started_ticks": "639310015420760744"}
C01_OLD_OWNER = {"pid": 3048, "started_ticks": "639310015425566776"}
C01_OLD_SLOT_PINS = {
    "OWNER_CREATE_INTENT.json": "c92a9b3d44ec277c355b603a087653f5a3161e19c50427a5db478011020acfe6",
    "OWNER_CREATED.json": "6d73d751d86ed67f8389a8f86c0d04ef7e9ffb369965c4cfa714b041ea58643b",
    "OWNER_FAILURE.json": "518938dba48a614f0c7b82114b4d57b226681689a4e9625e39e0f4d56d08b3c2",
    "INSPECT_ONLY.json": "0ed7c7778ff60c040bcd4981645b3eab0a5ac381d173d82280b3839e6e6d9bcc",
}
C01_FIXED_REGISTRATION = {
    "schema": "r131-c01-preflight-fix-registration/1",
    "status": "REGISTERED",
    "operation": R12_OPERATION,
    "successor_operation": C01_FIX,
    "kernel_event": C02_SUCCESSOR_BOOT,
    "login_session_id": 2,
    "old_c01_registration_sha256": "df64cff2cf9a3f0d3674e86e8db096cd5518df692169cfe9ea0a5519715cded3",
    "old_c01_pair_sha256": "08dcc61360df1dd6a0dbd1dee9ccb91bea6f9142dac4c5a832234097bf613e15",
    "old_c01_security_preimage_sha256": "7027821e407e4a88862fe8e6c992416de5f6ea991b09c5ba6e0db2a1e85b6ea6",
    "old_product_manifest_sha256": "ca8bbfdc95b3890f39f940c012b262fe5888f92e382dbe79ec62ceec7cc89fef",
    "old_qualified_binding_sha256": "c89be9d10c74ac20ca19c239b5eb45f1daa048b757fbe610428d3a18384a0a2c",
    "diagnostic_seal_sha256": "90e9c3c951ed6f8006e1da30960de8241f8031ecea9b5b5e7d4b7a1088135975",
    "candidate_base_sha256": "878657c7d86b9c894d49841e69cd1af06544238818d42ea901fa698579d44d3a",
    "launcher_before_sha256": "173098ebd05ad885001e26b69cc6e9e50884e6083de57f90ca05871ab3f2bfd4",
}
C01_D01_COMMIT_SHA = "a7836104e10b270150be355c3108328aabc947d8f97ffd12ff8a901bd3818f2b"


def c01_stage():
    return RUNS.parent / R12_OPERATION / C01_FIX


def c01_known_old_exit(site, role):
    observation = site.windows.process(role["pid"])
    require(observation.get("pid") == role["pid"], "C01_OLD_OWNER_IDENTITY_UNPROVEN")
    if observation.get("state") == "ABSENT":
        return
    born = observation.get("started_ticks")
    require(observation.get("state") == "PRESENT"
            and isinstance(born, str) and re.fullmatch(r"[1-9][0-9]{0,18}", born)
            and type(observation.get("exited")) is bool, "C01_OLD_OWNER_IDENTITY_UNPROVEN")
    require((born == role["started_ticks"] and observation["exited"] is True)
            or int(role["started_ticks"]) < int(born) <= int(site.windows.boot()["observed_ticks"]),
            "C01_OLD_OWNER_STILL_PRESENT")


def c01_empty_slot(site, slot):
    if entry_present(slot):
        actual = site.safe(slot)
        require(actual.is_dir() and not any(actual.iterdir()), "C01_SUCCESSOR_INTENT_ALREADY_USED")


def c01_registration(site, package):
    edge = package.get("c01_preflight_fix")
    require(type(edge) is dict and set(edge) == {"successor_operation", "registration_sha256"}
            and edge["successor_operation"] == C01_FIX and is_digest(edge["registration_sha256"]),
            "C01_FIX_REGISTRATION_REQUIRED")
    stage = c01_stage()
    reg_sha = edge["registration_sha256"]
    reg = decode(signed_read(site, stage / "REGISTERED.json", reg_sha))
    new_pins = {"launcher_after_sha256", "source_manifest_sha256", "starter_sha256"}
    require(type(reg) is dict and set(reg) == (set(C01_FIXED_REGISTRATION) | new_pins)
            and all(reg.get(k) == val for k, val in C01_FIXED_REGISTRATION.items())
            and _r1_receipt_api["kernel_event"](reg["kernel_event"])
            and type(reg["login_session_id"]) is int and all(is_digest(reg.get(k)) for k in new_pins)
            and reg["launcher_after_sha256"] != reg["launcher_before_sha256"],
            "C01_FIX_REGISTRATION_CHANGED")
    return stage, reg, reg_sha


def c01_install_readback(site, stage, reg, reg_sha, commit):
    proof = decode(signed_read(site, stage / "INSTALL_READBACK.json", commit["install_readback_sha256"]))
    before = {"ProtectedLaunch.py": reg["launcher_before_sha256"],
              "qualified-binding.json": reg["old_qualified_binding_sha256"]}
    after = {"ProtectedLaunch.py": reg["launcher_after_sha256"],
             "qualified-binding.json": commit["qualified_binding_sha256"]}
    scope = {"operation": R12_OPERATION, "successor_operation": C01_FIX, "boot_event": C02_SUCCESSOR_BOOT,
             "registration_sha256": reg_sha, "before": before, "after": after}
    require(type(proof) is dict and set(proof) == {"scope", "install_intent_sha256", "before", "after"}
            and proof["scope"] == scope and is_digest(proof["install_intent_sha256"])
            and all(type(proof[k]) is dict and set(proof[k]) == set(before) for k in ("before", "after")),
            "C01_DELTA_INSTALL_READBACK_CHANGED")
    intent = decode(signed_read(site, stage / "INSTALL_INTENT.json", proof["install_intent_sha256"]))
    require(intent == {"scope": scope, "original": proof["before"]}, "C01_DELTA_INSTALL_INTENT_CHANGED")
    descriptor = ("ogd_sha256", "full_sha256", "sacl_sha256", "control", "rm_control")
    for leaf in before:
        old, new = proof["before"][leaf], proof["after"][leaf]
        require(type(old) is dict and type(new) is dict and set(old) == set(new) == {"sha256", "identity", *descriptor}
                and old["sha256"] == before[leaf] and new["sha256"] == after[leaf]
                and all(type(r["identity"]) is list and len(r["identity"]) >= 2 for r in (old, new))
                and old["identity"][:2] != new["identity"][:2]
                and is_digest(old["ogd_sha256"]) and is_digest(old["full_sha256"])
                and (old["sacl_sha256"] is None or is_digest(old["sacl_sha256"]))
                and all(old[k] == new[k] for k in descriptor), "C01_DELTA_INSTALL_SECURITY_CHANGED")


def c01_delta_receipts(site, package, old_reg, old_manifest):
    stage, reg, reg_sha = c01_registration(site, package)
    require(not any(entry_present(stage / leaf) for leaf in ("REVERSE_INTENT.json", "REVERSE_READBACK.json")),
            "C01_DELTA_REVERSE_STARTED")
    old_stage = RUNS.parent / R12_OPERATION / C02_SUCCESSOR_OPERATION
    require(package["c02_successor_registration_sha256"] == reg["old_c01_registration_sha256"]
            and package["c02_pair_manifest_sha256"] == reg["old_product_manifest_sha256"]
            and old_reg["pair_commit_sha256"] == reg["old_c01_pair_sha256"]
            and old_reg["direct_target_hashes"]["ProtectedLaunch.py"] == reg["launcher_before_sha256"],
            "C01_ANCESTRY_CHANGED")
    signed_read(site, old_stage / "PAIR_SECURITY_PREIMAGE.json", reg["old_c01_security_preimage_sha256"])
    signed_read(site, RUNS.parent / R12_OPERATION / "c02-successor-27642-formal-d01-c01"
                / "D01_COMMIT_READBACK.json", C01_D01_COMMIT_SHA)
    old_slot = old_stage / "owner-entry"
    require({p.name for p in site.safe(old_slot).iterdir()} == set(C01_OLD_SLOT_PINS),
            "C01_ORIGINAL_SLOT_SHAPE_CHANGED")
    for leaf, pin in C01_OLD_SLOT_PINS.items():
        signed_read(site, old_slot / leaf, pin)
    launcher = INSTALL / "ProtectedLaunch.py"
    signed_read(site, stage / "preimage" / launcher.name, reg["launcher_before_sha256"])
    signed_read(site, launcher, reg["launcher_after_sha256"])
    new_manifest = decode(signed_read(site, stage / "SOURCE_MANIFEST.json", reg["source_manifest_sha256"]))
    expected = {**old_manifest, "direct/ProtectedLaunch.py": reg["launcher_after_sha256"]}
    require(new_manifest == expected, "C01_DELTA_MANIFEST_MEMBER_SET_CHANGED")
    signed_read(site, stage / "LogonSuccessor.py", reg["starter_sha256"])
    binding_path = INSTALL / "qualified-binding.json"
    baseline = decode(signed_read(site, stage / "preimage" / binding_path.name,
                                  reg["old_qualified_binding_sha256"]))
    baseline["files"][str(launcher)] = reg["launcher_after_sha256"]
    baseline["maintenance_package"]["c01_preflight_fix"] = package["c01_preflight_fix"]
    commit = read(site.safe(stage / "COMMIT.json"))
    require(type(commit) is dict and set(commit) == {
                "schema", "status", "operation", "successor_operation", "registration_sha256",
                "source_manifest_sha256", "launcher_after_sha256", "qualified_binding_sha256", "install_readback_sha256"}
            and commit["schema"] == "r131-c01-preflight-fix-commit/1" and commit["status"] == "COMMITTED"
            and commit["operation"] == R12_OPERATION and commit["successor_operation"] == C01_FIX
            and commit["registration_sha256"] == reg_sha
            and commit["source_manifest_sha256"] == reg["source_manifest_sha256"]
            and commit["launcher_after_sha256"] == reg["launcher_after_sha256"]
            and is_digest(commit["qualified_binding_sha256"]) and is_digest(commit["install_readback_sha256"]),
            "C01_DELTA_COMMIT_CHANGED")
    active = decode(signed_read(site, binding_path, commit["qualified_binding_sha256"]))
    require(active == site.binding == baseline, "C01_DELTA_QUALIFIED_BINDING_CHANGED")
    c01_install_readback(site, stage, reg, reg_sha, commit)
    return {"stage": stage, "registration": reg, "registration_sha256": reg_sha,
            "binding_sha256": commit["qualified_binding_sha256"]}


def c01_fix_intent(site, delta, slot, before_owner):
    if before_owner:
        c01_empty_slot(site, slot)
        return
    require(not entry_present(slot / "CONTINUATION_READY.json"), "C01_SUCCESSOR_INTENT_ALREADY_USED")
    intent = read(site.safe(slot / "OWNER_CREATE_INTENT.json"))
    require(type(intent.get("limit")) is int and intent["limit"] == 1
            and intent.get("boot_event") == C02_SUCCESSOR_BOOT
            and intent.get("successor_operation") == C01_FIX
            and intent.get("source_manifest_sha256") == delta["registration"]["source_manifest_sha256"]
            and intent.get("registration_sha256") == delta["registration_sha256"],
            "C01_FIX_OWNER_INTENT_CHANGED")


def c01_check_started_owner(site, entry, intent):
    if entry != c01_stage() / "owner-entry":
        return
    binding = read(site.safe(INSTALL / "qualified-binding.json"))
    _, reg, reg_sha = c01_registration(site, binding["maintenance_package"])
    require(intent.get("registration_sha256") == reg_sha
            and reg["login_session_id"] == site.actor["session_id"]
            and intent.get("source_manifest_sha256") == reg["source_manifest_sha256"],
            "C01_FIX_STARTED_OWNER_BINDING_CHANGED")


def c01_delta_readback(delta):
    return {"c01_preflight_fix_operation": C01_FIX,
            "c01_preflight_fix_registration_sha256": delta["registration_sha256"],
            "c01_preflight_fix_manifest_sha256": delta["registration"]["source_manifest_sha256"],
            "c01_preflight_fix_launcher_sha256": delta["registration"]["launcher_after_sha256"]}


def c01_verify_continuation(site, prior, delta, slot):
    reg = delta["registration"]
    actual = site.safe(slot)
    expected = {"OWNER_CREATE_INTENT.json", "OWNER_CREATED.json", "HANDOFF_CONFIRMED.json",
                "CONTINUATION_READY.json", "ACCEPTED_READY.json"}
    require({path.name for path in actual.iterdir()} == expected, "C01_FIX_CONTINUATION_SLOT_CHANGED")
    cont = read(site.safe(slot / "CONTINUATION_READY.json"))
    intent = decode(signed_read(site, slot / "OWNER_CREATE_INTENT.json", cont.get("intent_sha256")))
    created = decode(signed_read(site, slot / "OWNER_CREATED.json", cont.get("owner_created_sha256")))
    handoff = decode(signed_read(site, slot / "HANDOFF_CONFIRMED.json", cont.get("handoff_sha256")))
    accepted = decode(signed_read(site, slot / "ACCEPTED_READY.json", cont.get("ready_sha256")))
    require(cont.get("schema") == "r131-c01-preflight-fix-continuation/1"
            and cont.get("status") == "CONTINUATION_CONFIRMED_ONLINE"
            and cont.get("operation") == R12_OPERATION and cont.get("successor_operation") == C01_FIX
            and cont.get("boot_event") == C02_SUCCESSOR_BOOT
            and (cont.get("version"), cont.get("manifest_sha256")) == (VERSION, MANIFEST)
            and cont.get("registration_sha256") == delta["registration_sha256"]
            and cont.get("fixed_launcher_sha256") == reg["launcher_after_sha256"]
            and cont.get("source_manifest_sha256") == reg["source_manifest_sha256"]
            and cont.get("b_manifest_sha256") == R01_B_MANIFEST_SHA256
            and cont.get("preserved_failed_slot") == C02_FAILED_27642_SLOT,
            "C01_FIX_CONTINUATION_CHANGED")
    require(type(intent.get("limit")) is int and intent["limit"] == 1
            and intent.get("boot_event") == C02_SUCCESSOR_BOOT
            and intent.get("successor_operation") == C01_FIX
            and intent.get("source_manifest_sha256") == reg["source_manifest_sha256"]
            and intent.get("registration_sha256") == delta["registration_sha256"]
            and handoff.get("schema") == "r131-c01-preflight-fix-handoff/1"
            and handoff.get("operation") == R12_OPERATION and handoff.get("successor_operation") == C01_FIX
            and handoff.get("boot_event") == C02_SUCCESSOR_BOOT
            and handoff.get("registration_sha256") == delta["registration_sha256"]
            and handoff.get("ready_sha256") == cont["ready_sha256"]
            and all(handoff.get(k) == intent.get(k) for k in ("starter", "started_monotonic_ns", "deadline_monotonic_ns"))
            and same_generation(created, cont.get("owner", {})), "C01_FIX_HANDOFF_CHANGED")
    require((accepted.get("version"), accepted.get("manifest_sha256")) == (VERSION, MANIFEST)
            and accepted.get("ingress_last_boot_event") == C02_SUCCESSOR_BOOT
            and accepted.get("boot_ticks") == C01_BOOT_TICKS
            and all(accepted.get(k) == value for k, value in c01_delta_readback(delta).items()),
            "C01_FIX_ACCEPTED_READY_CHANGED")
    for field, role in (("host", "host"), ("native", "native"), ("pipe_owner", "owner")):
        value = accepted[field]
        require(same_generation(value, cont.get(role, {}))
                and handoff.get(field) == [value["pid"], value["started_ticks"]], "C01_FIX_READY_ROLE_CHANGED")
    initial_run = RUNS / C01_BOOT_TICKS
    startup_ready = read(site.safe(initial_run / "READY.json"))
    require(startup_ready.get("identity") == {k: v for k, v in accepted.items() if k != "at"}
            and not entry_present(initial_run / "START_OBSERVATION_STOP.json"), "C01_FIX_FIRST_RUN_READY_CHANGED")
    if prior.get("ingress_last_boot_event") == C02_SUCCESSOR_BOOT:
        require(prior == accepted, "C01_FIX_PRIOR_READY_CHANGED")


_OWNER_REJECT_SITES = {'ProtectedLaunch.py': {132: (('SHARED_LIVE_LOCK_IDENTITY_CHANGED', False, None),),
                        145: (('SHARED_LIVE_LOCK_OPLOCK_NOT_GRANTED', False, None),),
                        209: (('WRITER_INTERVAL_INCOMPLETE', False, None),),
                        228: (('WRITER_INTERVAL_INCOMPLETE', False, None),),
                        240: (('UNEXPECTED_WRITER_DURING_HANDOFF', False, None),),
                        245: (('WRITER_INTERVAL_INCOMPLETE', False, None),),
                        247: (('WRITER_INTERVAL_INCOMPLETE', False, None),),
                        274: (('BOOT_CLOCK_TIMESTAMP_INVALID', False, None),),
                        277: (('BOOT_CLOCK_TIMESTAMP_INVALID', False, None),),
                        287: (('KERNEL_START_COUNT', False, None),),
                        308: (('KERNEL_START_EVENT_MISSING', False, None),),
                        313: (('KERNEL_EVENT_SIZE_UNPROVEN', False, None),),
                        315: (('KERNEL_EVENT_SIZE_INVALID', False, None),),
                        322: (('KERNEL_EVENT_SOURCE_UNPROVEN', False, None),),
                        333: (('KERNEL_EVENT_TYPE_UNKNOWN', False, None),),
                        344: (('KERNEL_START_EVENT_MISSING', False, None),),
                        350: (('BOOT_CLOCK_HISTORY_UNPROVEN', False, None),),
                        355: (('BOOT_CLOCK_HISTORY_UNPROVEN', False, None),),
                        390: (('DUPLICATE_OWNER_FIELD', False, None),),
                        396: (('OWNER_RECORD_TOO_LARGE', False, None),),
                        399: (('OWNER_RECORD_SHAPE', False, None),),
                        406: (('HISTORICAL_OWNER_SHAPE', False, 'need'),),
                        410: (('HISTORICAL_RELEASE_MISMATCH', False, 'need'),),
                        412: (('INDEPENDENT_HISTORY_REQUIRED', False, 'need'),),
                        415: (('HISTORICAL_ROOT_WATERMARK_MISMATCH', False, 'need'),),
                        418: (('HISTORICAL_BOOT_MISMATCH', False, 'need'),),
                        422: (('HISTORICAL_ROLE_SET', False, 'need'),),
                        423: (('HISTORICAL_OWNER_ACCOUNT', False, 'need'),),
                        427: (('HISTORICAL_ROLE_IDENTITY', False, 'need'),),
                        434: (('HISTORICAL_CHAIN_MISMATCH', False, 'need'),),
                        441: (('PROCESS_OBSERVATION_UNKNOWN', False, 'require'),),
                        445: (('PROCESS_OBSERVATION_UNKNOWN', False, 'require'),),
                        448: (('PREVIOUS_RESOURCE_STILL_LIVE', False, 'require'),),
                        459: (('RESOURCE_NOT_FROM_PREVIOUS_BOOT', False, 'need'),),
                        481: (('BOOT_IDENTITY_CHANGED', False, 'need'),),
                        485: (('PREVIOUS_RESOURCE_STILL_LIVE', False, 'need'),),
                        496: (('SHARED_HELPER_EVENT_IDENTITY', False, None),),
                        518: (('SHARED_HELPER_EVENT_SIZE', False, None),),
                        520: (('SHARED_HELPER_EVENT_SIZE', False, None),),
                        532: (('SHARED_HELPER_EVENT_SOURCE', False, 'need'),),
                        540: (('SHARED_HELPER_EVENT_FAILURE', False, 'need'),),
                        551: (('SHARED_HELPER_EVENT_ARGUMENTS', False, 'need'),),
                        560: (('FILM_PREDISPATCH_WRONG_CASE', False, 'need'),),
                        564: (('SHARED_ORIGINAL_PARENT_BINDING_UNAVAILABLE', False, 'need'),),
                        566: (('SHARED_INDEPENDENT_WATERMARK_MISMATCH', False, 'need'),),
                        568: (('SHARED_ORIGINAL_PROCESS_COUNT', False, 'need'),),
                        574: (('SHARED_HELPER_PROJECTION_INVALID', False, 'need'),),
                        580: (('SHARED_PROJECTION_LAYOUT', False, 'need'),),
                        583: (('SHARED_ORIGINAL_CHANGED', False, 'need'),),
                        585: (('SHARED_ORIGINAL_CHANGED', False, 'need'),),
                        593: (('SHARED_WRONG_SUPERVISOR', False, 'need'),),
                        601: (('SHARED_ORIGINAL_HELPER_SHA_MISMATCH', False, 'need'),),
                        607: (('SHARED_HELPER_EVENT_USER', False, 'need'),),
                        609: (('SHARED_HELPER_EVENT_TIME', False, 'need'),),
                        626: (('SHARED_KERNEL_START_NOT_ADJACENT', False, 'require'),),
                        634: (('FILM_PREDISPATCH_WRONG_CASE', False, 'need'),),
                        635: (('WINDOW_PROBE_WRONG_CASE', False, 'need'),),
                        641: (('SHARED_ROOT_UNPROVEN', False, 'need'),),
                        645: (('SHARED_INSTANCE_LAYOUT', False, 'need'),),
                        649: (('SHARED_RESOURCE_OR_SCOPE_CHANGED', False, 'need'),),
                        657: (('SHARED_OTHER_REQUEST_OR_BINDING', False, 'need'),),
                        664: (('SHARED_CREATE_OR_OWNER_CHANGED', False, 'need'),),
                        674: (('SHARED_EXTRA_INSTANCE_MEMBER', False, 'need'),),
                        677: (('SHARED_GENERATION_COUNT', False, 'need'),),
                        679: (('SHARED_GENERATION_NAME', False, 'need'),),
                        684: (('SHARED_HELPER_OR_SUPERVISOR_COUNT', False, 'need'),),
                        687: (('SHARED_EXTRA_GENERATION_MEMBER', False, 'need'),),
                        693: (('SHARED_ORIGINAL_TOO_LARGE', False, 'need'),),
                        695: (('SHARED_ORIGINAL_CHANGED', False, 'need'),),
                        702: (('SHARED_CONNECTION_ID', False, 'need'),),
                        710: (('SHARED_ENDPOINT_OCCUPIED', False, 'need'),),
                        717: (('SHARED_GENERATION_BINDING', False, 'need'),),
                        723: (('FILM_PREDISPATCH_CLAIM_WRITER_CHANGED', False, 'need'),),
                        728: (('SHARED_INITIAL_CLAIM_CHANGED', False, 'need'),),
                        731: (('SHARED_HELPER_DISPATCH', False, 'need'),),
                        740: (('SHARED_HELPER_EXIT_UNPROVEN', False, 'need'),),
                        748: (('SHARED_EMPTY_STREAM_DIGEST', False, 'need'),),
                        755: (('SHARED_PRECLI_FAILURE_UNPROVEN', False, 'need'),),
                        762: (('SHARED_ROLE_PID', False, 'need'),),
                        766: (('SHARED_CONNECTION_HAS_ACTIVITY', False, 'need'),),
                        770: (('SHARED_EVENT_ORDER', False, 'need'),),
                        784: (('SHARED_PID_OBSERVATION_UNKNOWN', False, 'require'),),
                        788: (('SHARED_PRIOR_PROCESS_LIVE_OR_UNKNOWN', False, 'require'),),
                        794: (('SHARED_PRIOR_PROCESS_LIVE_OR_UNKNOWN', False, 'require'),),
                        797: (('SHARED_PRIOR_PROCESS_LIVE_OR_UNKNOWN', False, 'require'),),
                        804: (('SHARED_REUSED_GENERATION_CHANGED', False, 'require'),),
                        810: (('SHARED_DESCENDANT_PRESENT', False, 'require'),),
                        813: (('SHARED_DESCENDANT_PRESENT', False, 'require'),),
                        822: (('FILM_PREDISPATCH_ORIGINALS_CHANGED', False, 'require'),),
                        838: (('FILM_PREDISPATCH_OLD_HOST_OR_BOOT_CHANGED', False, 'require'),),
                        845: (('FILM_PREDISPATCH_OLD_PROGRAM_CHANGED', False, 'require'),),
                        848: (('FILM_PREDISPATCH_WINDOWS_EVENT_CHANGED', False, 'require'),),
                        859: (('FILM_PREDISPATCH_RECEIPT_REQUIRED', False, 'require'),),
                        862: (('FILM_PREDISPATCH_RECEIPT_CHANGED', False, 'require'),),
                        870: (('FILM_PREDISPATCH_RECEIPT_SCOPE_CHANGED', False, 'require'),),
                        874: (('FILM_PREDISPATCH_DISTINCT_BOOT_REQUIRED', False, 'require'),),
                        879: (('FILM_PREDISPATCH_FIRST_HANDOVER_CHANGED', False, 'require'),),
                        886: (('FILM_PREDISPATCH_PRIOR_HANDOVER_UNPROVEN', False, 'require'),),
                        897: (('WINDOW_PROBE_ORIGINALS_CHANGED', False, 'require'),),
                        909: (('WINDOW_PROBE_PREDECESSOR_CHANGED', False, 'require'),),
                        924: (('WINDOW_PROBE_PROTECTED_WITNESS_REQUIRED', False, 'require'),),
                        929: (('WINDOW_PROBE_PROTECTED_WITNESS_CHANGED', False, 'require'),),
                        936: (('WINDOW_PROBE_FIRST_HANDOVER_CHANGED', False, 'require'),),
                        941: (('WINDOW_PROBE_SUBSEQUENT_HANDOVER_UNPROVEN', False, 'require'),),
                        958: (('OWNER_RELEASE_MISMATCH', False, 'require'),),
                        962: (('READY_BOOT_INVALID', False, 'require'),),
                        965: (('READY_PUBLICATION_INCOMPLETE', False, 'require'),),
                        968: (('HOST_CHANNEL_NOT_READY', False, 'require'),),
                        983: (('STATE_NAME_INVALID', False, '_require_forward'),),
                        990: (('STATE_NAMESPACE_CHANGED', False, '_require_forward'),),
                        1006: (('DIRECTORY_ENTRY_INVALID', False, '_require_forward'),),
                        1009: (('DIRECTORY_ENTRY_INVALID', False, '_require_forward'),),
                        1012: (('DIRECTORY_ENTRY_DUPLICATE', False, '_require_forward'),),
                        1014: (('DIRECTORY_ENTRY_INVALID', False, '_require_forward'),),
                        1023: (('ARCHIVED_OLD_LOCK_REQUIRED', False, '_require_forward'),),
                        1025: (('COMPLETE_STATE_WATERMARK_CHANGED', False, '_require_forward'),),
                        1039: (('FORWARD_BOTH_EXISTING_HOLDS_REQUIRED', False, 'require'),),
                        1044: (('FORWARD_PREPARED_STATE_DIGEST_REQUIRED', False, 'require'),),
                        1046: (('FORWARD_INSTALLED_FILE_GENERATION_CHANGED', False, 'require'),),
                        1049: (('FORWARD_PREPARED_STATE_CHANGED', False, 'require'),),
                        1057: (('ROOT_NAME_SET_DRIFT', False, 'require'),),
                        1115: (('CASE_NAMED_LOCK_CHANGED', False, 'ingress_require'),),
                        1119: (('CASE_LOCK_HOLDERS_UNPROVEN', False, 'ingress_require'),),
                        1121: (('CASE_LOCK_HOLDER_COUNT_INVALID', False, 'ingress_require'),),
                        1129: (('CASE_INSTANCE_NAME_INVALID', False, 'ingress_require'),),
                        1150: (('CASE_WINDOW_OR_PREVIEW_SET_CHANGED', False, 'need'),),
                        1152: (('CASE_ACTIVE_SCOPE_CHANGED', False, 'need'),),
                        1153: (('CASE_INFLIGHT_ROOT_REQUEST', False, 'need'),),
                        1154: (('CASE_WINDOW_RECORD_MISSING_OR_CHANGED', False, 'need'),),
                        1158: (('CASE_OLD_WINDOW_PRESENT_OR_RECYCLED', False, 'need'),),
                        1160: (('CASE_PREVIEW_BINDING_CHANGED', False, 'need'),),
                        1163: (('CASE_HISTORIC_UNKNOWN_CHANGED', False, 'need'),),
                        1164: (('CASE_ADDITIONAL_UNKNOWN', False, 'need'),),
                        1168: (('CASE_ORIGINAL_NOT_PLAIN', False, 'need'),),
                        1172: (('CASE_ORIGINAL_CHANGED_DURING_CAPTURE', False, 'need'),),
                        1176: (('CASE_PROCESS_IDENTITY_INCOMPLETE', False, 'need'),),
                        1182: (('CASE_REGISTERED_INSTANCE_CHANGED', False, 'need'),),
                        1184: (('CASE_CLOSED_PREVIEW_OWNER_CHANGED', False, 'need'),),
                        1186: (('CASE_OWNER_STATE_CHANGED', False, 'need'),),
                        1188: (('CASE_PROCESS_KIND_OR_ACCOUNT_CHANGED', False, 'need'),),
                        1192: (('CASE_PENDING_INSTANCE_COMMIT', False, 'need'),),
                        1194: (('CASE_TASK_INVENTORY_MISSING', False, 'need'),),
                        1197: (('CASE_TASK_OR_NATIVE_OPERATION_UNSETTLED', False, 'need'),),
                        1201: (('CASE_INPUT_OR_REQUEST_UNSETTLED', False, 'need'),),
                        1205: (('CASE_SHARED_BINDING_INVALID', False, 'need'),),
                        1209: (('CASE_GENERATION_EXTRA_OR_PENDING_FILE', False, 'need'),),
                        1213: (('CASE_GENERATION_INCOMPLETE', False, 'need'),),
                        1215: (('CASE_TUI_ORIGINAL_MISSING', False, 'need'),),
                        1218: (('CASE_GENERATION_OR_CONNECTION_CHANGED', False, 'need'),),
                        1221: (('CASE_SHARED_RESOURCE_OR_EXIT_CHANGED', False, 'need'),),
                        1227: (('CASE_RESOURCE_COLLISION', False, 'need'),),
                        1234: (('CASE_PREDECESSOR_CHANGED', False, 'ingress_require'),),
                        1246: (('CASE_PROTECTED_BINDING_MISSING', False, 'ingress_require'),),
                        1251: (('CASE_REGISTERED_MANIFEST_CHANGED', False, 'ingress_require'),),
                        1253: (('CASE_REGISTRATION_TARGET_CHANGED', False, 'ingress_require'),),
                        1255: (('CASE_PROTECTED_ORIGINAL_CHANGED', False, 'ingress_require'),),
                        1257: (('CASE_CONTINUITY_NOT_PROVEN', False, 'ingress_require'),),
                        1262: (('CASE_FIRST_ROOT_OR_FILE_CHANGED', False, 'ingress_require'),),
                        1267: (('CASE_LAST_READY_OR_OWNER_UNPROVEN', False, 'ingress_require'),),
                        1276: (('CASE_SELECTED_WRITER_NOT_EXCLUSIVE', False, 'ingress_require'),),
                        1280: (('CASE_CHANGED_AT_WRITER_VERIFICATION', False, 'ingress_require'),),
                        1318: (('C02_NATIVE_START_GATE_ABANDONED', False, None),),
                        1346: (('C02_B_NATIVE_START_INTENT_UNRESOLVED', False, 'require'),),
                        1361: (('R01_B_STARTUP_PACKAGE_CHANGED', False, 'require'),),
                        1364: (('R01_B_STARTUP_PACKAGE_CHANGED', False, 'require'),),
                        1367: (('R01_B_STARTUP_PACKAGE_CHANGED', False, 'require'),),
                        1398: (('R01_B_STARTUP_STATUS_INVALID', False, 'require'),),
                        1400: (('R01_B_STARTUP_STATUS_INVALID', False, 'require'),),
                        1455: (('C01_SYSTEM_PS_BINDING_CHANGED', False, 'need'),),
                        1458: (('C01_SYSTEM_PS_LEASE_ALREADY_HELD', False, 'need'),),
                        1484: (('C01_SYSTEM_PS_LEASE_REQUIRED', False, 'need'),),
                        1493: (('R01_B_TASK_SOURCE_UNPROVEN', False, 'need'),),
                        1496: (('R01_B_TASK_SOURCE_UNPROVEN', False, None),),
                        1498: (('R01_B_TASK_SOURCE_UNPROVEN', False, 'need'),),
                        1514: (('R01_B_TASK_SOURCE_UNPROVEN', False, 'need'),),
                        1518: (('R01_B_TASK_SOURCE_UNPROVEN', False, 'need'),),
                        1539: (('R01_B_STARTUP_PROTOCOL_UNPROVEN', False, 'need'),),
                        1540: (('B_NEIGHBOR_OWNER_CHANGED', False, 'need'),),
                        1544: (('B_NEIGHBOR_IMAGE_OR_SESSION_CHANGED', False, 'need'),),
                        1547: (('B_NEIGHBOR_TOKEN_CHANGED', False, 'need'),),
                        1553: (('R01_B_STARTUP_STATUS_INVALID', False, 'need'),),
                        1560: (('B_NEIGHBOR_LISTENER_UNPROVEN', False, 'need'),),
                        1562: (('B_NEIGHBOR_LISTENER_UNPROVEN', False, 'need'),),
                        1563: (('B_NEIGHBOR_LISTENER_UNPROVEN', False, 'need'),),
                        1566: (('B_NEIGHBOR_LISTENER_UNPROVEN', False, 'need'),),
                        1576: (('B_NEIGHBOR_STATUS_UNPROVEN', False, 'need'),),
                        1577: (('B_NEIGHBOR_CHANNEL_UNPROVEN', False, 'need'),),
                        1583: (('B_NEIGHBOR_CHANGED', False, 'need'),),
                        1587: (('B_NEIGHBOR_CHANGED', False, 'need'),),
                        1611: (('ROOT_CHANGED_BEFORE_HANDOFF', False, 'require'),),
                        1630: (('FORWARD_OLD_LOCK_MISSING', False, 'require'),),
                        1647: (('WRITER_LOCK_CHANGED', False, 'require'),),
                        1669: (('CASE_BEFORE_READY_MEMBER_CHANGED', False, 'require'),),
                        1673: (('WRITER_LOCK_CHANGED', False, 'require'),),
                        1679: (('WRITER_LOCK_CHANGED', False, 'require'),),
                        1705: (('ARCHIVED_LOCK_NOT_EXACT', False, 'require'),),
                        1708: (('ARCHIVED_LOCK_CHANGED_WHILE_HELD', False, 'require'),),
                        1714: (('RESTORE_READBACK_MISMATCH', False, 'require'),),
                        1720: (('RUNTIME_ASSET_MANIFEST_CHANGED', False, 'require'),),
                        1722: (('RUNTIME_ASSET_MANIFEST_SCHEMA', False, 'require'),),
                        1728: (('RUNTIME_ASSETS_CHANGED', False, 'require'),),
                        1745: (('FILE_LOAD_MEMBER_INVALID', False, 'require'),),
                        1748: (('FILE_LOAD_MEMBER_MISSING', False, 'require'),),
                        1765: (('FILE_PROTECTED_BINDING_INCOMPLETE', False, 'require'),),
                        1769: (('FILE_LOAD_PIN_MISSING', False, 'require'),),
                        1841: (('FOUR_WITNESS_DIGEST', False, 'require'),),
                        1843: (('FOUR_WRONG_OPERATION_OR_BOOT', False, 'require'),),
                        1850: (('FOUR_PREIMAGE_CHANGED', False, 'require'),),
                        1852: (('FOUR_UNEXPECTED_CASE_PATH', False, 'require'),),
                        1854: (('FOUR_PREIMAGE_NAMESPACE', False, 'require'),),
                        1858: (('FOUR_WRONG_FINGERPRINT', False, 'require'),),
                        1863: (('FOUR_PREIMAGE_CHANGED', False, 'require'),),
                        1865: (('FOUR_STATE_NOT_SAME_BYTE_REPLACEMENT', False, 'require'),),
                        1869: (('FOUR_DIAGNOSTIC_ALREADY_PRESENT', False, 'require'),),
                        1877: (('FOUR_PROJECTED_INVENTORY_CHANGED', False, 'require'),),
                        1880: (('FOUR_ROOT_CHANGED', False, 'require'),),
                        1886: (('FOUR_AUTHORITY_CHANGED', False, 'require'),),
                        1890: (('FOUR_INVENTORY_CHANGED', False, 'require'),),
                        1899: (('FOUR_PREPARED_SCOPE_CHANGED', False, 'require'),),
                        1902: (('FOUR_CASE_SCOPE_CHANGED', False, 'require'),),
                        1907: (('FOUR_LOGIN_ROLE_SET', False, 'require'),),
                        1912: (('FOUR_LOGIN_INVENTORY_CHANGED', False, 'require'),),
                        1917: (('FOUR_FILE_ID_OR_BYTES_CHANGED', False, 'require'),),
                        1983: (('FOUR_WATCH_INCOMPLETE', False, 'require'),),
                        1987: (('FOUR_STATE_DIRECTORY_CHANGED', False, 'require'),),
                        1994: (('FOUR_UNEXPECTED_WRITE', False, None),),
                        2000: (('FOUR_UNEXPECTED_WRITE', False, 'require'),),
                        2006: (('FOUR_NEW_WRITER_TRANSITION', False, 'require'),),
                        2012: (('FOUR_EXTRA_LOGIN_REPLACEMENT', False, 'require'),),
                        2013: (('FOUR_FINAL_JOURNAL_WRITTEN_IN_PLACE', False, 'require'),),
                        2067: (('FOUR_UNEXPECTED_ARCHIVE_WRITE', False, 'require'),),
                        2086: (('FOUR_EXISTING_AUDIT_RESULT', False, 'require'),),
                        2090: (('FOUR_AUDIT_READBACK', False, 'require'),),
                        2097: (('FOUR_LOGIN_BINDING_CHANGED', False, 'require'),),
                        2113: (('FOUR_ACTUAL_WRITER_CHANGED', False, 'require'),),
                        2116: (('FOUR_LOGIN_IDENTITY_CHANGED', False, 'require'),),
                        2121: (('FOUR_LOGIN_FILE_REPLACED', False, 'require'),),
                        2126: (('FOUR_LOGIN_ROOT_CHANGED', False, 'require'),),
                        2128: (('FOUR_LOGIN_CHANNEL_CHANGED', False, 'require'),),
                        2204: (('DUPLICATE_ADMISSION_FIELD', False, 'need'),),
                        2210: (('ADMISSION_OBJECT_REQUIRED', False, 'need'),),
                        2251: (('WRONG_REGISTRATION_OPERATION', False, 'need'),),
                        2252: (('WRONG_REGISTERED_RELEASE', False, 'need'),),
                        2256: (('WRONG_REGISTERED_WORKER', False, 'need'),),
                        2259: (('REGISTRATION_OWNER_DECISION_CHANGED', False, 'need'),),
                        2265: (('REGISTRATION_RECEIPT_NOT_BOUND', False, 'need'),),
                        2271: (('INCOMPLETE_REGISTERED_PLAN', False, 'need'),),
                        2285: (('UNKNOWN_DIRECTION', False, 'need'),),
                        2286: (('ADMISSION_BOOT_CHANGED', False, 'need'),),
                        2287: (('ORIGINAL_EVIDENCE_CHANGED', False, 'need'),),
                        2291: (('FRESH_PREPARED_DIGEST_REQUIRED', False, 'need'),),
                        2294: (('WRONG_PREPARED_FOR_OPERATION', False, 'need'),),
                        2296: (('PREPARED_REGISTRATION_CHANGED', False, 'need'),),
                        2299: (('FRESH_ISSUANCE_MISSING', False, 'need'),),
                        2300: (('ADMISSION_SCOPE_CHANGED', False, 'need'),),
                        2305: (('PREPARED_MEMBER_DIGEST_CHANGED', False, 'need'),),
                        2306: (('PREPARED_DERIVATION_MISMATCH', False, 'need'),),
                        2309: (('FRESH_INVENTORY_CHANGED', False, 'need'),),
                        2313: (('FILE_GENERATION_OR_PAUSED_TASK_CHANGED', False, 'need'),),
                        2317: (('ROLLBACK_REQUIRES_ITS_OWN_ADMISSION', False, 'need'),),
                        2324: (('WRONG_DIRECTION_BINDING', False, 'need'),),
                        2342: (('ORIGINAL_FILE_REQUIRED', False, 'require'),),
                        2344: (('ORIGINAL_BYTES_CHANGED', False, 'require'),),
                        2371: (('FRESH_RELEASE_TUPLE', False, 'require'),),
                        2390: (('HISTORICAL_WITNESS_CHANGED', False, 'require'),),
                        2398: (('HISTORICAL_EVIDENCE_CHANGED', False, 'require'),),
                        2405: (('ORIGINAL_HOST_CHANGED', False, 'require'),),
                        2408: (('FRESH_KERNEL_OR_PREDECESSOR_CHANGED', False, 'require'),),
                        2412: (('PREVIOUS_READY_HAS_NO_FRESH_ADMISSION', False, 'require'),),
                        2426: (('FRESH_STAGE_PATH_CHANGED', False, 'require'),),
                        2441: (('FRESH_CASE_PROOF_CHANGED', False, 'require'),),
                        2448: (('FRESH_INSTALLED_REGISTRATION_CHANGED', False, 'require'),),
                        2451: (('FRESH_DIRECTION', False, 'require'),),
                        2454: (('FRESH_PREPARED_DIGEST_REQUIRED', False, 'require'),),
                        2456: (('FRESH_INSTALLED_PREPARE_CHANGED', False, 'require'),),
                        2466: (('FRESH_CASE_SCOPE_CHANGED', False, 'require'),),
                        2500: (('R1_EMBEDDED_RECEIPT_CONSUMER_CHANGED', False, 'require'),),
                        2526: (('R1_PREPARED_INVENTORY_ROOT_CHANGED', False, 'require'),),
                        2529: (('R1_PREPARED_HISTORICAL_FILE_CHANGED', False, 'require'),),
                        2540: (('R1_PREPARED_INVENTORY_CHANGED', False, 'require'),),
                        2543: (('R1_LOGIN_ROLE_SET', False, 'require'),),
                        2548: (('R1_LOGIN_INVENTORY_CHANGED', False, 'require'),),
                        2584: (('R1_FAILED_SOURCE_BINDING_CHANGED', False, 'require'),),
                        2603: (('R1_FAILED_SOURCE_ORIGINAL_LINEAGE_CHANGED', False, 'require'),),
                        2610: (('R1_FAILED_SOURCE_26693_READY_CHANGED', False, 'require'),),
                        2621: (('R1_FAILED_SOURCE_FILE_OR_BOOT_CHANGED', False, 'require'),),
                        2629: (('R1_FAILED_SOURCE_ROOT_CHANGED', False, 'require'),),
                        2639: (('R1_FAILED_SOURCE_LIVE_WRITER', False, 'require'),),
                        2642: (('R1_FAILED_SOURCE_CONTEXT_CHANGED', False, 'require'),),
                        2650: (('R1_FAILED_RETIRED_HEALTH_PATH_CHANGED', False, 'require'),),
                        2658: (('R1_FAILED_RETIRED_HEALTH_EXIT_UNPROVEN', False, 'require'),),
                        2672: (('R1_FAILED_RETIRED_HEALTH_PATH_CHANGED', False, 'require'),),
                        2679: (('R1_FAILED_SOURCE_UNEXPECTED_READY_OR_HANDOFF', False, 'require'),),
                        2693: (('R1_FAILED_SOURCE_ORIGINAL_PIN_SET_CHANGED', False, 'require'),),
                        2700: (('R1_FAILED_SOURCE_ORIGINAL_DISPATCH_CHANGED', False, 'require'),),
                        2709: (('R1_FAILED_SOURCE_ORIGINAL_WRITER_CHANGED', False, 'require'),),
                        2722: (('R1_FAILED_SOURCE_STALE_CHANNEL_CHANGED', False, 'require'),),
                        2728: (('R1_FAILED_SOURCE_LOCK_MISSING', False, 'require'),),
                        2731: (('R1_FAILED_SOURCE_LOCK_OWNER_CHANGED', False, 'require'),),
                        2745: (('R1_FAILED_SOURCE_RETAINED_BOOT_CHANGED', False, 'require'),),
                        2755: (('R1_FAILED_SOURCE_B_ORDER_SCOPE_CHANGED', False, 'require'),),
                        2785: (('R1_FAILED_SOURCE_SHORT_HANDOFF_SCOPE_CHANGED', False, 'require'),),
                        2807: (('R1_QUALIFIED_BINDING_REQUIRED', False, 'require'),),
                        2809: (('R1_LAUNCH_COMPILED_DIRECTION_MISMATCH', False, 'require'),),
                        2812: (('R1_CONTINUATION_ACTUAL_LAUNCH_AUTHORITY_MISSING', False, 'require'),),
                        2816: (('R1_CONTINUATION_LAUNCH_LINEAGE_CHANGED', False, 'require'),),
                        2840: (('R1_CASE_PREPARED_DISAGREES', False, 'require'),),
                        2849: (('R1_RECOVERY_PREDECESSOR_CHANGED', False, 'require'),),
                        2853: (('R1_RECOVERY_INSTALL_ANCESTRY_CHANGED', False, 'require'),),
                        2860: (('R1_RECOVERY_INSTALL_PREPARED_CHANGED', False, 'require'),),
                        2870: (('R1_LEGACY_OBSERVATION_CHANGED', False, 'require'),),
                        2875: (('R1_LEGACY_QUALIFIED_SOURCE_CHANGED', False, 'require'),),
                        2880: (('R1_LEGACY_OLD_READY_CHANGED', False, 'require'),),
                        2888: (('R1_LEGACY_PROTECTED_BINDING_CHANGED', False, 'require'),),
                        2893: (('R1_LEGACY_CASE_CHANGED', False, 'require'),),
                        2897: (('R1_LEGACY_SCOPE_CHANGED', False, 'require'),),
                        2900: (('R1_LEGACY_ORIGINAL_GATE_CHANGED', False, 'require'),),
                        2911: (('R1_PREVIOUS_READY_ADMISSION_CHANGED', False, 'need'),),
                        2921: (('R1_CAPTURE_INSTALL_SOURCE_REQUIRED', False, 'require'),),
                        2924: (('R1_CAPTURE_CURRENT_BOOT_CHANGED', False, 'require'),),
                        2946: (('R1_FIRST_BOOT_OWNER_ROOT_OR_FILE_CHANGED', False, 'require'),),
                        2956: (('R1_INSTALL_LEGACY_PREDECESSOR_CHANGED', False, 'require'),),
                        2962: (('R1_RECOVERY_LEGACY_CARRY_CHANGED', False, 'require'),),
                        2968: (('R1_NEW_FILE_GENERATION_UNPROVEN', False, 'require'),),
                        2977: (('R1_PREPARED_INVENTORY_DIGEST_CHANGED', False, 'require'),),
                        2983: (('R1_STARTUP_PREFLIGHT_REQUIRED', False, 'require'),),
                        2987: (('R1_FIRST_BOOT_INVENTORY_UNVERIFIED', False, 'require'),),
                        2991: (('R1_STARTUP_PREFLIGHT_REQUIRED', False, 'require'),),
                        3010: (('R12_RECEIPT_CONSUMER_CHANGED', False, 'require'),),
                        3040: (('C02_SUCCESSOR_REGISTRATION_REQUIRED', False, 'require'),),
                        3049: (('C02_SUCCESSOR_REGISTRATION_CHANGED', False, 'require'),),
                        3077: (('C02_PAIR_COMMIT_CHANGED', False, 'require'),),
                        3092: (('C02_PAIR_MANIFEST_CHANGED', False, 'require'),),
                        3107: (('R01_B_STARTUP_PACKAGE_CHANGED', False, 'require'),),
                        3113: (('C02_PAIR_B_MEMBER_MISMATCH', True, 'require'),),
                        3121: (('C02_B_NATIVE_START_INTENT_UNRESOLVED', False, 'require'),),
                        3138: (('R12_QUALIFIED_BINDING_REQUIRED', False, 'require'),),
                        3140: (('R12_LAUNCH_COMPILED_DIRECTION_MISMATCH', False, 'require'),),
                        3142: (('R12_HISTORICAL_EXCEPTION_NOT_AUTHORITY', False, 'require'),),
                        3151: (('R12_PROTECTED_MEMBER_SET_CHANGED', False, 'require'),),
                        3160: (('R12_PROTECTED_PREIMAGE_CHANGED', False, 'require'),),
                        3173: (('R12_CASE_PREPARED_DISAGREES', False, 'require'),),
                        3190: (('R12_BASE_READY_CHANGED', False, 'require'),),
                        3194: (('R12_BASE_RECEIPT_ANCESTRY_CHANGED', False, 'require'),),
                        3207: (('R12_BASE_SUCCESSOR_CHANGED', False, 'require'),),
                        3218: (('R12_BASE_SUCCESSOR_PROCESS_CHANGED', False, 'require'),),
                        3225: (('R12_BASE_LEGACY_CARRY_CHANGED', False, 'require'),),
                        3232: (('R12_RECOVERY_PREDECESSOR_CHANGED', False, 'require'),),
                        3238: (('R12_RECOVERY_INSTALL_ANCESTRY_CHANGED', False, 'require'),),
                        3246: (('R12_RECOVERY_INSTALL_PREPARED_CHANGED', False, 'require'),),
                        3257: (('R12_RECOVERY_INSTALL_CASE_CHANGED', False, 'require'),),
                        3264: (('R12_PREVIOUS_READY_ADMISSION_CHANGED', False, 'require'),),
                        3283: (('C02_SUCCESSOR_WRONG_BOOT', False, 'require'),),
                        3286: (('R12_FIRST_BOOT_OWNER_ROOT_OR_FILE_CHANGED', False, 'require'),),
                        3298: (('R12_LEGACY_CARRY_CHANGED', False, 'require'),),
                        3301: (('C01_FIX_NOT_FIRST_SUCCESSOR', False, 'require'),),
                        3303: (('R12_NEW_FILE_GENERATION_UNPROVEN', False, 'require'),),
                        3311: (('R12_PREPARED_INVENTORY_DIGEST_CHANGED', False, 'require'),),
                        3342: (('REQUESTED_INTERACTIVE_OWNER_REQUIRED', False, 'require'),),
                        3360: (('OWNER_LOCK_UNKNOWN', False, 'require'),),
                        3378: (('ORDINARY_ONLY_FOR_ORIGINAL_46', False, 'require'),),
                        3384: (('WRONG_46_MANAGED_CHAIN', False, 'require'),),
                        3406: (('KNOWN_HOST_NOT_ONLINE', False, 'require'),),
                        3421: (('UNRECOGNIZED_PROTECTED_RUN', False, None),),
                        3433: (('SAME_BOOT_ATTEMPT_EXISTS_INSPECT_ORIGINAL', False, 'require'),),
                        3435: (('QUALIFIED_PROTECTED_BINDING_REQUIRED', False, 'require'),),
                        3437: (('QUALIFIED_PROTECTED_BINDING_REQUIRED', False, 'require'),),
                        3443: (('SHARED_BINDING_UNREVIEWED', False, 'require'),),
                        3446: (('SHARED_PROTECTED_DIGEST_REQUIRED', False, 'require'),),
                        3452: (('PREDISPATCH_BOUND_WITNESS_REQUIRED', False, 'require'),),
                        3462: (('FIXED_DEPENDENCY_PINS_INCOMPLETE', False, 'require'),),
                        3472: (('FORMAL_MANIFEST_MEMBERS_CHANGED', False, 'require'),),
                        3478: (('UNQUALIFIED_DEPENDENCY_PIN', False, 'require'),),
                        3480: (('C01_SYSTEM_PS_BINDING_CHANGED', False, 'require'),),
                        3498: (('R01_NATIVE_CENSUS_CHANGED', False, 'require'),),
                        3504: (('R01_NATIVE_CENSUS_CHANGED', False, 'require'),),
                        3507: (('R01_NATIVE_CENSUS_CHANGED', False, 'require'),),
                        3509: (('R01_NATIVE_CENSUS_CHANGED', False, 'require'),),
                        3518: (('NEW_NATIVE_IDENTITY_CHANGED', False, 'require'),),
                        3523: (('SHARED_OLD_CHAIN_CHANGED', False, 'require'),),
                        3530: (('FILE_GENERATION_UNVERIFIED', False, 'require'),),
                        3537: (('BOOT_IDENTITY_CHANGED', False, 'require'),),
                        3543: (('FILE_START_ID_INVALID', False, 'require'),),
                        3559: (('FILE_NATIVE_ROLE_UNPROVEN', False, 'require'),),
                        3571: (('FILE_WITNESS_RELEASE_UNBOUND', False, 'require'),),
                        3589: (('FILE_GENERATION_UNVERIFIED', False, 'require'),),
                        3591: (('FILE_GENERATION_CHANGED', False, 'require'),),
                        3596: (('R01_NATIVE_CENSUS_CHANGED', False, 'require'),),
                        3600: (('ANOTHER_OR_UNPROVEN_NATIVE_PRESENT', False, 'require'),),
                        3602: (('ANOTHER_OR_UNPROVEN_NATIVE_PRESENT', False, 'require'),),
                        3657: (('SHARED_OLD_RELEASE_MISMATCH', False, 'require'),),
                        3668: (('SHARED_WITNESS_ALREADY_EXISTS', False, 'need'),),
                        3670: (('SHARED_WITNESS_PUBLICATION_INCOMPLETE', False, 'need'),),
                        3673: (('SHARED_OLD_READY_UNPROVEN', False, 'need'),),
                        3677: (('SHARED_OLD_CHAIN_CHANGED', False, 'need'),),
                        3682: (('SHARED_PIPE_OWNER_SOURCE', False, 'need'),),
                        3684: (('SHARED_OLD_CHANNEL_NOT_IDLE', False, 'need'),),
                        3695: (('SHARED_OLD_RELEASE_MISMATCH', False, 'need'),),
                        3711: (('SHARED_LIVE_LOCK_IDENTITY_CHANGED', False, 'need'),),
                        3718: (('SHARED_PENDING_ROOT_WORK', False, 'need'),),
                        3720: (('SHARED_INITIAL_STATE_REQUIRED', False, 'need'),),
                        3722: (('SHARED_REQUEST_OWNER_MISMATCH', False, 'need'),),
                        3736: (('SHARED_LIVE_LOCK_IDENTITY_CHANGED', False, 'need'),),
                        3742: (('SHARED_CAPTURE_WATERMARK_CHANGED', False, 'need'),),
                        3747: (('SHARED_OLD_BOOT_CHANGED', False, 'need'),),
                        3758: (('SHARED_PROTECTED_WITNESS_INVALID', False, 'need'),),
                        3761: (('SHARED_WITNESS_STAGING_CHANGED', False, 'need'),),
                        3764: (('SHARED_CAPTURE_WATERMARK_CHANGED', False, 'need'),),
                        3768: (('SHARED_CAPTURE_WATERMARK_CHANGED', False, 'need'),),
                        3778: (('SHARED_WITNESS_READBACK_CHANGED', False, 'need'),),
                        3792: (('SHARED_ORIGINAL_PARENT_BINDING_UNAVAILABLE', False, 'require'),),
                        3797: (('SHARED_WITNESS_PUBLICATION_INCOMPLETE', False, 'require'),),
                        3808: (('SHARED_BINDING_UNREVIEWED', False, 'require'),),
                        3813: (('SHARED_WITNESS_MISSING', False, 'require'),),
                        3822: (('SHARED_COLD_HANDOVER_NOT_QUALIFIED', False, 'require'),),
                        3824: (('SHARED_PROTECTED_WITNESS_INVALID', False, 'require'),),
                        3828: (('SHARED_BOUND_WITNESS_CHANGED', False, 'require'),),
                        3830: (('SHARED_DISTINCT_KERNEL_BOOT_REQUIRED', False, 'require'),),
                        3838: (('SHARED_WITNESS_SCOPE_OR_WATERMARK_CHANGED', False, 'require'),),
                        3841: (('SHARED_PROTECTED_WITNESS_INVALID', False, 'require'),),
                        3849: (('SHARED_LAST_OWNER_OR_CHANNEL_NOT_IDLE', False, 'require'),),
                        3857: (('SHARED_PREVIOUS_ROLE_UNPROVEN', False, 'require'),),
                        3865: (('SHARED_FIRST_HANDOVER_CHANGED', False, 'require'),),
                        3875: (('SHARED_PREVIOUS_HANDOVER_UNPROVEN', False, 'require'),),
                        3888: (('BOOT_CHANGED_DURING_SNAPSHOT', False, 'require'),),
                        3891: (('SAME_BOOT_ATTEMPT_EXISTS_INSPECT_ORIGINAL', False, 'require'),),
                        3892: (('ROOT_COMMIT_UNKNOWN', False, 'require'),),
                        3902: (('ROOT_OR_WINDOW_LAYOUT_UNPROVEN', False, 'require'),),
                        3911: (('HISTORICAL_LOCK_MISSING', False, 'require'),),
                        3914: (('PREVIOUS_VERIFIED_LOCK_OWNER_REQUIRED', False, 'require'),),
                        3919: (('CHANNEL_OWNER_MISMATCH', False, 'require'),),
                        3923: (('PREVIOUS_VERIFIED_LOCK_OWNER_REQUIRED', False, 'require'),),
                        3927: (('PREVIOUS_VERIFIED_LOCK_OWNER_REQUIRED', False, 'require'),),
                        3950: (('SHARED_WITNESS_IDENTITY_COLLISION', False, 'require'),),
                        3956: (('INSTANCE_LAYOUT_UNPROVEN', False, 'require'),),
                        3962: (('INSTANCE_PROCESS_UNPROVEN', False, 'require'),),
                        3967: (('INSTANCE_JOURNAL_UNPROVEN', False, 'require'),),
                        3973: (('ROOT_DISPATCH_UNRESOLVED', False, 'require'),),
                        3975: (('UNKNOWN_REQUEST_OWNER_UNPROVEN', False, 'require'),),
                        3983: (('HISTORICAL_ROOT_WATERMARK_MISMATCH', False, 'require'),),
                        3984: (('STATE_CHANGED_THIS_BOOT', False, 'require'),),
                        3988: (('ROOT_SNAPSHOT_CHANGED', False, 'require'),),
                        3990: (('SHARED_PREFLIGHT_CHANGED', False, 'require'),),
                        3991: (('PREDISPATCH_PREFLIGHT_CHANGED', False, 'require'),),
                        3992: (('FILM_PREDISPATCH_PREFLIGHT_CHANGED', False, 'require'),),
                        3994: (('WINDOW_PROBE_PREFLIGHT_CHANGED', False, 'require'),),
                        3996: (('CASE_CHANGED_DURING_PREFLIGHT', False, 'require'),),
                        4007: (('NEW_OWNER_OR_ROOT_COMMIT', False, 'require'),),
                        4009: (('BOOT_IDENTITY_CHANGED', False, 'require'),),
                        4010: (('PRE_DISPATCH_STATE_CHANGED', False, 'require'),),
                        4013: (('SHARED_PRE_DISPATCH_CHANGED', False, 'require'),),
                        4015: (('PREDISPATCH_ORIGINAL_CHANGED', False, 'require'),),
                        4017: (('FILM_PREDISPATCH_BEFORE_DISPATCH_CHANGED', False, 'require'),),
                        4019: (('WINDOW_PROBE_BEFORE_DISPATCH_CHANGED', False, 'require'),),
                        4021: (('PRE_DISPATCH_STATE_CHANGED', False, 'require'),),
                        4027: (('AUXILIARY_BINDING_CHANGED', False, 'require'),),
                        4045: (('NEW_HOST_IDENTITY_INVALID', False, 'require'),),
                        4052: (('NEW_PIPE_CHAIN_MISMATCH', False, 'require'),),
                        4076: (('SELECTED_PROCESS_CHANGED', False, 'require'),),
                        4079: (('FILE_GENERATION_CHANGED', False, 'require'),),
                        4099: (('NEW_PIPE_CHAIN_MISMATCH', False, 'require'),),
                        4111: (('PREEXISTING_INSTANCE_FILES_CHANGED', False, 'require'),),
                        4119: (('SHARED_POST_INITIALIZATION_CHANGED', False, 'require'),),
                        4126: (('PREDISPATCH_POST_INITIALIZATION_CHANGED', False, 'require'),),
                        4132: (('FILM_PREDISPATCH_AFTER_START_CHANGED', False, 'require'),),
                        4137: (('WINDOW_PROBE_AFTER_START_CHANGED', False, 'require'),),
                        4149: (('KERNEL_START_EVENT_REQUIRED', False, 'require'),),
                        4158: (('UNCLAIMED_PIPE_OWNER', False, 'require'),),
                        4162: (('WRONG_STARTER_IMAGE', False, 'require'),),
                        4177: (('WRONG_PIPE_OWNER_IMAGE', False, 'require'),),
                        4185: (('READY_LOCK_IDENTITY_CHANGED', False, 'require'),),
                        4354: (('PROTECTED_INSTALL_REQUIRED', False, 'require'),),
                        4414: (('C01_OLD_OWNER_IDENTITY_UNPROVEN', False, 'require'),),
                        4418: (('C01_OLD_OWNER_IDENTITY_UNPROVEN', False, 'require'),),
                        4421: (('C01_OLD_OWNER_STILL_PRESENT', False, 'require'),),
                        4429: (('C01_SUCCESSOR_INTENT_ALREADY_USED', False, 'require'),),
                        4434: (('C01_FIX_REGISTRATION_REQUIRED', False, 'require'),),
                        4441: (('C01_FIX_REGISTRATION_CHANGED', False, 'require'),),
                        4458: (('C01_DELTA_INSTALL_READBACK_CHANGED', False, 'require'),),
                        4463: (('C01_DELTA_INSTALL_INTENT_CHANGED', False, 'require'),),
                        4467: (('C01_DELTA_INSTALL_SECURITY_CHANGED', False, 'require'),),
                        4478: (('C01_DELTA_REVERSE_STARTED', False, 'require'),),
                        4481: (('C01_ANCESTRY_CHANGED', False, 'require'),),
                        4490: (('C01_ORIGINAL_SLOT_SHAPE_CHANGED', False, 'require'),),
                        4499: (('C01_DELTA_MANIFEST_MEMBER_SET_CHANGED', False, 'require'),),
                        4507: (('C01_DELTA_COMMIT_CHANGED', False, 'require'),),
                        4518: (('C01_DELTA_QUALIFIED_BINDING_CHANGED', False, 'require'),),
                        4528: (('C01_SUCCESSOR_INTENT_ALREADY_USED', False, 'require'),),
                        4530: (('C01_FIX_OWNER_INTENT_CHANGED', False, 'require'),),
                        4543: (('C01_FIX_STARTED_OWNER_BINDING_CHANGED', False, 'require'),),
                        4561: (('C01_FIX_CONTINUATION_SLOT_CHANGED', False, 'require'),),
                        4567: (('C01_FIX_CONTINUATION_CHANGED', False, 'require'),),
                        4578: (('C01_FIX_HANDOFF_CHANGED', False, 'require'),),
                        4590: (('C01_FIX_ACCEPTED_READY_CHANGED', False, 'require'),),
                        4597: (('C01_FIX_READY_ROLE_CHANGED', False, 'require'),),
                        4601: (('C01_FIX_FIRST_RUN_READY_CHANGED', False, 'require'),),
                        4604: (('C01_FIX_PRIOR_READY_CHANGED', False, 'require'),)},
 'LogonStart.py': {67: (('ABSOLUTE_HEALTH_PATH_REQUIRED', False, 'require'),),
                   79: (('LIVE_OWNER_CONFLICT_OR_UNKNOWN', False, 'require'),),
                   80: (('CREATION_ALREADY_CLAIMED_INSPECT_ORIGINAL', False, 'require'),),
                   81: (('ROOT_COMMIT_UNKNOWN', False, 'require'),),
                   84: (('OLD_LOCK_OWNER_UNPROVEN', False, 'require'),),
                   87: (('CURRENT_BOOT_LOCK_NEEDS_HANDOFF', False, 'require'),),
                   95: (('ABSOLUTE_PIN_PATH_REQUIRED', False, 'require'),),
                   128: (('REPARSE_POINT_REJECTED', False, 'require'),),
                   129: (('FILE_ALIAS_REJECTED', False, 'require'),),
                   140: (('PIN_HANDLE_ATTRIBUTES_CHANGED', False, 'require'),),
                   144: (('PIN_HANDLE_PATH_MISMATCH', False, 'require'),),
                   173: (('FILE_ALIAS_REJECTED', False, 'require'),),
                   174: (('PINNED_FILE_CHANGED', False, 'require'),),
                   185: (('PRE_BACKUP_STATE_CHANGED', False, 'require'),),
                   190: (('BACKUP_READBACK_MISMATCH', False, 'require'),),
                   191: (('ROOT_COMMIT_UNKNOWN', False, 'require'),),
                   194: (('PRE_ARCHIVE_STATE_CHANGED', False, 'require'),),
                   196: (('ROOT_COMMIT_UNKNOWN_BEFORE_ARCHIVE', False, 'require'),),
                   200: (('ARCHIVE_READBACK_MISMATCH', False, 'require'),),
                   207: (('STARTUP_BUDGET_INVALID', False, 'require'),),
                   214: (('STARTER_EXITED_INSPECT_ORIGINAL', False, 'require'),),
                   216: (('STARTUP_DEADLINE_INSPECT_ORIGINAL', False, 'require'),),
                   221: (('STARTUP_DEADLINE_INSPECT_ORIGINAL', False, 'require'),),
                   225: (('STARTER_EXITED_INSPECT_ORIGINAL', False, 'require'),),
                   235: (('STARTER_GENERATION_UNVERIFIED', False, 'require'),),
                   249: (('STARTER_GENERATION_UNVERIFIED', False, 'require'),),
                   252: (('STARTER_GENERATION_UNVERIFIED', False, 'require'),),
                   255: (('STARTER_GENERATION_UNVERIFIED', False, 'require'),),
                   266: (('EXACT_LOOPBACK_HEALTH_REQUIRED', False, 'require'),),
                   301: (('LOOPBACK_RESPONSE_LIMIT', False, 'require'),),
                   307: (('HEALTH_FILE_LIMIT', False, 'require'),),
                   310: (('HEALTH_FILE_LIMIT', False, 'require'),),
                   312: (('EXACT_LOOPBACK_HEALTH_REQUIRED', False, 'require'),),
                   318: (('PASSIVE_STATUS_FAILED', False, 'require'),),
                   321: (('MAIN_CHANNEL_NOT_READY', False, 'require'),),
                   326: (('READINESS_HTTP_FAILED', False, 'require'),),
                   345: (('START_DEPENDENCY_NOT_READY', False, None),),
                   350: (('CREATION_ALREADY_CLAIMED_INSPECT_ORIGINAL', False, 'require'),),
                   351: (('ABSOLUTE_LAUNCH_PATHS_REQUIRED', False, 'require'),),
                   386: (('NATIVE_EXITED_BEFORE_READY', False, 'require'),),
                   391: (('READINESS_TIMEOUT_INSPECT_ORIGINAL', False, 'require'),),
                   403: (('READINESS_TIMEOUT_INSPECT_ORIGINAL', False, 'require'),),
                   433: (('PROTECTED_INSTALL_REQUIRED', False, 'require'),),
                   439: (('PRODUCTION_BINDING_NOT_QUALIFIED', False, 'require'),)},
 'r1-startup-receipts': {37: (('R1_LAUNCH_DUPLICATE_RECEIPT_KEY', False, 'need'),),
                         42: (('R1_LAUNCH_DIGEST_REQUIRED', True, 'need'),),
                         45: (('R1_LAUNCH_PROTECTED_BYTES_CHANGED', True, 'need'),),
                         61: (('R1_LAUNCH_TARGET_OR_DIRECTION_CHANGED', False, 'need'),),
                         70: (('R1_LAUNCH_REGISTRATION_CHANGED', False, 'need'),),
                         79: (('R1_LAUNCH_TABLE_TARGET_CHANGED', False, 'need'),),
                         80: (('R1_LAUNCH_TABLE_SOURCE_CHANGED', False, 'need'),),
                         84: (('R1_LAUNCH_PREPARED_BINDING_CHANGED', False, 'need'),),
                         90: (('R1_LAUNCH_PREPARED_SOURCE_CHANGED', False, 'need'),),
                         102: (('R1_LAUNCH_AUDIT_CHANGED', False, 'need'),)},
 'r12-startup-receipts': {31: (('R1_LAUNCH_DUPLICATE_RECEIPT_KEY', False, 'need'),),
                          36: (('R1_LAUNCH_DIGEST_REQUIRED', True, 'need'),),
                          39: (('R1_LAUNCH_PROTECTED_BYTES_CHANGED', True, 'need'),),
                          55: (('R1_LAUNCH_TARGET_OR_DIRECTION_CHANGED', False, 'need'),),
                          64: (('R1_LAUNCH_REGISTRATION_CHANGED', False, 'need'),),
                          73: (('R1_LAUNCH_TABLE_TARGET_CHANGED', False, 'need'),),
                          74: (('R1_LAUNCH_TABLE_SOURCE_CHANGED', False, 'need'),),
                          76: (('R12_RELEASE_DESCRIPTOR_CHANGED', False, 'need'),),
                          79: (('R1_LAUNCH_PREPARED_BINDING_CHANGED', False, 'need'),),
                          85: (('R1_LAUNCH_PREPARED_SOURCE_CHANGED', False, 'need'),),
                          97: (('R1_LAUNCH_AUDIT_CHANGED', False, 'need'),)},
 'file_session_witness.py': {67: (('FILE_WITNESS_ROOT', False, 'require'),),
                             74: (('FILE_WITNESS_DIRECTORY', False, 'require'),),
                             79: (('FILE_WITNESS_DISK_ONLY', False, 'require'),),
                             86: (('FILE_WITNESS_OBJECT', False, 'require'),),
                             94: (('FILE_WITNESS_DUPLICATE_FIELD', False, 'require'),),
                             101: (('FILE_WITNESS_FORMAT', False, 'require'),),
                             103: (('FILE_WITNESS_NOT_READY', False, 'require'),),
                             105: (('FILE_WITNESS_STARTUP_CHANGED', False, 'require'),),
                             108: (('FILE_WITNESS_GENERATION', False, 'require'),),
                             110: (('FILE_WITNESS_LINEAGE', False, 'require'),),
                             113: (('FILE_WITNESS_SESSION_UNPROVEN', False, 'require'),),
                             116: (('FILE_WITNESS_WRITER_NOT_LIVE', False, 'require'),),
                             118: (('FILE_WITNESS_CHILD_NOT_LIVE', False, 'require'),),
                             123: (('FILE_NATIVE_OUTSIDE_SERVICE_SESSION', False, 'require'),),
                             127: (('FILE_WITNESS_TAG', False, 'require'),),
                             131: (('FILE_WITNESS_TREE_CHANGED', False, 'require'),),
                             134: (('FILE_WITNESS_TREE_CHANGED', False, 'require'),),
                             136: (('FILE_WRAPPER_GENERATION_CHANGED', False, 'require'),)},
 'file_service_source.py': {50: (('FILE_SCM_PROTECTED_SOURCE_REQUIRED', False, None),),
                            54: (('FILE_WRAPPER_GENERATION_UNPROVEN', False, None),),
                            56: (('FILE_TUNNEL_IMAGE_UNPROVEN', False, None),)},
 'adoption.py': {40: (('PATH_MISSING', False, 'need'),),
                 41: (('PATH_REDIRECT', False, 'need'),),
                 42: (('FILE_HARDLINK', False, 'need'),),
                 43: (('PATH_ALIAS', False, 'need'),),
                 45: (('REGULAR_FILE_REQUIRED', False, 'need'),),
                 48: (('READ_CHANGED', False, 'need'),),
                 53: (('JSON_DUPLICATE_KEY', False, 'need'),),
                 56: (('JSON_SIZE_LIMIT', False, 'need'),),
                 57: (('JSON_CHANGED', False, 'need'),),
                 62: (('BACKUP_CONTENT_SHAPE', False, 'need'),),
                 65: (('BACKUP_FINGERPRINT_SHAPE', False, 'need'),),
                 71: (('RECEIPT_READBACK', False, 'need'),),
                 73: (('COPY_SOURCE_CHANGED', False, 'need'),),
                 77: (('BACKUP_READBACK', False, 'need'),),
                 78: (('COPY_SOURCE_CHANGED', False, 'need'),),
                 89: (('PROCESS_IDENTITY_MISSING', False, 'need'),),
                 92: (('BOOT_PROOF_MISSING', False, 'need'),),
                 93: (('BOOT_PROOF_INVALID', False, 'need'),),
                 98: (('CURRENT_BOOT_PROCESS', False, 'need'),),
                 101: (('HISTORICAL_END_TIME_DIRECTION', False, 'need'),),
                 104: (('PROCESS_QUERY_UNKNOWN', False, 'need'),),
                 106: (('LIVE_EXACT_PROCESS_OR_INVALID_BIRTH', False, 'need'),),
                 113: (('NOT_DISPATCHED_HAS_RESOURCES', False, 'need'),),
                 114: (('LOCAL_ORIGIN_NOT_PRIOR_BOOT', False, 'need'),),
                 116: (('NATIVE_LOCAL_ORIGIN_MISSING', False, 'need'),),
                 118: (('LOCAL_ORIGINALS_MISSING', False, 'need'),),
                 128: (('BASE_INVENTORY_BINDING', False, 'need'),),
                 130: (('BASE_INVENTORY_BINDING', False, 'need'),),
                 132: (('BASE_INVENTORY_SHAPE', False, 'need'),),
                 133: (('BASE_INVENTORY_RELEASE_PIN', False, 'need'),),
                 134: (('BASE_INVENTORY_FILE_SET', False, 'need'),),
                 136: (('BASE_INVENTORY_SOURCE_NAME', False, 'need'),),
                 137: (('BASE_INVENTORY_SOURCE_HASH', False, 'need'),),
                 138: (('BASE_INVENTORY_METADATA', False, 'need'),),
                 141: (('MANIFEST_CHANGED', False, 'need'),),
                 142: (('MANIFEST_SHAPE', False, 'need'),),
                 144: (('SOURCE_NAME', False, 'need'),),
                 145: (('SOURCE_CHANGED', False, 'need'),),
                 146: (('RELEASE_BINDING', False, 'need'),),
                 152: (('BASE_INVENTORY_CONTENT_MISMATCH', False, 'need'),),
                 156: (('OPERATION_ID_INVALID', False, 'need'),),
                 167: (('HISTORICAL_RESERVATION_BINDING', False, 'need'),),
                 170: (('HISTORICAL_OBSERVATIONS_REQUIRED', False, 'need'),),
                 171: (('HISTORICAL_BOOT_INVALID', False, 'need'),),
                 172: (('HISTORICAL_END_TIME_DIRECTION', False, 'need'),),
                 176: (('HISTORICAL_IDENTITY_DUPLICATE_OR_NOT_OLD', False, 'need'),),
                 177: (('HISTORICAL_OBSERVATION_IDENTITY', False, 'need'),),
                 180: (('HISTORICAL_END_NOT_PROVEN', False, 'need'),),
                 181: (('HISTORICAL_END_NOT_PROVEN', False, 'need'),),
                 190: (('HISTORICAL_MACHINE_ROOT_SOURCE_OR_SCOPE_MISMATCH', False, 'need'),),
                 197: (('NATIVE_CONFLICT_CHECK_SCOPE_INVALID', False, 'need'),),
                 201: (('OWNER_BINDING_MISMATCH', False, 'need'),),
                 202: (('ACCOUNT_OR_SESSION_MISMATCH', False, 'need'),),
                 203: (('OWNER_NOT_PRIOR_BOOT', False, 'need'),),
                 204: (('HUB_WRITTEN_THIS_BOOT', False, 'need'),),
                 206: (('STATE_AUDIT_REQUIRED', False, 'need'),),
                 207: (('STARTUP_PRESERVATION_SCOPE_REQUIRED', False, 'need'),),
                 208: (('CLOSED_PENDING_PRESERVATION_REQUIRED', False, 'need'),),
                 211: (('CLOSED_PENDING_INSTANCE_ID', False, 'need'),),
                 212: (('CLOSED_PENDING_FILE_SET', False, 'need'),),
                 213: (('CLOSED_PENDING_FILE_SET', False, 'need'),),
                 216: (('CLOSED_PENDING_JOURNAL_CHANGED', False, 'need'),),
                 217: (('CLOSED_PENDING_COMMIT_NOT_PRIOR_BOOT', False, 'need'),),
                 219: (('CLOSED_PENDING_INSTANCE_DUPLICATE', False, 'need'),),
                 231: (('STATE_CHANGED_DURING_AUDIT', False, 'need'),),
                 232: (('NEW_OWNER_APPEARED', False, 'need'),),
                 240: (('STATE_WATERMARK_CHANGED', False, 'need'),),
                 260: (('BACKUP_PHASE_CLAIM_BINDING', False, 'need'),),
                 261: (('CONTINUATION_CLAIM_BINDING', False, 'need'),),
                 262: (('BACKUP_PHASE_TIME_SHAPE', False, 'need'),),
                 267: (('BACKUP_PHASE_RESULT_BINDING', False, 'need'),),
                 268: (('BACKUP_PHASE_TIME_SHAPE', False, 'need'),),
                 276: (('INHERITED_PHASE_NOT_COMMITTED', False, 'need'),),
                 278: (('INHERITED_INSTALL_BINDING', False, 'need'),),
                 279: (('INHERITED_INSTALL_NOTE_SET', False, 'need'),),
                 280: (('INHERITED_INSTALL_NOTE_BINDING', False, 'need'),),
                 282: (('INHERITED_ARCHIVE_BINDING', False, 'need'),),
                 292: (('CONTINUATION_ORIGIN_CONTRACT_CHANGED', False, 'need'),),
                 294: (('CONTINUATION_ORIGIN_UNSUPPORTED', False, 'need'),),
                 296: (('CONTINUATION_ORIGIN_FILES', False, 'need'),),
                 297: (('CONTINUATION_ORIGIN_CHANGED', False, 'need'),),
                 300: (('OPERATION_MISMATCH', False, 'need'),),
                 302: (('CONTINUATION_ORIGINAL_BACKUP_HAS_RESULT', False, 'need'),),
                 305: (('CONTINUATION_FAILURE_UNKNOWN_OR_UNRELATED', False, 'need'),),
                 306: (('CONTINUATION_FAILURE_TIME', False, 'need'),),
                 308: (('CONTINUATION_FAILURE_UNKNOWN_OR_UNRELATED', False, 'need'),),
                 310: (('CONTINUATION_FAILURE_NOT_PRECOPY_QUERY', False, 'need'),),
                 311: (('CONTINUATION_FAILURE_NOT_PRECOPY_QUERY', False, 'need'),),
                 317: (('CONTINUATION_NOT_PRISTINE_PRECOPY', False, 'need'),),
                 318: (('CONTINUATION_NON_FILE_ARTIFACT', False, 'need'),),
                 324: (('FAILED_PREPARATION_ORIGIN_UNSUPPORTED', False, 'need'),),
                 325: (('FAILED_PREPARATION_ORIGIN_FILES', False, 'need'),),
                 326: (('FAILED_PREPARATION_ORIGIN_CHANGED', False, 'need'),),
                 328: (('FAILED_PREPARATION_HAS_RESULT', False, 'need'),),
                 331: (('FAILED_PREPARATION_UNKNOWN_OR_UNRELATED', False, 'need'),),
                 332: (('FAILED_PREPARATION_TIME', False, 'need'),),
                 334: (('FAILED_PREPARATION_UNKNOWN_OR_UNRELATED', False, 'need'),),
                 336: (('FAILED_PREPARATION_NOT_PRECOPY_QUERY', False, 'need'),),
                 337: (('FAILED_PREPARATION_NOT_PRECOPY_QUERY', False, 'need'),),
                 339: (('FAILED_PREPARATION_UNREGISTERED_IDENTITY', False, 'need'),),
                 345: (('START_REJECTED_ORIGIN_SHAPE', False, 'need'),),
                 346: (('START_CONTINUATION_OPERATION_MISMATCH', False, 'need'),),
                 348: (('START_REJECTED_SOURCE_CHANGED', False, 'need'),),
                 349: (('START_REJECTED_SOURCE_CHANGED', False, 'need'),),
                 352: (('START_REJECTED_ORIGINAL_CHANGED', False, 'need'),),
                 353: (('START_REJECTED_NOT_PROVEN_UNDISPATCHED', False, 'need'),),
                 354: (('START_REJECTED_CONTRADICTORY_RESULT', False, 'need'),),
                 362: (('START_CONTINUATION_USED_OR_CREATION_UNKNOWN', False, 'need'),),
                 368: (('START_CONTINUATION_FAILED_INSPECT_NO_REPLAY', False, 'need'),),
                 370: (('START_CONTINUATION_DISPATCH_BINDING', False, 'need'),),
                 372: (('REJECTED_START_REQUIRES_BOUND_CONTINUATION', False, 'need'),),
                 377: (('CONTINUATION_ORIGINAL_FAILURE_MISSING', False, 'need'),),
                 380: (('PREVIOUS_FAILURE_STOP_INSPECT_ORIGINAL', False, 'need'),),
                 385: (('CONTINUATION_PREPARED_BINDING', False, 'need'),),
                 387: (('CONTINUATION_ORIGINALS_CHANGED', False, 'need'),),
                 389: (('CONTINUATION_STATE_BINDING', False, 'need'),),
                 393: (('STAGE_INVALID', False, 'need'),),
                 398: (('EXPLICIT_COORDINATOR_PRECOPY_DECISION_AND_BINDING_REQUIRED', False, 'need'),),
                 399: (('CONTINUATION_ARGUMENTS_NOT_APPLICABLE', False, 'need'),),
                 406: (('C45_OPERATION_RESERVED_INSPECT_ORIGINAL', False, 'need'),),
                 409: (('OPERATION_MISMATCH', False, 'need'),),
                 413: (('CONTINUATION_ORIGINAL_FAILURE_MISSING', False, 'need'),),
                 417: (('FAILED_STAGE_NOT_REENTERED', False, 'need'),),
                 418: (('CONTINUATION_ORIGINALS_CHANGED', False, 'need'),),
                 425: (('PREVIOUS_FAILURE_STOP_INSPECT_ORIGINAL', False, 'need'),),
                 431: (('PREVIOUS_STAGE_PENDING_INSPECT_NO_RETRY', False, 'need'),),
                 432: (('STAGE_ALREADY_CLAIMED_INSPECT_NO_RETRY', False, 'need'),),
                 433: (('NATIVE_ALREADY_DISPATCHED_NO_RETRY', False, 'need'),),
                 453: (('CONTINUATION_ORIGINALS_CHANGED', False, 'need'),),
                 455: (('CONTINUATION_ORIGINALS_CHANGED', False, 'need'),),
                 463: (('CONTINUATION_ORIGINALS_CHANGED', False, 'need'),),
                 467: (('BACKUP_SOURCE_CHANGED', False, 'need'),),
                 471: (('CONTINUATION_ORIGINALS_CHANGED', False, 'need'),),
                 484: (('INSTALL_PREIMAGE_CHANGED', False, 'need'),),
                 485: (('INSTALL_NEW_FILE_EXISTS', False, 'need'),),
                 488: (('INSTALL_READBACK', False, 'need'),),
                 493: (('ARCHIVE_EXISTS', False, 'need'),),
                 495: (('ARCHIVED_LOCK_CHANGED', False, 'need'),),
                 499: (('NATIVE_ALREADY_DISPATCHED_NO_RETRY', False, 'need'),),
                 512: (('ROLLBACK_AFTER_DISPATCH_REQUIRES_OBSERVATION_NO_AUTOMATIC_ACTION', False, 'need'),),
                 520: (('ROLLBACK_SOURCE_CHANGED', False, 'need'),),
                 532: (('PREPARED_BACKUP_SHAPE', False, 'need'),),
                 536: (('PREPARED_REQUIRED_STATE_MISSING', False, 'need'),),
                 547: (('BACKUP_RECEIPT_STATE_OR_BINDING', False, 'need'),),
                 548: (('BACKUP_PRESERVATION_BINDING', False, 'need'),),
                 555: (('CONTINUATION_ORIGINAL_FAILURE_MISSING', False, 'need'),),
                 557: (('BACKUP_REQUIRED_SET_MISMATCH', False, 'need'),),
                 560: (('BACKUP_SOURCE_OR_TARGET_MISMATCH', False, 'need'),),
                 561: (('BACKUP_EXPECTED_CONTENT_MISMATCH', False, 'need'),),
                 564: (('BACKUP_ACTUAL_SET_MISMATCH', False, 'need'),),
                 565: (('BACKUP_CHANGED', False, 'need'),),
                 570: (('BUSINESS_STATE_CHANGED', False, 'need'),),
                 571: (('INSTANCE_SET_CHANGED', False, 'need'),),
                 575: (('INSTANCE_STARTUP_CHANGE_OUTSIDE_CONTRACT', False, 'need'),),
                 581: (('LOG_PREFIX_CHANGED', False, 'need'),),
                 582: (('ORIGINAL_LEDGER_OR_OUTPUT_CHANGED', False, 'need'),)}}
