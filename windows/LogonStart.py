"""Reusable R131 logon startup candidate. The Windows production binding is separate."""

import argparse
import ctypes
import datetime
import hashlib
import http.client
import json
import msvcrt
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from contextlib import ExitStack, contextmanager
from ctypes import wintypes
from pathlib import Path


INSTALL = Path(r"C:\Program Files\ExampleBridge Direct Codex")
PROTECTED_PYTHON = INSTALL / "python" / "python.exe"
D_ROOT = Path(r"C:\BridgeExample\workspace")
PROFILE = D_ROOT / "connection-run-r77" / "user-host.yaml"
FORMAL = D_ROOT / "direct-r131-isolated-20261105-r1" / "candidate"
NODE = Path(r"C:\Program Files\nodejs\node.exe")
NATIVE = INSTALL / "runtime" / "tunnel-client.exe"
SYSTEM_PROBE = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
SERVICING_PROBE = Path(r"C:\Windows\WinSxS\amd64_microsoft-windows-powershell-exe_31bf3856ad364e35_10.0.26100.9818_none_04acf77eb259a082\powershell.exe")
ROOT_FILES = ("sessions.lock", "sessions.json", "host.identity.json", "mcp-channel.json")


class Blocked(RuntimeError):
    pass


def require(condition, code):
    if not condition:
        raise Blocked(code)


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def record(directory, name, **facts):
    path = directory / f"{name}.json"
    publish = name in {"WRITER_SELECTED", "WRITER_VERIFIED", "READY"}
    staged = path.with_suffix(".pending") if publish else path
    with staged.open("x", encoding="utf-8") as output:
        json.dump({"at": now(), **facts}, output, ensure_ascii=False, indent=2)
        output.flush()
        os.fsync(output.fileno())
    if publish:
        os.rename(staged, path)  # On Windows this cannot replace an existing receipt.


def native_argv(health_file):
    require(health_file.is_absolute(), "ABSOLUTE_HEALTH_PATH_REQUIRED")
    return [
        str(NATIVE), "run", "--profile-file", PROFILE.as_posix(),
        "--mcp.command", f'channel=main,command="{NODE.as_posix()}" "{(FORMAL / "user-host.mjs").as_posix()}" --serve',
        "--health.url-file", str(health_file), "--open-web-ui=false",
    ]


def classify_owner(boot_ticks, verified_owner, current_owner, live, claimed, root_staged):
    """Input observations must bind to an exact Windows process generation."""
    if live == "VERIFIED_ONLINE":
        return "ALREADY_RUNNING"
    require(live == "NO_LIVE_DIRECT_OWNER", "LIVE_OWNER_CONFLICT_OR_UNKNOWN")
    require(not claimed, "CREATION_ALREADY_CLAIMED_INSPECT_ORIGINAL")
    require(not root_staged, "ROOT_COMMIT_UNKNOWN")
    if current_owner is None:
        return "CLEAN_START"
    require(isinstance(verified_owner, dict) and current_owner == verified_owner,
            "OLD_LOCK_OWNER_UNPROVEN")
    birth = current_owner.get("started_ticks")
    require(isinstance(birth, str) and re.fullmatch("[0-9]+", birth)
            and 0 < int(birth) < int(boot_ticks), "CURRENT_BOOT_LOCK_NEEDS_HANDOFF")
    return "PREVIOUS_BOOT_ARCHIVE"


@contextmanager
def lease_pinned_file(path, expected_sha256):
    """Hold the exact file and its parent namespace while elevated code may use it."""
    require(path.is_absolute(), "ABSOLUTE_PIN_PATH_REQUIRED")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    canonical = kernel.GetFinalPathNameByHandleW
    canonical.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    canonical.restype = wintypes.DWORD
    invalid = ctypes.c_void_p(-1).value

    class AttributeTag(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    get_info = kernel.GetFileInformationByHandleEx
    get_info.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    get_info.restype = wintypes.BOOL

    def expected_file_names(target, stat):
        if stat.st_nlink == 1:
            return True
        if target != SYSTEM_PROBE or stat.st_nlink != 2:
            return False
        # NTFS file identity and share denial apply to both names of the same object.
        peer = SERVICING_PROBE.lstat()
        return (not peer.st_file_attributes & 0x400 and peer.st_nlink == 2
                and stat.st_ino > 0 and (stat.st_dev, stat.st_ino) == (peer.st_dev, peer.st_ino))

    def open_exact(target, directory, held):
        attr = target.lstat()
        require(not attr.st_file_attributes & 0x400, "REPARSE_POINT_REJECTED")
        require(directory or expected_file_names(target, attr), "FILE_ALIAS_REJECTED")
        # Parent directories remain writable for ordinary data, with deletion sharing denied.
        access, share = (1, 3) if directory else (0x80000000, 1)
        flags = 0x00200000 | (0x02000000 if directory else 0)
        handle = create(str(target), access, share, None, 3, flags, None)
        if handle == invalid:
            raise ctypes.WinError(ctypes.get_last_error())
        held.callback(close, handle)
        tag = AttributeTag()
        if not get_info(handle, 9, ctypes.byref(tag), ctypes.sizeof(tag)):
            raise ctypes.WinError(ctypes.get_last_error())
        require(not tag.attributes & 0x400 and bool(tag.attributes & 0x10) == directory,
                "PIN_HANDLE_ATTRIBUTES_CHANGED")
        buffer = ctypes.create_unicode_buffer(32768)
        count = canonical(handle, buffer, len(buffer), 0)
        require(0 < count < len(buffer) and buffer.value.removeprefix("\\\\?\\").casefold()
                == str(target).casefold(), "PIN_HANDLE_PATH_MISMATCH")
        return handle

    with ExitStack() as held:
        for component in reversed(path.parents):
            open_exact(component, True, held)
        if path == SYSTEM_PROBE and path.lstat().st_nlink == 2:
            for component in reversed(SERVICING_PROBE.parents):
                if component not in path.parents:
                    open_exact(component, True, held)
        handle = open_exact(path, False, held)
        # Duplicate the still-held handle to hash the same object and leave the lease in force.
        duplicate = kernel.DuplicateHandle
        duplicate.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE,
                              ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        duplicate.restype = wintypes.BOOL
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        process = kernel.GetCurrentProcess()
        copied = wintypes.HANDLE()
        if not duplicate(process, handle, process, ctypes.byref(copied), 0, False, 2):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            fd = msvcrt.open_osfhandle(copied.value, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            close(copied)
            raise
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            require(expected_file_names(path, info) and not info.st_file_attributes & 0x400, "FILE_ALIAS_REJECTED")
            require(hashlib.file_digest(stream, "sha256").hexdigest() == expected_sha256,
                    "PINNED_FILE_CHANGED")
        yield


def archive_owner(state, evidence, fingerprints, windows):
    """Move the exact pre-boot owner lock after backing up the four root files."""
    backup = evidence / "root-backup"
    backup.mkdir()
    for name in ROOT_FILES:
        src, dst = state / name, backup / name
        require(sha256(src) == fingerprints[name], "PRE_BACKUP_STATE_CHANGED")
        with src.open("rb") as original, dst.open("xb") as out:
            shutil.copyfileobj(original, out)
            out.flush()
            os.fsync(out.fileno())
        require(sha256(dst) == fingerprints[name], "BACKUP_READBACK_MISMATCH")
    require(not (state / "sessions.json.next").exists(), "ROOT_COMMIT_UNKNOWN")
    lock, target = state / "sessions.lock", evidence / "sessions.lock.original"
    with windows.old_lock_lease(lock):
        require(all(sha256(state / name) == fingerprints[name] for name in ROOT_FILES),
                "PRE_ARCHIVE_STATE_CHANGED")
        require(not (state / "sessions.json.next").exists(), "ROOT_COMMIT_UNKNOWN_BEFORE_ARCHIVE")
        record(evidence, "ARCHIVE_CLAIM", sha256=fingerprints["sessions.lock"], destination=str(target))
        previous_object = lock.stat().st_ino
        windows.move_no_replace(lock, target)
        require(target.stat().st_ino == previous_object and sha256(target) == fingerprints["sessions.lock"],
                "ARCHIVE_READBACK_MISMATCH")
    record(evidence, "OLD_LOCK_ARCHIVED", sha256=fingerprints["sessions.lock"], old_exit_code="NOT_OBSERVED")


class StartupBudget:
    def __init__(self, started_ns, deadline_ns, wait_for_starter=None):
        require(type(started_ns) is int and type(deadline_ns) is int and started_ns <= time.monotonic_ns()
                and 0 < deadline_ns - started_ns <= 600_000_000_000, "STARTUP_BUDGET_INVALID")
        self.deadline_ns = deadline_ns
        self.wait_for_starter = wait_for_starter

    def remaining(self, maximum=None):
        if self.wait_for_starter is not None:
            require(self.wait_for_starter(0) == 258, "STARTER_EXITED_INSPECT_ORIGINAL")
        left = (self.deadline_ns - time.monotonic_ns()) / 1_000_000_000
        require(left > 0, "STARTUP_DEADLINE_INSPECT_ORIGINAL")
        return left if maximum is None else min(left, maximum)

    def sleep(self, seconds):
        # The next scheduled action has no admissible start when the full delay cannot fit.
        require(seconds < self.remaining(), "STARTUP_DEADLINE_INSPECT_ORIGINAL")
        if self.wait_for_starter is None:
            time.sleep(seconds)
        else:
            require(self.wait_for_starter(max(1, int(seconds * 1000))) == 258,
                    "STARTER_EXITED_INSPECT_ORIGINAL")
        self.remaining()


@contextmanager
def startup_owner_budget(intent):
    """Keep a generation-bound starter handle through the one startup transaction."""
    starter = intent.get("starter") or {}
    pid, started = starter.get("pid"), starter.get("started_ticks")
    require(type(pid) is int and pid > 0 and type(started) is str and started.isdecimal(),
            "STARTER_GENERATION_UNVERIFIED")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    filetime_pointer = ctypes.POINTER(wintypes.FILETIME)
    kernel.GetProcessTimes.argtypes = (wintypes.HANDLE, filetime_pointer, filetime_pointer, filetime_pointer,
                                      filetime_pointer)
    kernel.GetProcessTimes.restype = wintypes.BOOL
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    handle = kernel.OpenProcess(0x00101000, False, pid)  # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
    require(bool(handle), "STARTER_GENERATION_UNVERIFIED")
    try:
        times = tuple(wintypes.FILETIME() for _ in range(4))
        require(kernel.GetProcessTimes(handle, *(ctypes.byref(value) for value in times)),
                "STARTER_GENERATION_UNVERIFIED")
        born = 504911232000000000 + ((times[0].dwHighDateTime << 32) | times[0].dwLowDateTime)
        require(str(born) == started, "STARTER_GENERATION_UNVERIFIED")
        budget = StartupBudget(intent.get("started_monotonic_ns"), intent.get("deadline_monotonic_ns"),
                               lambda milliseconds: kernel.WaitForSingleObject(handle, milliseconds))
        budget.remaining()
        yield budget
    finally:
        kernel.CloseHandle(handle)


def loopback_get(port, suffix, *, seconds, limit, budget=None):
    """Bound the total socket operation, including slow response headers and body."""
    require(type(port) is int and 0 < port <= 65535 and suffix in ("/api/status", "/readyz"),
            "EXACT_LOOPBACK_HEALTH_REQUIRED")
    deadline = time.monotonic() + seconds

    def bounded_seconds():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("LOOPBACK_QUERY_TIMEOUT")
        return remaining if budget is None else budget.remaining(remaining)

    class DeadlineSocket(socket.socket):
        def connect(self, address):
            self.settimeout(bounded_seconds())
            return super().connect(address)

        def sendall(self, *args):
            self.settimeout(bounded_seconds())
            return super().sendall(*args)

        def recv_into(self, *args):
            self.settimeout(bounded_seconds())
            return super().recv_into(*args)

    class LoopbackConnection(http.client.HTTPConnection):
        def connect(self):
            self.sock = DeadlineSocket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect(("127.0.0.1", port))

    with ExitStack() as stack:
        connection = LoopbackConnection("127.0.0.1", port)
        stack.callback(connection.close)
        connection.request("GET", suffix)
        response = stack.enter_context(connection.getresponse())
        body = response.read(limit + 1)
        bounded_seconds()
        require(len(body) <= limit, "LOOPBACK_RESPONSE_LIMIT")
        return response.status, body


def passive_health(file, budget):
    budget.remaining()
    require(file.stat().st_size <= 256, "HEALTH_FILE_LIMIT")
    with file.open("rb") as stream:
        data = stream.read(257)
    require(len(data) <= 256, "HEALTH_FILE_LIMIT")
    url = urllib.parse.urlsplit(data.decode().strip())
    require(url.scheme == "http" and url.hostname == "127.0.0.1" and url.port and
            not (url.username or url.password or url.query or url.fragment or url.path),
            "EXACT_LOOPBACK_HEALTH_REQUIRED")
    code, body = loopback_get(url.port, "/api/status", seconds=5, limit=1048576, budget=budget)
    if code >= 400:
        raise OSError("PASSIVE_STATUS_FAILED")
    require(code == 200, "PASSIVE_STATUS_FAILED")
    channels = [row for row in json.loads(body).get("channels", []) if row.get("name") == "main"
                and row.get("transport_kind") == "stdio"]
    require(len(channels) == 1, "MAIN_CHANNEL_NOT_READY")
    details = {row["key"]: row["value"] for row in channels[0].get("details", [])}
    code, _ = loopback_get(url.port, "/readyz", seconds=5, limit=65536, budget=budget)
    if code >= 400:
        raise OSError("READINESS_HTTP_FAILED")
    require(code == 200, "READINESS_HTTP_FAILED")
    return {key: details.get(key) for key in ("pid", "started_ticks", "native_channel_state", "exit_confirmed")}


def wait_dependencies(probe, delays=(0, 5, 15, 40), budget=None):
    """Only a False result represents a pre-dispatch dependency still starting."""
    for delay in delays:
        if delay:
            if budget is None:
                time.sleep(delay)
            else:
                budget.sleep(delay)
        if budget is not None:
            budget.remaining()
        ready = probe()
        if budget is not None:
            budget.remaining()
        if ready:
            return
    raise Blocked("START_DEPENDENCY_NOT_READY")


def launch_owned(operation, argv, cwd, env, verify_ready, drain_factory, max_ready_seconds=180, publish_ready=None,
                 budget=None, observation_stopped=None):
    require(not (operation / "NATIVE_CREATE_CLAIM.json").exists(), "CREATION_ALREADY_CLAIMED_INSPECT_ORIGINAL")
    require(argv and Path(argv[0]).is_absolute() and cwd.is_absolute(), "ABSOLUTE_LAUNCH_PATHS_REQUIRED")
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = 0
    if budget is not None:
        budget.remaining()
    record(operation, "NATIVE_CREATE_CLAIM", stage="MAY_HAVE_DISPATCHED", argv=argv,
           cwd=str(cwd), environment_names=sorted(env), create_limit=1)
    try:
        if budget is not None:
            budget.remaining()
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                startupinfo=startup, creationflags=subprocess.CREATE_NEW_CONSOLE)
    except BaseException as exc:
        record(operation, "NATIVE_CREATE_UNKNOWN", error_type=type(exc).__name__,
               winerror=getattr(exc, "winerror", None))
        raise
    pumps, streams = [], {}
    observed_ready = False
    startup_deadline = None if budget is None else budget.deadline_ns
    try:
        for key in ("stdout", "stderr"):
            stream = drain_factory()
            streams[key] = stream
            pump = threading.Thread(target=stream.pump, args=(getattr(proc, key),), daemon=True)
            pump.start()
            pumps.append(pump)
        record(operation, "NATIVE_CREATED", pid=proc.pid)
        ready_seconds = max_ready_seconds if budget is None else budget.remaining(max_ready_seconds)
        deadline_ns = time.monotonic_ns() + int(ready_seconds * 1_000_000_000)
        if budget is not None:
            budget.deadline_ns = min(startup_deadline, deadline_ns)
        deadline = deadline_ns / 1_000_000_000
        while time.monotonic() < deadline:
            require(proc.poll() is None, "NATIVE_EXITED_BEFORE_READY")
            identity = verify_ready(proc)
            if identity is not None:
                if budget is not None:
                    budget.remaining()
                require(time.monotonic() < deadline, "READINESS_TIMEOUT_INSPECT_ORIGINAL")
                if publish_ready is None:
                    record(operation, "READY", identity=identity)
                else:
                    publish_ready(proc, identity)
                observed_ready = True
                break
            delay = max(0, min(0.25, deadline - time.monotonic()))
            if budget is None:
                time.sleep(delay)
            elif delay > 0:
                budget.sleep(delay)
        require(observed_ready, "READINESS_TIMEOUT_INSPECT_ORIGINAL")
    except BaseException as exc:
        record(operation, "START_OBSERVATION_STOP", code=str(exc) if isinstance(exc, Blocked) else type(exc).__name__,
               native_pid=proc.pid)
        if observation_stopped is not None:
            observation_stopped()
        raise
    finally:
        if budget is not None:
            budget.deadline_ns = startup_deadline
        # The process keeps its owned pipes until native actually exits, even after a readiness timeout.
        while True:
            try:
                code = proc.wait()
                break
            except KeyboardInterrupt:
                continue
        for pump in pumps:
            pump.join(5)
        record(operation, "NATIVE_EXIT", pid=proc.pid, code=code, observed_ready=observed_ready,
               streams={key: stream.view() for key, stream in streams.items()})


def main():
    parser = argparse.ArgumentParser()
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--run",action="store_true")
    group.add_argument("--own-pipe",action="store_true")
    args=parser.parse_args()
    try:
        require(Path(__file__).resolve() == INSTALL / "LogonStart.py"
                and Path(sys.executable).resolve() == PROTECTED_PYTHON,
                "PROTECTED_INSTALL_REQUIRED")
        # The eventual adapter is loaded solely from the approved protected install.
        # It supplies Windows token, mutex, complete dependency and resource observations.
        adapter = INSTALL / "ProtectedLaunch.py"
        require(adapter.is_file(), "PRODUCTION_BINDING_NOT_QUALIFIED")
        import importlib.util
        spec = importlib.util.spec_from_file_location("r131_protected_launch", adapter)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.start(sys.modules[__name__], short_entry=args.run)
    except Blocked as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
