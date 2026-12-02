"""Single-case boot 27642 successor carrier for ExampleBridge Direct R1.2 C02.

Executes only for exact preserved kernel boot [27642, 12, 639309273425000000]
via an exclusive CREATE_NEW slot (limit=1) under r131-project-continuity-20261201-r1,
leaving consumed entries/27642-639309273425000000 and the 8 historical UNKNOWN_NO_REPLAY
ledger records intact.

Fixes vs r01:
- Initializes site.epochs and site.resource_cutoff via boot_epochs() before calling
  site.boot_attempt_exists() so historical runs/* directories are verified rather than
  raising AttributeError.
- Emits started_monotonic_ns and deadline_monotonic_ns in OWNER_CREATE_INTENT.json so the
  real spawned --own-pipe child process satisfies LogonStart.startup_owner_budget().
- Supports --isolated-context <json> (strictly rejecting formal/live paths) so real Windows
  parent -> child subprocess handoff runs identically through ProtectedLaunch.run_bound_owner.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import types
from typing import Any

INSTALL = Path(r"C:\Program Files\ExampleBridge Direct Codex")
RUNS = Path(r"C:\ProgramData\ExampleBridge Direct Codex\Startup\runs")
BOOT_READY = RUNS.parent / "last-ready.json"
FORMAL = Path(r"C:\BridgeExample\project\candidate")
STATE = FORMAL / "state"
PROTECTED_PYTHON = Path(r"C:\Users\ExampleUser\AppData\Local\Programs\Python\Python311\python.exe")

R12_OPERATION = "r131-project-continuity-20261201-r1"
C02_SUCCESSOR_OPERATION = "c01-system-ps-lease-27642"
C02_BOOT = [27642, 12, 639309273425000000]
C02_FAILED_SLOT = "27642-639309273425000000"
C02_PRIOR_READY_SHA256 = "066f1e9b172f773e37483a31d4cbf45bde06b0f19c026313a5050c256a40f16b"
C02_FILE_GEN = "6c26449be102716eb841c70133ee538b151372872183326481a0280736a6bd75"
C02_LEDGER_ROOT = "61401be090c9d750d682520afd47aafdf9edb3325e9af037cb25cb59cee1a66a"
C02_OLD_STARTER = {"pid": 10648, "started_ticks": "639309300694754697"}
C02_OLD_OWNER = {"pid": 5192, "started_ticks": "639309300704033880"}
C02_LAUNCHER_SHA256 = "1e834c01538332810866e55654fae01203860faaa4e657a8aee842a838991d92"
C02_LOGONSTART_SHA256 = "b04fc07e9d0fc26d62dfb2e5f018b2c5f337754a2b44a91970eabe98a7a13a39"
C02_SHORTHANDOFF_SHA256 = "871a00d7dec055b0ea72b335ee6bd5af4acb52a3e0fd0d1b2398554b14ab4410"
C02_B_RELATIVE = "b-tunnel-persistence-20261128-03"
C02_B_MANIFEST_SHA256 = "2e3226d14c2ea3f195757dc27255e28d085a39c4bdeae7be0ce5a2f1a436639b"
C02_SOURCE_MANIFEST_SHA256 = "82385af25bec9cf102a02d6a5a4aeb934fe5ed2a68dcfd5621d0b957c7622719"
C02_B_STATUS = Path(r"C:\Users\ExampleUser\AppData\Local\ExampleBridge-BTunnel-20261128-03\status.json")
C02_FAILED_FILES = {
    "INSPECT_ONLY.json": "f05261ef6f02a7c92dd95978a73910a54c3aa59d4778a906ea41ee9ffee7342a",
    "OWNER_CREATE_INTENT.json": "21a0e94fcd4e0fdeb773d757d2c239bf01abb986406dd15e9be93d74cfd478a5",
    "OWNER_CREATED.json": "9edc412dd95c385c4279a726263f57103690a80fc06ca8c64d230d2d26124311",
    "OWNER_FAILURE.json": "d33d47c2a8b0874a677eece466a6a9d973d0a92c17ce6618a3e113750300e29e",
}
HANDOFF_TIMEOUT_SECONDS = 260
MAX_STARTUP_BUDGET_SECONDS = 600

_FORBIDDEN_FORMAL_PREFIXES = (
    Path(r"C:\Program Files\ExampleBridge Direct Codex").resolve(strict=False),
    Path(r"C:\ProgramData\ExampleBridge Direct Codex").resolve(strict=False),
    Path(r"C:\Users\ExampleUser\AppData\Local\ExampleBridge-BTunnel-20261128-03").resolve(strict=False),
    Path(r"C:\Users\ExampleUser\Documents\LocalFileMCP-Nodes").resolve(strict=False),
    Path(r"C:\BridgeExample\project\candidate").resolve(strict=False),
    Path(r"C:\BridgeExample\project\candidate-startup-r01-c02-20261202").resolve(strict=False),
    Path(r"C:\BridgeExample\project\candidate-local-status-p01-20261201").resolve(strict=False),
)


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _require(ok: bool, code: str) -> None:
    if not ok:
        raise ValueError(code)


def _create_new_json(path: Path, payload: dict[str, Any]) -> str:
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    return _sha256(raw)


def _record_failure_once(path: Path, payload: dict[str, Any]) -> None:
    try:
        _create_new_json(path, payload)
    except FileExistsError:
        pass


def _is_under_or_equal(candidate: Path, forbidden: Path) -> bool:
    c_norm = os.path.normcase(str(candidate.resolve(strict=False)))
    f_norm = os.path.normcase(str(forbidden.resolve(strict=False)))
    return c_norm == f_norm or c_norm.startswith(f_norm + os.sep)


def _plain_absolute_path(path: Path) -> Path:
    _require(path.is_absolute() and ".." not in path.parts, "ISOLATED_CONTEXT_NONCANONICAL_PATH")
    for item in (*reversed(path.parents), path):
        facts = item.lstat()
        _require(not stat.S_ISLNK(facts.st_mode) and not getattr(facts, "st_file_attributes", 0) & 0x400,
                 "ISOLATED_CONTEXT_REPARSE_PATH")
        if stat.S_ISREG(facts.st_mode):
            _require(facts.st_nlink == 1, "ISOLATED_CONTEXT_HARDLINK_PATH")
    resolved = path.resolve(strict=True)
    _require(os.path.normcase(str(resolved)) == os.path.normcase(str(path)), "ISOLATED_CONTEXT_PATH_ALIAS")
    return resolved


def _assert_isolated_context(ctx: dict[str, Any], context_file: Path) -> None:
    _require(isinstance(ctx, dict) and ctx.get("schema") == "r131-c02-isolated-context/1", "ISOLATED_CONTEXT_SCHEMA_INVALID")
    root = _plain_absolute_path(Path(ctx["sandbox_root"]))
    temporary = Path(tempfile.gettempdir()).resolve(strict=True)
    _require(root.name == "sandbox" and root.parent.parent == temporary and root.parent.name.startswith(("c02-r02-", "c02-r03-")),
             "ISOLATED_CONTEXT_SCRATCH_ROOT_REQUIRED")
    _require(context_file.parent == root and _is_under_or_equal(_plain_absolute_path(Path(__file__)), root),
             "ISOLATED_CONTEXT_MUST_BELONG_TO_STAGED_SANDBOX")
    for key in (
        "install_dir",
        "startup_dir",
        "formal_dir",
        "state_dir",
        "archives_dir",
        "file_state_dir",
        "profile_path",
        "b_status_path",
        "file_release_manifest",
        "approval_path",
        "synthetic_native_script",
    ):
        val = ctx.get(key)
        _require(isinstance(val, str) and bool(val), f"ISOLATED_CONTEXT_MISSING:{key}")
        p = Path(val)
        # The status leaf may be absent while B is paused. Its parent still has
        # to be a real directory in the same scratch tree.
        _plain_absolute_path(p.parent if key == "b_status_path" else p)
        _require(p.is_absolute() and ".." not in p.parts and _is_under_or_equal(p, root),
                 f"ISOLATED_CONTEXT_OUTSIDE_SCRATCH:{key}")
        if key == "b_status_path":
            try:
                _plain_absolute_path(p)
            except FileNotFoundError:
                pass
        for forbidden in _FORBIDDEN_FORMAL_PREFIXES:
            _require(not _is_under_or_equal(p, forbidden), f"ISOLATED_CONTEXT_TOUCHES_FORMAL:{key}")
    for key in ("python_exe", "synthetic_native_exe", "synthetic_host_exe"):
        _require(Path(ctx[key]).resolve(strict=True) == Path(sys.executable).resolve(strict=True),
                 f"ISOLATED_CONTEXT_WRONG_PYTHON:{key}")
    for key, fixed in (
        ("shell_exe", Path(r"C:\Users\ExampleUser\AppData\Local\Programs\PowerShell\7\pwsh.exe")),
        ("system_ps_exe", Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")),
    ):
        _require(Path(ctx[key]).resolve(strict=True) == fixed.resolve(strict=True), f"ISOLATED_CONTEXT_WRONG_SHELL:{key}")
    _require(re.fullmatch(r"Local\\ExampleBridgeC02IsoGate-[0-9a-f]{32}", ctx.get("mutex_name", "")) is not None,
             "ISOLATED_CONTEXT_OWN_MUTEX_REQUIRED")
    timeout = float(ctx.get("timeout_seconds", HANDOFF_TIMEOUT_SECONDS))
    _require(0.2 <= timeout <= MAX_STARTUP_BUDGET_SECONDS, "ISOLATED_TIMEOUT_OUT_OF_RANGE")


def _load_isolated_context(ctx_path: Path | None) -> dict[str, Any] | None:
    if ctx_path is None:
        return None
    resolved = _plain_absolute_path(ctx_path)
    raw = resolved.read_bytes()
    ctx = json.loads(raw.decode("utf-8"))
    _assert_isolated_context(ctx, resolved)
    ctx["_context_sha256"] = _sha256(raw)
    return ctx


def _load_pinned_module(name: str, path: Path, expected_sha: str) -> types.ModuleType:
    raw = path.read_bytes()
    _require(_sha256(raw) == expected_sha, f"C02_SUCCESSOR_PIN_CHANGED:{path.name}")
    mod = types.ModuleType(name)
    mod.__file__ = str(path)
    sys.modules[name] = mod
    exec(compile(raw, str(path), "exec"), mod.__dict__)
    return mod


def _apply_isolated_module_bindings(core: types.ModuleType, launcher: types.ModuleType, ctx: dict[str, Any]) -> None:
    install_dir = Path(ctx["install_dir"]).resolve()
    startup_dir = Path(ctx["startup_dir"]).resolve()
    formal_dir = Path(ctx["formal_dir"]).resolve()
    state_dir = Path(ctx["state_dir"]).resolve()
    archives_dir = Path(ctx["archives_dir"]).resolve()
    file_state_dir = Path(ctx["file_state_dir"]).resolve()
    profile_path = Path(ctx["profile_path"]).resolve()
    b_status_path = Path(ctx["b_status_path"]).resolve()

    if str(install_dir) not in sys.path:
        sys.path.insert(0, str(install_dir))
    support_dir = install_dir / "support"
    if support_dir.is_dir() and str(support_dir) not in sys.path:
        sys.path.insert(0, str(support_dir))

    # Allow non-elevated same-user/session/logon TokenAPI verification during isolated test runs
    # while still keeping full Win32 OpenProcess/GetProcessTimes/GetTokenInformation verification.
    import runtime_identity as ri  # noqa: PLC0415

    def _isolated_actor_check(facts: dict[str, Any], expected: dict[str, Any] | None = None, *, stage: str = "ISOLATED_ACTOR") -> dict[str, Any]:
        return ri.ordinary(facts, expected, stage="ORDINARY_PRIMARY")

    ri.administrator = _isolated_actor_check

    core.INSTALL = install_dir
    core.PROTECTED_PYTHON = Path(sys.executable)

    sandbox_root = Path(ctx["sandbox_root"]).resolve(strict=True)
    launcher.ROOT = sandbox_root
    launcher.INSTALL = install_dir
    launcher.RUNS = startup_dir / "runs"
    launcher.ARCHIVES = archives_dir
    launcher.FORMAL = formal_dir
    launcher.STATE = state_dir
    launcher.FILE_STATE = file_state_dir
    launcher.BOOT_READY = startup_dir / "last-ready.json"
    launcher.PRIOR_OWNER = startup_dir / "prior-boot-owner.json"
    launcher.SHARED_PRESERVATION = startup_dir / "shared-precli-preservation.json"
    launcher.PREDISPATCH_PRESERVATION = startup_dir / "shared-predispatch-preservation.json"
    launcher.PROFILE = profile_path
    launcher.R01_B_STATUS = b_status_path
    launcher.R01_NATIVE_MUTEX = ctx["mutex_name"]

    exe_path = Path(ctx["synthetic_native_exe"]).resolve()
    node_path = Path(ctx["synthetic_host_exe"]).resolve()
    exe_sha = _sha256(exe_path.read_bytes())
    node_sha = _sha256(node_path.read_bytes())
    shell_path = Path(ctx["shell_exe"]).resolve()
    shell_sha = _sha256(shell_path.read_bytes())
    sys_ps_path = Path(ctx["system_ps_exe"]).resolve()

    launcher.NATIVE = exe_path
    launcher.NATIVE_HASH = exe_sha
    launcher.NODE = node_path
    launcher.NODE_HASH = node_sha
    launcher.CLI = exe_path
    launcher.CLI_HASH = exe_sha
    launcher.SHELL = shell_path
    launcher.SHELL_HASH = shell_sha
    launcher.WORKER = exe_path
    launcher.WORKER_HASH = exe_sha
    launcher.SYSTEM_PS = core.SYSTEM_PROBE = sys_ps_path
    launcher.SYSTEM_PS_SHA256 = _sha256(sys_ps_path.read_bytes())
    launcher.R01_B_POWERSHELL = shell_path
    launcher.R01_B_POWERSHELL_SHA256 = shell_sha
    if "failed_files" in ctx:
        launcher.C02_FAILED_27642_FILES = dict(ctx["failed_files"])

    # External host witness boundaries that cannot be touched from an isolated sandbox
    if "boot_events" in ctx:
        ev = [tuple(row) for row in ctx["boot_events"]]
        launcher.boot_clock_events = lambda starts=1: ev[-starts:]

    launcher.validate_runtime_assets = lambda c, inst, exp, fp, inv: None

    def _iso_bind_file_sources(c, held, route, pins):
        file_manifest = Path(ctx["file_release_manifest"]).resolve()
        expected_sha = str(route["release_sha256"]).lower()
        held.enter_context(c.lease_pinned_file(file_manifest, expected_sha))
        return file_manifest

    launcher.bind_file_sources = _iso_bind_file_sources
    launcher.ingress_scope = lambda site, hub, initial=False: dict(ctx["expected_scope"])
    launcher.retained_film_predispatch = lambda site, hub, events: (
        launcher.content_digest(site.binding["film_predispatch"]["proof"]),
        {"instance_id": "iso-film-predispatch", "originals": []},
    )
    launcher.film_predispatch_case = lambda site, hub: {"instance_id": "iso-film-predispatch", "originals": []}
    launcher.retained_window_probe = lambda site, hub, events: (
        launcher.content_digest(site.binding["window_probe_preservation"]["proof"]),
        {"instance_id": "iso-window-probe", "originals": []},
    )
    launcher.window_probe_case = lambda site, hub: {"instance_id": "iso-window-probe", "originals": []}
    launcher.first_forward_state = lambda c, site: None
    launcher.consecutive_starts = lambda c, prev, cur: c.require(prev[0] < cur[0], "SHARED_KERNEL_START_NOT_ADJACENT")

    case_legacy = dict(ctx["case_legacy"])

    class _IsolatedGateView(launcher.R12StartupGates):
        def _old_case(self, prior):
            expected_prior = launcher.decode(launcher.signed_read(self.site, launcher.BOOT_READY, ctx["prior_ready_sha256"]))
            launcher.require(prior == expected_prior, "R12_BASE_READY_CHANGED")
            return {"legacy": case_legacy}

        def _legacy(self, lineage, current_scope):
            launcher.require(lineage == case_legacy, "R1_LEGACY_OBSERVATION_CHANGED")
            return types.SimpleNamespace(
                pin=lambda: None,
                w={"boot": list(ctx["boot_event"]), "root": ctx["ledger_root_sha256"]},
                expected={"files": ctx["state_inventory_files"]},
                root=ctx["ledger_root_sha256"],
                hold_four=lambda *args: None,
                four_on_disk=lambda s: None,
                allow_full=lambda actual: None,
                allow_login=lambda actual, owned: None,
                preserved_scope=lambda *args: None,
            )

    launcher.R12StartupGates = _IsolatedGateView


def _apply_isolated_site_overrides(site: Any, core: types.ModuleType, launcher: types.ModuleType, ctx: dict[str, Any] | None) -> None:
    if ctx is None:
        return
    site.scm_status = lambda name: {"state": 1, "pid": 0}
    site.audit_retained_precli = lambda hub, events, **kw: None
    site.shutdown_four = launcher.R12StartupGates(site, types.SimpleNamespace())

    def _iso_no_other_native(tracked, *, wait_for_file=False, wait_for_b=False, during_capture=False, new_native=None):
        table = site.windows.table()
        if new_native is not None:
            observed = site.api.owned_popen(new_native)
            site.admin(observed, site.actor)
            core.require(
                new_native.poll() is None
                and observed["pid"] == new_native.pid
                and launcher.norm(observed["executable"]) == launcher.norm(launcher.NATIVE)
                and table[new_native.pid]["parent_pid"] == site.actor["pid"],
                "NEW_NATIVE_IDENTITY_CHANGED",
            )
        site.file_generation = ctx["file_generation_sha256"]
        return True

    site.no_other_native = _iso_no_other_native

    def _iso_launch_plan(operation: Path):
        env = {
            "SystemRoot": r"C:\Windows",
            "WINDIR": r"C:\Windows",
            "TEMP": ctx["sandbox_root"],
            "TMP": ctx["sandbox_root"],
        }
        script = Path(ctx["synthetic_native_script"]).resolve()
        mode = str(ctx.get("synthetic_mode", "ready"))
        argv = [
            str(launcher.NATIVE),
            "-I",
            "-B",
            "-S",
            str(script),
            "--health-file",
            str(operation / "native-health.url"),
            "--state-dir",
            str(Path(ctx["state_dir"]).resolve()),
            "--boot-ready",
            str(launcher.BOOT_READY),
            "--host-exe",
            str(launcher.NODE),
            "--mode",
            mode,
            "--user-sid",
            str(site.actor["user_sid"]),
            "--session-id",
            str(site.actor["session_id"]),
        ]
        return argv, Path(ctx["install_dir"]).resolve(), env

    site.launch_plan = _iso_launch_plan


def _load_runtime(core_mod=None, launcher_mod=None, *, isolated_ctx: dict[str, Any] | None = None):
    if isolated_ctx is not None:
        inst = Path(isolated_ctx["install_dir"]).resolve()
        core = core_mod if core_mod is not None else _load_pinned_module("c02_successor_core", inst / "LogonStart.py", C02_LOGONSTART_SHA256)
        launcher = (
            launcher_mod
            if launcher_mod is not None
            else _load_pinned_module("c02_successor_launcher", inst / "ProtectedLaunch.py", C02_LAUNCHER_SHA256)
        )
        _apply_isolated_module_bindings(core, launcher, isolated_ctx)
        return core, launcher
    core = core_mod if core_mod is not None else _load_pinned_module("c02_successor_core", INSTALL / "LogonStart.py", C02_LOGONSTART_SHA256)
    launcher = (
        launcher_mod
        if launcher_mod is not None
        else _load_pinned_module("c02_successor_launcher", INSTALL / "ProtectedLaunch.py", C02_LAUNCHER_SHA256)
    )
    return core, launcher


def _successor_stage(launcher_mod: types.ModuleType) -> Path:
    return launcher_mod.RUNS.parent / R12_OPERATION / C02_SUCCESSOR_OPERATION


def _check_custody(core, launcher_mod, *, isolated_ctx: dict[str, Any] | None = None) -> tuple[object, Path, dict, dict[str, Any]]:
    site = launcher_mod.WindowsLaunch(core)
    _apply_isolated_site_overrides(site, core, launcher_mod, isolated_ctx)
    site.owner_phase = "VERIFY_OWNER"
    try:
        return c01_custody(site, core, launcher_mod, isolated_ctx)
    except C01StarterDiagnostic:
        raise
    except Exception as error:
        raise C01StarterDiagnostic(c01_preflight_error(site, core, launcher_mod, error)) from None


def c01_custody(site, core, launcher_mod, isolated_ctx):
    events = launcher_mod.boot_clock_events()
    boot = site.windows.boot()
    _require(boot["boot_ticks"] == site.boot["boot_ticks"], "BOOT_CHANGED_DURING_SNAPSHOT")
    site.epochs = launcher_mod.boot_epochs(events, int(boot["boot_ticks"]), int(boot["observed_ticks"]))
    site.resource_cutoff = min(epoch for epoch, _, _ in site.epochs)

    now_event = list(events[0][:3])
    _require(now_event == C02_BOOT and boot["boot_ticks"] == launcher_mod.C01_BOOT_TICKS,
             "C02_SUCCESSOR_WRONG_BOOT")
    stage = site.safe(_successor_stage(launcher_mod))
    entry = site.safe(stage / "owner-entry", True)
    launcher_mod.c01_empty_slot(site, entry)

    scanned_runs = sorted(p.name for p in launcher_mod.RUNS.iterdir()) if launcher_mod.RUNS.exists() else []
    _require(not site.claimed() and not site.boot_attempt_exists(), "SAME_BOOT_ATTEMPT_EXISTS_INSPECT_ORIGINAL")

    prior_ready_pin = isolated_ctx["prior_ready_sha256"] if isolated_ctx else C02_PRIOR_READY_SHA256
    file_gen_pin = isolated_ctx["file_generation_sha256"] if isolated_ctx else C02_FILE_GEN
    ledger_pin = isolated_ctx["ledger_root_sha256"] if isolated_ctx else C02_LEDGER_ROOT
    failed_pins = isolated_ctx["failed_files"] if (isolated_ctx and "failed_files" in isolated_ctx) else C02_FAILED_FILES

    ready_bytes = site.safe(launcher_mod.BOOT_READY).read_bytes()
    _require(_sha256(ready_bytes) == prior_ready_pin, "C02_SUCCESSOR_PRIOR_READY_CHANGED")
    _require(site.previous is not None, "C02_SUCCESSOR_PRIOR_READY_REQUIRED")

    for old_role, label in ((C02_OLD_STARTER, "STARTER"), (C02_OLD_OWNER, "OWNER")):
        obs = site.windows.process(old_role["pid"])
        _require(obs.get("state") == "ABSENT", f"C02_SUCCESSOR_OLD_{label}_STILL_PRESENT")

    failed_dir = launcher_mod.RUNS.parent / "entries" / C02_FAILED_SLOT
    for leaf, pin in failed_pins.items():
        _require(_sha256(site.safe(failed_dir / leaf).read_bytes()) == pin, f"C02_FAILED_ORIGINAL_CHANGED:{leaf}")

    site.binding = launcher_mod.read(site.safe(launcher_mod.INSTALL / "qualified-binding.json"))
    receipts = site.shutdown_four._registered_receipts()
    delta = receipts["c01_delta"]
    _require(delta["stage"] == stage and delta["registration"]["source_manifest_sha256"] == C02_SOURCE_MANIFEST_SHA256
             and delta["registration"]["launcher_after_sha256"] == C02_LAUNCHER_SHA256
             and delta["registration"]["login_session_id"] == site.actor["session_id"],
             "C01_FIX_STARTER_BINDING_CHANGED")
    for role in (launcher_mod.C01_OLD_STARTER, launcher_mod.C01_OLD_OWNER):
        launcher_mod.c01_known_old_exit(site, role)
    _require(receipts["audit"]["file_generation"] == file_gen_pin, "C02_SUCCESSOR_FILE_GENERATION_CHANGED")

    hub_path = site.safe(site.state / "sessions.json")
    _require(_sha256(hub_path.read_bytes()) == ledger_pin, "C02_SUCCESSOR_LEDGER_CHANGED")
    hub = launcher_mod.read(hub_path)
    unknown_count = sum(1 for row in hub.get("requests", {}).values() if row.get("state") == "UNKNOWN_NO_REPLAY")
    _require(unknown_count == 8, "C02_SUCCESSOR_UNKNOWN_COUNT_CHANGED")
    _require(
        not launcher_mod.entry_present(launcher_mod.R01_B_STATUS.with_name("native-start-intent.json")),
        "C02_B_NATIVE_START_INTENT_UNRESOLVED",
    )
    meta = c01_check_before_intent(site, core, launcher_mod)
    meta.update({
        "scanned_historical_runs": scanned_runs,
        "resource_cutoff": str(site.resource_cutoff),
        "epochs": [[str(a), b, c] for a, b, c in site.epochs],
        "nt_boot_ticks": str(boot["boot_ticks"]),
    })
    return site, entry, receipts, meta


def check_only(core_mod=None, launcher_mod=None, *, isolated_ctx_path: Path | None = None) -> dict[str, Any]:
    ctx = _load_isolated_context(isolated_ctx_path)
    core, launcher = _load_runtime(core_mod, launcher_mod, isolated_ctx=ctx)
    site, entry, receipts, custody_meta = _check_custody(core, launcher, isolated_ctx=ctx)
    return {
        "schema": "r131-c01-preflight-fix-check/1",
        "status": "PASS_SUCCESSOR_PREWRITE_CHECK_ONLY",
        "operation": R12_OPERATION,
        "successor_operation": C02_SUCCESSOR_OPERATION,
        "kernel_event": C02_BOOT,
        "preserved_failed_slot": C02_FAILED_SLOT,
        "exclusive_entry": str(entry),
        "source_manifest_sha256": C02_SOURCE_MANIFEST_SHA256,
        "b_manifest_sha256": C02_B_MANIFEST_SHA256,
        "file_generation_sha256": ctx["file_generation_sha256"] if ctx else C02_FILE_GEN,
        "ledger_root_sha256": ctx["ledger_root_sha256"] if ctx else C02_LEDGER_ROOT,
        "unknown_no_replay_count": 8,
        "owner_dispatches": 0,
        "native_dispatches": 0,
        "formal_admission_issued": False,
        "c01_registration_sha256": receipts["c01_delta"]["registration_sha256"],
        **custody_meta,
    }


def _default_spawn(core, launcher, *, isolated_ctx_path: Path | None = None) -> subprocess.Popen[bytes]:
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    argv = [str(core.PROTECTED_PYTHON), "-I", "-B", "-S", str(Path(__file__).resolve()), "--own-pipe"]
    if isolated_ctx_path is not None:
        argv.extend(["--isolated-context", str(isolated_ctx_path.resolve())])
    return subprocess.Popen(
        argv,
        cwd=launcher.INSTALL,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        startupinfo=si,
        creationflags=subprocess.CREATE_NEW_CONSOLE,
    )


def run_successor(
    core_mod=None,
    launcher_mod=None,
    *,
    isolated_ctx_path: Path | None = None,
) -> dict[str, Any]:
    ctx = _load_isolated_context(isolated_ctx_path)
    core, launcher = _load_runtime(core_mod, launcher_mod, isolated_ctx=ctx)
    site, entry, receipts, custody_meta = _check_custody(core, launcher, isolated_ctx=ctx)
    starter = {"pid": site.actor["pid"], "started_ticks": site.actor["started_ticks"]}
    timeout_sec = float(ctx.get("timeout_seconds", HANDOFF_TIMEOUT_SECONDS)) if ctx else float(HANDOFF_TIMEOUT_SECONDS)
    _require(0.2 <= timeout_sec <= MAX_STARTUP_BUDGET_SECONDS, "STARTUP_BUDGET_OUT_OF_RANGE")

    started_ns = time.monotonic_ns()
    deadline_ns = started_ns + int(round(timeout_sec * 1_000_000_000))
    budget = core.StartupBudget(started_ns, deadline_ns)
    site.startup_budget = budget
    intent = {
        "limit": 1,
        "successor_operation": C02_SUCCESSOR_OPERATION,
        "boot_event": C02_BOOT,
        "source_manifest_sha256": C02_SOURCE_MANIFEST_SHA256,
        "registration_sha256": receipts["c01_delta"]["registration_sha256"],
        "starter": starter,
        "started_monotonic_ns": started_ns,
        "deadline_monotonic_ns": deadline_ns,
        "utc": datetime.now(timezone.utc).isoformat(),
    }
    if ctx is not None:
        intent["isolated_context_sha256"] = ctx["_context_sha256"]
    intent_sha = _create_new_json(entry / "OWNER_CREATE_INTENT.json", intent)

    def observe():
        _require(proc.poll() is None, "OWNER_EXITED_BEFORE_HANDOFF")
        ready_path = site.safe(launcher.BOOT_READY)
        raw = ready_path.read_bytes()
        ready = launcher.decode(raw)
        if not ready or (ready.get("version"), ready.get("manifest_sha256")) != (launcher.VERSION, launcher.MANIFEST):
            return None
        if (ready.get("ingress_last_boot_event") != C02_BOOT
                or any(ready.get(k) != value for k, value in launcher.c01_delta_readback(receipts["c01_delta"]).items())):
            return None
        p_owner, native, host = (ready[k] for k in ("pipe_owner", "native", "host"))
        _require(launcher.same_generation(p_owner, owner)
                 and len({p_owner["pid"], native["pid"], host["pid"]}) == 3, "WRONG_OWNED_CHAIN")
        if not site.kernel_live(ready):
            return None
        _require(site.current_owner() == host, "READY_LOCK_IDENTITY_CHANGED")
        channel = launcher.read(site.safe(site.state / "mcp-channel.json"))
        if channel.get("state") != "ONLINE" or channel.get("host_identity") != host:
            return None
        passive = site.check_health(ready["health_file"], host)
        budget.remaining()
        _require(proc.poll() is None, "OWNER_EXITED_DURING_HANDOFF")
        _require(ready_path.read_bytes() == raw, "C02_SUCCESSOR_READY_CHANGED_DURING_HANDOFF")
        return {
            "pipe_owner": p_owner,
            "native": native,
            "host": host,
            "passive": passive,
            "ready_sha256": _sha256(raw),
            "ready_bytes": raw,
        }

    proc = None
    phase = "OWNER_CREATE"
    try:
        budget.remaining()
        proc = _default_spawn(core, launcher, isolated_ctx_path=isolated_ctx_path)
        owner = site.api.owned_popen(proc)
        site.admin(owner, site.actor)
        _require(owner["pid"] == proc.pid
                 and launcher.norm(owner["executable"]) == launcher.norm(core.PROTECTED_PYTHON), "WRONG_PIPE_OWNER_IMAGE")
        owner_created_sha = _create_new_json(
            entry / "OWNER_CREATED.json",
            {"pid": owner["pid"], "started_ticks": owner["started_ticks"], "utc": datetime.now(timezone.utc).isoformat()},
        )
        phase = "STARTER_OBSERVE"
        observed = None
        while observed is None:
            budget.remaining()
            observed = observe()
            if observed is None:
                wait = budget.remaining()
                time.sleep(min(0.1, wait))
    except Exception as exc:
        if proc is not None:
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                pass
        _record_failure_once(
            entry / "INSPECT_ONLY.json",
            {
                "phase": phase,
                **c01_starter_error(exc),
                "owner_pid": proc.pid if proc is not None else None,
                "owner_exit_code": proc.poll() if proc is not None else None,
                "utc": datetime.now(timezone.utc).isoformat(),
            },
        )
        raise

    c01_archive_ready(entry / "ACCEPTED_READY.json", observed["ready_bytes"], observed["ready_sha256"])
    handoff_doc = {
        "schema": "r131-c01-preflight-fix-handoff/1",
        "registration_sha256": receipts["c01_delta"]["registration_sha256"],
        "operation": R12_OPERATION,
        "successor_operation": C02_SUCCESSOR_OPERATION,
        "boot_event": C02_BOOT,
        "starter": starter,
        "started_monotonic_ns": started_ns,
        "deadline_monotonic_ns": deadline_ns,
        "host": [observed["host"]["pid"], observed["host"]["started_ticks"]],
        "native": [observed["native"]["pid"], observed["native"]["started_ticks"]],
        "pipe_owner": [observed["pipe_owner"]["pid"], observed["pipe_owner"]["started_ticks"]],
        "ready_sha256": observed["ready_sha256"],
        "utc": datetime.now(timezone.utc).isoformat(),
    }
    handoff_sha = _create_new_json(entry / "HANDOFF_CONFIRMED.json", handoff_doc)

    cont_doc = {
        "schema": "r131-c01-preflight-fix-continuation/1",
        "registration_sha256": receipts["c01_delta"]["registration_sha256"],
        "status": "CONTINUATION_CONFIRMED_ONLINE",
        "operation": R12_OPERATION,
        "successor_operation": C02_SUCCESSOR_OPERATION,
        "boot_event": C02_BOOT,
        "version": launcher.VERSION,
        "manifest_sha256": launcher.MANIFEST,
        "fixed_launcher_sha256": C02_LAUNCHER_SHA256,
        "source_manifest_sha256": C02_SOURCE_MANIFEST_SHA256,
        "b_manifest_sha256": C02_B_MANIFEST_SHA256,
        "intent_sha256": intent_sha,
        "owner_created_sha256": owner_created_sha,
        "handoff_sha256": handoff_sha,
        "ready_sha256": observed["ready_sha256"],
        "host": observed["host"],
        "native": observed["native"],
        "owner": observed["pipe_owner"],
        "preserved_failed_slot": C02_FAILED_SLOT,
        "utc": datetime.now(timezone.utc).isoformat(),
    }
    cont_sha = _create_new_json(entry / "CONTINUATION_READY.json", cont_doc)
    return {
        "status": "CONTINUATION_CONFIRMED_ONLINE",
        "intent_sha256": intent_sha,
        "owner_created_sha256": owner_created_sha,
        "continuation_sha256": cont_sha,
        "handoff_sha256": handoff_sha,
        "ready_sha256": observed["ready_sha256"],
        "entry": str(entry),
        "owner_pid": observed["pipe_owner"]["pid"],
        "native_pid": observed["native"]["pid"],
        "host_pid": observed["host"]["pid"],
        "started_monotonic_ns": started_ns,
        "deadline_monotonic_ns": deadline_ns,
        **custody_meta,
    }


def own_pipe(core_mod=None, launcher_mod=None, *, isolated_ctx_path: Path | None = None) -> object:
    ctx = _load_isolated_context(isolated_ctx_path)
    core, launcher = _load_runtime(core_mod, launcher_mod, isolated_ctx=ctx)
    site = launcher.WindowsLaunch(core)
    _apply_isolated_site_overrides(site, core, launcher, ctx)
    stage = site.safe(_successor_stage(launcher))
    _require(Path(__file__).resolve(strict=True) == site.safe(stage / "LogonSuccessor.py"), "C02_SUCCESSOR_STAGE_REQUIRED")
    entry = site.safe(stage / "owner-entry")
    intent = launcher.read(site.safe(entry / "OWNER_CREATE_INTENT.json"))
    _require(intent.get("successor_operation") == C02_SUCCESSOR_OPERATION
             and intent.get("boot_event") == C02_BOOT
             and intent.get("source_manifest_sha256") == C02_SOURCE_MANIFEST_SHA256
             and intent.get("isolated_context_sha256") == (ctx["_context_sha256"] if ctx else None),
             "C02_SUCCESSOR_OWNER_INTENT_CHANGED")
    return launcher.run_bound_owner(core, site, entry)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check-only", action="store_true")
    group.add_argument("--run", action="store_true")
    group.add_argument("--own-pipe", action="store_true")
    parser.add_argument("--isolated-context", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.isolated_context is None:
        protected = RUNS.parent / R12_OPERATION / C02_SUCCESSOR_OPERATION / "LogonSuccessor.py"
        _require(Path(__file__).resolve(strict=True) == protected, "C02_SUCCESSOR_STAGE_REQUIRED")
    try:
        if args.check_only:
            print(json.dumps(check_only(isolated_ctx_path=args.isolated_context), ensure_ascii=False, indent=2))
        elif args.run:
            print(json.dumps(run_successor(isolated_ctx_path=args.isolated_context), ensure_ascii=False, indent=2))
        else:
            print(own_pipe(isolated_ctx_path=args.isolated_context))
    except Exception as error:
        facts = error.facts if type(error) is C01StarterDiagnostic else c01_starter_error(error)
        print(json.dumps({"status": "C01_SUCCESSOR_REJECTED", "failure": facts}, ensure_ascii=False))
        return 2
    return 0




def c01_check_before_intent(site, core, launcher):
    # This is the same preflight and lease chain followed by Owner, in an explicitly
    # read-only mode that requires the new slot to be empty rather than issuing one.
    from contextlib import ExitStack
    begin = time.monotonic_ns()
    site.startup_budget = core.StartupBudget(begin, begin + HANDOFF_TIMEOUT_SECONDS * 1_000_000_000)
    try:
        with ExitStack() as handles, ExitStack() as reservation, ExitStack() as native_gate:
            site.owner_phase = "VERIFY_DEPENDENCIES"
            reservation.enter_context(site.exclusive())
            _require(not launcher.ingress_lock_owners(site), "C01_FIX_ACTIVE_WRITER")
            site.wait_dependencies()
            site.open_dependencies(handles)
            site.owner_phase = "PREFLIGHT"
            baseline = site.preflight(reservation, native_gate, before_owner=True)
            _require(site.shutdown_four.is_first_login(), "C01_FIX_NOT_FIRST_SUCCESSOR")
            site.shutdown_four.start_login(site, launcher.fresh_api(), handles)
            launcher.first_forward_state(core, site)
            _require(not launcher.ingress_lock_owners(site)
                     and all(site.fingerprint(path) == pin for path, pin in baseline.items()),
                     "C01_FIX_PREFLIGHT_SNAPSHOT_CHANGED")
    except Exception as error:
        raise C01StarterDiagnostic(c01_preflight_error(site, core, launcher, error)) from None
    return {"preflight": "PASS_READ_ONLY_FINAL_INPUTS", "native_dispatches": 0}


def c01_archive_ready(path, raw, expected_sha):
    _require(_sha256(raw) == expected_sha, "C01_FIX_OBSERVED_READY_CHANGED")
    with path.open("xb") as file:
        file.write(raw)
        file.flush()
        os.fsync(file.fileno())
    _require(path.read_bytes() == raw, "C01_FIX_ARCHIVED_READY_CHANGED")


def c01_starter_error(error):
    codes = {
        "OWNER_EXITED_BEFORE_HANDOFF", "OWNER_EXITED_DURING_HANDOFF", "WRONG_PIPE_OWNER_IMAGE",
        "READY_LOCK_IDENTITY_CHANGED", "C02_SUCCESSOR_READY_CHANGED_DURING_HANDOFF",
        "C01_FIX_OBSERVED_READY_CHANGED", "C01_FIX_ARCHIVED_READY_CHANGED",
        "C01_FIX_ACTIVE_WRITER", "C01_FIX_NOT_FIRST_SUCCESSOR", "C01_FIX_PREFLIGHT_SNAPSHOT_CHANGED",
    }
    kind = type(error).__name__
    return {"error_type": kind if kind in {
                "Refusal", "Blocked", "OSError", "PermissionError", "ValueError", "KeyError", "TypeError",
                "RuntimeError", "TimeoutError", "FileExistsError", "FileNotFoundError"} else "OtherException",
            "code": error.args[0] if type(error) is ValueError and len(error.args) == 1
            and type(error.args[0]) is str and error.args[0] in codes else None,
            "winerror": getattr(error, "winerror", None) if type(getattr(error, "winerror", None)) is int else None}


class C01StarterDiagnostic(Exception):
    def __init__(self, facts):
        super().__init__("C01_SUCCESSOR_CHECK_REJECTED")
        self.facts = facts


def c01_preflight_error(site, core, launcher, error):
    first = launcher._owner_failure_facts(core, site, error)
    fallback = c01_starter_error(error)
    if first["code"] is None and fallback["code"] is not None:
        first["code"] = fallback["code"]
        first["location"] = {"module": "LogonSuccessor.py", "function": "c01_check_before_intent",
                             "kind": "FIXED_REJECTION_SITE"}
    return first


if __name__ == "__main__":
    raise SystemExit(main())
