"""One launch intent and the readiness boundary for a short-lived Windows entry.

The installer supplies a protected directory for this boot. The caller supplies
fixed adapters for child creation, owned-handle identity and independent health.
There is deliberately no command-line or arbitrary executable entry point.
"""
import json
import os
import time
from datetime import datetime, timezone


class HandoffError(RuntimeError):
    pass


def record(directory, name, **fields):
    with (directory / (name + ".json")).open("x", encoding="utf-8") as f:
        json.dump({"utc": datetime.now(timezone.utc).isoformat(), **fields}, f, indent=2)
        f.flush()
        os.fsync(f.fileno())


def generation(facts):
    pid, ticks = facts.get("pid"), facts.get("started_ticks")
    if type(pid) is not int or pid < 1 or type(ticks) is not str or not ticks.isdecimal() or int(ticks) < 1:
        raise HandoffError("INCOMPLETE_PROCESS_IDENTITY")
    return pid, ticks


def launch_once(attempt, start, identify_handle, read_live, timeout=180, initiator=None, set_deadline=None):
    started_ns = time.monotonic_ns()
    deadline_ns = started_ns + int(timeout * 1_000_000_000)
    try:
        attempt.mkdir()
    except FileExistsError as exc:
        raise HandoffError("EXISTING_DISPATCH_INSPECT") from exc
    record(attempt, "OWNER_CREATE_INTENT", limit=1, starter=initiator,
           started_monotonic_ns=started_ns, deadline_monotonic_ns=deadline_ns)
    try:
        if set_deadline is not None:
            set_deadline(started_ns, deadline_ns)
        if time.monotonic_ns() >= deadline_ns:
            raise HandoffError("READINESS_UNCERTAIN_INSPECT")
        child = start()
    except BaseException as exc:
        record(attempt, "INSPECT_ONLY", stage="OWNER_CREATE", error=type(exc).__name__)
        raise
    exit_code = None
    try:
        expected = generation(identify_handle(child))
        if expected[0] != child.pid:
            raise HandoffError("OWNED_HANDLE_IDENTITY_MISMATCH")
        record(attempt, "OWNER_CREATED", pid=expected[0], started_ticks=expected[1])
        while time.monotonic_ns() < deadline_ns:
            exit_code = child.poll()
            if exit_code is not None:
                raise HandoffError("OWNER_EXITED_BEFORE_HANDOFF")
            # The adapter uses the native/Host kernel identities, parentage and live passive endpoint.
            # None means no committed readiness yet. Any mismatch or indeterminate observation stops.
            seen = read_live()
            remaining = (deadline_ns - time.monotonic_ns()) / 1_000_000_000
            if remaining <= 0:
                break
            if seen is None:
                time.sleep(min(0.1, remaining))
                continue
            owner, native, host = (generation(seen[role]) for role in ("pipe_owner", "native", "host"))
            if owner != expected or len({owner[0], native[0], host[0]}) != 3:
                raise HandoffError("WRONG_OWNED_CHAIN")
            if seen["native_parent"] != owner[0] or seen["host_parent"] != native[0]:
                raise HandoffError("WRONG_PARENT")
            status = seen["passive"]
            if (status.get("pid"), status.get("started_ticks"), status.get("native_channel_state"),
                status.get("exit_confirmed")) != (str(host[0]), host[1], "ONLINE", "false"):
                raise HandoffError("LIVE_CHANNEL_MISMATCH")
            exit_code = child.poll()
            if exit_code is not None:
                raise HandoffError("OWNER_EXITED_DURING_HANDOFF")
            if time.monotonic_ns() >= deadline_ns:
                break
            record(attempt, "HANDOFF_CONFIRMED", pipe_owner=list(owner), native=list(native), host=list(host))
            return seen
        raise HandoffError("READINESS_UNCERTAIN_INSPECT")
    except BaseException as exc:
        record(attempt, "INSPECT_ONLY", stage="VERIFY_HANDOFF", owner_exit_code=exit_code,
               error=str(exc) if isinstance(exc, HandoffError) else type(exc).__name__)
        raise
