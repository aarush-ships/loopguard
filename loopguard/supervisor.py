from __future__ import annotations

import os
import signal
import subprocess
import threading
from dataclasses import dataclass
from typing import Any


@dataclass
class SupervisedProcess:
    session_id: str
    proc: subprocess.Popen[str]
    abort_requested: bool = False
    state: str = "active"  # active | abort_requested | terminating | aborted | termination_failed | completed
    exit_code: int | None = None


def terminate_process_tree(proc: subprocess.Popen[str], grace_sec: float = 1.5) -> tuple[bool, int | None]:
    if proc.poll() is not None:
        return True, proc.returncode

    if os.name == "nt":
        try:
            proc.terminate()
        except OSError:
            pass
        try:
            rc = proc.wait(timeout=grace_sec)
            return True, rc
        except subprocess.TimeoutExpired:
            pass
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError:
            pass
        try:
            rc = proc.wait(timeout=grace_sec)
            return True, rc
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                rc = proc.wait(timeout=grace_sec)
                return True, rc
            except (OSError, subprocess.TimeoutExpired):
                return proc.poll() is not None, proc.poll()

    pgid: int | None = None
    try:
        pgid = os.getpgid(proc.pid)
    except (ProcessLookupError, PermissionError, OSError):
        pgid = None

    try:
        if pgid is not None and pgid == proc.pid:
            os.killpg(pgid, signal.SIGTERM)
        else:
            proc.terminate()
    except (ProcessLookupError, PermissionError, OSError):
        pass

    try:
        rc = proc.wait(timeout=grace_sec)
        # Reap/kill any surviving children in the process group even if leader exited
        if pgid is not None and pgid == proc.pid:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                pass
        return True, rc
    except subprocess.TimeoutExpired:
        pass

    try:
        if pgid is not None and pgid == proc.pid:
            os.killpg(pgid, signal.SIGKILL)
        elif proc.poll() is None:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        pass

    try:
        rc = proc.wait(timeout=grace_sec)
        return True, rc
    except subprocess.TimeoutExpired:
        return proc.poll() is not None, proc.poll()


def close_process_pipes(proc: subprocess.Popen[Any]) -> None:
    """Close any stdin/stdout/stderr pipes we opened so no file descriptors leak."""
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


class ProcessSupervisor:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._procs: dict[str, SupervisedProcess] = {}

    def register(self, session_id: str, proc: subprocess.Popen[str]) -> SupervisedProcess:
        entry = SupervisedProcess(session_id=session_id, proc=proc)
        with self._lock:
            self._procs[session_id] = entry
        return entry

    def unregister(self, session_id: str) -> None:
        with self._lock:
            self._procs.pop(session_id, None)

    def get(self, session_id: str) -> SupervisedProcess | None:
        with self._lock:
            return self._procs.get(session_id)

    def request_abort(self, session_id: str, grace_sec: float = 1.5) -> dict[str, Any]:
        with self._lock:
            entry = self._procs.get(session_id)
            if entry is None:
                return {"found": False, "state": "not_supervised", "terminated": False}
            if entry.state in ("aborted", "completed", "termination_failed"):
                return {
                    "found": True,
                    "state": entry.state,
                    "terminated": entry.state == "aborted",
                    "exit_code": entry.exit_code,
                }
            if entry.proc.poll() is not None:
                entry.exit_code = entry.proc.returncode
                entry.state = "completed"
                return {
                    "found": True,
                    "state": "completed",
                    "terminated": False,
                    "exit_code": entry.exit_code,
                }
            entry.abort_requested = True
            entry.state = "terminating"
            proc = entry.proc

        terminated, rc = terminate_process_tree(proc, grace_sec=grace_sec)
        if terminated:
            close_process_pipes(proc)
        with self._lock:
            entry.exit_code = rc
            if terminated:
                entry.state = "aborted"
            else:
                entry.state = "termination_failed"
            return {
                "found": True,
                "state": entry.state,
                "terminated": terminated,
                "exit_code": rc,
            }
