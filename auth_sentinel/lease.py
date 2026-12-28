"""One watcher at a time, and a sign of life from it.

The tray app, Command Core and a terminal can all host the monitor. The first one holds the lease and watches;
the others stand by and take over within seconds when it ends, also after a crash. So there is no gap and no
double alert.
"""
import ctypes
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

from . import __version__, store

NAME = "Local\\PurpleIndustriesAI.AuthSentinel.Monitor"
FRESH = 20.0
_WAIT_OBJECT_0, _WAIT_ABANDONED = 0, 0x80


class Lease:
    """Belongs to the thread that took it. Windows frees it when that thread or its process ends."""

    def __init__(self, name: str = NAME, path: Optional[Path] = None):
        self.name, self.path = name, path
        self.handle: Any = None
        self.held = False

    def take(self) -> bool:
        if self.held:
            return True
        if sys.platform == "win32":
            k = ctypes.WinDLL("kernel32", use_last_error=True)
            k.CreateMutexW.restype = ctypes.c_void_p
            k.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            if not self.handle:
                self.handle = k.CreateMutexW(None, False, self.name)
            self.held = bool(self.handle) and k.WaitForSingleObject(self.handle, 0) in (_WAIT_OBJECT_0, _WAIT_ABANDONED)
        else:
            import fcntl
            if not self.handle:
                self.handle = open(self.path or store.data_dir() / "monitor.lock", "w")
            try:
                fcntl.flock(self.handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.held = True
            except OSError:
                self.held = False
        return self.held

    def release(self) -> None:
        if not self.handle:
            return
        if sys.platform == "win32":
            k = ctypes.WinDLL("kernel32", use_last_error=True)
            k.ReleaseMutex.argtypes = k.CloseHandle.argtypes = [ctypes.c_void_p]
            if self.held:
                k.ReleaseMutex(self.handle)
            k.CloseHandle(self.handle)
        else:
            self.handle.close()
        self.handle, self.held = None, False


def beat(host: str, started: float, errors: Dict[str, str], paused: bool = False) -> None:
    path = store.data_dir() / "monitor.json"
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    try:
        tmp.write_text(json.dumps({"pid": os.getpid(), "host": host, "version": __version__, "at": time.time(),
                                   "started": started, "paused": paused, "errors": errors}), "utf-8")
        os.replace(tmp, path)
    except OSError:
        tmp.unlink(missing_ok=True)


def health(now: Optional[float] = None) -> Dict[str, Any]:
    """Is anything watching right now? Judged by the last sign of life, not by a setting."""
    try:
        d = json.loads((store.data_dir() / "monitor.json").read_text("utf-8"))
        age = (now or time.time()) - float(d["at"])
    except (OSError, ValueError, KeyError, TypeError):
        return {"watching": False, "why": "The monitor has not run yet on this account."}
    out = {"watching": -5 <= age <= FRESH and not d.get("paused"), "host": d.get("host", ""), "pid": d.get("pid"),
           "version": d.get("version", ""), "last_sign_seconds": round(age, 1), "errors": d.get("errors") or {}}
    if not out["watching"]:
        out["why"] = "The monitor is paused." if d.get("paused") and age <= FRESH else "The monitor stopped."
    return out
