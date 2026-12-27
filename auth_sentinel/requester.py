"""Who asked: wrapper labels, parent process chains, and Authenticode signers.

UAC sets an elevated process's parent to the process that requested elevation,
so the parent chain of a new elevated process names the real requester. The
label comes from Invoke-LabeledElevation.ps1, which passes
``-RequestedBy "App | Session | Reason"`` on the elevated command line.
"""
import base64
import ctypes
import json
import logging
import os
import subprocess
import sys
from typing import Dict, Iterable, List, Optional

import psutil

from .sanitize import clean

_process = psutil.Process
MAX_DEPTH = 10
# Ancestors above these are system plumbing, not part of who asked.
_ROOTS = {"services.exe", "wininit.exe", "winlogon.exe", "smss.exe", "system"}
_SIGNER_CACHE: Dict[str, str] = {}
_UNAVAILABLE = "signer unavailable"
log = logging.getLogger(__name__)

_SIGNER_PS1 = r"""
$ProgressPreference = 'SilentlyContinue'
$paths = $env:AUTHSENTINEL_SIGNER_PATHS | ConvertFrom-Json
$out = @{}
foreach ($item in $paths) {
    $p = [string] $item
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
        $name = if ($s.SignerCertificate) { $s.SignerCertificate.GetNameInfo('SimpleName', $false) } else { '' }
        $out[$p] = "$($s.Status)|$name"
    } catch { $out[$p] = 'Error|' }
}
$out | ConvertTo-Json -Compress
"""


def parse_label(cmdline: Iterable[str]) -> Optional[Dict[str, str]]:
    """Return app, session and reason from a ``-RequestedBy`` argument, if present."""
    args = list(cmdline or [])
    for i, arg in enumerate(args[:-1]):
        if arg.lower() == "-requestedby":
            parts = [clean(p, 240) for p in args[i + 1].split("|")]
            parts += [""] * (3 - len(parts))
            if parts[0]:
                return {"app": parts[0], "session": parts[1], "reason": " | ".join(parts[2:]).strip(" |")}
    return None


def parent_chain(pid: int, skip_leading: Iterable[str] = ()) -> List[Dict]:
    """Ancestors of ``pid`` including itself, ordered root first.

    ``skip_leading`` drops the starting process and its parents while their image
    names match, which removes the reporter's own interpreter (and a venv shim).
    """
    skip = {s.lower() for s in skip_leading}
    chain: List[Dict] = []
    seen = set()
    while pid and pid > 4 and pid not in seen and len(chain) < MAX_DEPTH:
        seen.add(pid)
        try:
            p = _process(pid)
            name = p.name()
            parent = p.ppid()
            try:
                exe = p.exe()
            except (psutil.AccessDenied, OSError):
                exe = ""
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            break
        if name.lower() in _ROOTS:
            break
        if not (skip and not chain and name.lower() in skip):
            skip = set()
            chain.append({"pid": pid, "name": clean(name, 80), "exe": clean(exe, 300)})
        pid = parent
    return list(reversed(chain))


def chain_names(chain: List[Dict], last: int = 0) -> str:
    names = [c["name"] for c in chain]
    return " > ".join(names[-last:] if last else names) or "an exited process"


def describe_chain(chain: List[Dict]) -> str:
    """``claude.exe [Anthropic, PBC] > powershell.exe [Microsoft Windows]``."""
    if not chain:
        return "an exited process"
    found = signers([c["exe"] for c in chain if c["exe"]])
    return " > ".join(f"{c['name']} [{found.get(c['exe'], 'image path unavailable')}]" for c in chain)


def signers(paths: Iterable[str]) -> Dict[str, str]:
    """Authenticode signer per image path, cached for the life of the process."""
    wanted = list(dict.fromkeys(p for p in paths if p))
    missing = [p for p in wanted if p not in _SIGNER_CACHE]
    fresh = _query_signers(missing) if missing else {}
    # A failed lookup (cold PowerShell start timing out) is retried next time.
    _SIGNER_CACHE.update({p: s for p, s in fresh.items() if s != _UNAVAILABLE})
    return {p: _SIGNER_CACHE.get(p) or fresh.get(p, _UNAVAILABLE) for p in wanted}


def _query_signers(paths: List[str]) -> Dict[str, str]:
    if sys.platform != "win32":
        return {p: "signature not checked on this platform" for p in paths}
    encoded = base64.b64encode(_SIGNER_PS1.encode("utf-16-le")).decode("ascii")
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
             "-EncodedCommand", encoded],
            env={**os.environ, "AUTHSENTINEL_SIGNER_PATHS": json.dumps(paths)},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        raw = json.loads(result.stdout or "{}")
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        log.warning("Signer lookup failed: %s", type(exc).__name__)
        return {p: _UNAVAILABLE for p in paths}
    out = {}
    for p in paths:
        status, _, name = str(raw.get(p, "Error|")).partition("|")
        if status == "Valid":
            out[p] = clean(name, 80) or "signed"
        elif status == "NotSigned":
            out[p] = "unsigned"
        elif status == "Error":
            out[p] = "signer unavailable"
        else:
            out[p] = clean(f"invalid signature: {status} {name}".strip(), 80)
    return out


def is_elevated(pid: int) -> Optional[bool]:
    """True for an elevated token, False for a standard one, None when unreadable
    (SYSTEM services and exited processes)."""
    if sys.platform != "win32":
        return None
    from ctypes import wintypes
    kernel32, advapi32 = ctypes.windll.kernel32, ctypes.windll.advapi32
    kernel32.OpenProcess.restype = wintypes.HANDLE
    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    token = wintypes.HANDLE()
    try:
        if not advapi32.OpenProcessToken(handle, 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
            return None
        value, size = wintypes.DWORD(), wintypes.DWORD()
        ok = advapi32.GetTokenInformation(token, 20, ctypes.byref(value), 4, ctypes.byref(size))  # TokenElevation
        kernel32.CloseHandle(token)
        return bool(value.value) if ok else None
    finally:
        kernel32.CloseHandle(handle)


def own_chain() -> List[Dict]:
    """Chain of the process that launched this reporter, without its Python."""
    return parent_chain(os.getpid(), skip_leading=("python.exe", "pythonw.exe"))
