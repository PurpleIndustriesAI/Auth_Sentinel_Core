"""Identify the app and website behind a Windows Security (CredentialUIBroker) prompt.

Read only. Only the static prompt text (for example "Brave is trying to verify
it's you so it can fill in your payment info") is read. Edit and password
fields are never read, so a PIN, password or code is never seen or stored.
"""
import ctypes
import ntpath
import os
import re
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional

VERIFY_RE = re.compile(
    r"^\s*(?P<app>[^\r\n]{1,60}?) is trying to (?:verify (?:that )?it['\u2019]?s you|sign in|confirm it['\u2019]?s you)"
    r"(?:[^\r\n]*? so (?:that )?it can (?P<purpose>[^\r\n]{1,120}?))?\s*\.?\s*$", re.I | re.M)
PURPOSES = [
    (re.compile(r"payment|card", re.I), "payment autofill"),
    (re.compile(r"password", re.I), "password autofill"),
    (re.compile(r"address", re.I), "address autofill"),
    (re.compile(r"passkey|sign in", re.I), "passkey sign in"),
]
_DIGITS = re.compile(r"\d{4,}")

_PS_PROMPT_TEXT = r"""param([long]$Hwnd)
$ProgressPreference = 'SilentlyContinue'
try {
    Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
    $root = [Windows.Automation.AutomationElement]::FromHandle([IntPtr]$Hwnd)
    $cond = New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::ControlTypeProperty, [Windows.Automation.ControlType]::Text)
    # Static text only. Edit and password fields are never read.
    foreach ($e in $root.FindAll([Windows.Automation.TreeScope]::Descendants, $cond)) {
        $n = [string]$e.Current.Name
        if ($n -and $n.Length -le 200 -and -not $e.Current.IsPassword) { [Console]::Out.WriteLine($n) }
    }
} catch { }
"""
_PS_SCRIPT: Optional[str] = None


def redact(text: str) -> str:
    """Remove digit runs that could be a code."""
    return _DIGITS.sub("<digits>", text or "")


def parse_prompt_text(lines: List[str]) -> Dict[str, str]:
    """App name, purpose and PIN flag from the static prompt text."""
    text = "\n".join(lines or [])
    out = {"app": "", "purpose": "", "pin": "", "sentence": ""}
    m = VERIFY_RE.search(text)
    if m:
        out["app"] = m.group("app").strip()
        raw = (m.group("purpose") or "").strip()
        out["sentence"] = redact(m.group(0).strip())[:200]
        for rx, name in PURPOSES:
            if raw and rx.search(raw):
                out["purpose"] = name
                break
        else:
            out["purpose"] = redact(raw)[:80]
    if re.search(r"\bPIN\b", text):
        out["pin"] = "yes"
    return out


def _ps_script() -> str:
    global _PS_SCRIPT
    if _PS_SCRIPT is None or not os.path.exists(_PS_SCRIPT):
        from . import store
        p = store.data_dir() / "read_prompt_text.ps1"
        try:
            if not p.exists() or p.read_text(encoding="utf-8") != _PS_PROMPT_TEXT:
                p.write_text(_PS_PROMPT_TEXT, encoding="utf-8")
        except OSError:
            pass
        _PS_SCRIPT = str(p)
    return _PS_SCRIPT


def prompt_text(hwnd: int, timeout: float = 5.0) -> List[str]:
    if sys.platform != "win32" or not hwnd:
        return []
    try:
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-WindowStyle", "Hidden", "-File", _ps_script(), "-Hwnd", str(int(hwnd))],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return []
    return [l.strip() for l in (r.stdout or b"").decode("utf-8", "replace").splitlines() if l.strip()][:30]


def _proc_info(pid: int) -> Dict[str, Any]:
    try:
        import psutil
        p = psutil.Process(pid)
        info: Dict[str, Any] = {"pid": pid, "name": p.name()}
        try:
            info["exe"] = p.exe()
        except Exception:
            info["exe"] = ""
        try:
            pp = p.parent()
            info["parent"] = f"{pp.name()} ({pp.pid})" if pp else ""
        except Exception:
            info["parent"] = ""
        return info
    except Exception:
        return {"pid": pid, "name": "", "exe": "", "parent": ""}


def dialog_windows(pid: int) -> List[Dict[str, Any]]:
    """Top level windows of the prompt process: class, title and owner window process."""
    if sys.platform != "win32" or not pid:
        return []
    from ctypes import wintypes
    user32 = ctypes.windll.user32
    rows: List[Dict[str, Any]] = []
    proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def cb(h, _l):
        p = wintypes.DWORD()
        user32.GetWindowThreadProcessId(h, ctypes.byref(p))
        if p.value == pid:
            n = user32.GetWindowTextLengthW(h)
            b = ctypes.create_unicode_buffer(max(n, 0) + 1)
            user32.GetWindowTextW(h, b, n + 1)
            c = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(h, c, 256)
            owner = user32.GetWindow(h, 4)  # GW_OWNER
            op = wintypes.DWORD()
            if owner:
                user32.GetWindowThreadProcessId(owner, ctypes.byref(op))
            rows.append({"hwnd": int(h), "title": b.value, "class": c.value,
                         "visible": bool(user32.IsWindowVisible(h)),
                         "owner_hwnd": int(owner or 0), "owner_pid": int(op.value)})
        return True
    user32.EnumWindows(proc(cb), 0)
    rows.sort(key=lambda r: (not r["visible"], not r["title"]))
    return rows


def _same_app(named: str, process_name: str, friendly: str) -> bool:
    n = (named or "").strip().lower()
    if not n:
        return False
    return n == (friendly or "").lower() or n in (process_name or "").lower() or (friendly or "").lower() in n


def identify(pid: int, candidate: Optional[Dict[str, Any]], friendly: Callable[[str], str],
             sites_for: Callable[[int], List[str]], publisher: Callable[[str], str],
             wait: float = 1.5, windows: Callable[[int], List[Dict]] = dialog_windows,
             texts: Callable[[int], List[str]] = prompt_text,
             proc_info: Callable[[int], Dict] = _proc_info) -> Dict[str, Any]:
    """Collect evidence for one prompt and give a confidence for the match.

    candidate is the browser or app window that was in front just before the
    prompt (hwnd, pid, name, exe, title). Nothing here clicks or types.
    """
    deadline = time.monotonic() + wait
    wins: List[Dict] = []
    while True:
        wins = windows(pid)
        if any(w["visible"] and w["title"] for w in wins) or time.monotonic() >= deadline:
            break
        time.sleep(0.15)
    win = wins[0] if wins else {}
    parsed = parse_prompt_text(texts(win.get("hwnd", 0)) if win.get("hwnd") else [])
    me = proc_info(pid)
    owner = proc_info(win["owner_pid"]) if win.get("owner_pid") and win.get("owner_pid") != pid else {}
    requester = owner if owner.get("name") else (candidate or {})
    req_name = requester.get("name", "")
    req_friendly = friendly(req_name) if req_name else ""
    evidence: List[str] = []
    reasons: List[str] = []
    if parsed["app"]:
        evidence.append("prompt text names the app")
    else:
        reasons.append("prompt text not readable or does not name an app")
    if owner.get("name"):
        evidence.append("dialog is owned by a window of the requester")
    elif candidate:
        evidence.append("requester window was in front just before the prompt")
    else:
        reasons.append("no owner window and no recent foreground window")
    match = _same_app(parsed["app"], req_name, req_friendly)
    if parsed["app"] and req_name and not match:
        reasons.append("app named in the prompt does not match the requester window")
    app = req_friendly or parsed["app"] or "Unknown requester"
    site, site_source = "", ""
    if requester.get("hwnd") or requester.get("owner_hwnd"):
        try:
            found = sites_for(requester.get("hwnd") or win.get("owner_hwnd"))
        except Exception:
            found = []
        if found:
            site, site_source = found[0], "browser address bar"
    if not site and requester.get("site"):
        site, site_source = requester["site"], requester.get("site_source", "window title")
    if not site:
        reasons.append("website not found")
    pub = publisher(requester.get("exe", "")) if requester.get("exe") else ""
    if parsed["app"] and match and site and site_source == "browser address bar":
        confidence = "high"
    elif parsed["app"] and match:
        confidence = "medium"
    elif req_name or parsed["app"]:
        confidence = "low"
    else:
        confidence = "none"
    return {
        "app": app, "named_app": parsed["app"], "purpose": parsed["purpose"], "pin": parsed["pin"],
        "prompt_sentence": parsed["sentence"], "process": req_name, "requester_pid": requester.get("pid"),
        "path": requester.get("exe", ""), "publisher": pub, "site": site, "website_source": site_source or "not found",
        "confidence": confidence, "verified": confidence == "high", "evidence": evidence, "unverified_reasons": reasons,
        "window_class": win.get("class", ""), "window_title": redact(win.get("title", "")),
        "host_process": me.get("name", ""), "host_pid": pid, "host_parent": me.get("parent", ""),
        "candidate_title": redact((candidate or {}).get("title", ""))[:200],
    }
