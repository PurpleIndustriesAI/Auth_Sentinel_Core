"""Read only browser address bar reader through UI Automation (hidden PowerShell).

Returns the host and path of the active tab of one browser window. Query
strings, fragments and credentials are dropped and never returned or logged.
"""
import ctypes
import os
import re
import subprocess
import sys
from typing import Dict, List, Optional
from urllib.parse import urlsplit

_HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def safe_site(url: str) -> str:
    """host plus path only. Drops scheme, user info, query and fragment."""
    url = (url or "").strip()
    if not url:
        return ""
    if "://" not in url:
        url = "https://" + url
    try:
        s = urlsplit(url)
    except ValueError:
        return ""
    host = (s.hostname or "").lower()
    if not host or " " in url or not _HOST_RE.match(host):
        return ""
    path = s.path or ""
    if path == "/":
        path = ""
    return host + path


_PS_ADDRESS_BAR = r"""param([long]$Hwnd)
$ProgressPreference = 'SilentlyContinue'
try {
    Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
    $root = [Windows.Automation.AutomationElement]::FromHandle([IntPtr]$Hwnd)
    $cond = New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::ControlTypeProperty, [Windows.Automation.ControlType]::Edit)
    foreach ($e in $root.FindAll([Windows.Automation.TreeScope]::Descendants, $cond)) {
        if ($e.Current.Name -eq 'Address and search bar') {
            try {
                # Print host and path only. Query, fragment and user info stay in this process.
                $u = $null
                $v = [string]$e.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).Current.Value
                if ($v -notmatch '^[a-z][a-z0-9+.-]*://') { $v = 'https://' + $v }
                if ([uri]::TryCreate($v, [UriKind]::Absolute, [ref]$u) -and $u.Host) {
                    [Console]::Out.WriteLine($u.Host + $u.AbsolutePath)
                }
            } catch { }
        }
    }
} catch { }
"""
_PS_SCRIPT = None


def _ps_script() -> str:
    """Fixed helper script in the Auth Sentinel data folder (hidden PowerShell)."""
    global _PS_SCRIPT
    if _PS_SCRIPT is None or not os.path.exists(_PS_SCRIPT):
        from . import store
        p = store.data_dir() / "read_address_bar.ps1"
        try:
            if not p.exists() or p.read_text(encoding="utf-8") != _PS_ADDRESS_BAR:
                p.write_text(_PS_ADDRESS_BAR, encoding="utf-8")
        except OSError:
            pass
        _PS_SCRIPT = str(p)
    return _PS_SCRIPT


def address_bar_sites(hwnd: int, timeout: float = 6.0) -> List[str]:
    """Sites shown in the address bar of one top level browser window (read only)."""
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
    out = []
    for line in (r.stdout or b"").decode("utf-8", "replace").splitlines():
        site = safe_site(line)
        if site and site not in out:
            out.append(site)
    return out


def browser_windows(pid: Optional[int] = None) -> List[Dict]:
    """Visible top level windows (hwnd, pid, title), optionally for one process."""
    if sys.platform != "win32":
        return []
    user32 = ctypes.windll.user32
    rows: List[Dict] = []
    proc = ctypes.WINFUNCTYPE(ctypes.wintypes.BOOL, ctypes.wintypes.HWND, ctypes.wintypes.LPARAM)

    def cb(h, _l):
        if user32.IsWindowVisible(h):
            p = ctypes.wintypes.DWORD()
            user32.GetWindowThreadProcessId(h, ctypes.byref(p))
            if pid is None or p.value == pid:
                n = user32.GetWindowTextLengthW(h)
                if n:
                    b = ctypes.create_unicode_buffer(n + 1)
                    user32.GetWindowTextW(h, b, n + 1)
                    rows.append({"hwnd": int(h), "pid": p.value, "title": b.value})
        return True
    user32.EnumWindows(proc(cb), 0)
    return rows


def site_for_window_title(title: str, pid: Optional[int] = None) -> Dict[str, str]:
    """Find the browser window with this title and read its address bar.

    Returns {"site": ..., "source": ...}. Empty site when not found or ambiguous.
    """
    wins = [w for w in browser_windows(pid) if w["title"] == title]
    if len(wins) != 1:
        # Same title in two windows of one process: use it only if both agree.
        sites = {s for w in wins for s in address_bar_sites(w["hwnd"])}
        if len(sites) == 1:
            return {"site": sites.pop(), "source": "browser address bar"}
        return {"site": "", "source": ""}
    sites = address_bar_sites(wins[0]["hwnd"])
    if sites:
        return {"site": sites[0], "source": "browser address bar"}
    return {"site": "", "source": ""}
