"""Multi-monitor detection and gaming-safe side display positioning for AuthSentinel.

Protects primary displays during fullscreen gaming (e.g. Escape from Tarkov, CS2, etc.)
by automatically launching on auxiliary / side displays.
"""
import ctypes
import logging
import sys
from typing import Tuple

log = logging.getLogger(__name__)


def is_gaming_active() -> bool:
    """Check if common game processes are active."""
    if sys.platform != "win32":
        return False
    try:
        import subprocess
        out = subprocess.check_output(
            ["tasklist", "/fi", "STATUS eq RUNNING", "/fo", "CSV", "/nh"],
            text=True, timeout=2, creationflags=0x08000000
        ).lower()
        game_signatures = ["escapefromtarkov.exe", "tarkov.exe", "cs2.exe", "steam.exe", "dota2.exe", "valorant.exe"]
        for sig in game_signatures:
            if sig in out:
                return True
    except Exception:
        pass
    return False


def foreground_covers_monitor() -> bool:
    """True when the foreground window fills its whole monitor (borderless full screen games)."""
    if sys.platform != "win32":
        return False
    from ctypes import wintypes
    user32 = ctypes.windll.user32
    user32.GetForegroundWindow.restype = wintypes.HWND
    hwnd = user32.GetForegroundWindow()
    if not hwnd or hwnd in (user32.GetDesktopWindow(), user32.GetShellWindow()):
        return False
    cls = ctypes.create_unicode_buffer(64)
    user32.GetClassNameW(hwnd, cls, 64)
    if cls.value in ("Progman", "WorkerW", "Shell_TrayWnd"):
        return False

    class MONITORINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT),
                    ("rcWork", wintypes.RECT), ("dwFlags", wintypes.DWORD)]

    rect, info = wintypes.RECT(), MONITORINFO()
    info.cbSize = ctypes.sizeof(MONITORINFO)
    user32.MonitorFromWindow.restype = wintypes.HANDLE
    monitor = user32.MonitorFromWindow(hwnd, 2)  # MONITOR_DEFAULTTONEAREST
    if not user32.GetWindowRect(hwnd, ctypes.byref(rect)) or not user32.GetMonitorInfoW(monitor, ctypes.byref(info)):
        return False
    m = info.rcMonitor
    return rect.left <= m.left and rect.top <= m.top and rect.right >= m.right and rect.bottom >= m.bottom


def get_side_display_position(width: int = 960, height: int = 680) -> Tuple[int, int, int, int]:
    """Calculate window bounds (w, h, x, y) targeting a side monitor."""
    if sys.platform != "win32":
        return width, height, 40, 40

    try:
        from ctypes import wintypes

        class RECT(ctypes.Structure):
            _fields_ = [
                ("left", ctypes.c_long),
                ("top", ctypes.c_long),
                ("right", ctypes.c_long),
                ("bottom", ctypes.c_long),
            ]

        class MONITORINFOEXW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("rcMonitor", RECT),
                ("rcWork", RECT),
                ("dwFlags", wintypes.DWORD),
                ("szDevice", wintypes.WCHAR * 32),
            ]

        MONITORINFOF_PRIMARY = 1
        monitors = []

        def _cb(hMonitor, hdcMonitor, lprcMonitor, dwData):
            info = MONITORINFOEXW()
            info.cbSize = ctypes.sizeof(MONITORINFOEXW)
            ctypes.windll.user32.GetMonitorInfoW(hMonitor, ctypes.byref(info))
            is_primary = bool(info.dwFlags & MONITORINFOF_PRIMARY)
            monitors.append({
                "primary": is_primary,
                "left": info.rcWork.left,
                "top": info.rcWork.top,
                "width": info.rcWork.right - info.rcWork.left,
                "height": info.rcWork.bottom - info.rcWork.top,
            })
            return True

        MONITORENUMPROC = ctypes.WINFUNCTYPE(
            ctypes.c_bool, wintypes.HMONITOR, wintypes.HDC, ctypes.c_void_p, wintypes.LPARAM
        )
        ctypes.windll.user32.EnumDisplayMonitors(None, None, MONITORENUMPROC(_cb), 0)

        side_monitors = [m for m in monitors if not m["primary"]]
        if side_monitors:
            left_monitors = [m for m in side_monitors if m["left"] < 0]
            chosen = left_monitors[0] if left_monitors else side_monitors[0]
            target_w = min(width, max(750, chosen["width"] - 40))
            target_h = min(height, max(550, chosen["height"] - 100))
            target_x = chosen["left"] + max(20, (chosen["width"] - target_w) // 2)
            target_y = chosen["top"] + max(40, (chosen["height"] - target_h) // 3)
            return target_w, target_h, target_x, target_y

        if monitors:
            m = monitors[0]
            target_w = min(width, m["width"] - 80)
            target_h = min(height, m["height"] - 80)
            target_x = max(40, (m["width"] - target_w) // 2)
            target_y = max(40, (m["height"] - target_h) // 2)
            return target_w, target_h, target_x, target_y
    except Exception as exc:
        log.warning("Could not calculate side display geometry: %s", exc)

    return width, height, 40, 40
