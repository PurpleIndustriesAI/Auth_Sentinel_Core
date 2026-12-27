"""Multi-channel notification engine for AuthSentinel.

Best-effort notifications; secure desktop and OS restrictions can hide alerts:
1. Native Windows WinRT Toast Notifications with full details (App, Publisher, Origin, Path, Advice)
2. Floating On-Screen HUD Alert Card (Topmost, non-focus-stealing, dark theme)
3. Audible security chime (winsound on Windows, terminal bell / alert on macOS/Linux)
4. System Tray balloon notification via pystray (if active)
5. macOS (osascript) and Linux (notify-send) native notifications
"""
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional

from . import store
from .sanitize import clean

log = logging.getLogger(__name__)

# Cache powershell script path
_PS_SCRIPT = store.data_dir() / "send_toast.ps1"

_TOAST_PS1 = r"""param(
    [string]$Title,
    [string]$AppInfo,
    [string]$TargetInfo,
    [string]$PathInfo,
    [string]$Advice
)

try {
    [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
    $template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
    $textNodes = $template.GetElementsByTagName("text")
    $textNodes.Item(0).InnerText = $Title

    $body = "$AppInfo`n$TargetInfo`n$PathInfo`n$Advice"
    if ($body.Length -gt 800) { $body = $body.Substring(0, 797) + "..." }
    $textNodes.Item(1).InnerText = $body

    $toast = [Windows.UI.Notifications.ToastNotification]::new($template)
    # No expiry is set: the toast stays in Notification Center until the user dismisses it.

    $appId = "PurpleIndustriesAI.AuthSentinel"
    $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId)
    if ($notifier.Setting -ne [Windows.UI.Notifications.NotificationSetting]::Enabled) {
        throw ("AuthSentinel notifications are unavailable: " + $notifier.Setting)
    }
    $notifier.Show($toast)
} catch {
    # Exit nonzero so the Python worker records the notification failure.
    Write-Error ("WinRT toast unavailable: " + $_.Exception.Message)
    exit 1
}
"""


def _ensure_toast_script() -> Path:
    """Atomically install or upgrade the fixed local toast helper."""
    try:
        if _PS_SCRIPT.exists() and _PS_SCRIPT.read_text(encoding="utf-8") == _TOAST_PS1:
            return _PS_SCRIPT
    except OSError:
        pass
    temporary = _PS_SCRIPT.with_name(f"send_toast.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        temporary.write_text(_TOAST_PS1, encoding="utf-8")
        os.replace(temporary, _PS_SCRIPT)
    finally:
        temporary.unlink(missing_ok=True)
    return _PS_SCRIPT


def play_chime() -> None:
    """Audible security alert so user looks up before typing PIN or biometric."""
    try:
        if sys.platform == "win32":
            import winsound
            winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
        else:
            sys.stdout.write("\a")
            sys.stdout.flush()
    except Exception:
        pass


def send_windows_toast(title: str, app_info: str, target_info: str, path_info: str, advice: str,
                       wait: bool = False):
    """Invoke the native toast command, optionally waiting for its exit status.

    Process success is logged separately from visual delivery: secure-desktop
    policy and Focus Assist can still suppress what the user actually sees.
    Prompt text is passed to Windows but never copied into application logs.
    """
    if sys.platform != "win32":
        return True

    def _run():
        try:
            ps_script = _ensure_toast_script()
            cmd = [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy", "Bypass",
                "-WindowStyle", "Hidden",
                "-File", str(ps_script),
                "-Title", clean(title, 80),
                "-AppInfo", clean(app_info, 120),
                "-TargetInfo", clean(target_info, 140),
                "-PathInfo", clean(path_info, 160),
                "-Advice", clean(advice, 120),
            ]
            flags = 0x08000000 if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=20,
                                    creationflags=flags)
            if result.returncode:
                detail = clean(result.stderr or "no diagnostic output", 500)
                log.error("Native WinRT toast command failed (exit %s): %s",
                          result.returncode, detail)
                return False
            log.info("Native WinRT toast command completed; visual delivery is OS-policy dependent")
            return True
        except Exception as exc:
            log.error("Native WinRT toast failed: %s", exc)
            return False

    if wait:
        return _run()
    threading.Thread(target=_run, daemon=True).start()
    return None


def send_unix_toast(title: str, message: str) -> None:
    """Send desktop notification on macOS or Linux."""
    def _run():
        try:
            if sys.platform == "darwin":
                escape = lambda text: text.replace('\\', '\\\\').replace('"', '\\"').replace('\n', ' ')
                script = f'display notification "{escape(message)}" with title "{escape(title)}" sound name "Glass"'
                subprocess.Popen(["osascript", "-e", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            elif sys.platform.startswith("linux"):
                subprocess.Popen(["notify-send", "-u", "critical", "-a", "AuthSentinel", title, message],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as exc:
            log.debug("Unix notification failed: %s", exc)

    threading.Thread(target=_run, daemon=True).start()


def notify_all_channels(alert: Dict[str, Any], tray_icon=None, gui_app=None, wait: bool = False):
    """Dispatch alert channels and optionally return toast command status."""
    settings = store.load_settings()

    # Extract declared forensic fields
    kind = alert.get("kind", "auth").upper()
    title = alert.get("title", f"AuthSentinel: {kind} Approval Request")
    app_name = alert.get("app") or alert.get("requester") or "Unknown Application"
    publisher = alert.get("publisher") or "Publisher not available"
    site = alert.get("site") or "-"
    path = alert.get("path") or ""
    detail = alert.get("detail", "")

    app_line = f"{app_name} [{publisher}]"
    target_line = site if site != "-" else detail
    path_line = path
    advice = "⚠️ CAUTION: Only approve if you just initiated this action!"

    # 1. Play audible security chime
    if settings.get("notify", True):
        play_chime()

    # 2. Native toast. Only the labeled elevation path waits for command status.
    toast_result = False
    should_toast = store.toast_enabled(settings)
    if should_toast and sys.platform == "win32":
        toast_result = send_windows_toast(
            title=f"🛡️ {title}",
            app_info=app_line,
            target_info=target_line,
            path_info=path_line,
            advice=advice,
            wait=wait,
        )
    elif should_toast:
        full_msg = f"{app_line}\n{target_line}\n{advice}"
        send_unix_toast(f"🛡️ {title}", full_msg)
        toast_result = True

    # 3. Floating On-Screen HUD Window (only when explicitly enabled in settings)
    if settings.get("notify", True) and settings.get("hud_overlay", False) and gui_app and hasattr(gui_app, "spawn_hud_alert"):
        try:
            gui_app.spawn_hud_alert(alert)
        except Exception as exc:
            log.debug("HUD spawn failed: %s", exc)
    return toast_result if wait else None
