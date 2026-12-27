"""Start-on-login for Windows (HKCU Run), macOS (LaunchAgent), Linux (autostart .desktop)."""
import sys
from pathlib import Path

APP = "AuthSentinel"


def _cmd() -> str:
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --tray'
    root = Path(__file__).resolve().parent.parent
    dist_exe = root / "dist" / "AuthSentinel" / "AuthSentinel.exe"
    if dist_exe.exists():
        return f'"{dist_exe}" --tray'
    exe = Path(sys.executable)
    if sys.platform == "win32" and (exe.parent / "pythonw.exe").exists():
        exe = exe.parent / "pythonw.exe"
    return f'"{exe}" -m auth_sentinel --tray'


def _paths():
    home = Path.home()
    return (home / "Library/LaunchAgents/io.github.purpleindustriesai.authsentinel.plist",
            home / ".config/autostart/auth-sentinel.desktop")


def is_enabled() -> bool:
    if sys.platform == "win32":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
                return bool(winreg.QueryValueEx(k, APP)[0])
        except OSError:
            return False
    plist, desktop = _paths()
    return (plist if sys.platform == "darwin" else desktop).exists()


def set_enabled(on: bool) -> None:
    if sys.platform == "win32":
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE) as k:
            if on:
                winreg.SetValueEx(k, APP, 0, winreg.REG_SZ, _cmd())
            else:
                try:
                    winreg.DeleteValue(k, APP)
                except OSError:
                    pass
        return
    plist, desktop = _paths()
    target = plist if sys.platform == "darwin" else desktop
    if not on:
        target.unlink(missing_ok=True)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    cmd = _cmd()
    if sys.platform == "darwin":
        args = "".join(f"<string>{a}</string>" for a in cmd.replace('"', "").split(" -m ")[0:1] + (["-m", "auth_sentinel", "--tray"] if "-m" in cmd else ["--tray"]))
        target.write_text(f'<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>io.github.purpleindustriesai.authsentinel</string>'
                          f'<key>ProgramArguments</key><array>{args}</array><key>RunAtLoad</key><true/></dict></plist>', "utf-8")
    else:
        target.write_text(f"[Desktop Entry]\nType=Application\nName=AuthSentinel\nExec={cmd}\nX-GNOME-Autostart-enabled=true\n", "utf-8")
