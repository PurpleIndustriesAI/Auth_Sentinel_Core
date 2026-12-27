"""System tray app + notifications (same pystray look as the other crew apps)."""
import logging
import sys
import threading
from pathlib import Path

from . import __version__, store
from .monitor import Monitor

log = logging.getLogger(__name__)

try:
    import pystray
    from PIL import Image, ImageDraw
    HAS_TRAY = True
except ImportError:  # pragma: no cover
    HAS_TRAY = False


def _icon(state: str = "idle"):
    path = Path(__file__).resolve().parent.parent / 'assets' / 'auth-sentinel.ico'
    if path.is_file():
        return Image.open(path).convert('RGBA').resize((64, 64))
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse([4, 4, 60, 60], fill="#161b22", outline="#30363d", width=2)
    color = "#f85149" if state == "alert" else "#3fb950"
    d.rounded_rectangle([20, 28, 44, 48], radius=4, fill=color)          # lock body
    d.arc([22, 14, 42, 38], 180, 360, fill=color, width=4)               # shackle
    return img


class SentinelTray:
    def __init__(self):
        self.settings = store.load_settings()
        self.icon = None
        self.monitor = Monitor(self.on_alert)

    def on_alert(self, alert: dict) -> None:
        if not self.settings.get("notify", True) or self.icon is None:
            return
        try:
            self.icon.icon = _icon("alert")
            self.icon.notify(alert["detail"], alert["title"])
            threading.Timer(8.0, lambda: setattr(self.icon, "icon", _icon())).start()
        except Exception as exc:
            log.warning("notify failed: %s", exc)

    def _toggle(self, key):
        def fn(icon, item):
            self.settings[key] = not self.settings.get(key, True)
            store.save_settings(self.settings)
        return fn

    def _autostart_toggle(self, icon, item):
        from . import autostart
        autostart.set_enabled(not autostart.is_enabled())

    def _open_dashboard(self):
        try:
            import subprocess
            if getattr(sys, "frozen", False):
                subprocess.Popen([sys.executable], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                exe = sys.executable
                script = Path(__file__).resolve().parent.parent / "AuthSentinel.pyw"
                subprocess.Popen([exe, str(script)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as exc:
            log.warning("Could not open dashboard: %s", exc)

    def run(self) -> None:
        if not HAS_TRAY:
            raise SystemExit("pystray/Pillow missing: pip install -r requirements.txt")
        from . import autostart
        menu = pystray.Menu(
            pystray.MenuItem(f"AuthSentinel {__version__}", lambda i, t: self._open_dashboard(), default=True),
            pystray.MenuItem("Open Dashboard", lambda i, t: self._open_dashboard()),
            pystray.MenuItem("Notifications", self._toggle("notify"), checked=lambda i: self.settings.get("notify", True)),
            pystray.MenuItem("Start with system", self._autostart_toggle, checked=lambda i: autostart.is_enabled()),
            pystray.MenuItem("Open audit log folder", lambda i, t: _open(store.data_dir())),
            pystray.MenuItem("Quit", lambda i, t: (self.monitor.stop(), i.stop())),
        )
        self.icon = pystray.Icon("AuthSentinel", _icon(), "AuthSentinel: watching approvals", menu)
        self.monitor.start()
        self.icon.run(setup=lambda icon: (setattr(icon, "visible", True),
                                          icon.notify("Watching Windows Hello, UAC and credential prompts.", "AuthSentinel active")))


def _open(path) -> None:
    import os, subprocess
    if sys.platform == "win32":
        os.startfile(str(path))  # noqa: S606
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])
