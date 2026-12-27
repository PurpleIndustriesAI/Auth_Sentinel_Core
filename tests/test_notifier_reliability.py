"""Regression tests for nonblocking, observable toast delivery."""
import logging
from types import SimpleNamespace

from auth_sentinel import app, notifier

REAL_SEND_WINDOWS_TOAST = notifier.send_windows_toast


class ImmediateThread:
    def __init__(self, target, daemon):
        self.target = target

    def start(self):
        self.target()


def test_toast_script_is_atomic_and_success_is_logged(tmp_path, monkeypatch, caplog):
    caplog.set_level("INFO", logger=notifier.log.name)
    script = tmp_path / "send_toast.ps1"
    monkeypatch.setattr(notifier, "_PS_SCRIPT", script)
    monkeypatch.setattr(notifier.sys, "platform", "win32")
    monkeypatch.setattr(notifier, "send_windows_toast", REAL_SEND_WINDOWS_TOAST)
    monkeypatch.setattr(notifier.threading, "Thread", ImmediateThread)
    calls = []

    def run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(notifier.subprocess, "run", run)
    notifier.send_windows_toast("title", "app", "target", "path", "advice")
    assert script.read_text(encoding="utf-8") == notifier._TOAST_PS1
    assert not list(tmp_path.glob("*.tmp"))
    assert calls[0][1]["capture_output"] is True
    assert calls[0][1]["timeout"] == 20
    assert "visual delivery is OS-policy dependent" in caplog.text


def test_toast_failure_is_logged_without_prompt_contents(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(notifier, "_PS_SCRIPT", tmp_path / "send_toast.ps1")
    monkeypatch.setattr(notifier.sys, "platform", "win32")
    monkeypatch.setattr(notifier, "send_windows_toast", REAL_SEND_WINDOWS_TOAST)
    monkeypatch.setattr(notifier.threading, "Thread", ImmediateThread)
    monkeypatch.setattr(notifier.subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=1, stdout="secret prompt must not be logged", stderr="WinRT unavailable"))

    notifier.send_windows_toast("private title", "private app", "private target", "private path", "advice")
    assert "exit 1" in caplog.text
    assert "WinRT unavailable" in caplog.text
    assert "private title" not in caplog.text
    assert "secret prompt" not in caplog.text


def test_operational_log_is_persistent_and_deduplicated(tmp_path, monkeypatch):
    monkeypatch.setattr(app.store, "data_dir", lambda: tmp_path)
    root_logger = logging.getLogger()
    before = list(root_logger.handlers)
    try:
        path = app.configure_file_logging()
        assert app.configure_file_logging() == path
        new_handlers = [h for h in root_logger.handlers if h not in before]
        assert len(new_handlers) == 1
        notifier.log.info("notification diagnostic test")
        new_handlers[0].flush()
        assert "notification diagnostic test" in path.read_text(encoding="utf-8")
    finally:
        for handler in root_logger.handlers[:]:
            if handler not in before:
                root_logger.removeHandler(handler)
                handler.close()


def test_default_notifies_only_via_toast_and_hud_is_toggleable(tmp_path, monkeypatch):
    monkeypatch.setattr(notifier.store, "data_dir", lambda: tmp_path)
    monkeypatch.setattr(notifier.sys, "platform", "win32")
    toast_calls = []
    tray_calls = []
    hud_calls = []
    monkeypatch.setattr(notifier, "play_chime", lambda: None)
    monkeypatch.setattr(notifier, "send_windows_toast", lambda **kw: toast_calls.append(kw) or True)

    fake_tray = SimpleNamespace(notify=lambda *a, **kw: tray_calls.append((a, kw)))
    fake_gui = SimpleNamespace(spawn_hud_alert=lambda alert: hud_calls.append(alert))
    sample = {"kind": "uac", "title": "Unlabeled admin request", "app": "explorer.exe"}

    # Default settings: toast only, no duplicate tray balloon, no HUD overlay
    assert notifier.store.load_settings()["hud_overlay"] is False
    notifier.notify_all_channels(sample, tray_icon=fake_tray, gui_app=fake_gui)
    assert len(toast_calls) == 1
    assert len(tray_calls) == 0
    assert len(hud_calls) == 0

    # Enabling hud_overlay in settings enables the HUD overlay alongside the single toast
    s = notifier.store.load_settings()
    s["hud_overlay"] = True
    notifier.store.save_settings(s)
    assert notifier.store.load_settings()["hud_overlay"] is True

    notifier.notify_all_channels(sample, tray_icon=fake_tray, gui_app=fake_gui)
    assert len(toast_calls) == 2
    assert len(tray_calls) == 0
    assert len(hud_calls) == 1



def test_toast_switch_keeps_alert_and_hud_channels(monkeypatch):
    from auth_sentinel import store

    calls = []
    monkeypatch.setattr(notifier.sys, "platform", "win32")
    monkeypatch.setattr(store, "load_settings", lambda: {"notify": True, "toast_notifications": False, "hud_overlay": True})
    monkeypatch.setattr(notifier, "play_chime", lambda: calls.append("chime"))
    monkeypatch.setattr(notifier, "send_windows_toast", lambda **kw: calls.append(kw) or True)

    class HUD:
        def spawn_hud_alert(self, alert):
            calls.append("hud")

    alert = {"app": "Example Browser", "publisher": "Example Vendor", "site": "example.com", "path": r"C:\Program Files\Example\browser.exe"}
    assert not notifier.notify_all_channels(alert, gui_app=HUD(), wait=True)
    assert calls == ["chime", "hud"]
    monkeypatch.setattr(store, "load_settings", lambda: {"notify": False, "toast_notifications": True})
    assert notifier.notify_all_channels(alert, wait=True)
    assert calls[-1]["app_info"] == "Example Browser [Example Vendor]"
    assert calls[-1]["target_info"] == "example.com"
    assert calls[-1]["path_info"] == alert["path"]
    assert not any(label in str(calls[-1]) for label in ("PROGRAM:", "TARGET / SITE:", "PATH:"))


def test_tray_toast_preference_is_persistent(tmp_path, monkeypatch):
    import json
    from types import SimpleNamespace
    from auth_sentinel import store

    monkeypatch.setattr(store, "data_dir", lambda: tmp_path)
    (tmp_path / "settings.json").write_text(json.dumps({"notify": False, "watch_uac": True, "hud_overlay": True}))
    saved = store.load_settings()
    assert not store.toast_enabled(saved)
    tray_updates = []
    value = [False]
    screen = object.__new__(app.AuthSentinelApp)
    screen.settings = saved
    screen.var_toast = SimpleNamespace(get=lambda: value[0], set=lambda flag: value.__setitem__(0, flag))
    screen.tray_icon = SimpleNamespace(update_menu=lambda: tray_updates.append(True))
    screen.root = SimpleNamespace(after=lambda delay, handler: handler())
    screen._toggle_tray_toast(None, None)
    reopened = store.load_settings()
    assert reopened["toast_notifications"] and reopened["watch_uac"] and reopened["hud_overlay"]
    assert not reopened["notify"] and tray_updates == [True]
