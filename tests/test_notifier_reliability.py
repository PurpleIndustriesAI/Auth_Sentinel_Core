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
