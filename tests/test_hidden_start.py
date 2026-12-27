import sys

from auth_sentinel import app


def test_tray_start_withdraws_before_widget_construction(monkeypatch):
    events = []

    class Root:
        def withdraw(self):
            events.append("withdraw")

        def mainloop(self):
            events.append("mainloop")

    class App:
        def __init__(self, root):
            events.append("construct")

    monkeypatch.setattr(app.tk, "Tk", Root)
    monkeypatch.setattr(app, "AuthSentinelApp", App)
    monkeypatch.setattr(app, "acquire_single_instance", lambda: True)
    monkeypatch.setattr(app, "enable_high_dpi", lambda: None)
    monkeypatch.setattr(sys, "argv", ["auth_sentinel", "--tray"])
    app.main()
    assert events == ["withdraw", "construct", "mainloop"]


def test_second_tray_instance_exits_without_building_a_window(monkeypatch):
    built = []
    monkeypatch.setattr(app, "acquire_single_instance", lambda: False)
    monkeypatch.setattr(app.tk, "Tk", lambda: built.append("tk"))
    monkeypatch.setattr(app, "enable_high_dpi", lambda: None)
    monkeypatch.setattr(sys, "argv", ["auth_sentinel", "--tray"])
    app.main()
    assert built == []


def test_hud_is_skipped_while_a_full_screen_game_runs(monkeypatch):
    from types import SimpleNamespace
    created = []
    monkeypatch.setattr(app, "fullscreen_app_active", lambda: True)
    monkeypatch.setattr(app.tk, "Toplevel", lambda *a, **k: created.append(a))
    fake = SimpleNamespace(settings={"notify": True}, root=None)
    app.AuthSentinelApp.spawn_hud_alert(fake, {"kind": "uac", "title": "t"})
    assert created == []


def test_quiet_alerts_do_not_spawn_a_hud(monkeypatch):
    from types import SimpleNamespace
    scheduled = []
    root = SimpleNamespace(after=lambda delay, fn, *args: scheduled.append(fn))
    fake = SimpleNamespace(settings={"notify": True}, root=root, _insert_alert=object(),
                           spawn_hud_alert=object())
    app.AuthSentinelApp.on_new_alert(fake, {"kind": "uac-approved", "notify": False})
    assert scheduled == [fake._insert_alert]
