import json
import subprocess
import sys
import threading
import time
import uuid

import pytest

from auth_sentinel import lease, monitor, store


@pytest.fixture
def name(monkeypatch, tmp_path):
    n = "Local\\AuthSentinel.Test." + uuid.uuid4().hex
    monkeypatch.setattr(monitor.lease.Lease.__init__, "__defaults__", (n, tmp_path / "lock"))
    return n


def wait_for(check, seconds=8):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.05)
    return False


def make(monkeypatch, host, polls=lambda: []):
    m = monitor.Monitor(lambda a: None, interval=0.02, host=host)
    monkeypatch.setattr(m.procs, "poll", polls)
    monkeypatch.setattr(monitor.winevents, "read_recent", lambda *a: [])
    return m


def test_a_second_monitor_stands_by_and_takes_over(monkeypatch, name):
    first, second = make(monkeypatch, "one"), make(monkeypatch, "two")
    first.start()
    assert wait_for(lambda: lease.health().get("host") == "one")
    second.start()
    time.sleep(0.3)
    assert first.lease.held and not second.lease.held
    first.stop(); first.join(5)
    assert wait_for(lambda: lease.health().get("host") == "two") and lease.health()["watching"]
    second.stop(); second.join(5)
    assert not second.is_alive()


@pytest.mark.skipif(sys.platform != "win32", reason="named mutex")
def test_a_killed_watcher_frees_the_lease(name, tmp_path):
    code = f"import time;from auth_sentinel.lease import Lease;print(Lease({name!r}).take(),flush=True);time.sleep(60)"
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)
    assert p.stdout.readline().strip() == b"True"
    mine = lease.Lease(name)
    assert not mine.take()
    import psutil
    for c in psutil.Process(p.pid).children(recursive=True):
        c.kill()
    p.kill(); p.wait()
    assert wait_for(mine.take)
    mine.release()


def test_one_broken_source_does_not_blind_the_others(monkeypatch, name):
    seen = []
    m = make(monkeypatch, "x", lambda: [{"kind": "auth", "title": "t", "notify": False}])
    m.on_alert = lambda a: seen.append(a)

    def broken(*a):
        raise OSError("log service")
    monkeypatch.setattr(monitor.winevents, "read_recent", broken)
    m.start()
    assert wait_for(lambda: len(seen) > 3)
    m.stop(); m.join(5)
    rows = [r for r in store.recent(200) if r["kind"] == "monitor-error"]
    if sys.platform == "win32":
        assert sorted(r["source"] for r in rows) == ["firewall", "passkeys"]  # once each, not four times a second


def test_health_is_judged_by_the_last_sign_of_life():
    assert not lease.health()["watching"]
    lease.beat("tray", 1, {})
    assert lease.health()["watching"] and not lease.health(time.time() + 60)["watching"]
    lease.beat("tray", 1, {}, paused=True)
    assert not lease.health()["watching"]


def test_settings_and_log_move_out_of_appdata_once(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir(); (old / "settings.json").write_text("{}"); (old / "audit.jsonl").write_text("a\n")
    store._windows_dir(new, old)
    (new / "audit.jsonl").write_text("b\n")
    store._windows_dir(new, old)
    assert (new / "audit.jsonl").read_text() == "b\n" and (new / "settings.json").is_file()
