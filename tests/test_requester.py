"""Attribution of UAC requests: wrapper labels, parent chains, and signers."""
import time
from types import SimpleNamespace

import psutil
import pytest

from auth_sentinel import monitor, reporting, requester, store


class FakeProc:
    TABLE = {}

    def __init__(self, pid):
        if pid not in self.TABLE:
            raise psutil.NoSuchProcess(pid)
        self.pid = pid
        self._name, self._exe, self._ppid, self._cmd = self.TABLE[pid]

    def name(self):
        return self._name

    def exe(self):
        return self._exe

    def ppid(self):
        return self._ppid

    def cmdline(self):
        return self._cmd

    def create_time(self):
        return time.time()


@pytest.fixture
def tree(monkeypatch):
    FakeProc.TABLE = {
        10: ("explorer.exe", r"C:\Windows\explorer.exe", 4, []),
        20: ("claude.exe", r"C:\Apps\claude.exe", 10, []),
        30: ("bash.exe", r"C:\Git\bash.exe", 20, []),
        40: ("powershell.exe", r"C:\Windows\powershell.exe", 30, []),
        50: ("python.exe", r"C:\venv\python.exe", 40, []),
        51: ("python.exe", r"C:\base\python.exe", 50, []),
    }
    monkeypatch.setattr(requester, "_process", FakeProc)
    monkeypatch.setattr(requester, "signers", lambda paths: {p: f"signer of {p.rsplit(chr(92), 1)[-1]}" for p in paths})
    return FakeProc.TABLE


def test_label_is_parsed_from_wrapper_command_line():
    cmd = ["powershell.exe", "-NoProfile", "-File", r"C:\x.ps1", "-RequestedBy", "Claude Code | Fix GPU | Reset driver"]
    assert requester.parse_label(cmd) == {"app": "Claude Code", "session": "Fix GPU", "reason": "Reset driver"}


def test_label_parsing_is_case_insensitive_and_tolerates_missing_parts():
    assert requester.parse_label(["x", "-requestedby", "Codex"]) == {"app": "Codex", "session": "", "reason": ""}
    assert requester.parse_label(["powershell.exe", "-File", "a.ps1"]) is None
    assert requester.parse_label(["x", "-RequestedBy"]) is None


def test_parent_chain_runs_root_to_requester_and_skips_reporter_python(tree):
    chain = requester.parent_chain(51, skip_leading=("python.exe", "pythonw.exe"))
    assert [c["name"] for c in chain] == ["explorer.exe", "claude.exe", "bash.exe", "powershell.exe"]


def test_parent_chain_survives_cycles_and_missing_parents(tree):
    tree[60] = ("loop.exe", r"C:\loop.exe", 61, [])
    tree[61] = ("loop2.exe", r"C:\loop2.exe", 60, [])
    assert [c["name"] for c in requester.parent_chain(60)] == ["loop2.exe", "loop.exe"]
    assert requester.parent_chain(999) == []


def test_chain_text_names_each_image_and_its_signer(tree):
    text = requester.describe_chain(requester.parent_chain(40))
    assert text == ("explorer.exe [signer of explorer.exe] > claude.exe [signer of claude.exe] > "
                    "bash.exe [signer of bash.exe] > powershell.exe [signer of powershell.exe]")
    assert requester.describe_chain([]) == "an exited process"


def test_signer_results_are_cached(monkeypatch):
    calls = []
    monkeypatch.setattr(requester, "_query_signers", lambda paths: calls.append(list(paths)) or {p: "Microsoft Windows" for p in paths})
    requester._SIGNER_CACHE.clear()
    assert requester.signers([r"C:\a.exe", r"C:\a.exe"]) == {r"C:\a.exe": "Microsoft Windows"}
    requester.signers([r"C:\a.exe"])
    assert calls == [[r"C:\a.exe"]]


def test_failed_signer_lookups_are_retried(monkeypatch):
    answers = iter([{r"C:\a.exe": "signer unavailable"}, {r"C:\a.exe": "Microsoft Windows"}])
    monkeypatch.setattr(requester, "_query_signers", lambda paths: next(answers))
    requester._SIGNER_CACHE.clear()
    assert requester.signers([r"C:\a.exe"]) == {r"C:\a.exe": "signer unavailable"}
    assert requester.signers([r"C:\a.exe"]) == {r"C:\a.exe": "Microsoft Windows"}


def test_report_records_pending_declaration_with_requester_chain(tree, monkeypatch):
    monkeypatch.setattr(requester.os, "getpid", lambda: 51)
    reporting.report_request({"app": "Codex", "session": "S1", "reason": "Install driver", "script": r"C:\x.ps1"}, lambda e: None)
    pending = reporting.claim_pending()
    assert pending["app"] == "Codex" and pending["reason"] == "Install driver"
    assert [c["name"] for c in pending["chain"]] == ["explorer.exe", "claude.exe", "bash.exe", "powershell.exe"]
    assert reporting.claim_pending() is None, "a declaration is matched to one prompt only"


def test_stale_pending_declaration_is_not_matched(tree, monkeypatch):
    monkeypatch.setattr(requester.os, "getpid", lambda: 51)
    reporting.report_request({"app": "Codex", "session": "S1", "reason": "R", "script": r"C:\x.ps1"}, lambda e: None)
    assert reporting.claim_pending(now=time.time() + reporting.PENDING_MAX_AGE + 1) is None


def consent():
    return SimpleNamespace(pid=900, cmdline=lambda: (_ for _ in ()).throw(AssertionError("consent command line read")))


def test_labeled_prompt_names_app_session_reason_and_chain(tree, monkeypatch):
    monkeypatch.setattr(requester.os, "getpid", lambda: 51)
    reporting.report_request({"app": "Claude Code", "session": "Fix GPU", "reason": "Reset driver", "script": r"C:\x.ps1"}, lambda e: None)
    alert = monitor.ProcessPromptWatcher()._prompt_alert(consent(), "uac", "UAC Administrator Elevation")
    assert alert["app"] == "Claude Code"
    assert alert["session"] == "Fix GPU" and alert["reason"] == "Reset driver"
    assert "claude.exe [signer of claude.exe] > bash.exe" in alert["chain"]
    assert "Fix GPU" in alert["detail"] and "Reset driver" in alert["detail"]
    assert alert["publisher"] == "signer of claude.exe"
    assert "Unknown" not in str(alert)


def test_unlabeled_prompt_is_flagged_plainly(tree):
    watcher = monitor.ProcessPromptWatcher()
    watcher.recent = {40: time.time()}
    alert = watcher._prompt_alert(consent(), "uac", "UAC Administrator Elevation")
    assert alert["app"] == "Unlabeled request"
    assert alert["title"].startswith("Unlabeled admin request")
    assert "powershell.exe" in alert["detail"]
    assert "Unknown" not in str(alert)


def test_elevated_child_confirms_unlabeled_requester_chain(tree):
    tree[70] = ("powershell.exe", r"C:\Windows\powershell.exe", 40, ["powershell.exe", "-File", "evil.ps1"])
    watcher = monitor.ProcessPromptWatcher()
    watcher.is_elevated = lambda pid: pid == 70
    watcher.awaiting = [{"started": time.time() - 1, "ended": None, "snapshots": {}, "label": None}]
    alerts = watcher._check_elevated_children({70})
    assert len(alerts) == 1
    assert alerts[0]["title"] == "Unlabeled request from claude.exe > bash.exe > powershell.exe"
    assert alerts[0]["app"] == "Unlabeled request"
    assert "signer of powershell.exe" in alerts[0]["chain"]


def test_elevated_child_with_label_is_recorded_quietly(tree):
    tree[70] = ("powershell.exe", r"C:\Windows\powershell.exe", 40,
                ["powershell.exe", "-File", "a.ps1", "-RequestedBy", "Kimi | Daily | Repair"])
    watcher = monitor.ProcessPromptWatcher()
    watcher.is_elevated = lambda pid: pid == 70
    watcher.awaiting = [{"started": time.time() - 1, "ended": None, "snapshots": {}, "label": None}]
    alert = watcher._check_elevated_children({70})[0]
    assert (alert["app"], alert["session"], alert["reason"]) == ("Kimi", "Daily", "Repair")
    assert alert["notify"] is False
    assert watcher.awaiting == []


def test_requester_that_already_exited_uses_prompt_time_snapshot(tree):
    tree[70] = ("cmd.exe", r"C:\Windows\cmd.exe", 45, ["cmd.exe"])
    snapshot = requester.parent_chain(40) + [{"pid": 45, "name": "gone.exe", "exe": r"C:\gone.exe"}]
    watcher = monitor.ProcessPromptWatcher()
    watcher.is_elevated = lambda pid: pid == 70
    watcher.awaiting = [{"started": time.time() - 1, "ended": None, "snapshots": {45: snapshot}, "label": None}]
    alert = watcher._check_elevated_children({70})[0]
    assert alert["title"].endswith("powershell.exe > gone.exe")


def test_child_of_a_live_unreadable_system_parent_is_not_a_uac_request(tree, monkeypatch):
    tree[70] = ("powershell.exe", r"C:\Windows\powershell.exe", 40, ["powershell.exe"])
    monkeypatch.setattr(monitor.psutil, "pid_exists", lambda pid: True)
    watcher = monitor.ProcessPromptWatcher()
    watcher.is_elevated = lambda pid: True if pid == 70 else None
    watcher.awaiting = [{"started": time.time() - 1, "ended": None, "snapshots": {}, "label": None}]
    assert watcher._check_elevated_children({70}) == []
    assert len(watcher.awaiting) == 1


def test_non_elevated_children_are_ignored(tree):
    tree[70] = ("notepad.exe", r"C:\notepad.exe", 40, [])
    watcher = monitor.ProcessPromptWatcher()
    watcher.is_elevated = lambda pid: False
    watcher.awaiting = [{"started": time.time() - 1, "ended": None, "snapshots": {}, "label": None}]
    assert watcher._check_elevated_children({70}) == []
