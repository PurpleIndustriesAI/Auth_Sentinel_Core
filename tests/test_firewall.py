from auth_sentinel import firewall, monitor
from auth_sentinel.winevents import parse_event_xml

EXE = r"C:\tools\server.exe"
SYS = r"C:\WINDOWS\System32\svchost.exe"


def ev(n, eid=2097, action="2", by=SYS, rule="TCP Query User{9AE2}" + EXE, direction="1", profiles="6", exe=EXE):
    return {"record_id": n, "event_id": eid, "data": {"RuleId": rule, "ApplicationPath": exe, "Direction": direction,
            "Action": action, "Profiles": profiles, "ModifyingApplication": by}}


def tracker():
    t = firewall.FirewallTracker(lambda p: {"pid": 7, "chain": []})
    t.prime([ev(1)])
    return t


def test_one_question_writes_two_rules_and_gives_one_alert():
    found = tracker().feed([ev(1), ev(2), ev(3, rule="UDP Query User{1}" + EXE)])
    assert [(f["what"], f["program"], f["networks"]) for f in found] == [("asked", EXE, "Private, Public")]


def test_the_answer_is_recorded_once():
    t = tracker()
    t.feed([ev(2)])
    assert [f["what"] for f in t.feed([ev(3, 2099, "3", r"C:\Windows\System32\dllhost.exe"), ev(4, 2099, "3", r"C:\Windows\System32\dllhost.exe")])] == ["allowed"]


def test_other_firewall_changes_are_not_questions():
    t = tracker()
    assert t.feed([ev(2, rule="{ABC}"), ev(3, direction="2"), ev(4, action="3"), ev(5, by=r"C:\x\setup.exe"), ev(6, exe="")]) == []


def test_events_from_before_the_start_are_not_reported():
    t = firewall.FirewallTracker(lambda p: {})
    assert t.feed([ev(1)]) == []
    assert len(t.feed([ev(1), ev(2)])) == 1


def test_a_cleared_log_does_not_blind_it():
    t = firewall.FirewallTracker(lambda p: {})
    t.prime([ev(900)])
    assert len(t.feed([ev(1)])) == 1


def test_real_event_fields_are_read():
    ns = "http://schemas.microsoft.com/win/2004/08/events/event"
    data = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in ev(5)["data"].items())
    got = parse_event_xml(f"<Event xmlns='{ns}'><System><EventID>2097</EventID><EventRecordID>5</EventRecordID></System><EventData>{data}</EventData></Event>")
    assert len(tracker().feed([got])) == 1


def test_alert_names_program_starter_and_the_safe_answer(monkeypatch):
    monkeypatch.setattr(monitor.requester, "describe_chain", lambda c: "chain")
    monkeypatch.setattr(monitor.signer, "publisher", lambda p: "")
    chain = [{"name": n, "exe": "", "pid": i} for i, n in enumerate(["agent.exe", "bash.exe", "server.exe"])]
    a = monitor.firewall_alert({"what": "asked", "program": EXE, "networks": "Private", "pid": 2, "chain": chain})
    assert a["app"] == "server.exe, started by agent.exe" and "agent.exe > bash.exe > server.exe" in a["detail"] and "Cancel" in a["detail"]
    assert monitor.firewall_alert({"what": "allowed", "program": EXE, "networks": "Private"})["notify"] is False


R = "v2.33|Action={}|Active={}|Dir={}|Protocol=6|{}App=C:\\Tools\\Server.exe|Name=x|"


def test_check_tells_whether_windows_will_ask():
    both = "Profile=Private|Profile=Public|"
    assert firewall.check(EXE, [])["windows_may_ask"]
    assert not firewall.check(EXE, [R.format("Allow", "TRUE", "In", both)])["windows_may_ask"]
    assert not firewall.check(EXE, [R.format("Block", "TRUE", "In", "")])["windows_may_ask"]
    assert firewall.check(EXE, [R.format("Allow", "TRUE", "In", "Profile=Private|")])["windows_may_ask"]
    assert firewall.check(EXE, [R.format("Allow", "FALSE", "In", both), R.format("Allow", "TRUE", "Out", both)])["windows_may_ask"]
    assert firewall.check(EXE, [R.format("Block", "TRUE", "In", both), R.format("Allow", "TRUE", "In", both)])["public"] == "block"
