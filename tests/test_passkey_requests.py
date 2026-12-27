"""Passkey and passcode requests are their own record types with source app and website.

The WebAuthn sequence below is the metadata Windows logged in
Microsoft-Windows-WebAuthN/Operational when Brave on
secure.example.com opened "Sign in with a passkey" with a phone QR code.
"""
from auth_sentinel import monitor

T = "{11111111-1111-4111-8111-111111111111}"
OTHER = "{22222222-2222-4222-8222-222222222222}"
BRAVE = r"C:\Users\someone\AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe"
SEQ = [
    {"record_id": 1072, "event_id": 2100, "data": {"Command": "GetAllPlatformCredentials", "TransactionId": OTHER}},
    {"record_id": 1073, "event_id": 1070, "data": {}},
    {"record_id": 1074, "event_id": 2102, "data": {"Command": "GetAllPlatformCredentials", "TransactionId": OTHER}},
    {"record_id": 1075, "event_id": 1003, "data": {"TransactionId": T}},
    {"record_id": 1076, "event_id": 1103, "data": {"TransactionId": T, "RpId": "secure.example.com"}},
    {"record_id": 1077, "event_id": 2100, "data": {"Command": "WebAuthN", "TransactionId": T}},
    {"record_id": 1078, "event_id": 2106, "data": {}},
    {"record_id": 1080, "event_id": 2106, "data": {"ImageName": BRAVE}},
    {"record_id": 1082, "event_id": 2106, "data": {"Application": "brave.exe"}},
    {"record_id": 1084, "event_id": 2100, "data": {"Command": "CreateTicket", "TransactionId": T}},
    {"record_id": 1087, "event_id": 2100, "data": {"Command": "GetAssertion", "TransactionId": T}},
    {"record_id": 1089, "event_id": 2334, "data": {"TransactionId": T}},
    {"record_id": 1090, "event_id": 2335, "data": {"TransactionId": T, "Action": "QR"}},
    {"record_id": 1103, "event_id": 1004, "data": {"TransactionId": T}},
]


def _tracker():
    t = monitor.WebAuthnTracker()
    t.prime([{"record_id": 1071, "event_id": 1070, "data": {}}])
    return t


def test_start_logged_before_context_still_names_brave_and_site():
    t = _tracker()
    assert t.feed(SEQ[:4]) == []          # start seen, app and RP not logged yet
    assert t.active_passkey() is not None
    alerts = t.feed(SEQ[4:10])
    assert len(alerts) == 1
    a = alerts[0]
    assert a["kind"] == "passkey" and a["request_type"] == "passkey"
    assert a["app"] == "Brave" and a["process"] == "brave.exe" and a["path"] == BRAVE
    assert a["site"] == "secure.example.com" and a["website_source"] == "WebAuthn log RP ID"
    assert a["title"] == "Passkey request from Brave"
    end = t.feed(SEQ[10:])
    assert [e["kind"] for e in end] == ["webauthn-result"]
    assert "secure.example.com" in end[0]["detail"] and "phone QR code" in end[0]["detail"]
    assert t.active_passkey() is None


def test_whole_sequence_in_one_poll_gives_one_passkey_alert():
    alerts = _tracker().feed(SEQ)
    kinds = [a["kind"] for a in alerts]
    assert kinds == ["passkey", "webauthn-result"]
    assert alerts[0]["site"] == "secure.example.com" and alerts[0]["app"] == "Brave"


def test_missing_context_times_out_with_unknowns(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(monitor.time, "monotonic", lambda: clock[0])
    t = _tracker()
    assert t.feed([{"record_id": 1072, "event_id": 1003, "data": {"TransactionId": "x"}}]) == []
    clock[0] += 2.5
    alerts = t.feed([])
    assert len(alerts) == 1 and alerts[0]["app"] == "Unknown requester" and alerts[0]["site"] == "Unknown website"


def test_window_title_is_website_fallback():
    t = _tracker()
    t.fg_lookup = lambda image: {"title": "Sign in | Example.com - Brave"}
    seq = [e for e in SEQ if e["record_id"] != 1076]
    a = t.feed(seq)[0]
    assert a["site"] == "example.com" and a["website_source"] == "browser window title"


def test_credential_dialog_during_passkey_is_typed_passkey_not_admin():
    m = monitor.Monitor(lambda a: None)
    m.web = _tracker()
    m.web.feed(SEQ[:10])
    credui = monitor.make_alert("credui", "Windows Security Credential Prompt", "x", level="approval", consent_pid=1)
    a = m._passkey_dialog(credui)
    assert a["kind"] == "passkey" and a["app"] == "Brave" and a["site"] == "secure.example.com"
    assert a["notify"] is False
    uac = monitor.make_alert("uac", "Admin request", "x")
    assert m._passkey_dialog(uac)["kind"] == "uac"


def test_credential_dialog_without_passkey_stays_credui():
    m = monitor.Monitor(lambda a: None)
    m.web = _tracker()
    a = m._passkey_dialog(monitor.make_alert("credui", "Windows Security Credential Prompt", "x"))
    assert a["kind"] == "credui"


def test_browser_code_page_is_passcode_request():
    w = monitor.ProcessPromptWatcher()
    w.primed = True
    fg = {"pid": 10, "name": "brave.exe", "exe": BRAVE, "title": "Enter your one-time code | Example.com - Brave"}
    a = w._passcode_check(fg, 1000.0)
    assert len(a) == 1
    assert a[0]["kind"] == "passcode" and a[0]["app"] == "Brave" and a[0]["site"] == "example.com"
    assert w._passcode_check(fg, 1001.0) == []                      # same tab, no repeat
    other = {**fg, "title": "Inbox - Proton Mail - Brave"}
    assert w._passcode_check(other, 1002.0) == []
    assert w._passcode_check({**fg, "name": "notepad.exe"}, 1003.0) == []


def test_friendly_names():
    assert monitor.friendly_app(BRAVE) == "Brave"
    assert monitor.friendly_app("chrome.exe") == "Chrome"
    assert monitor.friendly_app("firefox.exe") == "Firefox"
    assert monitor.friendly_app("msedge.exe") == "Edge"
    assert monitor.friendly_app("") == "Unknown requester"


def _tracker_with_open_request(app):
    m = monitor.Monitor(lambda a: None)
    m.web.active_passkey = lambda: {"rp": "bank.example.com", "app": app}
    return m


def _dialog(**extra):
    return monitor.make_alert("credui", "Windows Security prompt from Brave", "x", app="Brave", confidence="low",
                              verified=False, website_source="not found", site="Unknown website",
                              evidence=["dialog is owned by a window of the requester"],
                              unverified_reasons=["prompt text not readable or does not name an app", "website not found"], **extra)


def test_passkey_dialog_says_where_its_website_comes_from():
    m = _tracker_with_open_request({"name": "brave.exe", "path": "", "publisher": "Brave Software, Inc."})
    before = _dialog()
    kept = list(before["unverified_reasons"])
    a = m._passkey_dialog(before)
    assert a["site"] == "bank.example.com" and a["website_source"] == "WebAuthn log RP ID"
    assert "website not found" not in a["unverified_reasons"]
    assert "prompt text not readable or does not name an app" in a["unverified_reasons"]
    assert "Windows logged the website of the open passkey request" in a["evidence"]
    assert a["confidence"] == "medium" and a["verified"] is False
    assert kept == ["prompt text not readable or does not name an app", "website not found"]


def test_passkey_dialog_without_a_logged_website_keeps_the_reason():
    m = _tracker_with_open_request({"name": "brave.exe", "path": "", "publisher": "Brave Software, Inc."})
    m.web.active_passkey = lambda: {"rp": "", "app": {"name": "brave.exe", "path": "", "publisher": "x"}}
    a = m._passkey_dialog(_dialog())
    assert a["site"] == "Unknown website" and a["website_source"] == "not found"
    assert "website not found" in a["unverified_reasons"] and a["confidence"] == "low"
