"""Specific site and publisher for passcode and passkey records, one notification per prompt."""
import time

from auth_sentinel import addrbar, monitor


def test_safe_site_drops_query_fragment_and_userinfo():
    assert addrbar.safe_site("portal.example.org/account/verify?token=abc#x") == "portal.example.org/account/verify"
    assert addrbar.safe_site("https://user:pw@shop.example.net/auth/otp?x=1") == "shop.example.net/auth/otp"
    assert addrbar.safe_site("search words here") == ""


def test_site_name_from_title():
    assert monitor.site_name_from_title("Enter your one-time code | Example.com - Brave") == "Example.com"
    assert monitor.site_name_from_title("OTP - Sample - Brave") == "Sample"
    assert monitor.site_name_from_title("Multi-Factor User Verification - Brave") == ""


def _watcher(monkeypatch, address):
    w = monitor.ProcessPromptWatcher()
    w.primed = True
    monkeypatch.setattr(monitor.addrbar, "address_bar_sites", lambda hwnd, timeout=6.0: address)
    monkeypatch.setattr(monitor.signer, "publisher", lambda path: "Brave Software, Inc.")
    return w


def test_passcode_uses_address_bar_host_and_path(monkeypatch):
    w = _watcher(monkeypatch, ["portal.example.org/account/verify"])
    fg = {"pid": 1, "hwnd": 5, "name": "brave.exe", "exe": r"C:\Brave\brave.exe",
          "title": "Multi-Factor User Verification - Brave"}
    a = w._passcode_check(fg, time.time())[0]
    assert a["kind"] == "passcode" and a["app"] == "Brave"
    assert a["site"] == "portal.example.org/account/verify"
    assert a["website_source"] == "browser address bar"
    assert a["publisher"] == "Brave Software, Inc."


def test_passcode_falls_back_to_title(monkeypatch):
    w = _watcher(monkeypatch, [])
    fg = {"pid": 1, "hwnd": 5, "name": "brave.exe", "exe": r"C:\Brave\brave.exe",
          "title": "Enter your one-time code | Example.com - Brave"}
    a = w._passcode_check(fg, time.time())[0]
    assert a["site"] == "example.com" and a["website_source"] == "browser window title"


def test_same_transaction_two_start_events_one_passkey_alert():
    t = monitor.WebAuthnTracker()
    t.prime([{"record_id": 1, "event_id": 1070, "data": {}}])
    evs = [
        {"record_id": 2, "event_id": 1000, "data": {"TransactionId": "t"}},
        {"record_id": 3, "event_id": 1101, "data": {"TransactionId": "t", "RpId": "example.com"}},
        {"record_id": 4, "event_id": 1020, "data": {"TransactionId": "t"}},
    ]
    alerts = t.feed(evs) + t._flush(float("inf"))
    assert [a["kind"] for a in alerts] == ["passkey"]


def test_passkey_result_record_does_not_notify():
    t = monitor.WebAuthnTracker()
    t.prime([{"record_id": 1, "event_id": 1070, "data": {}}])
    alerts = t.feed([
        {"record_id": 2, "event_id": 1003, "data": {"TransactionId": "t"}},
        {"record_id": 3, "event_id": 1103, "data": {"TransactionId": "t", "RpId": "webauthn.io"}},
        {"record_id": 4, "event_id": 1004, "data": {"TransactionId": "t"}},
    ])
    res = [a for a in alerts if a["kind"] == "webauthn-result"]
    assert len(res) == 1 and res[0]["notify"] is False


def test_admin_follow_up_is_quiet_only_after_prompt_notice():
    m = monitor.Monitor(lambda a: None)
    follow = {"kind": "uac-unlabeled"}
    m._quiet_follow_up(follow)
    assert follow.get("notify", True) is True          # prompt itself was never announced
    m._quiet_follow_up({"kind": "uac"})
    follow2 = {"kind": "uac-unlabeled"}
    m._quiet_follow_up(follow2)
    assert follow2["notify"] is False


def test_toast_has_no_expiration():
    from auth_sentinel import notifier
    assert "ExpirationTime" not in notifier._TOAST_PS1
