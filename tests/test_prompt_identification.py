"""Windows Security prompts, payment popups and the unverified dev log.

The WebAuthn sequence is the metadata that was logged on
2026-12-08, when Brave created a passkey on a website (public key data left out).
"""
import json

from auth_sentinel import monitor, promptinfo, store, unverified

BRAVE = r"<HOME>\\AppData\\Local\\BraveSoftware\\Brave-Browser\\Application\\brave.exe"
T = "{33333333-3333-4333-8333-333333333333}"
CREATE = [
    {"record_id": 93, "event_id": 1070, "data": {}},
    {"record_id": 94, "event_id": 1000, "data": {"TransactionId": T}},
    {"record_id": 96, "event_id": 1101, "data": {"TransactionId": T, "RpId": "example.com"}},
    {"record_id": 97, "event_id": 2100, "data": {"Command": "WebAuthN", "TransactionId": T}},
    {"record_id": 98, "event_id": 2106, "data": {}},
    {"record_id": 100, "event_id": 2106, "data": {"ImageName": BRAVE}},
    {"record_id": 102, "event_id": 2106, "data": {"Application": "brave.exe"}},
]
END = [
    {"record_id": 105, "event_id": 1020, "data": {"TransactionId": T}},
    {"record_id": 107, "event_id": 1021, "data": {"TransactionId": T}},
    {"record_id": 108, "event_id": 2102, "data": {"Command": "WebAuthN", "TransactionId": T}},
    {"record_id": 113, "event_id": 1001, "data": {"TransactionId": T}},
]
PROMPT = ["Windows Security", "Making sure it\u2019s you",
          "Brave is trying to verify it\u2019s you so it can fill in your payment info.", "PIN"]


def _tracker():
    t = monitor.WebAuthnTracker()
    t.prime([{"record_id": 90, "event_id": 1070, "data": {}}])
    return t


def test_create_passkey_names_brave_at_start_and_ends_once():
    t = _tracker()
    alerts = t.feed(CREATE)
    assert [a["kind"] for a in alerts] == ["passkey"]
    a = alerts[0]
    assert a["app"] == "Brave" and a["site"] == "example.com" and a["process"] == "brave.exe"
    assert 1000 in a["event_ids"] and 1101 in a["event_ids"]
    assert t.active_passkey() is not None
    end = t.feed(END)
    assert [e["kind"] for e in end] == ["webauthn-result"]
    assert t.active_passkey() is None


def test_windows_security_dialog_during_create_is_quiet_passkey():
    m = monitor.Monitor(lambda a: None)
    m.web = _tracker()
    m.web.feed(CREATE)
    a = m._passkey_dialog({"kind": "credui", "title": "x", "detail": "y"})
    assert a["kind"] == "passkey" and a["notify"] is False and a["site"] == "example.com"


def test_prompt_text_parse():
    p = promptinfo.parse_prompt_text(PROMPT)
    assert p["app"] == "Brave" and p["purpose"] == "payment autofill" and p["pin"] == "yes"


def _identify(texts, windows=None, candidate=None, sites=None):
    cand = candidate if candidate is not None else {"hwnd": 11, "pid": 7, "name": "brave.exe", "exe": BRAVE, "title": "Checkout - Brave"}
    return promptinfo.identify(
        500, cand, monitor.friendly_app, lambda h: sites if sites is not None else ["example.com/checkout"],
        lambda exe: "Example Publisher", wait=0,
        windows=windows or (lambda pid: [{"hwnd": 21, "title": "Windows Security", "class": "Credential Dialog Xaml Host",
                                         "visible": True, "owner_hwnd": 0, "owner_pid": 0}]),
        texts=lambda h: texts, proc_info=lambda pid: {"pid": pid, "name": "CredentialUIBroker.exe", "exe": "", "parent": "svchost.exe (1)"})


def test_identify_brave_payment_autofill_high_confidence():
    i = _identify(PROMPT)
    assert i["app"] == "Brave" and i["purpose"] == "payment autofill" and i["site"] == "example.com/checkout"
    assert i["confidence"] == "high" and i["verified"] is True and not i["unverified_reasons"]


def test_identify_without_prompt_text_is_unverified():
    i = _identify([], sites=[])
    assert i["confidence"] == "low" and i["verified"] is False
    assert "website not found" in i["unverified_reasons"]


def test_identify_mismatch_is_not_high():
    i = _identify(["Contoso is trying to verify it's you."])
    assert i["confidence"] == "low" and any("does not match" in r for r in i["unverified_reasons"])


def test_payment_popup_records_opener_site(monkeypatch):
    w = monitor.ProcessPromptWatcher()
    w.primed = True
    sites = {1: ["example.com/billing"], 2: ["pay.example.net/code"]}
    monkeypatch.setattr(monitor.addrbar, "address_bar_sites", lambda h: sites.get(h, []))
    monkeypatch.setattr(monitor.signer, "publisher", lambda p: "Example Publisher")
    main = {"hwnd": 1, "pid": 9, "name": "brave.exe", "exe": BRAVE, "title": "Billing - Brave"}
    pop = {"hwnd": 2, "pid": 9, "name": "brave.exe", "exe": BRAVE, "title": "Apple Pay - Brave"}
    assert w._payment_check(main, 100.0) == []
    a = w._payment_check(pop, 101.0)
    assert len(a) == 1 and a[0]["kind"] == "payment"
    assert a[0]["opener_site"] == "example.com/billing" and a[0]["site"] == "pay.example.net/code"
    assert a[0]["payment_kind"] == "QR code" and a[0]["verified"] is True
    assert w._payment_check(pop, 102.0) == []          # same popup, no repeat


def test_unverified_log_written_without_codes():
    a = monitor.make_alert("credui", "Windows Security Credential Prompt", "d", app="Credential prompt",
                           window_title="Your code 123456 - Brave", publisher="Publisher not available",
                           verified=False, unverified_reasons=["requester not attributed"])
    unverified.check(a)
    rows = [json.loads(l) for l in (store.data_dir() / unverified.FILE_NAME).read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1
    r = rows[0]
    assert "unknown requester" in r["reasons"] and "publisher not available" in r["reasons"]
    assert "123456" not in json.dumps(r) and "<digits>" in r["window_title"]


def test_verified_alert_is_not_logged():
    a = monitor.make_alert("credui", "t", "d", app="Brave", site="example.com", publisher="Example Publisher", verified=True)
    unverified.check(a)
    assert not (store.data_dir() / unverified.FILE_NAME).exists()


def test_second_credui_toast_for_same_app_is_quiet():
    m = monitor.Monitor(lambda a: None)
    first, second = {"kind": "credui", "app": "Brave"}, {"kind": "credui", "app": "Brave"}
    m._quiet_follow_up(first)
    m._quiet_follow_up(second)
    assert first.get("notify", True) is True and second["notify"] is False
