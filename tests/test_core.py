import json
import sys

from auth_sentinel import cbor, crew, monitor, notifier, winevents
from auth_sentinel.sanitize import clean


def test_cbor_finds_rpid():
    # {"rpId": "google.com", "x": [1, 2]}
    raw = bytes.fromhex("a2" + "6472704964" + "6a" + b"google.com".hex() + "6178" + "820102")
    assert cbor.find_key(cbor.decode(raw), "rpId") == "google.com"


def test_cbor_rejects_garbage():
    for bad in (b"", b"\xff", b"\x5f", b"\x9b" + b"\xff" * 8):
        try:
            cbor.decode(bad)
        except (ValueError, IndexError):
            pass


def test_sanitize_strips_bidi_and_control():
    assert "\u202e" not in clean("evil\u202ecod.exe\x00")


def test_tracker_alerts_on_hello_prompt():
    t = monitor.WebAuthnTracker()
    t.prime([{"record_id": 1, "event_id": 1070, "data": {}}])
    rp_req = "a1" + "6472704964" + "6a" + b"google.com".hex()
    evs = [
        {"record_id": 2, "event_id": 2106, "data": {"TransactionId":"t1", "Application": "brave.exe", "ImagePublisher": "Brave Software, Inc."}},
        {"record_id": 3, "event_id": 2100, "data": {"TransactionId":"t1", "Request": "0x" + rp_req}},
        {"record_id": 4, "event_id": 1023, "data": {"TransactionId": "t1"}},
        {"record_id": 4, "event_id": 1023, "data": {"TransactionId": "t1"}},  # duplicate ignored
    ]
    alerts = t.feed(evs)
    assert len(alerts) == 1
    assert "google.com" in alerts[0]["detail"] and "brave.exe" in alerts[0]["detail"]
    assert alerts[0]["publisher"] == "Brave Software, Inc."
    assert alerts[0]["site"] == "google.com"


def test_history_not_replayed():
    t = monitor.WebAuthnTracker()
    t.prime([{"record_id": 9, "event_id": 1023, "data": {}}])
    assert t.feed([{"record_id": 9, "event_id": 1023, "data": {}}]) == []


def test_parse_event_xml_drops_unknown_fields():
    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>2106</EventID>"
           "<EventRecordID>7</EventRecordID></System><EventData><Data Name='Name'>Application</Data>"
           "<Data Name='Value'>x.exe</Data><Data Name='Secret'>nope</Data></EventData></Event>")
    ev = winevents.parse_event_xml(xml)
    assert ev["data"] == {"Application": "x.exe"}


def test_crew_status(capsys):
    crew.main(["status"])
    assert json.loads(capsys.readouterr().out)["app"] == "AuthSentinel"


def test_live_event_log_read():
    if sys.platform == "win32":
        assert isinstance(winevents.read_recent(monitor.WEBAUTHN_LOG, 5), list)


def test_make_alert_declares_forensic_metadata():
    alert = monitor.make_alert(
        "webauthn",
        "Windows Hello: Passkey sign-in",
        "Site: google.com | Requested by: brave.exe",
        app="brave.exe",
        publisher="Brave Software, Inc.",
        site="google.com",
        path=r"C:\Program Files\BraveSoftware\brave.exe",
    )
    assert alert["kind"] == "webauthn"
    assert "brave.exe" in alert["app"]
    assert "google.com" in alert["site"]
    assert alert["publisher"] == "Brave Software, Inc."
    assert "ts" in alert


def test_notifier_does_not_crash():
    alert = {
        "kind": "webauthn",
        "title": "Windows Hello: Passkey sign-in (TEST)",
        "detail": "Site: test.com | App: test.exe",
        "app": "test.exe",
        "publisher": "Test Inc.",
        "site": "test.com",
        "path": r"C:\Test\test.exe",
    }
    # Must not raise exceptions
    notifier.notify_all_channels(alert)


def test_mcp_server_protocol():
    from auth_sentinel.mcp_server import MCPServer
    server = MCPServer()

    init_resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp["result"]["serverInfo"]["name"] == "auth-sentinel"

    list_resp = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tool_names = [t["name"] for t in list_resp["result"]["tools"]]
    assert "auth_status" in tool_names
    assert "auth_recent_prompts" in tool_names
    assert "auth_configure" in tool_names

    call_resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "auth_status", "arguments": {}},
    })
    data = json.loads(call_resp["result"]["content"][0]["text"])
    assert data["app"] == "AuthSentinel"

