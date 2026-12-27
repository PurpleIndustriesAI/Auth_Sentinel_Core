import json

import pytest

from auth_sentinel import reporting, store
from auth_sentinel.mcp_server import MCPServer


@pytest.fixture
def isolated_store(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    yield tmp_path


def request():
    return {
        "app": "Kimi",
        "session": "Local maintenance",
        "reason": "Apply reviewed settings",
        "script": r"C:\Tools\reviewed.ps1",
    }


def test_declared_request_is_recorded_without_false_verification(isolated_store):
    notices = []
    result = reporting.report_request(request(), notices.append)
    assert result == {
        "recorded": True,
        "notification_dispatched": True,
        "attribution": "declared_by_requester",
        "requester_verified": False,
    }
    assert len(notices) == 1
    event = store.recent(1)[0]
    assert event["app"] == "Kimi"
    assert event["requester_verified"] is False
    assert event["attribution"] == "declared_by_requester"


def test_controls_are_removed_and_unexpected_fields_are_rejected(isolated_store):
    payload = request()
    payload["app"] = "Kimi\u202e\x00"
    reporting.report_request(payload, lambda event: None)
    assert store.recent(1)[0]["app"] == "Kimi"
    payload = request()
    payload["command_line"] = "must not be collected"
    with pytest.raises(ValueError):
        reporting.report_request(payload, lambda event: None)


@pytest.mark.parametrize("field", ["app", "session", "reason", "script"])
def test_secret_shaped_values_are_not_logged(isolated_store, field):
    payload = request()
    payload[field] = "token=do_not_record"
    with pytest.raises(ValueError):
        reporting.report_request(payload, lambda event: None)
    assert store.recent() == []


def test_disabled_notification_is_explicit_failure_for_helper(isolated_store):
    store.save_settings({"notify": False})
    called = []
    result = reporting.report_request(request(), called.append)
    assert result["recorded"] is True
    assert result["notification_dispatched"] is False
    assert called == []


def test_audit_failure_stops_before_notification(isolated_store, monkeypatch):
    called = []
    monkeypatch.setattr(store, "audit", lambda event, strict=False: (_ for _ in ()).throw(OSError("full")))
    with pytest.raises(OSError):
        reporting.report_request(request(), called.append)
    assert called == []


def test_failed_toast_command_is_explicit_failure_for_helper(isolated_store, monkeypatch):
    monkeypatch.setattr(reporting.notifier, "notify_all_channels", lambda event, wait=False: False)
    result = reporting.report_request(request())
    assert result["recorded"] is True
    assert result["notification_dispatched"] is False


def test_mcp_exposes_local_request_reporting(isolated_store, monkeypatch):
    monkeypatch.setattr(reporting.notifier, "notify_all_channels", lambda event, wait=False: True)
    server = MCPServer()
    tools = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert "auth_request_report" in [tool["name"] for tool in tools["result"]["tools"]]
    response = server.handle_request({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "auth_request_report", "arguments": request()},
    })
    result = json.loads(response["result"]["content"][0]["text"])
    assert result["recorded"] is True
    assert result["requester_verified"] is False


def test_cli_accepts_json_with_a_utf8_byte_order_mark(isolated_store, monkeypatch, capsys):
    import io
    import sys
    raw = b"\xef\xbb\xbf" + json.dumps(request()).encode("utf-8")
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8"))
    monkeypatch.setattr(reporting.notifier, "notify_all_channels", lambda event, wait=False: True)
    assert reporting.main(["--stdin"]) == 0
    assert json.loads(capsys.readouterr().out)["recorded"] is True


def test_stage_only_and_cancel_prevent_phantom_notifications(isolated_store, monkeypatch):
    toasts = []
    monkeypatch.setattr(reporting.notifier, "notify_all_channels", lambda event, wait=False: toasts.append(event) or True)
    res = reporting.report_request(request(), stage_only=True)
    assert res["recorded"] is True
    assert res["notification_dispatched"] is True
    assert toasts == []
    assert reporting.cancel_pending(request()) == 1
    assert reporting.claim_pending() is None

