import json
from auth_sentinel.registration import registered_apps


def test_registered_apps(tmp_path):
    m = {"schema_version": 1, "app_id": "DiskCheckTool", "app_version": "0.4.0",
         "display_name": "Disk Check Tool", "publisher": "Example Publisher",
         "authorization": "uac", "trust": "unverified_self_report"}
    (tmp_path / "DiskCheckTool.json").write_text(json.dumps(m), encoding="utf-8")
    (tmp_path / "wrong.json").write_text(json.dumps(m), encoding="utf-8")
    (tmp_path / "large.json").write_bytes(b"x" * 4097)
    (tmp_path / "invalid.json").write_text("{", encoding="utf-8")
    assert registered_apps(tmp_path) == [m]
    m["trust"] = "trusted"
    (tmp_path / "DiskCheckTool.json").write_text(json.dumps(m), encoding="utf-8")
    assert registered_apps(tmp_path) == []
