"""Settings + append-only audit log (metadata only, never credentials)."""
import json
import os
import sys
import time
from pathlib import Path
from typing import Dict, List

MAX_LOG_BYTES = 5 * 1024 * 1024
DEFAULTS = {
    "notify": True,
    "hud_overlay": False,
    "watch_uac": True,
    "watch_webauthn": True,
    "watch_credui": True,
    "watch_firewall": True,
}


def data_dir() -> Path:
    if sys.platform == "win32":
        return _windows_dir(Path.home() / ".authsentinel" / "monitor",
                            Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "AuthSentinel")
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    d = base / "AuthSentinel"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _windows_dir(new: Path, old: Path) -> Path:
    """Not below AppData: tools started by a Store app see a private copy of it, so they would read another log
    than the monitor writes. Settings and log of an earlier version are copied once."""
    if not new.is_dir():
        new.mkdir(parents=True, exist_ok=True)
        for name in ("settings.json", "audit.jsonl"):
            try:
                if (old / name).is_file():
                    (new / name).write_bytes((old / name).read_bytes())
            except OSError:
                pass
    return new


def load_settings() -> Dict:
    p = data_dir() / "settings.json"
    try:
        return {**DEFAULTS, **json.loads(p.read_text("utf-8"))}
    except Exception:
        return dict(DEFAULTS)


def save_settings(s: Dict) -> None:
    p = data_dir() / "settings.json"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({k: s[k] for k in DEFAULTS if k in s}, indent=2), "utf-8")
    os.replace(tmp, p)


def audit(event: Dict, strict: bool = False) -> None:
    p = data_dir() / "audit.jsonl"
    try:
        if p.exists() and p.stat().st_size > MAX_LOG_BYTES:
            os.replace(p, p.with_suffix(".jsonl.1"))
        with open(p, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}) + "\n")
    except OSError:
        if strict:
            raise


def recent(n: int = 20) -> List[Dict]:
    p = data_dir() / "audit.jsonl"
    try:
        lines = p.read_text("utf-8").splitlines()[-n:]
        return [json.loads(x) for x in lines]
    except Exception:
        return []
