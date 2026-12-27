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
    "toast_notifications": True,
    "hud_overlay": False,
    "watch_uac": True,
    "watch_webauthn": True,
    "watch_credui": True,
}


def data_dir() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    d = base / "AuthSentinel"
    d.mkdir(parents=True, exist_ok=True)
    return d


def load_settings() -> Dict:
    p = data_dir() / "settings.json"
    try:
        saved = json.loads(p.read_text("utf-8"))
        return {**DEFAULTS, **saved, "toast_notifications": toast_enabled(saved)}
    except Exception:
        return dict(DEFAULTS)


def toast_enabled(settings: Dict) -> bool:
    """Preserve older notification preferences unless explicitly changed."""
    return bool(settings.get("toast_notifications", settings.get("notify", True)))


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
