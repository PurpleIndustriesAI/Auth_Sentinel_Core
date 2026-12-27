"""Which approval window, if any, announced the Windows prompt that is open now.

The record is written by the asking side as the normal user. It explains a prompt; it is not proof of identity.
"""
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from .sanitize import clean

# Windows closes an unanswered UAC prompt after about two minutes.
MAX_AGE = 150
ID = re.compile(r"AS-[0-9A-F]{8}\Z")


def store() -> Path:
    return Path.home() / ".authsentinel" / "approvals"


def announced(root: Optional[Path] = None, now: Optional[datetime] = None) -> Optional[Dict[str, str]]:
    root = root or store()
    now = now or datetime.now(timezone.utc)
    best = None
    try:
        folders = [p for p in root.iterdir() if ID.fullmatch(p.name)]
    except OSError:
        return None
    for folder in folders:
        try:
            state = json.loads((folder / "state.json").read_text("utf-8"))
            if state["state"] != "asking_windows":
                continue
            # .NET writes seven decimals; Python 3.10 reads at most six.
            at = datetime.fromisoformat(re.sub(r"(\.\d{6})\d*Z$", r"\1+00:00", state["at"]))
            age = (now - at).total_seconds()
            if not -2 <= age <= MAX_AGE or (best and age >= best[0]):
                continue
            request = json.loads((folder / "request.json").read_text("utf-8"))
            best = age, {"id": folder.name, "by": clean(request["by"], 60), "title": clean(request["title"], 90),
                         "why": clean(request["why"], 200)}
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return best[1] if best else None
