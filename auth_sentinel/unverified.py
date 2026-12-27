"""Dev log of prompts that Auth Sentinel could not positively identify.

One JSON line per prompt in unverified_prompts.jsonl next to audit.jsonl. Only
metadata is written: no prompt field contents, codes, PINs or secrets. Digit
runs in titles are replaced, because a tab title can show a code.
"""
import json
import re
import threading
import time
from typing import Dict, List

from . import store
from .sanitize import clean

FILE_NAME = "unverified_prompts.jsonl"
SKIP = {"webauthn-result", "uac-approved", "monitor-error"}
UNKNOWN_APPS = {"", "unknown requester", "credential prompt", "unlabeled request"}
UNKNOWN_SITES = {"", "unknown website", "-"}
SITE_KINDS = {"passkey", "passcode", "payment"}
FIELDS = ("kind", "title", "app", "process", "pid", "path", "publisher", "parent", "window_class",
          "window_title", "site", "website_source", "opener_site", "event_ids", "transaction",
          "confidence", "evidence", "foreground_candidate", "host_process", "host_pid", "host_parent",
          "purpose", "named_app", "consent_pid")
_DIGITS = re.compile(r"\d{4,}")
_lock = threading.Lock()


def reasons_for(a: Dict) -> List[str]:
    kind = a.get("kind", "")
    if kind in SKIP or a.get("level") == "info":
        return []
    out: List[str] = list(a.get("unverified_reasons") or [])
    if str(a.get("app", "")).strip().lower() in UNKNOWN_APPS:
        out.append("unknown requester")
    if kind in SITE_KINDS and str(a.get("site", "")).strip().lower() in UNKNOWN_SITES:
        out.append("unknown website")
    if str(a.get("publisher", "")).strip().lower() in ("publisher not available", "signer unavailable", "no declaration"):
        out.append("publisher not available")
    if a.get("verified") is False and not out:
        out.append("match confidence below high")
    seen, uniq = set(), []
    for r in out:
        if r not in seen:
            seen.add(r)
            uniq.append(r)
    return uniq


def _safe(v):
    if isinstance(v, str):
        return clean(_DIGITS.sub("<digits>", v), 300)
    if isinstance(v, (int, float, bool)) or v is None:
        return v
    if isinstance(v, (list, tuple)):
        return [_safe(x) for x in list(v)[:20]]
    return clean(str(v), 300)


def record(a: Dict, reasons: List[str]) -> Dict:
    row = {"ts": a.get("ts") or time.strftime("%Y-%m-%dT%H:%M:%S%z"), "reasons": reasons}
    for k in FIELDS:
        if k in a and a[k] not in (None, ""):
            row[k] = _safe(a[k])
    row["candidate_site"] = _safe(a.get("site") or a.get("opener_site") or "")
    path = store.data_dir() / FILE_NAME
    with _lock:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return row


def check(a: Dict) -> None:
    """Write the alert to the dev log when it is not positively identified."""
    try:
        r = reasons_for(a)
        if r:
            a["unverified_logged"] = True
            record(a, r)
    except Exception:
        pass
