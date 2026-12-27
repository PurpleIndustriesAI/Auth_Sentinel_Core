"""Record declared authorization requests before a participating app elevates.

The requesting app supplies this attribution. AuthSentinel does not present it as
independent verification. Transport is local CLI standard input or MCP standard
input, so request details are not placed on a command line.
"""
import argparse
import json
import os
import re
import sys
import time
from typing import Any, Callable, Dict, List, Optional

from . import notifier, requester, store
from .sanitize import clean

# A declaration labels the next UAC prompt only within this many seconds.
PENDING_MAX_AGE = 90
_LIMITS = {"app": 80, "session": 120, "reason": 240, "script": 320}
_SECRET = re.compile(
    r"(?:password|passwd|token|secret|api[_ ]?key)\s*[:=]|"
    r"authorization\s*:|bearer\s+\S|-----BEGIN",
    re.IGNORECASE,
)


def _text(payload: Dict[str, Any], field: str) -> str:
    value = payload.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Missing or invalid field: {field}")
    if len(value) > _LIMITS[field] or _SECRET.search(value):
        raise ValueError(f"Unsafe or oversized field: {field}")
    result = clean(value, _LIMITS[field])
    if not result:
        raise ValueError(f"Missing or invalid field: {field}")
    return result


def report_request(
    payload: Dict[str, Any],
    notify: Callable[[Dict[str, Any]], None] = None,
    stage_only: bool = False,
) -> Dict[str, Any]:
    """Validate, durably record, and dispatch one declared request.

    A disabled notification setting returns ``notification_dispatched=False``.
    Callers that promise a notice before elevation must treat that as failure.
    When ``stage_only=True``, the declaration is staged for the live UAC watcher
    so a user-facing notification is emitted only if a real ``consent.exe`` prompt
    actually opens.
    """
    if not isinstance(payload, dict):
        raise ValueError("Request must be a JSON object")
    if set(payload) != set(_LIMITS):
        raise ValueError("Request must contain exactly app, session, reason, and script")

    app = _text(payload, "app")
    session = _text(payload, "session")
    reason = _text(payload, "reason")
    script = _text(payload, "script")
    event = {
        "kind": "uac_request_staged" if stage_only else "uac_request",
        "title": f"Admin request declared by {app}",
        "app": app,
        "session": session,
        "reason": reason,
        "path": script,
        "publisher": "Declared by requesting app, not independently verified",
        "attribution": "declared_by_requester",
        "requester_verified": False,
        "detail": f"Session: {session} | Reason: {reason}",
    }
    chain = requester.own_chain()
    event["chain"] = requester.chain_names(chain)
    # Strict mode is essential: a participating helper must not elevate after a
    # failed audit write. Existing passive event collection remains best effort.
    store.audit(event, strict=True)

    settings = store.load_settings()
    dispatched = bool(settings.get("notify", True)) if stage_only else store.toast_enabled(settings)
    if dispatched and not stage_only:
        if notify is None:
            # Elevation helpers wait for the local toast command to finish. This
            # proves command execution, not whether Windows displayed the toast.
            dispatched = bool(notifier.notify_all_channels(event, wait=True))
        else:
            notify(event)
    if dispatched:
        # The helper elevates only after a dispatched/staged notice. The tray monitor
        # claims this declaration when the matching consent.exe appears.
        _add_pending({
            "app": app,
            "session": session,
            "reason": reason,
            "script": script,
            "chain": chain,
            "staged_only": bool(stage_only),
        })
    return {
        "recorded": True,
        "notification_dispatched": dispatched,
        "attribution": event["attribution"],
        "requester_verified": False,
    }


def _pending_path():
    return store.data_dir() / "pending_elevation.json"


def _read_pending() -> List[Dict[str, Any]]:
    try:
        items = json.loads(_pending_path().read_text("utf-8"))
        return items if isinstance(items, list) else []
    except (OSError, ValueError):
        return []


def _write_pending(items: List[Dict[str, Any]]) -> None:
    path = _pending_path()
    temporary = path.with_name(f"pending_elevation.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(items), "utf-8")
    os.replace(temporary, path)


def _add_pending(declaration: Dict[str, Any]) -> None:
    now = time.time()
    items = [i for i in _read_pending() if now - i.get("ts", 0) <= PENDING_MAX_AGE]
    _write_pending(items + [{**declaration, "ts": now}])


def _is_declaration_alive(entry: Dict[str, Any], now: float) -> bool:
    age = now - entry.get("ts", 0)
    if not (0 <= age <= PENDING_MAX_AGE):
        return False
    if entry.get("staged_only") and age > 3.0:
        chain = entry.get("chain") or []
        req_pid = chain[-1].get("pid") if chain and isinstance(chain[-1], dict) else None
        if isinstance(req_pid, int) and req_pid > 0:
            try:
                import psutil
                if not psutil.pid_exists(req_pid):
                    return False
            except Exception:
                pass
    return True


def cancel_pending(payload: Optional[Dict[str, Any]] = None) -> int:
    """Remove a staged declaration when Start-Process -Verb RunAs fails before UAC."""
    items = _read_pending()
    if not items:
        return 0
    if not payload or not isinstance(payload, dict):
        _write_pending([])
        return len(items)
    script = str(payload.get("script") or "").strip()
    app = str(payload.get("app") or "").strip()
    reason = str(payload.get("reason") or "").strip()
    kept: List[Dict[str, Any]] = []
    removed = 0
    for item in items:
        if (
            removed == 0
            and (not script or item.get("script") == script)
            and (not app or item.get("app") == app)
            and (not reason or item.get("reason") == reason)
        ):
            removed += 1
            continue
        kept.append(item)
    if removed:
        _write_pending(kept)
        store.audit({
            "kind": "uac_request_canceled",
            "app": app or "Unknown",
            "path": script,
            "detail": f"Elevation failed or was canceled before UAC prompt: {reason}",
        })
    return removed


def claim_pending(now: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """Take the oldest fresh declaration so each one labels a single UAC prompt."""
    now = time.time() if now is None else now
    fresh = [i for i in _read_pending() if _is_declaration_alive(i, now)]
    if fresh or _pending_path().exists():
        _write_pending(fresh[1:])
    return fresh[0] if fresh else None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Report a declared authorization request")
    parser.add_argument("--stdin", action="store_true", help="Read the JSON request from standard input")
    parser.add_argument("--stage-only", action="store_true", help="Stage attribution for live UAC watcher without pre-prompt toast")
    parser.add_argument("--cancel-stdin", action="store_true", help="Cancel a staged request from standard input when elevation fails")
    args = parser.parse_args(argv)
    if args.cancel_stdin:
        try:
            payload = json.loads(sys.stdin.read().lstrip("\ufeff"))
        except Exception:
            payload = None
        removed = cancel_pending(payload if isinstance(payload, dict) else None)
        print(json.dumps({"canceled": removed}))
        return 0
    if not args.stdin:
        parser.error("Use --stdin so request details stay off the command line")
    try:
        # .NET writes a UTF-8 byte order mark when the console input encoding is UTF-8.
        payload = json.loads(sys.stdin.read().lstrip("\ufeff"))
        if not isinstance(payload, dict):
            raise ValueError("Request must be a JSON object")
        result = report_request(payload, stage_only=args.stage_only)
        print(json.dumps(result))
        return 0 if result["notification_dispatched"] else 3
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
