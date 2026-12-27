"""Sanitise untrusted strings (app names, relying-party IDs) before display/logging."""
import re

_CTRL = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


def clean(s, limit: int = 120) -> str:
    s = _CTRL.sub(" ", str(s or "")).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"
