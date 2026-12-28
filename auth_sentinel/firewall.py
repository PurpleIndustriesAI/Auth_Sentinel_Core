"""Windows Firewall questions: which program made Windows ask, and who started it.

When a program without a firewall rule starts to accept connections, Windows opens its own question
("Do you want to allow public and private networks to access this app?"). No program can put a window in
front of it. But Windows writes a blocking "Query User" rule at the same moment and logs it, which names the
program exactly and in every language. The answer changes that rule and is logged too. Read only.
"""
import ntpath
import re
import sys
import time
from typing import Any, Callable, Dict, List, Optional

LOG = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"
ADDED, CHANGED = 2097, 2099
BLOCK, ALLOW = "2", "3"
_QUERY = re.compile(r"^(?:TCP|UDP) Query User\{", re.I)
RULES_KEY = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
PROFILES = ((1, "Domain"), (2, "Private"), (4, "Public"))


def networks(mask: str) -> str:
    try:
        value = int(mask)
    except (TypeError, ValueError):
        return "unknown"
    names = [name for bit, name in PROFILES if value & bit]
    return "all" if len(names) == 3 or value > 7 else ", ".join(names) or "unknown"


def _service(path: str) -> bool:
    return ntpath.basename(path or "").lower() == "svchost.exe"


class FirewallTracker:
    """Turns firewall log events into one question and one answer per program."""

    def __init__(self, who: Callable[[str], Dict[str, Any]]):
        self.who = who
        self.last_id = 0
        self.primed = False
        self.asked: Dict[str, float] = {}
        self.answered: Dict[str, float] = {}

    def prime(self, events: List[Dict]) -> None:
        self.last_id = max([self.last_id, *(e["record_id"] for e in events)])
        self.primed = True

    def feed(self, events: List[Dict]) -> List[Dict[str, Any]]:
        found = []
        now = time.monotonic()
        # A cleared log starts its numbers again. Without this nothing would be seen until they catch up.
        if events and max(e["record_id"] for e in events) < self.last_id:
            self.last_id = 0
        for e in events:
            if e["record_id"] <= self.last_id:
                continue
            self.last_id = e["record_id"]
            d = e["data"]
            program = d.get("ApplicationPath") or ""
            if not self.primed or not program or not _QUERY.match(d.get("RuleId") or "") or d.get("Direction") != "1":
                continue
            key = program.lower()
            by_windows = _service(d.get("ModifyingApplication", ""))
            if e["event_id"] == ADDED and by_windows and d.get("Action") == BLOCK:
                # One question writes two rules, TCP and UDP.
                if now - self.asked.get(key, -1e9) < 60:
                    continue
                self.asked[key] = now
                self.answered.pop(key, None)
                found.append({"what": "asked", "program": program, "networks": networks(d.get("Profiles")), **self.who(program)})
            elif e["event_id"] == CHANGED and not by_windows and d.get("Action") in (BLOCK, ALLOW):
                if now - self.answered.get(key, -1e9) < 60:
                    continue
                self.answered[key] = now
                found.append({"what": "allowed" if d["Action"] == ALLOW else "blocked", "program": program,
                              "networks": networks(d.get("Profiles"))})
        self.primed = True
        return found


def parse_rule(text: str) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for part in text.split("|")[1:]:
        key, sep, value = part.partition("=")
        if sep:
            out.setdefault(key.lower(), []).append(value)
    return out


def _stored_rules() -> List[str]:
    if sys.platform != "win32":
        return []
    import winreg
    rows = []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, RULES_KEY) as k:
        for i in range(winreg.QueryInfoKey(k)[1]):
            value = winreg.EnumValue(k, i)[1]
            if isinstance(value, str):
                rows.append(value)
    return rows


def check(program: str, rules: Optional[List[str]] = None) -> Dict[str, Any]:
    """Will Windows ask when this program starts to listen? It asks only on networks without a rule for it."""
    import os
    want = ntpath.normpath(program).lower()
    covered: Dict[str, str] = {}
    for text in (_stored_rules() if rules is None else rules):
        r = parse_rule(text)
        app = ntpath.normpath(os.path.expandvars((r.get("app") or [""])[0])).lower()
        if app != want or (r.get("dir") or [""])[0].lower() != "in" or (r.get("active") or ["TRUE"])[0].upper() != "TRUE":
            continue
        action = (r.get("action") or [""])[0].lower()
        for name in r.get("profile") or ["Domain", "Private", "Public"]:
            if covered.get(name.lower()) != "block":  # a blocking rule wins
                covered[name.lower()] = action
    missing = [n for n in ("private", "public") if n not in covered]
    return {"program": program, "windows_may_ask": bool(missing), "private": covered.get("private", "no rule"),
            "public": covered.get("public", "no rule"),
            "advice": "Ask first with Request-NetworkAccess.ps1, or let the program listen on 127.0.0.1 only."
                      if missing else "Rules exist for private and public networks, so Windows does not ask."}
