"""Detection logic: WebAuthn/Windows Hello, UAC consent, credential prompts, and
Linux/macOS privilege prompts. Produces detailed Alert dicts with full forensics."""
import ctypes
import ntpath
import re
import sys
import threading
import time
from ctypes import wintypes
from typing import Any, Callable, Dict, List, Optional, Set

import psutil

from . import addrbar, approvals, cbor, firewall, lease, notifier, promptinfo, reporting, requester, signer, store, unverified, winevents
from .sanitize import clean

WEBAUTHN_LOG = "Microsoft-Windows-WebAuthN/Operational"

# Event IDs observed on Windows 11
# IDs and meanings from the provider manifest (Get-WinEvent -ListProvider
# Microsoft-Windows-WebAuthN). 1000/1003 are Ctap starts, 1020/1023 are Windows
# Hello (Ngc) starts. 1001, 1021 and 1024 are completions; 1002, 1005 and 1022 are
# completions with an error.
START_IDS = {
    1000: "Create passkey (MakeCredential)",
    1003: "Passkey sign in (GetAssertion)",
    1020: "Create passkey (Windows Hello prompt)",
    1023: "Passkey sign in (Windows Hello prompt)",
}
END_IDS = {
    1001: "Create passkey (Completed)",
    1002: "Create passkey (Ended with error)",
    1004: "Passkey sign in (Completed)",
    1005: "Passkey sign in (Ended with error)",
    1021: "Create passkey (Hello Completed)",
    1022: "Create passkey (Hello ended with error)",
    1024: "Passkey sign in (Hello Completed)",
}

PROC_PROMPTS = {
    "win32": {
        "consent.exe": ("uac", "UAC Administrator Elevation"),
        "credentialuibroker.exe": ("credui", "Windows Security Credential Prompt"),
    },
    "darwin": {"securityagent": ("auth", "macOS System Authorization Prompt")},
    "linux": {
        "pkexec": ("auth", "Polkit Privilege Elevation (pkexec)"),
        "polkit-gnome-authentication-agent-1": ("auth", "Polkit Authentication Dialog"),
        "polkit-kde-authentication-agent-1": ("auth", "Polkit Authentication Dialog"),
    },
}

# Passkey and passcode requests are their own record types, separate from
# admin (UAC) requests. Detection is read only; prompts are never touched.
FRIENDLY_APPS = {
    "brave.exe": "Brave", "chrome.exe": "Chrome", "msedge.exe": "Edge",
    "firefox.exe": "Firefox", "opera.exe": "Opera", "vivaldi.exe": "Vivaldi",
    "arc.exe": "Arc", "chromium.exe": "Chromium", "proton mail.exe": "Proton Mail",
    "protonmail.exe": "Proton Mail", "1password.exe": "1Password", "bitwarden.exe": "Bitwarden",
}
BROWSERS = {"brave.exe", "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe",
            "vivaldi.exe", "arc.exe", "chromium.exe"}
# Browser tab titles of code entry pages (one time codes, SMS or email codes,
# authenticator apps). Only the title is read; the URL and page text are not.
PASSCODE_TITLE = re.compile(
    r"one.?time (?:pass)?code|verification code|security code|authentication code|"
    r"confirmation code|sign.?in code|login code|passcode|enter (?:the |your |a )?code|"
    r"two.?factor|\b2fa\b|\bmfa\b|multi.?factor|authenticator app|backup code|"
    r"verify (?:it'?s|its) you|verify your identity", re.I)
# Wallet and pay with phone popups opened by a checkout page.
PAYMENT_TITLE = re.compile(
    r"^(?:apple pay|google pay|g pay|paypal(?: checkout)?|shop pay|amazon pay|venmo|cash app pay|link)\b|"
    r"scan (?:the |this )?(?:qr )?code with (?:your )?(?:iphone|phone|camera)|pay with (?:your )?(?:iphone|phone)", re.I)
DOMAIN_RE = re.compile(
    r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:gov|com|org|net|edu|mil|io|us|co|app|dev|me|ai|uk|ca))\b", re.I)


def friendly_app(image: str) -> str:
    base = ntpath.basename(image or "").lower()
    if not base:
        return "Unknown requester"
    if base in FRIENDLY_APPS:
        return FRIENDLY_APPS[base]
    return base


def site_from_title(title: str) -> str:
    m = DOMAIN_RE.search(title or "")
    return m.group(1).lower() if m else ""


BROWSER_SUFFIX = re.compile(
    r"\s+-\s+(Brave|Google Chrome|Mozilla Firefox|Microsoft\u200b? Edge|Chromium|Opera|Vivaldi)\s*$", re.I)
_GENERIC_TITLE = re.compile(
    r"code|verif|factor|\bmfa\b|\b2fa\b|\botp\b|sign|log ?in|authenticat|security|confirm|passkey|"
    r"one time|multi", re.I)


def site_name_from_title(title: str) -> str:
    """Site name in a tab title, for example 'Example.com' in 'Enter your code | Example.com - Brave'."""
    t = BROWSER_SUFFIX.sub("", title or "").strip()
    parts = [p.strip() for p in re.split(r"\s+[|\-\u2013\u2014]\s+", t) if p.strip()]
    for p in reversed(parts):
        if DOMAIN_RE.fullmatch(p):
            return p
    for p in reversed(parts):
        if not _GENERIC_TITLE.search(p) and len(p) <= 40:
            return p
    return ""


def make_alert(kind: str, title: str, detail: str, **extra) -> Dict[str, Any]:
    return {
        "kind": kind,
        "title": clean(title, 80),
        "detail": clean(detail, 320),
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        **extra,
    }


def get_foreground_process() -> Optional[Dict[str, Any]]:
    """Capture currently active foreground window process on Windows."""
    if sys.platform != "win32":
        return None
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value > 4 and psutil.pid_exists(pid.value):
            p = psutil.Process(pid.value)
            length = user32.GetWindowTextLengthW(hwnd)
            title = ""
            if length > 0:
                buf = ctypes.create_unicode_buffer(length + 1)
                user32.GetWindowTextW(hwnd, buf, length + 1)
                title = buf.value
            return {
                "pid": pid.value,
                "hwnd": int(hwnd),
                "name": p.name(),
                "exe": p.exe(),
                "title": title,
            }
    except Exception:
        pass
    return None


RP_SOURCE = "WebAuthn log RP ID"


class WebAuthnTracker:
    """Correlates request context (app, relying party, publisher) with Hello prompt events."""

    def __init__(self):
        self.last_id = 0
        self.contexts = {}
        self.notified: Set[str] = set()
        self.primed = False
        # Windows logs the start event first and the app and RP ID a moment
        # later (2106 events carry no TransactionId), so alerts wait briefly.
        self.pending: List[Dict] = []
        self.last_ctx: Optional[Dict] = None
        self.fg_lookup: Callable[[str], Optional[Dict]] = lambda image: None
        # Transactions whose end was already recorded (Hello end, then Ctap end).
        self.ended_tids: List[str] = []

    def active_passkey(self, within: float = 60.0) -> Optional[Dict]:
        """Context of a passkey request that started recently and has not ended."""
        ctx = self.last_ctx
        if ctx and ctx.get("started") and not ctx.get("ended") and time.monotonic() - ctx["started"] < within:
            return ctx
        return None

    def feed(self, events: List[Dict]) -> List[Dict]:
        alerts: List[Dict] = []
        for ev in events:
            if ev["record_id"] <= self.last_id:
                continue
            self.last_id = ev["record_id"]
            if not self.primed:
                continue

            d, eid = ev["data"], ev["event_id"]
            # Never carry the last browser/domain into an unrelated approval.
            correlation = d.get('TransactionId') or ev.get('activity_id')
            now = time.monotonic()
            self.contexts = {k:v for k,v in self.contexts.items() if now-v['time'] < 30}
            if correlation:
                context = self.contexts.setdefault(correlation, {'time': now, 'app': {}, 'rp': None})
                self.last_ctx = context
            elif (self.last_ctx is not None and self.last_ctx.get('started') and not self.last_ctx.get('ended')
                  and now - self.last_ctx['time'] < 5
                  and any(k in d for k in ("Application", "ImageName", "ImagePublisher"))):
                # App metadata events (2106) have no TransactionId; they follow
                # the passkey transaction that just started. Never join a request
                # that has not started, so an old app is not carried over.
                context = self.last_ctx
            else:
                context = {'app': {}, 'rp': None}
            context['time'] = now
            eids = context.setdefault('eids', [])
            if eid not in eids and len(eids) < 20:
                eids.append(eid)
            if d.get("Application"):
                context['app']["name"] = d["Application"]
            if d.get("ImageName"):
                context['app']["path"] = d["ImageName"]
            if "ImagePublisher" in d:
                context['app']["publisher"] = d["ImagePublisher"]
            if d.get("RpId"):
                # 1103 GetAssertion/MakeCredential details: the relying party (website).
                context['rp'] = d["RpId"]
            elif eid == 2100 and d.get("Request") and not context['rp']:
                context['rp'] = self._learn_rp(d["Request"])
            if eid == 2335 and (d.get("SetupType") or d.get("Action")):
                # Hybrid (phone) setup finished; QR means the "scan this QR code" dialog.
                context['hybrid'] = d.get("SetupType") or d.get("Action")
            elif eid == 2334:
                context.setdefault('hybrid', 'phone')

            tid = d.get("TransactionId", "")
            if eid in START_IDS and context.get('announced'):
                pass  # Same transaction already queued or alerted (for example 1021 then 1001).
            elif eid in START_IDS:
                context['announced'] = True
                key = f"{eid}:{tid}:{ev['record_id']}"
                if key not in self.notified:
                    self.notified.add(key)
                    if len(self.notified) > 500:
                        self.notified.clear()
                    context['started'] = now
                    context['tid'] = tid
                    self.pending.append({'what': START_IDS[eid], 'ctx': context, 'at': now})
                    if context['app'] or context['rp']:
                        # Context logged before the start event: alert now.
                        alerts += self._flush(now, force=context)
            elif eid in END_IDS and tid and tid in self.ended_tids:
                pass  # Second end record of one transaction: already recorded.
            elif eid in END_IDS:
                context['ended'] = True
                if tid:
                    self.ended_tids = (self.ended_tids + [tid])[-50:]
                alerts += self._flush(now, force=context)
                site = clean(context.get('rp') or "Unknown website", 160)
                app = friendly_app(context['app'].get("name") or context['app'].get("path") or "")
                alerts.append(make_alert(
                    "webauthn-result",
                    f"{END_IDS[eid]}",
                    f"Passkey request ended. Website: {site} | App: {app}{' | Method: phone QR code' if context.get('hybrid') == 'QR' else ''}. "
                    "Windows logged the end of a request; this alone does not establish successful authentication.",
                    level="info", notify=False, request_type="passkey", site=site, app=app, source_app=app,
                ))
                if correlation:
                    self.contexts.pop(correlation, None)
        alerts += self._flush(time.monotonic())
        return alerts

    def _flush(self, now: float, force: Optional[Dict] = None) -> List[Dict]:
        """Emit pending passkey alerts once the app and website are known, or after 2 s."""
        out, keep = [], []
        for p in self.pending:
            ctx = p['ctx']
            if ctx is force or (ctx['app'] and ctx['rp']) or now - p['at'] >= 2.0:
                out.append(self._alert(p['what'], ctx))
            else:
                keep.append(p)
        self.pending = keep
        return out

    def _learn_rp(self, hexreq: str) -> None:
        try:
            rp = cbor.find_key(cbor.decode(winevents.hex_to_bytes(hexreq)), "rpId")
        except Exception:
            rp = None
        return rp if isinstance(rp, str) else None

    def _alert(self, what: str, context: Dict) -> Dict:
        image = context['app'].get("name") or context['app'].get("path") or ""
        process = clean(ntpath.basename(image) or "unknown process", 120)
        app = clean(friendly_app(image), 120) if image else "Unknown requester"
        path = clean(context['app'].get("path") or "", 300)
        pub = context['app'].get("publisher") or ""
        if not pub and path:
            pub = signer.publisher(path)
        pub = clean(pub or signer.UNAVAILABLE, 160)
        window = None
        try:
            window = self.fg_lookup(image) if image else None
        except Exception:
            window = None
        window_title = clean((window or {}).get("title", ""), 200)
        if context['rp']:
            site, source = clean(context['rp'], 160), RP_SOURCE
        elif (window or {}).get("hwnd") and (ab := addrbar.address_bar_sites(window["hwnd"])):
            site, source = clean(ab[0], 200), "browser address bar"
        elif site_from_title(window_title):
            site, source = site_from_title(window_title), "browser window title"
        else:
            site, source = "Unknown website", "not found"
        return make_alert(
            "passkey",
            f"Passkey request from {app}",
            f"Website: {site} | App: {app} ({process}, {pub}) | Event: {what} | Path: {path}",
            level="approval",
            request_type="passkey",
            site=site,
            website_source=source,
            app=app,
            source_app=app,
            process=process,
            path=path,
            publisher=pub,
            window_title=window_title,
            transaction=clean(context.get('tid') or "", 60),
            event_ids=list(context.get('eids') or []),
            attribution='Correlated Windows WebAuthn event metadata; publisher from the signed executable when available',
        )

    def prime(self, events: List[Dict]) -> None:
        for ev in events:
            self.last_id = max(self.last_id, ev["record_id"])
        self.primed = True


class ProcessPromptWatcher:
    """Detects prompt-hosting processes (consent.exe, CredentialUIBroker.exe) and traces the caller."""

    def __init__(self):
        self.table = PROC_PROMPTS.get(sys.platform if sys.platform in PROC_PROMPTS else "linux", {})
        self.seen: Set[int] = set()
        self.recent: Dict[int, float] = {}
        self.fg_history: List[Dict[str, Any]] = []
        self.primed = False
        # UAC prompts whose elevated child has not appeared yet, oldest first.
        self.awaiting: List[Dict[str, Any]] = []
        self.is_elevated = requester.is_elevated
        # Latest foreground window per image, for passkey website fallback.
        self.last_window: Dict[str, Dict[str, Any]] = {}
        self.last_page: Any = None
        self.page_seen: Dict[str, float] = {}

    def recent_window(self, image: str) -> Optional[Dict[str, Any]]:
        entry = self.last_window.get(ntpath.basename(image or "").lower())
        if entry and time.time() - entry["time"] < 120:
            return entry
        return None

    def _passcode_check(self, fg: Optional[Dict[str, Any]], now: float) -> List[Dict]:
        """A browser tab titled like a code entry page is logged as a passcode request."""
        if not fg or fg["name"].lower() not in BROWSERS:
            return []
        title = fg.get("title") or ""
        key = (fg["pid"], title)
        if key == self.last_page:
            return []
        self.last_page = key
        if not self.primed or not PASSCODE_TITLE.search(title):
            return []
        if now - self.page_seen.get(title, 0) < 600:
            return []
        if len(self.page_seen) > 200:
            self.page_seen.clear()
        self.page_seen[title] = now
        app = friendly_app(fg["name"])
        site, source = "", ""
        if fg.get("hwnd"):
            found = addrbar.address_bar_sites(fg["hwnd"])
            if found:
                site, source = found[0], "browser address bar"
        if not site and site_from_title(title):
            site, source = site_from_title(title), "browser window title"
        if not site and site_name_from_title(title):
            site, source = site_name_from_title(title), "site name in window title"
        site = clean(site or "Unknown website", 200)
        exe = fg.get("exe", "")
        pub = signer.publisher(exe) if exe else signer.UNAVAILABLE
        return [make_alert(
            "passcode", f"Code request in {app}",
            f"Website: {site} | App: {app} ({fg['name']}, {pub}) | Page: {clean(title, 160)}",
            level="approval", request_type="passcode", app=app, source_app=app, process=fg["name"],
            site=site, website_source=source or "not found", publisher=pub,
            window_title=clean(title, 200), path=clean(exe, 300),
            attribution="Browser tab title matched a code entry page; address bar read for host and path only")]

    def poll(self) -> List[Dict]:
        alerts: List[Dict] = []
        now = time.time()

        # 1. Update foreground window history (before prompt switches desktop)
        fg = get_foreground_process()
        if fg:
            self.last_window[fg["name"].lower()] = {**fg, "time": now}
            alerts += self._passcode_check(fg, now)
            alerts += self._payment_check(fg, now)
        if fg and fg["name"].lower() not in self.table:
            # Keep unique rolling history of last 5 foreground apps
            if not self.fg_history or self.fg_history[-1].get("pid") != fg["pid"]:
                self.fg_history.append({**fg, "time": now, "seen": now})
                if len(self.fg_history) > 5:
                    self.fg_history.pop(0)
            else:
                self.fg_history[-1].update(fg, seen=now)

        # 2. Check running processes
        current: Set[int] = set()
        new_pids: Set[int] = set()
        for p in psutil.process_iter(["pid", "name", "create_time"]):
            try:
                pid, name = p.info["pid"], (p.info["name"] or "").lower()
                current.add(pid)
                if pid in self.seen:
                    continue
                if name in self.table and self.primed:
                    kind, label = self.table[name]
                    alerts.append(self._prompt_alert(p, kind, label))
                elif self.primed:
                    self.recent[pid] = p.info["create_time"] or now
                    new_pids.add(pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        for entry in self.awaiting:
            if entry["ended"] is None and entry.get("consent_pid") not in current:
                entry["ended"] = now
        if self.awaiting and new_pids:
            alerts += self._check_elevated_children(new_pids)
        self.awaiting = [e for e in self.awaiting
                         if now - e["started"] < AWAIT_MAX and (e["ended"] is None or now - e["ended"] < AWAIT_AFTER_PROMPT)]

        self.seen = current
        self.recent = {k: v for k, v in self.recent.items() if now - v < 15 and k in current}
        self.primed = True
        return alerts

    def _prompt_alert(self, p: psutil.Process, kind: str, label: str) -> Dict:
        # consent.exe arguments are undocumented and never name the requester, so
        # its command line is never read. Attribution comes from the labeled
        # wrapper's declaration now and from the elevated child after approval.
        candidate = ""
        last_fg = None
        if self.fg_history and time.time() - self.fg_history[-1].get('seen', self.fg_history[-1]['time']) <= 5:
            last_fg = self.fg_history[-1]
            candidate = clean(last_fg.get('name', ''), 120)
        consent_pid = getattr(p, "pid", None)
        if kind == "credui" and sys.platform == "win32":
            return self._credui_alert(consent_pid, last_fg, label, candidate)
        if kind != "uac":
            detail = "Windows opened a credential prompt. Read the Windows prompt to see which app asked."
            return make_alert(kind, label, detail, level="approval", app="Credential prompt",
                              path="", site="-", attribution="Prompt detected; requester not attributed",
                              foreground_candidate=candidate, consent_pid=consent_pid,
                              verified=False, unverified_reasons=["requester not attributed"])

        told = approvals.announced()
        declared = None if told else reporting.claim_pending()
        snapshots = {pid: requester.parent_chain(pid) for pid in self.recent}
        self.awaiting.append({"consent_pid": consent_pid, "started": time.time(),
                              "ended": None, "snapshots": snapshots, "label": declared, "told": told})
        if told:
            return make_alert(
                kind, f"Admin request from {told['by']}",
                f"{told['id']}: {told['by']} asks: {told['title']}. Why: {told['why']} Compare {told['id']} under Show more details in the Windows prompt.",
                level="approval", app=told["by"], session=told["id"], reason=told["title"], path="", site="-",
                publisher="Self-reported in the approval window, not independently verified",
                attribution="Announced by an approval window (self-reported)",
                foreground_candidate=candidate, consent_pid=consent_pid, request=told["id"])
        if declared:
            chain = declared.get("chain") or []
            app = clean(declared["app"], 80)
            return make_alert(
                kind, f"Admin request from {app}",
                f"Session: {declared['session']} | Reason: {declared['reason']} | Via: {requester.chain_names(chain)}",
                level="approval", app=app, session=declared["session"], reason=declared["reason"],
                chain=requester.describe_chain(chain), publisher=_agent_signer(chain),
                path=declared.get("script", ""), site="-",
                attribution="Declared by the labeled elevation wrapper; process chain observed",
                foreground_candidate=candidate, consent_pid=consent_pid)

        newest = max(self.recent, key=self.recent.get, default=None)
        hint = requester.chain_names(snapshots.get(newest, [])) if newest else "no new process"
        return make_alert(
            kind, "Unlabeled admin request",
            f"No approval window announced this prompt and no labeled wrapper declared it. Choose No unless you started it yourself. The requester is confirmed after approval. Newest process before the prompt: {hint}",
            level="approval", app="Unlabeled request", path="", site="-",
            publisher="no declaration", attribution="Prompt detected; no labeled declaration",
            foreground_candidate=candidate, consent_pid=consent_pid)

    def _credui_alert(self, pid, last_fg, label, candidate) -> Dict:
        """Name the app, purpose and website of a Windows Security prompt from evidence."""
        cand = None
        if last_fg:
            cand = {k: last_fg.get(k) for k in ("hwnd", "pid", "name", "exe", "title")}
            t = last_fg.get("title") or ""
            if site_from_title(t):
                cand.update(site=site_from_title(t), site_source="browser window title")
        info = promptinfo.identify(pid, cand, friendly_app, addrbar.address_bar_sites,
                                   lambda exe: signer.publisher(exe) if exe else "")
        app = clean(info["app"], 80)
        pub = clean(info["publisher"] or signer.UNAVAILABLE, 160)
        site = clean(info["site"] or "Unknown website", 200)
        what = "Windows Hello PIN request" if info["pin"] else "Windows Security prompt"
        purpose = f" for {info['purpose']}" if info["purpose"] else ""
        on_site = f" on {site}" if info["site"] else ""
        title = f"{what} from {app}" if app != "Unknown requester" else label
        detail = (f"{what} from {app} ({pub}){purpose}{on_site} | Confidence: {info['confidence']}"
                  f" ({'; '.join(info['evidence']) or 'no evidence'})")
        return make_alert(
            "credui", title, detail, level="approval", app=app, source_app=app,
            process=clean(info["process"] or "", 120), pid=info["requester_pid"], path=clean(info["path"], 300),
            publisher=pub, site=site, website_source=info["website_source"], purpose=info["purpose"],
            named_app=clean(info["named_app"], 80), confidence=info["confidence"], verified=info["verified"],
            evidence=info["evidence"], unverified_reasons=info["unverified_reasons"],
            window_class=info["window_class"], window_title=clean(info["window_title"], 200),
            host_process=info["host_process"], host_pid=pid, host_parent=info["host_parent"],
            parent=info["host_parent"], foreground_candidate=candidate, consent_pid=pid,
            attribution="Static prompt text, owner or foreground window, and the browser address bar (host only)")

    def _payment_check(self, fg: Optional[Dict[str, Any]], now: float) -> List[Dict]:
        """A browser payment or QR popup (for example "Apple Pay - Brave") is recorded with its opener site."""
        if not fg or fg["name"].lower() not in BROWSERS:
            return []
        title = fg.get("title") or ""
        wins = self.__dict__.setdefault("browser_wins", {})
        hwnd = fg.get("hwnd")
        is_pay = bool(PAYMENT_TITLE.search(BROWSER_SUFFIX.sub("", title)))
        prev = wins.get(hwnd)
        wins[hwnd] = {**fg, "time": now, "payment": is_pay}
        if len(wins) > 40:
            for k in sorted(wins, key=lambda k: wins[k]["time"])[:10]:
                wins.pop(k, None)
        if not is_pay or not self.primed or (prev and prev.get("title") == title):
            return []
        seen = self.__dict__.setdefault("pay_seen", {})
        key = (hwnd, title)
        if key in seen and now - seen[key] < 600:
            return []
        seen[key] = now
        app = friendly_app(fg["name"])
        found = addrbar.address_bar_sites(hwnd) if hwnd else []
        site = found[0] if found else ""
        opener = [w for h, w in wins.items() if h != hwnd and w["pid"] == fg["pid"] and not w.get("payment")
                  and now - w["time"] < 600]
        opener.sort(key=lambda w: w["time"], reverse=True)
        opener_site, opener_source = "", "not found"
        if opener:
            o = opener[0]
            got = addrbar.address_bar_sites(o["hwnd"]) if o.get("hwnd") else []
            if got:
                opener_site, opener_source = got[0], "address bar of the window in front before the popup"
            elif site_from_title(o.get("title", "")) or site_name_from_title(o.get("title", "")):
                opener_site = site_from_title(o["title"]) or site_name_from_title(o["title"])
                opener_source = "title of the window in front before the popup"
        pub = signer.publisher(fg.get("exe", "")) if fg.get("exe") else signer.UNAVAILABLE
        kind_txt = "QR code" if re.search(r"code|qr|scan", title + site, re.I) else "payment"
        name = clean(BROWSER_SUFFIX.sub("", title), 60)
        reasons = [] if (site and opener_site) else ["opener site not found" if site else "popup site not found"]
        return [make_alert(
            "payment", f"{name} window in {app}",
            f"Payment window: {name} | Site: {site or 'Unknown website'} | Opened from: {opener_site or 'Unknown website'} | App: {app} ({fg['name']}, {pub})",
            level="approval", request_type="payment", payment_kind=kind_txt, app=app, source_app=app,
            process=fg["name"], pid=fg.get("pid"), path=clean(fg.get("exe", ""), 300), publisher=pub,
            site=clean(site or "Unknown website", 200), website_source="browser address bar" if site else "not found",
            opener_site=clean(opener_site, 200), opener_source=opener_source, window_title=clean(title, 200),
            verified=not reasons, unverified_reasons=reasons,
            attribution="Browser window title matched a payment or QR popup; address bars read for host and path only")]

    def _check_elevated_children(self, new_pids: Set[int]) -> List[Dict]:
        """Attribute each pending UAC prompt to the elevated process it produced.

        UAC makes the requester the parent of the elevated process, and that
        parent is not itself elevated. Elevated processes spawning more elevated
        children are therefore never mistaken for an approved prompt.
        """
        alerts: List[Dict] = []
        for pid in sorted(new_pids):
            if not self.awaiting:
                break
            try:
                if self.is_elevated(pid) is not True:
                    continue
                proc = requester._process(pid)
                parent, image = proc.ppid(), proc.name()
                if proc.create_time() < self.awaiting[0]["started"] - 1:
                    continue
                # The requester runs unelevated. An unreadable parent that still
                # exists is a SYSTEM service (Task Scheduler), not a UAC requester;
                # one that already exited is resolved from the prompt time snapshot.
                parent_elevated = self.is_elevated(parent)
                if parent_elevated is True or (parent_elevated is None and psutil.pid_exists(parent)):
                    continue
                try:
                    cmdline = proc.cmdline()
                except (psutil.AccessDenied, OSError):
                    cmdline = []
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
            entry = self.awaiting.pop(0)
            chain = requester.parent_chain(parent) or entry["snapshots"].get(parent, [])
            alerts.append(self._approved_alert(image, chain, requester.parse_label(cmdline) or _announced_label(entry.get("told"), cmdline)))
        return alerts

    def _approved_alert(self, image: str, chain: List[Dict], label: Optional[Dict[str, str]]) -> Dict:
        described = requester.describe_chain(chain)
        if label:
            # Already announced at prompt time; record the verified chain quietly.
            return make_alert(
                "uac-approved", f"Approved admin request from {label['app']}",
                f"Session: {label['session']} | Reason: {label['reason']} | Elevated: {image} | Via: {requester.chain_names(chain)}",
                level="info", notify=False, app=label["app"], session=label["session"],
                reason=label["reason"], chain=described, publisher=_agent_signer(chain), path="", site="-",
                attribution="Label read from the elevated command line; parent chain observed")
        return make_alert(
            "uac-unlabeled", f"Unlabeled request from {requester.chain_names(chain, last=3)}",
            f"Elevated without a label: {image} | Requested by: {described}",
            level="approval", app="Unlabeled request", chain=described,
            publisher=_agent_signer(chain), path="", site="-",
            attribution="Parent chain of the elevated process observed; no label")


# Shells and hosts between an agent and its elevation request. The first other
# image in the chain is the app that asked, and its signer is reported.
_HOSTS = {"explorer.exe", "svchost.exe", "sihost.exe", "cmd.exe", "conhost.exe", "powershell.exe",
          "pwsh.exe", "bash.exe", "sh.exe", "windowsterminal.exe", "openconsole.exe"}
AWAIT_MAX = 600
AWAIT_AFTER_PROMPT = 30


def _announced_label(told: Optional[Dict[str, str]], cmdline: List[str]) -> Optional[Dict[str, str]]:
    """The approval window's label, only when the elevated command itself carries the same request number."""
    if not told or f"AuthSentinel {told['id']}:" not in " ".join(cmdline):
        return None
    return {"app": told["by"], "session": told["id"], "reason": told["title"]}


def _agent_signer(chain: List[Dict]) -> str:
    agent = next((c for c in chain if c["name"].lower() not in _HOSTS), chain[-1] if chain else None)
    if not agent or not agent.get("exe"):
        return "signer unavailable"
    return requester.signers([agent["exe"]]).get(agent["exe"], "signer unavailable")



def program_context(program: str) -> Dict[str, Any]:
    """The running process of a program and the chain that started it."""
    want = ntpath.normcase(program or "")
    newest = None
    for p in psutil.process_iter(["pid", "name", "create_time"]):
        try:
            if (p.info["name"] or "").lower() == ntpath.basename(want).lower() and ntpath.normcase(p.exe()) == want:
                if newest is None or p.info["create_time"] > newest.info["create_time"]:
                    newest = p
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
    chain = requester.parent_chain(newest.info["pid"]) if newest else []
    return {"pid": newest.info["pid"] if newest else None, "chain": chain}


def firewall_alert(f: Dict[str, Any]) -> Dict:
    program = f["program"]
    name = clean(ntpath.basename(program), 80)
    if f["what"] != "asked":
        return make_alert("firewall-result", f"Network access for {name}: {f['what']}",
                          f"Somebody answered the Windows Firewall question for {name}: {f['what']} on {f['networks']} networks.",
                          level="info", notify=False, app=name, path=clean(program, 300), site="-",
                          attribution="Windows Firewall log")
    chain = f.get("chain") or []
    starters = [c for c in chain[:-1] if c["name"].lower() not in _HOSTS]
    by = clean(starters[-1]["name"], 80) if starters else ""
    return make_alert(
        "firewall", f"Windows Firewall asks about {name}",
        f"{name} wants to accept connections from other devices ({f['networks']} networks)."
        f" Started by: {requester.chain_names(chain) if chain else 'not found, it may have ended'}."
        " Cancel keeps it blocked; programs on this PC still reach it.",
        level="approval", app=f"{name}, started by {by}" if by else name, process=name, pid=f.get("pid"),
        path=clean(program, 300), publisher=signer.publisher(program) or signer.UNAVAILABLE, site="-",
        chain=requester.describe_chain(chain) if chain else "", networks=f["networks"],
        attribution="Windows Firewall log names the program; process chain observed")


class Monitor(threading.Thread):
    def __init__(self, on_alert: Callable[[Dict], None], interval: float = 0.25, host: str = "tray"):
        super().__init__(daemon=True, name="AuthSentinelMonitor")
        self.on_alert = on_alert
        self.interval = interval
        self.stop_evt = threading.Event()
        self.paused = threading.Event()
        self.web = WebAuthnTracker()
        self.procs = ProcessPromptWatcher()
        self.web.fg_lookup = self.procs.recent_window
        self.firewall = firewall.FirewallTracker(program_context)
        self.host = host
        self.lease = lease.Lease()
        self.errors: Dict[str, str] = {}

    def stop(self) -> None:
        self.stop_evt.set()

    def _passkey_dialog(self, a: Dict) -> Dict:
        """A Windows Security dialog during a passkey request is that request, not an admin prompt."""
        ctx = self.web.active_passkey() if a.get("kind") == "credui" else None
        if not ctx:
            return a
        image = ctx['app'].get("name") or ctx['app'].get("path") or ""
        app = friendly_app(image) if image else "Unknown requester"
        site = clean(ctx.get('rp') or "Unknown website", 160)
        path = ctx['app'].get("path") or ""
        pub = clean(ctx['app'].get("publisher") or (signer.publisher(path) if path else "") or signer.UNAVAILABLE, 160)
        a.update(kind="passkey", request_type="passkey", notify=False, publisher=pub,
                 title=clean(f"Windows Security passkey dialog for {app}", 80),
                 detail=clean(f"Website: {site} | App: {app} | Host: CredentialUIBroker.exe (Sign in with a passkey)", 320),
                 app=app, source_app=app, site=site, process=ntpath.basename(image),
                 attribution="CredentialUIBroker opened during an active WebAuthn transaction")
        if ctx.get('rp'):
            # Windows logged the website itself, so an earlier "website not found" no longer holds.
            a.update(website_source=RP_SOURCE,
                     evidence=[*a.get("evidence", []), "Windows logged the website of the open passkey request"],
                     unverified_reasons=[r for r in a.get("unverified_reasons", []) if r != "website not found"])
            if a.get("confidence") == "low" and image:
                a["confidence"] = "medium"
        return a

    def _quiet_follow_up(self, a: Dict) -> None:
        """One notification per prompt: a follow up record of an admin prompt stays in the log only."""
        kind = a.get("kind")
        now = time.monotonic()
        if kind == "credui" and a.get("notify", True):
            last = getattr(self, "last_credui_notice", None)
            if last and now - last[0] < 15 and last[1] == a.get("app"):
                a["notify"] = False
                a["notification"] = "suppressed: second Windows Security prompt of the same request"
                return
            self.last_credui_notice = (now, a.get("app"))
        if kind == "uac" and a.get("notify", True):
            self.last_uac_notice = now
        elif kind == "uac-unlabeled" and a.get("notify", True):
            last = getattr(self, "last_uac_notice", None)
            if last is not None and now - last < 120:
                a["notify"] = False
                a["notification"] = "suppressed: follow up of the admin prompt already announced"

    def _source(self, name: str, read: Callable[[], List[Dict]]) -> List[Dict]:
        """One source that fails must not blind the others. Each new fault is logged once."""
        try:
            out = read()
            self.errors.pop(name, None)
            return out
        except Exception as exc:
            fault = type(exc).__name__
            if self.errors.get(name) != fault:
                store.audit({"kind": "monitor-error", "source": name, "error": fault})
            self.errors[name] = fault
            return []

    def _prime(self) -> None:
        if sys.platform == "win32":
            self._source("passkeys", lambda: self.web.prime(winevents.read_recent(WEBAUTHN_LOG, 20)) or [])
            self._source("firewall", lambda: self.firewall.prime(winevents.read_recent(firewall.LOG, 20)) or [])

    def run(self) -> None:
        try:
            # Another host may be watching already. Stand by, and take over when it ends.
            while not self.lease.take():
                if self.stop_evt.wait(2):
                    return
            started = time.time()
            self._prime()
            last_beat = last_wall = 0.0
            while not self.stop_evt.wait(self.interval):
                now = time.monotonic()
                if now - last_beat >= 5:
                    last_beat = now
                    lease.beat(self.host, started, dict(self.errors), self.paused.is_set())
                if self.paused.is_set():
                    continue
                settings = store.load_settings()
                alerts: List[Dict] = []
                if sys.platform == "win32" and settings.get("watch_webauthn", True):
                    alerts += self._source("passkeys", lambda: self.web.feed(winevents.read_recent(WEBAUTHN_LOG, 40)))
                if sys.platform == "win32" and settings.get("watch_firewall", True) and now - last_wall >= 0.75:
                    last_wall = now
                    alerts += self._source("firewall", lambda: [firewall_alert(f) for f in self.firewall.feed(winevents.read_recent(firewall.LOG, 60))])
                watch = {'credui': 'watch_credui', 'passcode': 'watch_passcode'}
                alerts += [self._passkey_dialog(a) for a in self._source("prompts", self.procs.poll)
                           if settings.get(watch.get(a['kind'], 'watch_uac'), True)]
                for a in alerts:
                    self._source("alerts", lambda a=a: self._deliver(a) or [])
        finally:
            self.lease.release()

    def _deliver(self, a: Dict) -> None:
        consent_pid = a.get("consent_pid")
        if isinstance(consent_pid, int) and consent_pid > 0 and a.get("kind") in ("uac", "credui"):
            # Wait briefly to verify consent.exe is an active interactive prompt
            # and did not exit immediately without displaying a dialog.
            time.sleep(0.08)
            if not psutil.pid_exists(consent_pid):
                a["notify"] = False
                a["detail"] = f"{a.get('detail', '')} (prompt process exited without interactive dialog)"
        store.audit(a)
        unverified.check(a)
        # Dispatch notification across all channels (WinRT toast, chime, tray)
        self._quiet_follow_up(a)
        if a.get("notify", True):
            notifier.notify_all_channels(a)
        self.on_alert(a)
