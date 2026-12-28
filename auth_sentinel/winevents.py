"""Read-only Windows Event Log reader (wevtapi via ctypes, no extra deps).

Only metadata needed for notifications is extracted. Assertion responses,
signatures and clientDataJSON are never read into memory beyond XML parsing and
are never logged or persisted.
"""
import ctypes
import re
import sys
import xml.etree.ElementTree as ET
from ctypes import wintypes
from typing import Dict, List

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
EvtQueryChannelPath = 0x1
EvtQueryReverseDirection = 0x200
EvtRenderEventXml = 1
SAFE_DATA = {"Command", "TransactionId", "Application", "ImageName", "ImagePublisher", "Request", "RpId", "SetupType", "Action", "Name", "Value",
             # Windows Firewall rules: which program, which networks, who changed the rule
             "RuleId", "ApplicationPath", "Direction", "Profiles", "ModifyingApplication"}


def read_recent(channel: str, count: int = 50) -> List[Dict]:
    """Return up to `count` newest events (oldest first) as dicts."""
    if sys.platform != "win32":
        return []
    wevt = ctypes.windll.wevtapi
    wevt.EvtQuery.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    wevt.EvtQuery.restype = wintypes.HANDLE
    wevt.EvtNext.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    wevt.EvtNext.restype = wintypes.BOOL
    wevt.EvtRender.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
    wevt.EvtRender.restype = wintypes.BOOL
    wevt.EvtClose.argtypes = [wintypes.HANDLE]
    wevt.EvtClose.restype = wintypes.BOOL
    q = wevt.EvtQuery(None, channel, None, EvtQueryChannelPath | EvtQueryReverseDirection)
    if not q:
        return []
    out: List[Dict] = []
    try:
        handles = (wintypes.HANDLE * count)()
        got = wintypes.DWORD()
        if not wevt.EvtNext(q, count, handles, 1000, 0, ctypes.byref(got)):
            return []
        for idx in range(got.value):
            h = handles[idx]
            try:
                size, props = wintypes.DWORD(0), wintypes.DWORD(0)
                wevt.EvtRender(None, h, EvtRenderEventXml, 0, None, ctypes.byref(size), ctypes.byref(props))
                buf = ctypes.create_unicode_buffer(size.value)
                if wevt.EvtRender(None, h, EvtRenderEventXml, size.value, buf, ctypes.byref(size), ctypes.byref(props)):
                    ev = parse_event_xml(buf.value)
                    if ev:
                        out.append(ev)
            finally:
                wevt.EvtClose(h)
    finally:
        wevt.EvtClose(q)
    out.reverse()
    return out


def parse_event_xml(xml: str) -> Dict:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return {}
    sysn = root.find(f"{NS}System")
    if sysn is None:
        return {}
    rec = sysn.find(f"{NS}EventRecordID")
    eid = sysn.find(f"{NS}EventID")
    if rec is None or eid is None:
        return {}
    data: Dict[str, str] = {}
    pending = None
    for d in root.iter(f"{NS}Data"):
        name, text = d.get("Name"), (d.text or "")
        if name == "Name":
            pending = text
        elif name == "Value" and pending:
            if pending in SAFE_DATA:
                data[pending] = text
            pending = None
        elif name in SAFE_DATA:
            data[name] = text
    correlation = sysn.find(f"{NS}Correlation")
    activity = correlation.get('ActivityID', '') if correlation is not None else ''
    try:
        return {"record_id": int(rec.text), "event_id": int(eid.text), "activity_id": activity, "data": data}
    except (ValueError, TypeError):
        return {}


_HEX = re.compile(r"^(?:0x)?([0-9A-Fa-f]+)$")


def hex_to_bytes(s: str) -> bytes:
    m = _HEX.match(s.strip())
    if not m or len(m.group(1)) % 2 or len(m.group(1)) > 400_000:
        return b""
    return bytes.fromhex(m.group(1))
