"""Authenticode publisher name of a signed executable (read only, in process)."""
import ctypes
import ntpath
import sys
from ctypes import wintypes

UNAVAILABLE = "Publisher not available"
_cache = {}


class _GUID(ctypes.Structure):
    _fields_ = [("a", wintypes.DWORD), ("b", wintypes.WORD), ("c", wintypes.WORD), ("d", ctypes.c_ubyte * 8)]


class _WFI(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR), ("hFile", wintypes.HANDLE),
                ("pgKnownSubject", ctypes.c_void_p)]


class _WD(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p), ("pSIPClientData", ctypes.c_void_p),
                ("dwUIChoice", wintypes.DWORD), ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                ("pFile", ctypes.c_void_p), ("dwStateAction", wintypes.DWORD), ("hWVTStateData", wintypes.HANDLE),
                ("pwszURLReference", wintypes.LPCWSTR), ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                ("pSignatureSettings", ctypes.c_void_p)]


_GENERIC_VERIFY = _GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))


def _company_name(path: str) -> str:
    v = ctypes.windll.version
    n = v.GetFileVersionInfoSizeW(path, None)
    if not n:
        return ""
    buf = ctypes.create_string_buffer(n)
    if not v.GetFileVersionInfoW(path, 0, n, buf):
        return ""
    p, l = ctypes.c_void_p(), wintypes.UINT()
    pairs = []
    if v.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(p), ctypes.byref(l)) and l.value >= 4:
        arr = ctypes.cast(p, ctypes.POINTER(wintypes.WORD * (l.value // 2)))[0]
        pairs = [(arr[i], arr[i + 1]) for i in range(0, len(arr) - 1, 2)]
    pairs += [(0x0409, 0x04B0), (0x0409, 0x04E4)]
    for lang, cp in pairs:
        q = "\\StringFileInfo\\%04x%04x\\CompanyName" % (lang, cp)
        if v.VerQueryValueW(buf, q, ctypes.byref(p), ctypes.byref(l)) and l.value:
            name = ctypes.wstring_at(p, l.value).rstrip("\x00").strip()
            if name:
                return name
    return ""


def _signature_valid(path: str) -> bool:
    wt = ctypes.windll.wintrust
    fi = _WFI(ctypes.sizeof(_WFI), path, None, None)
    d = _WD()
    d.cbStruct = ctypes.sizeof(_WD)
    d.dwUIChoice = 2            # WTD_UI_NONE
    d.fdwRevocationChecks = 0   # WTD_REVOKE_NONE
    d.dwUnionChoice = 1         # WTD_CHOICE_FILE
    d.pFile = ctypes.cast(ctypes.pointer(fi), ctypes.c_void_p)
    d.dwStateAction = 1         # WTD_STATEACTION_VERIFY
    d.dwProvFlags = 0x10        # WTD_CACHE_ONLY_URL_RETRIEVAL: never go online
    g = _GENERIC_VERIFY
    r = wt.WinVerifyTrust(wintypes.HWND(-1), ctypes.byref(g), ctypes.byref(d))
    d.dwStateAction = 2         # WTD_STATEACTION_CLOSE
    wt.WinVerifyTrust(wintypes.HWND(-1), ctypes.byref(g), ctypes.byref(d))
    return (r & 0xFFFFFFFF) == 0


def publisher(path: str) -> str:
    """Signer name when the Authenticode signature is valid, else 'unsigned', else unavailable."""
    if sys.platform != "win32" or not path or not ntpath.isabs(path):
        return UNAVAILABLE
    key = path.lower()
    if key in _cache:
        return _cache[key]
    try:
        if _signature_valid(path):
            # The signature is valid, so the CompanyName in the version resource
            # is the publisher. Reading it needs no certificate parsing.
            result = _company_name(path) or "signed"
        else:
            result = "unsigned"
    except Exception:
        result = UNAVAILABLE
    _cache[key] = result
    return result
