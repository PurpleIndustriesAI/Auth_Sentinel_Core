"""Minimal, bounds-checked CBOR decoder (enough to read CTAP/WebAuthn requests)."""
import struct
from typing import Any, Tuple

MAX_DEPTH = 16
MAX_ITEMS = 4096


def _arg(data: bytes, i: int, info: int) -> Tuple[int, int]:
    if info < 24:
        return info, i
    size = {24: 1, 25: 2, 26: 4, 27: 8}.get(info)
    if size is None or i + size > len(data):
        raise ValueError("bad cbor length")
    return int.from_bytes(data[i:i + size], "big"), i + size


def _item(data: bytes, i: int, depth: int) -> Tuple[Any, int]:
    if depth > MAX_DEPTH or i >= len(data):
        raise ValueError("cbor too deep or truncated")
    major, info = data[i] >> 5, data[i] & 0x1F
    i += 1
    if major == 7:
        if info == 20:
            return False, i
        if info == 21:
            return True, i
        if info in (22, 23):
            return None, i
        if info == 27:
            return struct.unpack(">d", data[i:i + 8])[0], i + 8
        raise ValueError("unsupported simple value")
    n, i = _arg(data, i, info)
    if major == 0:
        return n, i
    if major == 1:
        return -1 - n, i
    if major in (2, 3):
        if i + n > len(data):
            raise ValueError("truncated string")
        raw = data[i:i + n]
        return (raw if major == 2 else raw.decode("utf-8", "replace")), i + n
    if n > MAX_ITEMS:
        raise ValueError("too many items")
    if major == 4:
        out = []
        for _ in range(n):
            v, i = _item(data, i, depth + 1)
            out.append(v)
        return out, i
    if major == 5:
        d = {}
        for _ in range(n):
            k, i = _item(data, i, depth + 1)
            v, i = _item(data, i, depth + 1)
            d[k if isinstance(k, (str, int)) else repr(k)] = v
        return d, i
    if major == 6:
        return _item(data, i, depth + 1)
    raise ValueError("bad major type")


def decode(data: bytes) -> Any:
    return _item(data, 0, 0)[0]


def find_key(obj: Any, key: str, depth: int = 0) -> Any:
    """Depth-first search for a string key inside nested dict/list data."""
    if depth > MAX_DEPTH:
        return None
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            r = find_key(v, key, depth + 1)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = find_key(v, key, depth + 1)
            if r is not None:
                return r
    return None
