"""Read bounded local application declarations. Never treat them as identity proof."""
import json
import os
import re

from . import store

ID = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._]{0,79}\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+]{0,31}\Z")
FIELDS = {"schema_version", "app_id", "app_version", "display_name", "publisher", "authorization", "trust"}


def registered_apps(root=None):
    """Read up to 128 directory entries, each at most 4096 bytes."""
    root = root if root is not None else store.data_dir() / "registrations"
    found = []
    try:
        with os.scandir(root) as entries:
            for index, entry in enumerate(entries):
                if index >= 128:
                    break
                if not entry.name.endswith(".json") or not entry.is_file(follow_symlinks=False):
                    continue
                try:
                    with open(entry.path, "rb") as handle:
                        raw = handle.read(4097)
                    if len(raw) > 4096:
                        continue
                    m = json.loads(raw)
                    if not isinstance(m, dict) or set(m) != FIELDS or type(m["schema_version"]) is not int or m["schema_version"] != 1:
                        continue
                    if not all(isinstance(m[k], str) for k in FIELDS - {"schema_version"}):
                        continue
                    if not ID.fullmatch(m["app_id"]) or entry.name != m["app_id"] + ".json":
                        continue
                    if not VERSION.fullmatch(m["app_version"]) or not LABEL.fullmatch(m["display_name"]) or not LABEL.fullmatch(m["publisher"]):
                        continue
                    if m["authorization"] not in {"uac", "webauthn", "credential", "multiple", "none"} or m["trust"] != "unverified_self_report":
                        continue
                    found.append(m)
                except (OSError, ValueError, UnicodeError):
                    continue
    except OSError:
        pass
    return sorted(found, key=lambda m: m["app_id"])
