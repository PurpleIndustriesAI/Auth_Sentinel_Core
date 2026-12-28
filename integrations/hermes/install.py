"""Registers Auth Sentinel as an MCP server of Hermes Agent, or takes it out again.

    python integrations/hermes/install.py [--check | --remove]

It edits only its own marked part below ``mcp_servers`` in ``~/.hermes/config.yaml``, so comments and other servers
stay as they are. The earlier file is kept beside it. Before anything is written, the server has to answer.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NAME = "auth-sentinel"
START, END = "  # AUTH-SENTINEL start: written by integrations/hermes/install.py", "  # AUTH-SENTINEL end"


def block(python: str, root: Path) -> str:
    q = lambda v: json.dumps(str(v).replace("\\", "/"))  # a JSON string is also a YAML string
    return "\n".join([START, f"  {NAME}:", f"    command: {q(python)}", "    args:", '    - "-m"', '    - "auth_sentinel.mcp_server"',
                      "    env:", f"      PYTHONPATH: {q(root)}", '      PYTHONUNBUFFERED: "1"', END])


def _cut(text: str) -> str:
    return re.sub(r"(?ms)^" + re.escape(START) + r"$.*?^" + re.escape(END) + r"\n?", "", text)


def without(text: str) -> str:
    text = _cut(text)
    return re.sub(r"(?m)^mcp_servers:[ \t]*\n(?=\S|\Z)", "", text)


def with_block(text: str, new: str) -> str:
    text = _cut(text.replace("\r\n", "\n"))
    if re.search(rf"(?m)^[ \t]+[\"']?{NAME}[\"']?:", text):
        raise ValueError(f"config.yaml already has its own entry named {NAME}. Remove that one first.")
    head = re.search(r"(?m)^mcp_servers:(.*)$", text)
    if not head:
        return text.rstrip("\n") + ("\n" if text.strip() else "") + "mcp_servers:\n" + new + "\n"
    rest = head.group(1).split("#")[0].strip()
    if rest not in ("", "{}"):
        raise ValueError("mcp_servers is written on one line. Put its servers on lines of their own first.")
    following = re.search(r"(?m)^( *)[^\s#]", text[head.end():])
    if not rest and following and following.group(1) and len(following.group(1)) != 2:
        raise ValueError("mcp_servers is not indented by two spaces.")
    return text[:head.start()] + "mcp_servers:\n" + new + "\n" + text[head.end():].lstrip("\n")


def answers(python: str, root: Path) -> bool:
    """Starts the server as Hermes will and asks for its tools."""
    ask = "".join(json.dumps({"jsonrpc": "2.0", "id": i, "method": m}) + "\n" for i, m in enumerate(("initialize", "tools/list")))
    try:
        r = subprocess.run([python, "-m", "auth_sentinel.mcp_server"], input=ask.encode(), capture_output=True, timeout=40, cwd=Path.home(),
                           env={**os.environ, "PYTHONPATH": str(root)}, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        last = json.loads(r.stdout.decode("utf-8").strip().splitlines()[-1])
        return any(t["name"] == "auth_status" for t in last["result"]["tools"])
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
        return False


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Register Auth Sentinel in Hermes Agent.")
    p.add_argument("--check", action="store_true"); p.add_argument("--remove", action="store_true")
    p.add_argument("--config", type=Path, default=Path(os.environ.get("HERMES_HOME", Path.home() / ".hermes")) / "config.yaml")
    a = p.parse_args(argv)
    if not a.config.parent.is_dir():
        print(f"Hermes is not set up here: {a.config.parent} does not exist."); return 1
    raw = a.config.read_bytes().decode("utf-8") if a.config.is_file() else ""
    was = raw.replace("\r\n", "\n")
    if not a.remove and not answers(sys.executable, ROOT):
        print("The Auth Sentinel server did not answer, so nothing was registered. Install the packages in requirements.txt for this Python."); return 1
    try:
        new = without(was) if a.remove else with_block(was, block(sys.executable, ROOT))
    except ValueError as e:
        print(e); return 1
    if new == was:
        print("Hermes: not registered" if a.remove else "Hermes: registered, and the server answers"); return 0
    if a.check:
        print("Hermes: missing or old"); return 1
    if raw:
        base, n = f"config.yaml.before-auth-sentinel-{time.strftime('%Y%m%d-%H%M%S')}", 1
        while (keep := a.config.with_name(base if n == 1 else f"{base}-{n}")).exists():
            n += 1
        keep.write_bytes(raw.encode("utf-8")); os.chmod(keep, 0o600)
    tmp = a.config.with_name("config.yaml.auth-sentinel.tmp")
    tmp.write_bytes((new.replace("\n", "\r\n") if "\r\n" in raw else new).encode("utf-8"))
    os.replace(tmp, a.config)
    print("Hermes: removed" if a.remove else "Hermes: registered, and the server answers. Start a new Hermes session to use it."); return 0


if __name__ == "__main__":
    raise SystemExit(main())
