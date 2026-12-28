"""Entry point for a host such as Command Core.

Without arguments it watches until its input closes, which happens when the host ends. With arguments it answers one
question as JSON on its output.
"""
import json
import sys
import threading

from . import approvals, store
from .crew import CrewEngine
from .monitor import Monitor


def requests(limit: int = 20):
    """The newest approval requests: number, who, what and state. Not the script."""
    rows = []
    try:
        folders = [p for p in approvals.store().iterdir() if approvals.ID.fullmatch(p.name)]
    except OSError:
        return rows
    for folder in folders:
        try:
            state = json.loads((folder / "state.json").read_text("utf-8"))
            asked = json.loads((folder / "request.json").read_text("utf-8"))
            rows.append({"id": folder.name, "by": asked["by"], "title": asked["title"], "why": asked["why"],
                         "state": state["state"], "at": state["at"]})
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return sorted(rows, key=lambda r: r["at"], reverse=True)[:limit]


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    engine = CrewEngine()
    if not args:
        monitor = Monitor(lambda a: None, host="Command Core")
        monitor.start()
        closed = threading.Event()
        threading.Thread(target=lambda: (sys.stdin.buffer.read(), closed.set()), daemon=True).start()
        while monitor.is_alive() and not closed.wait(1):
            pass
        monitor.stop()
        monitor.join(5)
        return 0 if closed.is_set() else 1
    if args == ["overview"]:
        out = {**engine.status(), "alerts": list(reversed(store.recent(60))), "requests": requests()}
    elif args[0] == "set" and len(args) == 3:
        out = engine.set_setting(args[1], args[2] == "on")
    elif args[0] == "network" and len(args) == 2:
        out = engine.network(args[1])
    else:
        return 2
    sys.stdout.buffer.write(json.dumps(out, default=str).encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
