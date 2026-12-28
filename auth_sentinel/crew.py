"""Kiro Crew / Hermes headless interface. All output is JSON; no credentials are ever emitted."""
import argparse
import json
import sys
import time

from . import __version__, autostart, firewall, lease, store
from .registration import registered_apps
from .monitor import Monitor


class CrewEngine:
    def status(self):
        s = store.load_settings()
        return {"app": "AuthSentinel", "version": __version__, "platform": sys.platform,
                "monitor": lease.health(), "settings": s, "autostart": autostart.is_enabled(),
                "recent_alerts": len(store.recent(100)), "registered_apps": registered_apps(),
                "summary": f"AuthSentinel {__version__}: notifications {'on' if s['notify'] else 'off'}"}

    def recent(self, n: int = 20):
        return {"alerts": store.recent(max(1, min(n, 200)))}

    def set_setting(self, key: str, value: bool):
        s = store.load_settings()
        if key not in store.DEFAULTS:
            return {"status": "error", "error": f"unknown setting {key}"}
        s[key] = value
        store.save_settings(s)
        return {"status": "success", "settings": s}

    def health(self):
        return lease.health()

    def network(self, program: str):
        return firewall.check(program)

    def watch(self, seconds: float, host: str = "terminal"):
        """Stream alerts as JSON lines for `seconds` (0 = until interrupted)."""
        m = Monitor(lambda a: print(json.dumps(a), flush=True), host=host)
        m.start()
        try:
            end = time.time() + seconds if seconds else None
            while m.is_alive() and (end is None or time.time() < end):
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        m.stop()
        m.join(5)
        return {"status": "stopped"}


def main(argv=None):
    if sys.platform == "win32":
        try:
            import ctypes
            # ATTACH_PARENT_PROCESS = -1
            if ctypes.windll.kernel32.AttachConsole(-1):
                sys.stdout = open("CONOUT$", "w", encoding="utf-8")
                sys.stderr = open("CONOUT$", "w", encoding="utf-8")
        except Exception:
            pass

    p = argparse.ArgumentParser(prog="auth_sentinel crew")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("status")
    r = sub.add_parser("recent"); r.add_argument("-n", type=int, default=20)
    s = sub.add_parser("set"); s.add_argument("key"); s.add_argument("value", choices=["on", "off"])
    w = sub.add_parser("watch"); w.add_argument("--seconds", type=float, default=0); w.add_argument("--host", default="terminal")
    sub.add_parser("health")
    n = sub.add_parser("network"); n.add_argument("program")
    a = sub.add_parser("autostart"); a.add_argument("action", choices=["on", "off", "status"])
    args = p.parse_args(argv)
    e = CrewEngine()
    if args.cmd == "recent":
        out = e.recent(args.n)
    elif args.cmd == "set":
        out = e.set_setting(args.key, args.value == "on")
    elif args.cmd == "watch":
        out = e.watch(args.seconds, args.host)
    elif args.cmd == "health":
        out = e.health()
    elif args.cmd == "network":
        out = e.network(args.program)
    elif args.cmd == "autostart":
        if args.action != "status":
            autostart.set_enabled(args.action == "on")
        out = {"autostart": autostart.is_enabled()}
    else:
        out = e.status()
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
