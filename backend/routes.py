"""Auth Sentinel hosted in Command Core.

The monitor runs as a child process, so a fault in it can not touch the gateway, and it is started again when it
ends. Command Core's own sign-in protects every route, and all of them are for the owner only: the log names programs
and websites. Nothing here can answer a Windows prompt or an approval request.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, List, Optional

from aiohttp import web

ROOT = Path(__file__).resolve().parents[1]
SETTINGS = ("notify", "watch_uac", "watch_webauthn", "watch_credui", "watch_firewall")
RETRY = (2, 5, 15, 60)


@dataclass
class Route:
    method: str
    path: str
    handler: Callable[..., Awaitable[web.Response]]


def python_and_env(root: Path = ROOT) -> tuple[str, dict]:
    """The gateway's Python with the packages it installed for this app, else the user's Auth Sentinel environment."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("CODEXCREW", "KIRO"))}
    env.update(PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
    deps = root / "data" / ".codexcrew-deps"
    own = Path.home() / ".authsentinel" / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not (deps / "psutil").is_dir() and own.is_file():
        env["PYTHONPATH"] = str(root)
        return str(own), env
    env["PYTHONPATH"] = os.pathsep.join([str(root), str(deps)])
    return sys.executable, env


class Watcher:
    def __init__(self) -> None:
        self.process: Optional[subprocess.Popen] = None
        self.task: Optional[asyncio.Task] = None
        self.starts = 0
        self.last_exit: Optional[int] = None

    def _spawn(self) -> subprocess.Popen:
        python, env = python_and_env()
        flags = (subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS) if os.name == "nt" else 0
        # It watches this pipe and ends with the gateway, also when the gateway is killed.
        return subprocess.Popen([python, "-m", "auth_sentinel.hosted"], cwd=ROOT, env=env, stdin=subprocess.PIPE,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)

    async def keep(self) -> None:
        quick = 0
        while True:
            began = asyncio.get_running_loop().time()
            try:
                self.process = await asyncio.to_thread(self._spawn)
                self.starts += 1
                self.last_exit = await asyncio.to_thread(self.process.wait)
            except OSError:
                self.last_exit = -1
            quick = 0 if asyncio.get_running_loop().time() - began > 120 else quick + 1
            await asyncio.sleep(RETRY[min(quick, len(RETRY)) - 1] if quick else RETRY[0])

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
            self.task = None
        p, self.process = self.process, None
        if p and p.poll() is None:
            p.stdin.close()
            try:
                await asyncio.to_thread(p.wait, 8)
            except subprocess.TimeoutExpired:
                p.kill()
                await asyncio.to_thread(p.wait, 5)


WATCHER: Optional[Watcher] = None


async def startup(ctx) -> None:
    global WATCHER
    if WATCHER is None:
        WATCHER = Watcher()
        WATCHER.task = asyncio.create_task(WATCHER.keep())


async def shutdown(ctx) -> None:
    global WATCHER
    if WATCHER is not None:
        await WATCHER.stop()
        WATCHER = None


async def crew(*args: str) -> Any:
    """Ask the package in its own process, because the gateway's Python has not got its packages."""
    python, env = python_and_env()

    def run() -> Any:
        done = subprocess.run([python, "-m", "auth_sentinel.hosted", *args], cwd=ROOT, env=env, capture_output=True, timeout=30,
                              stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        if done.returncode:
            raise RuntimeError("Auth Sentinel did not answer.")
        return json.loads(done.stdout.decode("utf-8"))
    return await asyncio.to_thread(run)


def owner_only(handler):
    async def guarded(request, ctx):
        refused = await ctx.require_owner(request, "owner")
        if refused is not None:
            return refused
        try:
            return await handler(request, ctx)
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
            return web.json_response({"error": str(error)[:200]}, status=502)
    return guarded


async def overview(request, ctx):
    data = await crew("overview")
    data["hosted"] = {"running": bool(WATCHER and WATCHER.process and WATCHER.process.poll() is None),
                      "starts": WATCHER.starts if WATCHER else 0, "last_exit": WATCHER.last_exit if WATCHER else None}
    return web.json_response(data)


async def setting(request, ctx):
    try:
        body = await request.json()
    except ValueError:
        body = None
    if not isinstance(body, dict) or body.get("key") not in SETTINGS or not isinstance(body.get("value"), bool):
        return web.json_response({"error": "Send a known key and true or false."}, status=400)
    return web.json_response(await crew("set", body["key"], "on" if body["value"] else "off"))


async def network(request, ctx):
    program = request.query.get("program", "")
    if not program or len(program) > 1000 or not os.path.isabs(program):
        return web.json_response({"error": "Give the full path of a program."}, status=400)
    return web.json_response(await crew("network", program))


def register_routes(ctx) -> List[Route]:
    return [Route("GET", "/overview", owner_only(overview)), Route("POST", "/settings", owner_only(setting)),
            Route("GET", "/network", owner_only(network))]
