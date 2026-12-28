"""Hosting in Command Core and Hermes, without either of them installed."""
import asyncio
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

from auth_sentinel import hosted
from auth_sentinel.mcp_server import TOOLS, MCPServer

ROOT = Path(__file__).resolve().parent.parent


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def routes(monkeypatch):
    class Response:
        def __init__(self, data, status=200):
            self.data, self.status = data, status
    aiohttp = types.ModuleType("aiohttp")
    aiohttp.web = types.SimpleNamespace(Response=Response, json_response=Response)
    monkeypatch.setitem(sys.modules, "aiohttp", aiohttp)
    return load("backend/routes.py", "as_routes")


class Ctx:
    def __init__(self, refusal=None):
        self.refusal = refusal

    async def require_owner(self, request, operation):
        return self.refusal


class Request:
    def __init__(self, body=None, **query):
        self.body, self.query = body, query

    async def json(self):
        return self.body


def test_every_route_is_for_the_owner_only(routes):
    listed = routes.register_routes(None)
    assert len(listed) == 3
    for r in listed:
        assert asyncio.run(r.handler(Request({}), Ctx("refused"))) == "refused"


def test_routes_answer_the_owner_and_check_input(routes):
    get = {r.path: r.handler for r in routes.register_routes(None)}
    assert asyncio.run(get["/network"](Request(program=sys.executable), Ctx())).data["program"] == sys.executable
    assert asyncio.run(get["/network"](Request(program="adb.exe"), Ctx())).status == 400
    for body in (None, [], {"key": "autostart", "value": True}, {"key": "notify", "value": "yes"}):
        assert asyncio.run(get["/settings"](Request(body), Ctx())).status == 400


def test_the_watcher_starts_again_after_it_ends_and_stops_with_the_host(routes, monkeypatch):
    import subprocess
    monkeypatch.setattr(routes, "RETRY", (0.01,))
    codes = ["pass", "import sys; sys.stdin.read()"]

    def spawn(self):
        return subprocess.Popen([sys.executable, "-c", codes[min(self.starts, 1)]], stdin=subprocess.PIPE)
    monkeypatch.setattr(routes.Watcher, "_spawn", spawn)

    async def go():
        await routes.startup(None)
        w = routes.WATCHER
        for _ in range(200):
            if w.starts == 2:
                break
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.2)
        p = w.process
        assert w.starts == 2 and p.poll() is None
        await routes.shutdown(None)
        assert p.poll() is not None and routes.WATCHER is None
    asyncio.run(go())


def test_a_monitor_that_does_not_end_by_itself_is_gone_after_the_stop(routes):
    class Stuck:
        """Ignores the closed pipe, like a process on a very busy computer."""
        stdin = type("Pipe", (), {"close": lambda self: None})()
        killed = ended = False

        def poll(self):
            return 1 if self.ended else None

        def kill(self):
            self.killed = True

        def wait(self, timeout=None):
            if not self.killed:
                raise routes.subprocess.TimeoutExpired("x", timeout)
            self.ended = True
    w = routes.Watcher()
    w.process = p = Stuck()
    asyncio.run(w.stop())
    assert p.poll() == 1


def test_app_manifest_names_files_that_exist():
    app = json.loads((ROOT / "app.json").read_text("utf-8"))
    for f in [app["iconPath"], "ui/" + app["ui"]["entry"], "ui/" + app["ui"]["pages"][0]["iconUrl"], app["skills"][0] + "/SKILL.md", "backend/routes.py"]:
        assert (ROOT / f).is_file(), f


def test_overview_lists_requests_without_their_script(tmp_path, monkeypatch, capfdbinary):
    d = tmp_path / "AS-0000000A"; d.mkdir()
    (d / "state.json").write_text(json.dumps({"state": "waiting", "at": "2026-01-01T00:00:00Z"}))
    (d / "request.json").write_text(json.dumps({"by": "Tool", "title": "T", "why": "W", "script": "secret"}))
    monkeypatch.setattr(hosted.approvals, "store", lambda: tmp_path)
    assert hosted.requests() == [{"id": "AS-0000000A", "by": "Tool", "title": "T", "why": "W", "state": "waiting", "at": "2026-01-01T00:00:00Z"}]


def test_manifest_lists_only_real_tools():
    real = {t["name"] for t in TOOLS}
    assert {t["name"] for t in json.loads((ROOT / "hermes.json").read_text("utf-8"))["tools"]} <= real
    r = MCPServer().handle_request({"id": 1, "method": "tools/call", "params": {"name": "auth_health", "arguments": {}}})
    assert json.loads(r["result"]["content"][0]["text"])["watching"] is False


CONFIG = "# mine\nmodel: x\nmcp_servers:\n  other:\n    command: node  # keep\nend: 1\n"


@pytest.fixture
def hermes():
    return load("integrations/hermes/install.py", "as_hermes")


@pytest.mark.parametrize("text", [CONFIG, "", "a: 1\n", "mcp_servers: {}\nb: 2\n", "mcp_servers:\n"])
def test_registration_keeps_the_rest_and_repeats_cleanly(hermes, text):
    new = hermes.block("C:\\py\\python.exe", Path("C:/as"))
    once = hermes.with_block(text, new)
    assert hermes.with_block(once, new) == once and once.count("  auth-sentinel:") == 1 and once.count("mcp_servers:") == 1
    assert '"C:/py/python.exe"' in once
    if text == CONFIG:
        assert hermes.without(once) == CONFIG


def test_registration_refuses_what_it_can_not_edit_safely(hermes):
    for text in ("mcp_servers: {a: {command: x}}\n", "mcp_servers:\n  auth-sentinel:\n    command: mine\n", "mcp_servers:\n    deep:\n      command: x\n"):
        with pytest.raises(ValueError):
            hermes.with_block(text, hermes.block("p", Path("r")))


def test_registration_end_to_end(hermes, tmp_path, capsys):
    c = tmp_path / "config.yaml"
    c.write_bytes(CONFIG.replace("\n", "\r\n").encode())
    assert hermes.main(["--config", str(c), "--check"]) == 1
    assert hermes.main(["--config", str(c)]) == 0 and b"\r\n  auth-sentinel:" in c.read_bytes()
    assert hermes.main(["--config", str(c), "--check"]) == 0
    assert hermes.main(["--config", str(c), "--remove"]) == 0 and c.read_bytes() == CONFIG.replace("\n", "\r\n").encode()
    assert len(list(tmp_path.glob("config.yaml.before-*"))) == 2


def test_nothing_is_registered_when_the_server_does_not_answer(hermes, tmp_path, monkeypatch):
    monkeypatch.setattr(hermes, "answers", lambda *a: False)
    c = tmp_path / "config.yaml"; c.write_text(CONFIG)
    assert hermes.main(["--config", str(c)]) == 1 and c.read_text() == CONFIG
