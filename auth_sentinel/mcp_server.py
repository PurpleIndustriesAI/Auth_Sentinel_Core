"""Model Context Protocol (MCP) Server for AuthSentinel.

Enables Hermes, Kiro Crew, and MCP-compliant AI assistants to:
- Inspect auth watchdog status, notification settings, and autostart configuration
- Audit recent Windows Hello, passkey (WebAuthn), UAC, and Credential Broker prompts
- Query detailed metadata (origin domain, rpId, calling application, binary publisher, PID)
- Safely configure alert parameters without exposing credentials or secrets
"""
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__, autostart, store
from .crew import CrewEngine
from .winevents import read_recent

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", stream=sys.stderr)
log = logging.getLogger("auth_sentinel.mcp")


TOOLS = [
    {
        "name": "auth_status",
        "description": "Inspect AuthSentinel system status, notification toggles, side-display configuration, autostart state, and total detected security prompts.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "auth_health",
        "description": "Is the AuthSentinel monitor watching right now? Judged by its last sign of life. Names the host (tray, Command Core), its version and faults.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "auth_network_check",
        "description": "Before you start a program that accepts network connections (adb, a dev server, a test): will Windows Firewall ask the person about it? Reads the firewall rules and changes nothing.",
        "inputSchema": {
            "type": "object",
            "properties": {"program": {"type": "string", "description": "Full path of the program."}},
            "required": ["program"],
        },
    },
    {
        "name": "auth_recent_prompts",
        "description": "Retrieve recent Windows Hello, passkey (WebAuthn), UAC elevation, and Credential UI broker prompts with complete forensic caller details (program, binary path, publisher, origin domain/rpId, PID).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of recent events to return (default: 20, max: 200).",
                    "default": 20,
                },
            },
        },
    },
    {
        "name": "auth_configure",
        "description": "Configure AuthSentinel alert behaviors: notify (toasts), sound (audible chime), side_display (game-safe HUD), or autostart (Windows Run key).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "key": {
                    "type": "string",
                    "enum": ["notify", "sound", "side_display", "autostart"],
                    "description": "The setting key to configure.",
                },
                "value": {
                    "type": "boolean",
                    "description": "True to enable, False to disable.",
                },
            },
            "required": ["key", "value"],
        },
    },
    {
        "name": "auth_audit_log",
        "description": "Directly query the Windows WebAuthn operational event log (Microsoft-Windows-WebAuthN/Operational) for recent authentication and passkey operations.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "count": {
                    "type": "integer",
                    "description": "Number of recent events to query (default: 25, max: 100).",
                    "default": 25,
                },
            },
        },
    },
    {
        "name": "auth_request_report",
        "description": "Record and announce a participating app's declared authorization request. This attribution is not independent verification.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string", "description": "Requesting app name, maximum 80 characters."},
                "session": {"type": "string", "description": "Short session label, maximum 120 characters."},
                "reason": {"type": "string", "description": "User facing reason without credentials or secrets, maximum 240 characters."},
                "script": {"type": "string", "description": "Target script path, maximum 320 characters."},
            },
            "required": ["app", "session", "reason", "script"],
            "additionalProperties": False,
        },
    },
]


class MCPServer:
    def __init__(self):
        self.crew = CrewEngine()

    def handle_request(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params", {})

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "auth-sentinel",
                        "version": __version__,
                    },
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": TOOLS},
            }

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments", {})
            try:
                result = self._dispatch_tool(tool_name, arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(result, indent=2, default=str),
                            }
                        ]
                    },
                }
            except Exception as e:
                log.exception("Tool execution error: %s", tool_name)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32000,
                        "message": str(e),
                    },
                }

        if method == "notifications/initialized":
            return None

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _dispatch_tool(self, name: str, args: Dict[str, Any]) -> Any:
        if name == "auth_status":
            return self.crew.status()

        if name == "auth_health":
            return self.crew.health()

        if name == "auth_network_check":
            return self.crew.network(str(args["program"]))

        if name == "auth_recent_prompts":
            limit = int(args.get("limit", 20))
            return self.crew.recent(limit)

        if name == "auth_configure":
            key = args.get("key")
            val = bool(args.get("value"))
            if key == "autostart":
                autostart.set_enabled(val)
                return {"autostart": autostart.is_enabled()}
            return self.crew.set_setting(key, val)

        if name == "auth_audit_log":
            count = int(args.get("count", 25))
            count = max(1, min(count, 100))
            events = read_recent("Microsoft-Windows-WebAuthN/Operational", count=count)
            return {"channel": "Microsoft-Windows-WebAuthN/Operational", "count": len(events), "events": events}

        if name == "auth_request_report":
            from .reporting import report_request
            return report_request(args)

        raise ValueError(f"Unknown tool: {name}")

    def run(self):
        log.info("AuthSentinel MCP server starting on stdio...")
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
                resp = self.handle_request(req)
                if resp is not None:
                    sys.stdout.write(json.dumps(resp) + "\n")
                    sys.stdout.flush()
            except json.JSONDecodeError:
                log.error("Invalid JSON received: %s", line[:100])
            except Exception as e:
                log.exception("Fatal loop exception: %s", e)


def main():
    server = MCPServer()
    server.run()


if __name__ == "__main__":
    main()
