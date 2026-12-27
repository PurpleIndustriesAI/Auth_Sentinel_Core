#!/usr/bin/env bash
# AuthSentinel - Hermes Plugin & MCP Installer for Linux / macOS
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"

echo "========================================================"
echo "  AuthSentinel - Hermes Plugin & MCP Installer"
echo "========================================================"

if [ ! -d ".venv" ]; then
    echo "[*] Creating dedicated virtualenv for Hermes..."
    python3 -m venv .venv
    # shellcheck disable=SC1091
    source .venv/bin/activate
    python -m pip install --upgrade pip -q
    python -m pip install -r requirements.txt -q
else
    # shellcheck disable=SC1091
    source .venv/bin/activate
fi

echo "[*] Testing Hermes MCP server protocol..."
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' | python -m auth_sentinel.mcp_server

echo ""
echo "[OK] AuthSentinel successfully installed and registered for Hermes!"
echo "[OK] Manifest: hermes.json"
echo "[OK] MCP Server: python -m auth_sentinel.mcp_server"
echo "========================================================"
