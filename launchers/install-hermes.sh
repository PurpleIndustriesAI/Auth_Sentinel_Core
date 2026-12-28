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

python integrations/hermes/install.py
