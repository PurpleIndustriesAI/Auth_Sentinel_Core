#!/usr/bin/env bash
# AuthSentinel - Kiro Crew Installer for Linux / macOS
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"

echo "========================================================"
echo "  AuthSentinel - Kiro Crew Integration Installer"
echo "========================================================"

if [ ! -d ".venv" ]; then
    echo "[*] Creating dedicated virtualenv for Kiro Crew..."
    python3 -m venv .venv
    # shellcheck disable=SC1091
    source .venv/bin/activate
    python -m pip install --upgrade pip -q
    python -m pip install -r requirements.txt -q
else
    # shellcheck disable=SC1091
    source .venv/bin/activate
fi

echo "[*] Testing Kiro Crew engine interface..."
python -m auth_sentinel.crew status

echo ""
echo "[OK] AuthSentinel successfully installed and registered for Kiro Crew!"
echo "[OK] Manifest: kiro.json"
echo "[OK] Entrypoint: python -m auth_sentinel.crew"
echo "========================================================"
