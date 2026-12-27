#!/usr/bin/env bash
# AuthSentinel - Linux Portable Entry Point
set -e
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." >/dev/null 2>&1 && pwd)"
cd "$DIR"

if ! command -v python3 &>/dev/null; then
    echo "❌ AuthSentinel requires Python 3. Please install python3 (e.g. sudo apt install python3 python3-pip python3-tk)."
    exit 1
fi

if [ -f ".venv/bin/activate" ]; then
    source .venv/bin/activate
fi

exec python3 "AuthSentinel.pyw" "$@"
