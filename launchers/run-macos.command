#!/usr/bin/env bash
# AuthSentinel - macOS Double-Clickable Launcher
DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$DIR"

if ! command -v python3 &>/dev/null; then
    osascript -e 'display dialog "Python 3 is required. Please install python3 (e.g. via brew install python3 or python.org)." buttons {"OK"} default button "OK" with icon stop'
    exit 1
fi

if [ -f ".venv/bin/activate" ]; then
    source .venv/bin/activate
fi

exec python3 "AuthSentinel.pyw" "$@"
