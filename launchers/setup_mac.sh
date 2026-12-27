#!/usr/bin/env bash
# AuthSentinel - macOS App & Path Installer
set -e
DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$HOME/Applications/AuthSentinel"
BIN_DIR="/usr/local/bin"
[ ! -w "$BIN_DIR" ] && BIN_DIR="$HOME/.local/bin"

echo "🛡️ Installing AuthSentinel for macOS..."
mkdir -p "$APP_DIR" "$BIN_DIR"

cp -r "$DIR"/* "$APP_DIR/"
chmod +x "$APP_DIR/launchers/run-macos.command"

ln -sf "$APP_DIR/launchers/run-macos.command" "$BIN_DIR/auth-sentinel"

echo "✅ Installed successfully into $APP_DIR"
echo "➡️ Double-click 'run-macos.command' in $APP_DIR to launch the GUI."
echo "➡️ Run 'auth-sentinel crew status' from Terminal for headless CLI mode."
