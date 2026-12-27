#!/usr/bin/env bash
# AuthSentinel - Linux Desktop & Application Menu Installer
set -e
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." >/dev/null 2>&1 && pwd)"
APP_DIR="$HOME/.local/share/auth-sentinel"
BIN_DIR="$HOME/.local/bin"
DESKTOP_DIR="$HOME/.local/share/applications"
ICON_DIR="$HOME/.local/share/icons/hicolor/256x256/apps"

echo "🛡️ Installing AuthSentinel for Linux..."
mkdir -p "$APP_DIR" "$BIN_DIR" "$DESKTOP_DIR" "$ICON_DIR"

cp -r "$DIR"/* "$APP_DIR/"
chmod +x "$APP_DIR/launchers/run-linux.sh"

ln -sf "$APP_DIR/launchers/run-linux.sh" "$BIN_DIR/auth-sentinel"

if [ -f "$APP_DIR/assets/auth-sentinel.png" ]; then
    cp "$APP_DIR/assets/auth-sentinel.png" "$ICON_DIR/auth-sentinel.png"
fi

cat <<EOF > "$DESKTOP_DIR/auth-sentinel.desktop"
[Desktop Entry]
Name=AuthSentinel
Comment=Windows Hello, UAC Elevation and Privilege Approval Watchdog
Exec=$APP_DIR/launchers/run-linux.sh
Icon=auth-sentinel
Terminal=false
Type=Application
Categories=System;Security;Utility;
Keywords=security;uac;auth;passkey;hello;privilege;
EOF
chmod +x "$DESKTOP_DIR/auth-sentinel.desktop"

echo "✅ Installation complete!"
echo "➡️ Launch from your Application Menu (under System / Security)"
echo "➡️ Or run 'auth-sentinel' or 'auth-sentinel crew status' from your terminal."
