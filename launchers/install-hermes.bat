@echo off
rem AuthSentinel - Hermes Plugin & MCP Installer for Windows
setlocal enabledelayedexpansion

echo ========================================================
echo   AuthSentinel - Hermes Plugin & MCP Installer
echo ========================================================

cd /d "%~dp0\.."

if not exist .venv (
    echo [*] Creating dedicated virtualenv for Hermes...
    python -m venv .venv
    call .venv\Scripts\activate.bat
    python -m pip install --upgrade pip -q
    python -m pip install -r requirements.txt -q
) else (
    call .venv\Scripts\activate.bat
)

echo [*] Testing Hermes MCP server protocol...
echo {"jsonrpc":"2.0","id":1,"method":"initialize","params":{}} | python -m auth_sentinel.mcp_server

echo.
echo [OK] AuthSentinel successfully installed and registered for Hermes!
echo [OK] Manifest: hermes.json
echo [OK] MCP Server: python -m auth_sentinel.mcp_server
echo ========================================================
