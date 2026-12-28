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

python integrations\hermes\install.py
set RESULT=%ERRORLEVEL%
echo ========================================================
exit /b %RESULT%
