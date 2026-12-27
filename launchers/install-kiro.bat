@echo off
rem AuthSentinel - Kiro Crew Installer for Windows
setlocal enabledelayedexpansion

echo ========================================================
echo   AuthSentinel - Kiro Crew Integration Installer
echo ========================================================

cd /d "%~dp0\.."

if not exist .venv (
    echo [*] Creating dedicated virtualenv for Kiro Crew...
    python -m venv .venv
    call .venv\Scripts\activate.bat
    python -m pip install --upgrade pip -q
    python -m pip install -r requirements.txt -q
) else (
    call .venv\Scripts\activate.bat
)

echo [*] Testing Kiro Crew engine interface...
python -m auth_sentinel.crew status

echo.
echo [OK] AuthSentinel successfully installed and registered for Kiro Crew!
echo [OK] Manifest: kiro.json
echo [OK] Entrypoint: python -m auth_sentinel.crew
echo ========================================================
