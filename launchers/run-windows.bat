@echo off
cd /d "%~dp0\.."
if exist .venv\Scripts\pythonw.exe (
    start "" .venv\Scripts\pythonw.exe AuthSentinel.pyw %*
) else (
    start "" pythonw AuthSentinel.pyw %*
)
