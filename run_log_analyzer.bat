@echo off
title LogAnalyzer V1.0
cd /d "%~dp0"

set "PY=C:\Users\wuergou\AppData\Local\Programs\Python\Python38\python.exe"
if not exist "%PY%" set "PY=python"

if not exist "net_log_analyzer.py" (
    echo [ERROR] net_log_analyzer.py not found
    pause
    exit /b 1
)

echo Starting net_log_analyzer.py ...
"%PY%" net_log_analyzer.py
if errorlevel 1 (
    echo.
    echo [ERROR] Script exited with an error.
    pause
)
