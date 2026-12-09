@echo off
chcp 65001 >nul
cd /d "%~dp0"

set "PY=C:\Users\wuergou\AppData\Local\Programs\Python\Python38"

echo ============================================
echo   LogAnalyzer - rebuild exe (version in net_log_analyzer.py)
echo ============================================

if not exist "%PY%\Scripts\pyinstaller.exe" (
    echo [ERROR] pyinstaller not found
    pause
    exit /b 1
)
if not exist "net_log_analyzer.py" (
    echo [ERROR] net_log_analyzer.py not found
    pause
    exit /b 1
)
if not exist "app.ico" (
    echo [ERROR] app.ico not found
    pause
    exit /b 1
)

"%PY%\Scripts\pyinstaller.exe" -F -w -n LogAnalyzer_V1.0 -y -i app.ico --add-data "app.ico;." --distpath . net_log_analyzer.py
if errorlevel 1 (
    echo [ERROR] build failed
    pause
    exit /b 1
)

echo.
echo [OK] LogAnalyzer_V1.0.exe built in current folder
pause
