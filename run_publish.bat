@echo off
chcp 65001 >nul
cd /d "%~dp0"

set "PY=C:\Users\wuergou\AppData\Local\Programs\Python\Python38"

echo ============================================
echo   LogAnalyzer - rebuild and publish
echo ============================================

if not exist "%PY%\Scripts\pyinstaller.exe" (
    echo [ERROR] pyinstaller not found
    pause
    exit /b 1
)

echo.
echo Rebuilding exe...
"%PY%\Scripts\pyinstaller.exe" -F -w -n LogAnalyzer_V1.0 -y -i app.ico --add-data "app.ico;." --distpath . net_log_analyzer.py
if errorlevel 1 (
    echo [ERROR] build failed
    pause
    exit /b 1
)

echo.
echo Publishing to GitHub Releases...
"%PY%\python.exe" publish_release.py
if errorlevel 1 (
    echo [ERROR] publish failed
    pause
    exit /b 1
)

echo.
echo [OK] done.
pause
