@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "PY=C:\Users\wuergou\AppData\Local\Programs\Python\Python38"

echo ============================================
echo   LogAnalyzer - one-step release
echo   build, then publish, then git commit + push
echo ============================================

rem Read version (same source as publish_release.py; temp file avoids nested quotes)
set "VER="
"%PY%\python.exe" -c "import publish_release; open('_ver.tmp','w').write(publish_release.read_version())"
if exist "_ver.tmp" (
    set /p VER=<_ver.tmp
    del /q "_ver.tmp"
)
echo Current version: !VER!
echo.

if not exist "%PY%\Scripts\pyinstaller.exe" (
    echo [ERROR] pyinstaller not found: %PY%\Scripts\pyinstaller.exe
    pause
    exit /b 1
)
if not exist "publish_release.py" (
    echo [ERROR] publish_release.py not found
    pause
    exit /b 1
)
if not exist "python\autocommit.py" (
    echo [ERROR] python\autocommit.py not found
    pause
    exit /b 1
)

rem Close running app so the exe is not locked during build
tasklist /FI "IMAGENAME eq LogAnalyzer.exe" 2>nul | find /I "LogAnalyzer.exe" >nul
if not errorlevel 1 (
    echo Closing running LogAnalyzer.exe ...
    taskkill /F /IM LogAnalyzer.exe >nul 2>&1
)

echo.
echo [1/3] Building exe ...
"%PY%\Scripts\pyinstaller.exe" -F -w -n LogAnalyzer -y -i app.ico --add-data "app.ico;." --distpath . net_log_analyzer.py
if errorlevel 1 (
    echo [ERROR] build failed
    pause
    exit /b 1
)

echo.
echo [2/3] Publishing to GitHub Releases ...
"%PY%\python.exe" publish_release.py
if errorlevel 1 (
    echo [ERROR] publish failed
    pause
    exit /b 1
)

echo.
echo [3/3] Git commit + push ...
"%PY%\python.exe" python\autocommit.py
if errorlevel 1 (
    echo [ERROR] git commit/push failed
    pause
    exit /b 1
)

echo.
echo ============================================
echo [OK] Release done. Version !VER!
echo   https://github.com/WuJaw/LogAnalyzer/releases
echo ============================================
pause
