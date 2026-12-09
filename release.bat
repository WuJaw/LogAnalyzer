@echo off
chcp 65001 >nul
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "PY=C:\Users\wuergou\AppData\Local\Programs\Python\Python38"

echo ============================================
echo   LogAnalyzer - one-step release
echo   build -^> publish -^> git commit + push
echo ============================================

rem 读取当前版本号（与 publish_release.py 同口径；先写临时文件避免引号嵌套）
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

rem 关闭正在运行的软件，避免 exe 被占用导致打包/复制失败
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
