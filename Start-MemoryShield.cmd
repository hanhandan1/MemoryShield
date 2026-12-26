@echo off
setlocal
cd /d "%~dp0"
call Prepare-MemoryShield.cmd
if errorlevel 1 goto fail
"ops\.venv\Scripts\python.exe" -B -m memoryshield.v4 serve
if errorlevel 1 goto fail
exit /b 0
:fail
echo MemoryShield 1.0 could not start.
pause
exit /b 1
