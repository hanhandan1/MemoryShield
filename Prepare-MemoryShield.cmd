@echo off
setlocal
cd /d "%~dp0"
set "PY=ops\.venv\Scripts\python.exe"
if exist "%PY%" goto validate
python -B -c "import sys,platform;sys.exit(0 if sys.version_info[:2]==(3,13) and platform.machine()=='AMD64' else 1)"
if errorlevel 1 (
  echo Windows x64 Python 3.13 required.
  exit /b 1
)
python -B -m venv ops\.venv
if errorlevel 1 exit /b 1
"%PY%" -B -m pip --isolated --disable-pip-version-check install --no-compile --no-index --find-links ops/wheels --require-hashes --only-binary=:all: -r ops/requirements-win-py313.lock
if errorlevel 1 exit /b 1
:validate
"%PY%" -B -c "import sys;from pathlib import Path;from importlib.metadata import version;sys.exit(int(not all(version(k)==v for k,v in (x.split()[0].split('==') for x in Path('ops/requirements-win-py313.lock').read_text().splitlines()))))"
exit /b %errorlevel%
