@echo off
setlocal
cd /d "%~dp0"
set "PYTHON_BIN="
where py >nul 2>nul && set "PYTHON_BIN=py -3"
if not defined PYTHON_BIN (
  where python >nul 2>nul && set "PYTHON_BIN=python"
)
if not defined PYTHON_BIN (
  echo [QSight] Python 3.11+ not found. Please install Python first.
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
  echo [QSight] Creating virtual environment...
  %PYTHON_BIN% -m venv .venv
  if errorlevel 1 exit /b 1
  ".venv\Scripts\python.exe" -m pip install --upgrade pip
  ".venv\Scripts\python.exe" -m pip install -e .
  if errorlevel 1 exit /b 1
)
if not exist ".env" (
  copy /Y ".env.example" ".env" >nul
  echo [QSight] Created .env from .env.example. Edit it before production use.
)
if "%QS_HOST_BIND%"=="" set "QS_HOST_BIND=127.0.0.1"
if "%QS_PORT%"=="" set "QS_PORT=8787"
echo [QSight] Starting on http://%QS_HOST_BIND%:%QS_PORT%
".venv\Scripts\python.exe" -m qsight --host "%QS_HOST_BIND%" --port "%QS_PORT%"
endlocal
