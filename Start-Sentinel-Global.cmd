@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3 -m venv .venv
  if errorlevel 1 goto failed
)
set "PY=.venv\Scripts\python.exe"
"%PY%" -m pip install -r requirements-global.txt
if errorlevel 1 goto failed
set "SENTINEL_GLOBAL_DEV=1"
set "NEW_DB=0"
if not exist "global-dev.db" set "NEW_DB=1"
"%PY%" -m flask --app global_app init-db
if errorlevel 1 goto failed
if "%NEW_DB%"=="1" (
  "%PY%" -m flask --app global_app seed-demo
  if errorlevel 1 goto failed
)
echo.
echo Open the workspace with an analyst token printed above.
echo If tokens have expired, run: .venv\Scripts\python.exe -m flask --app global_app issue-token
echo Use only synthetic data. Keep this window open.
"%PY%" global_app.py --open
exit /b %errorlevel%
:failed
echo Startup failed. Install Python 3.12 and ensure the py launcher is available.
pause
exit /b 1
