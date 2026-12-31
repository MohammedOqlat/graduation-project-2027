@echo off
rem SCANIX - start all 5 services, each in its own window

rem Use the project's .venv if it exists (the path is seen from inside a service folder)
set "PY=python"
where py >nul 2>nul && set "PY=py"
if exist "%~dp0.venv\Scripts\python.exe" set "PY=..\.venv\Scripts\python.exe"

start "Detection 8001"   /d "%~dp0detection"   cmd /k %PY% main.py
start "Analysis 8000"    /d "%~dp0analysis"    cmd /k %PY% main.py
start "Dashboard 8002"   /d "%~dp0dashboard"   cmd /k %PY% main.py
start "Dashboard 80"     /d "%~dp0dashboard"   cmd /k %PY% -m uvicorn main:app --port 80
start "Remediation 8003" /d "%~dp0remediation" cmd /k %PY% main.py
start "Gateway 8004"     /d "%~dp0gateway"     cmd /k %PY% main.py

echo.
echo Gateway test page: http://127.0.0.1:8004/docs
echo Dashboard:         http://scanix.localhost/scan
