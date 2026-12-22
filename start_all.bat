@echo off
rem SCANIX - start all 5 services, each in its own window
set PY=python
where py >nul 2>nul && set PY=py

start "Detection 8001"   /d "%~dp0detection"   cmd /k %PY% main.py
start "Analysis 8000"    /d "%~dp0analysis"    cmd /k %PY% main.py
start "Dashboard 8002"   /d "%~dp0dashboard"   cmd /k %PY% main.py
start "Remediation 8003" /d "%~dp0remediation" cmd /k %PY% main.py
start "Gateway 8004"     /d "%~dp0gateway"     cmd /k %PY% main.py

echo.
echo Gateway test page: http://127.0.0.1:8004/docs
echo Dashboard:         http://127.0.0.1:8002
