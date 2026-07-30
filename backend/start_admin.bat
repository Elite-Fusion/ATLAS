@echo off
net session >nul 2>&1
if %errorLevel% == 0 goto :elevated
powershell -Command "Start-Process '%~f0' -Verb RunAs"
exit /b

:elevated
cd /d "d:\ATLAS-LIVE-main\ATLAS-LIVE-main\ATLAS-main\backend"
echo ATLAS backend starting with Security log access...
"C:\Python314\python.exe" -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
pause
