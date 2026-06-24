@echo off
cd /d "%~dp0"
start "LOLA SAFE - SERVER" cmd /k ".venv\Scripts\python.exe -X utf8 -u server.py"
timeout /t 8 /nobreak >nul
start "LOLA SAFE - APP" cmd /k ".venv\Scripts\python.exe -X utf8 main.py"
