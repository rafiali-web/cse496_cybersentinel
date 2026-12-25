@echo off
cd /d "%~dp0"
if not exist venv\Scripts\python.exe (
  py -3 -m venv venv 2>nul || python -m venv venv
)
if not exist venv\Scripts\python.exe (
  echo Python was not found. Install Python 3.10 or newer from python.org and tick "Add python.exe to PATH".
  pause
  exit /b 1
)
if not exist venv\ready (
  echo Installing packages. This happens once and needs internet...
  venv\Scripts\python -m pip install -r requirements.txt || (echo Installation failed. Check your internet connection. & pause & exit /b 1)
  echo ok> venv\ready
)
start "" /b cmd /c "timeout /t 6 /nobreak >nul & start http://127.0.0.1:5000"
venv\Scripts\python app.py
pause
