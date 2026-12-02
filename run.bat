@echo off
REM One-command setup + run for Windows: run.bat
REM Creates a virtual environment on first run, installs dependencies, then starts the app.
REM Extra arguments are passed to app.py (for example: run.bat --reset).
cd /d "%~dp0"
if exist venv\Scripts\python.exe goto install
echo Creating virtual environment...
py -3 -m venv venv 2>nul
if exist venv\Scripts\python.exe goto install
python -m venv venv
if not exist venv\Scripts\python.exe (
  echo Could not create a virtual environment. Install Python 3.9+ from https://www.python.org/downloads/ and try again.
  exit /b 1
)
:install
venv\Scripts\python.exe -m pip install --quiet --disable-pip-version-check -r requirements.txt
if errorlevel 1 exit /b 1
venv\Scripts\python.exe app.py %*
