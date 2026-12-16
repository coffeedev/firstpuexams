@echo off
rem Serves this folder at http://localhost:8000 and opens it in the browser.
rem Close this window (or press Ctrl+C) to stop the server.
cd /d "%~dp0"
set PORT=8000
set PY=
where py >nul 2>nul && set PY=py -3
if not defined PY where python >nul 2>nul && set PY=python
if not defined PY (
  echo Python was not found. Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
  pause
  exit /b 1
)
echo Starting First PU exam app at http://localhost:%PORT%/
start "" /min cmd /c "timeout /t 2 /nobreak >nul & start "" http://localhost:%PORT%/"
%PY% -m http.server %PORT%
pause
