@echo off
REM native-mirror-installer-ctrl: install, update, test. Python 3.11.4 or later, standard library only.
setlocal
set "PY=python"
where py >nul 2>&1
if not errorlevel 1 set "PY=py -3"
%PY% "%~dp0main.py" %*
exit /b %ERRORLEVEL%
