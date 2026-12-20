@echo off
setlocal EnableExtensions
set "PYTHONDONTWRITEBYTECODE=1"
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "PY=%ROOT%\current\venv\Scripts\python.exe"
set "ENTRY=%ROOT%\current\runtime\commander_stdio_mcp.py"
if not exist "%PY%" (
  echo COMMANDER_PYTHON_MISSING 1>&2
  exit /b 2
)
if not exist "%ENTRY%" (
  echo COMMANDER_ENTRYPOINT_MISSING 1>&2
  exit /b 2
)
"%PY%" "%ENTRY%" %*
exit /b %ERRORLEVEL%
