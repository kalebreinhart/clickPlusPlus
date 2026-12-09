@echo off
rem Run the package from this checkout on Windows. No install step and no third-party packages.
setlocal
set "ROOT=%~dp0.."
if defined PYTHONPATH (
  set "PYTHONPATH=%ROOT%\src;%PYTHONPATH%"
) else (
  set "PYTHONPATH=%ROOT%\src"
)
if defined VIRTUAL_ENV (
  python -m clickplusplus %*
  exit /b %errorlevel%
)
if exist "%ROOT%\.venv\Scripts\python.exe" (
  "%ROOT%\.venv\Scripts\python.exe" -m clickplusplus %*
  exit /b %errorlevel%
)
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 -V >nul 2>nul
  if %errorlevel%==0 (
    py -3 -m clickplusplus %*
    exit /b %errorlevel%
  )
)
python -m clickplusplus %*
exit /b %errorlevel%
