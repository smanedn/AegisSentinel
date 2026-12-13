@echo off
setlocal
cd /d "%~dp0"
set "PYTHONPATH=%~dp0src"

where python >nul 2>&1
if %errorlevel%==0 (
    set "PY_CMD=python"
) else (
    where py >nul 2>&1
    if %errorlevel%==0 (
        set "PY_CMD=py -3"
    ) else (
        echo Python 3.11+ was not found in PATH.
        echo Install Python from https://www.python.org/downloads/ and check "Add python.exe to PATH".
        pause
        exit /b 1
    )
)

%PY_CMD% -m aegis.windows_launcher %*
set "EXIT_CODE=%errorlevel%"
echo.
pause
exit /b %EXIT_CODE%
