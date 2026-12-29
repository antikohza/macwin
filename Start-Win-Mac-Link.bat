@echo off
setlocal
set "DIR=%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%DIR%Start-Win-Mac-Link.ps1" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    if not defined MACWIN_NO_PAUSE (
        echo.
        echo Start-Win-Mac-Link exited with code %RC%.
        echo %CMDCMDLINE% | find /I "/c" >nul && pause
    )
)
exit /b %RC%
