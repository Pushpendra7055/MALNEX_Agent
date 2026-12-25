@echo off
rem Sets malnex up on this PC. Options: setup.bat -h
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" %*
exit /b %ERRORLEVEL%
