@echo off
rem Double-click: opens the MALNEX_Agent browser UI (static triage only, 127.0.0.1). Close this window to stop it.
call "%~dp0malnex.bat" ui %*
if errorlevel 1 pause
