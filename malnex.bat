@echo off
rem malnex <command> [options]: runs a malnex tool with the project's own Python.
setlocal DisableDelayedExpansion
set "HERE=%~dp0"
set "PY=%HERE%.venv\Scripts\python.exe"
set "SCRIPT="
if /i "%~1"=="triage" set "SCRIPT=run_triage.py"
if /i "%~1"=="batch" set "SCRIPT=run_batch.py"
if /i "%~1"=="yara" set "SCRIPT=yara_tool.py"
if /i "%~1"=="recipe" set "SCRIPT=recipe_tool.py"
if /i "%~1"=="fingerprint" set "SCRIPT=fingerprint_tool.py"
if /i "%~1"=="unpack" set "SCRIPT=unpack_tool.py"
if /i "%~1"=="ai" set "SCRIPT=ai_tool.py"
if /i "%~1"=="doctor" set "SCRIPT=engine\install\doctor.py"
if /i "%~1"=="package" set "SCRIPT=engine\install\package.py"
if /i "%~1"=="agents" set "SCRIPT=engine\install\agents.py"
if /i "%~1"=="rules" goto rules
if not defined SCRIPT goto usage
if not exist "%PY%" goto nosetup
set ARGS=
:next
shift /1
if "%~1"=="" goto start
set ARGS=%ARGS% %1
goto next
:start
"%PY%" -I "%HERE%%SCRIPT%"%ARGS%
exit /b %ERRORLEVEL%
:rules
echo The YARA rules are refreshed only by setup: run setup.bat again (every run gets the latest Malpedia,
echo YARA-Forge and Yara_Repo rules and checks every tool).
exit /b 2
:nosetup
echo malnex is not set up on this PC: run setup.bat first.
exit /b 2
:usage
echo Usage: malnex [triage, batch, yara, recipe, fingerprint, unpack, ai, agents, doctor, package] [options]
echo Latest YARA rules (Malpedia, YARA-Forge, Yara_Repo): run setup.bat again - every setup refreshes them
echo AI sign-in: malnex ai providers / malnex ai login [claude_code, codex, gemini_cli]
echo Example: malnex triage C:\samples\file.bin
exit /b 2
