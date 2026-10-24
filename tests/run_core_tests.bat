@echo off
rem Compatibility entrypoint. Canonical test declarations: tests.manifest.
rem run_core_tests.ps1: default Core; -Suite All includes every declaration;
rem -Suite Integration or Live selects that category; a test name selects one.
rem Build Release|x64 before All/Integration. Live/All require debugger support.
rem Logs and summary.json are retained under build/Tests/results.
setlocal EnableExtensions DisableDelayedExpansion
set "DS_TEST_SHELL=powershell.exe"
where pwsh.exe >nul 2>&1
if not errorlevel 1 set "DS_TEST_SHELL=pwsh.exe"
"%DS_TEST_SHELL%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_core_tests.ps1" %*
exit /b %ERRORLEVEL%
