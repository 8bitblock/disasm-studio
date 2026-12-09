@echo off
setlocal EnableExtensions DisableDelayedExpansion

:: DisasmStudio one-step Windows builder.
:: Double-click in Explorer, or run from Command Prompt / PowerShell:
::   build.cmd            -> Fast incremental Release x64 build
::   build.cmd run        -> Build Release x64 and launch DisasmStudio.exe
::   build.cmd rebuild    -> Clean full Release x64 rebuild
::   build.cmd debug      -> Build Debug x64
::   build.cmd check      -> Verify VS 2022, v143, vcpkg, and source boundaries
::   build.cmd clean      -> Clean build outputs
::   build.cmd help       -> Show usage

set "SCRIPT_DIR=%~dp0"
set "PS_ARGS="
set "SHOW_HELP=0"

:parse_args
if "%~1"=="" goto run_build
if /I "%~1"=="help"    set "SHOW_HELP=1" & shift & goto parse_args
if /I "%~1"=="--help"  set "SHOW_HELP=1" & shift & goto parse_args
if /I "%~1"=="-h"      set "SHOW_HELP=1" & shift & goto parse_args
if /I "%~1"=="/?"      set "SHOW_HELP=1" & shift & goto parse_args
if /I "%~1"=="release" set "PS_ARGS=%PS_ARGS% -Configuration Release" & shift & goto parse_args
if /I "%~1"=="debug"   set "PS_ARGS=%PS_ARGS% -Configuration Debug"   & shift & goto parse_args
if /I "%~1"=="rebuild" set "PS_ARGS=%PS_ARGS% -Rebuild"               & shift & goto parse_args
if /I "%~1"=="clean"   set "PS_ARGS=%PS_ARGS% -Clean"                 & shift & goto parse_args
if /I "%~1"=="run"     set "PS_ARGS=%PS_ARGS% -Launch"                & shift & goto parse_args
if /I "%~1"=="launch"  set "PS_ARGS=%PS_ARGS% -Launch"                & shift & goto parse_args
if /I "%~1"=="--launch" set "PS_ARGS=%PS_ARGS% -Launch"               & shift & goto parse_args
if /I "%~1"=="check"   set "PS_ARGS=%PS_ARGS% -PreflightOnly"         & shift & goto parse_args
if /I "%~1"=="--check" set "PS_ARGS=%PS_ARGS% -PreflightOnly"         & shift & goto parse_args

:: Forward any explicit PowerShell parameters (e.g. -Verbosity normal -VcpkgRoot C:\vcpkg)
set "PS_ARGS=%PS_ARGS% "%~1""
shift
goto parse_args

:run_build
if "%SHOW_HELP%"=="1" (
    echo DisasmStudio Windows Build Helper
    echo.
    echo Usage:
    echo   build.cmd                  Build Release ^| x64 ^(default^)
    echo   build.cmd run              Build Release ^| x64 and launch DisasmStudio.exe
    echo   build.cmd rebuild          Full clean Rebuild ^(Release ^| x64^)
    echo   build.cmd debug            Build Debug ^| x64
    echo   build.cmd debug run        Build Debug ^| x64 and launch DisasmStudio.exe
    echo   build.cmd check            Verify VS 2022 / v143 / vcpkg toolchain ^& sources
    echo   build.cmd clean            Clean intermediate and output artifacts
    echo.
    echo Extra build.ps1 parameters are also forwarded, e.g.:
    echo   build.cmd -VcpkgRoot C:\vcpkg -Verbosity normal
    exit /b 0
)

where powershell.exe >nul 2>nul
if errorlevel 1 (
    echo ERROR: powershell.exe was not found on PATH.
    exit /b 1
)

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%build.ps1" %PS_ARGS%
set "EXIT_CODE=%ERRORLEVEL%"

:: If launched by double-clicking in Explorer (cmd /c ...), pause so the user can read the result.
echo %CMDCMDLINE% | findstr /I /C:"/c" >nul 2>nul
if not errorlevel 1 (
    if "%CI%"=="" (
        echo.
        pause
    )
)

exit /b %EXIT_CODE%
