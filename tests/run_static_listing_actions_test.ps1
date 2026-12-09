[CmdletBinding()]
param(
    [ValidateSet('Release')][string]$Configuration = 'Release',
    [switch]$CompileOnly,
    [switch]$FeatureTabsOnly,
    [switch]$ReleaseWorkbenchOnly,
    [string]$ObjectRoot,
    [string]$DependencyRoot,
    [string]$OutputRoot,
    [string]$RuntimeLibrary
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $repoRoot 'tools\BuildToolchain.ps1')
. (Join-Path $PSScriptRoot 'TestProcess.ps1')

$toolchain = Get-DsBuildToolchain
Import-DsBuildEnvironment $toolchain

$targetSource = if ($FeatureTabsOnly) {
    'tests\feature_tabs_ui_test.cpp'
} elseif ($ReleaseWorkbenchOnly) {
    'tests\release_workbench_test.cpp'
} else {
    'tests\static_listing_actions_test.cpp'
}
$targetStem = [IO.Path]::GetFileNameWithoutExtension($targetSource)

$workRoot = if ($OutputRoot) {
    Join-Path ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)) 'app-objects'
} elseif ($ObjectRoot) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ObjectRoot)
} else {
    Join-Path $repoRoot "build\Tests\integration\$targetStem\app-objects"
}
[IO.Directory]::CreateDirectory($workRoot) | Out-Null

$depRoot = if ($DependencyRoot) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DependencyRoot)
} else {
    Join-Path $repoRoot 'vcpkg_installed\x64-windows-static\x64-windows-static'
}

$runtimeSrc = if ($RuntimeLibrary) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($RuntimeLibrary)
} else {
    Join-Path $repoRoot "build\$Configuration\DisasmStudioRuntime.lib"
}
if (!(Test-Path -LiteralPath $runtimeSrc -PathType Leaf)) {
    throw "Missing DisasmStudioRuntime.lib: $runtimeSrc. Build Release|x64 first."
}
$runtimeCopy = Join-Path $workRoot 'DisasmStudioRuntime.lib'
Copy-Item -LiteralPath $runtimeSrc -Destination $runtimeCopy -Force

$exePath = Join-Path $workRoot ($targetStem + '.exe')
$libDir = Join-Path $depRoot 'lib'
$incDir = Join-Path $depRoot 'include'

$clArgs = @(
    '/nologo', '/std:c++20', '/EHsc', '/MT', '/O2', '/Gy',
    '/I', 'src', '/I', 'tests', '/I', $incDir,
    (Join-Path $repoRoot $targetSource),
    "/Fo$workRoot\",
    "/Fe$exePath",
    '/link', '/OPT:REF',
    "/LIBPATH:$libDir",
    $runtimeCopy,
    'imgui.lib', 'Zydis.lib', 'Zycore.lib', 'capstone.lib', 'keystone.lib',
    'd3d11.lib', 'dxgi.lib', 'd3dcompiler.lib', 'dbghelp.lib', 'psapi.lib',
    'iphlpapi.lib', 'ws2_32.lib', 'winhttp.lib', 'crypt32.lib', 'bcrypt.lib',
    'shlwapi.lib', 'shell32.lib', 'ole32.lib', 'uuid.lib', 'user32.lib', 'gdi32.lib', 'advapi32.lib'
)
Invoke-DsTestProcess 'cl.exe' $clArgs (Join-Path $workRoot 'build.log') -TimeoutSeconds 600 | Out-Null

if ($CompileOnly) {
    Write-Host "Compiled integration binary: $exePath"
    exit 0
}

$fixtureDir = Join-Path $workRoot 'fixture-appdata'
[IO.Directory]::CreateDirectory($fixtureDir) | Out-Null
$priorRoot = $env:DS_STATIC_LISTING_TEST_ROOT
$priorAppData = $env:APPDATA
try {
    $env:DS_STATIC_LISTING_TEST_ROOT = $fixtureDir
    $env:APPDATA = $fixtureDir
    Invoke-DsTestProcess $exePath @() (Join-Path $workRoot 'run.log') -EchoOutput -TimeoutSeconds 900 | Out-Null
} finally {
    $env:DS_STATIC_LISTING_TEST_ROOT = $priorRoot
    $env:APPDATA = $priorAppData
}
