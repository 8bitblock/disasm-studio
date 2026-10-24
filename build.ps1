<#
.SYNOPSIS
    Build DisasmStudio.sln with MSBuild (VS 2022/x64), no Developer Prompt needed.

.DESCRIPTION
    Locates MSBuild via vswhere, then builds the solution. Returns MSBuild's exit
    code so it composes in CI/scripts. The solution builds the private GameMaker
    helper first, embeds it into the executable, and verifies resource freshness
    before reporting success. Distribute DisasmStudio.exe; the build-output DLL
    is an embedding input, not a runtime sidecar dependency.

.PARAMETER Configuration
    Release (default) or Debug.

.PARAMETER Platform
    x64 (default). The project is x64-only (vcpkg x64-windows-static triplet).

.PARAMETER VisualStudioPath
    Optional Visual Studio installation root. When omitted, an existing
    VCPKG_VISUAL_STUDIO_PATH is respected; otherwise vswhere selects the latest
    complete VS2022 C++ instance. No edition or installation path is hardcoded.

.PARAMETER VcpkgRoot
    Optional vcpkg checkout used by MSBuild. CI passes its pinned repo-local
    checkout; local builds may continue to use their integrated vcpkg root.

.PARAMETER VcpkgInstalledDir
    Optional vcpkg installed-tree parent containing x64-windows-static. This
    permits an isolated source checkout to reuse an existing dependency tree;
    manifest and exact-toolset verification remain enabled.

.PARAMETER Rebuild
    Clean then build (MSBuild /t:Rebuild) instead of an incremental build.

.PARAMETER Clean
    Clean only (MSBuild /t:Clean); no build.

.PARAMETER Verbosity
    MSBuild verbosity: quiet | minimal (default) | normal | detailed | diagnostic.

.PARAMETER MaxParallelProjects
    Maximum simultaneous MSBuild projects. Defaults to one to bound memory use.

.PARAMETER MaxCompileProcesses
    Maximum compiler processes per project. Defaults to two; raise it explicitly
    on machines with enough RAM for parallel C++20 translation units.

.EXAMPLE
    .\build.ps1
.EXAMPLE
    .\build.ps1 -Configuration Debug
.EXAMPLE
    .\build.ps1 -Rebuild -Verbosity normal
#>
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')] [string] $Configuration = 'Release',
    [ValidateSet('x64')]              [string] $Platform = 'x64',
    [string] $VisualStudioPath,
    [string] $VcpkgRoot,
    [string] $VcpkgInstalledDir,
    [switch] $Rebuild,
    [switch] $Clean,
    [ValidateRange(1, 64)] [int] $MaxParallelProjects = 1,
    [ValidateRange(1, 64)] [int] $MaxCompileProcesses = 2,
    [ValidateSet('quiet', 'minimal', 'normal', 'detailed', 'diagnostic')]
    [string] $Verbosity = 'minimal'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$solution = Join-Path $root 'DisasmStudio.sln'
if (-not (Test-Path $solution)) { Write-Error "Solution not found: $solution"; exit 1 }

# One toolchain selection is shared with all test entry points.
. (Join-Path $root 'tools\BuildToolchain.ps1')
$toolchain = Get-DsBuildToolchain -VisualStudioPath $VisualStudioPath
$selectedVisualStudio = $toolchain.VisualStudio
$toolsetVersion = $toolchain.Version
$msbuild = $toolchain.MSBuild
$resolvedVcpkgRoot = $null
if ($VcpkgRoot) {
    $candidateVcpkgRoot = if ([IO.Path]::IsPathRooted($VcpkgRoot)) {
        $VcpkgRoot
    } else {
        Join-Path $root $VcpkgRoot
    }
    $resolvedVcpkgRoot = [IO.Path]::GetFullPath($candidateVcpkgRoot).TrimEnd([char[]]'\/')
    if (-not (Test-Path -LiteralPath (Join-Path $resolvedVcpkgRoot 'vcpkg.exe'))) {
        Write-Error "vcpkg.exe was not found under VcpkgRoot: $resolvedVcpkgRoot"
        exit 1
    }
}

# --- Pick the target -----------------------------------------------------------
$target = if ($Clean) { 'Clean' } elseif ($Rebuild) { 'Rebuild' } else { 'Build' }

Write-Host "MSBuild : $msbuild"
Write-Host "VS root : $selectedVisualStudio"
Write-Host "v143    : $toolsetVersion"
Write-Host "Parallel: $MaxParallelProjects project(s), $MaxCompileProcesses compiler process(es) per project"
if ($resolvedVcpkgRoot) { Write-Host "vcpkg   : $resolvedVcpkgRoot" }
Write-Host "Solution: $solution"
Write-Host "Config  : $Configuration|$Platform  (target: $target)`n"

$arguments = @(
    $solution,
    "/t:$target",
    "/p:Configuration=$Configuration",
    "/p:Platform=$Platform",
    "/p:VCToolsVersion=$toolsetVersion",
    # The combined runtime archive exceeds the reliable address space of the
    # 32-bit librarian/linker; choose the installed x64 host tools up front.
    '/p:PreferredToolArchitecture=x64',
    "/m:$MaxParallelProjects",
    "/p:CL_MPCount=$MaxCompileProcesses",
    '/nologo',
    "/v:$Verbosity"
)
if ($resolvedVcpkgRoot) {
    $arguments += "/p:VcpkgRoot=$resolvedVcpkgRoot\"
}
if ($VcpkgInstalledDir) {
    $installedTree = if ([IO.Path]::IsPathRooted($VcpkgInstalledDir)) { $VcpkgInstalledDir }
                     else { Join-Path $root $VcpkgInstalledDir }
    $installedTree = [IO.Path]::GetFullPath($installedTree).TrimEnd([char[]]'\/')
    $arguments += "/p:VcpkgInstalledDir=$installedTree\"
}
if ($PSVersionTable.PSEdition -eq 'Core') {
    $arguments += "/p:DsPowerShell=$(Join-Path $PSHOME 'pwsh.exe')"
}

$oldVcpkgVsPath = [Environment]::GetEnvironmentVariable('VCPKG_VISUAL_STUDIO_PATH', 'Process')
$oldVcpkgToolset = [Environment]::GetEnvironmentVariable('DS_VCPKG_PLATFORM_TOOLSET_VERSION', 'Process')
try {
    [Environment]::SetEnvironmentVariable('VCPKG_VISUAL_STUDIO_PATH', $selectedVisualStudio, 'Process')
    [Environment]::SetEnvironmentVariable('DS_VCPKG_PLATFORM_TOOLSET_VERSION', $toolsetVersion, 'Process')
    & $msbuild @arguments
    $code = $LASTEXITCODE
} finally {
    [Environment]::SetEnvironmentVariable('VCPKG_VISUAL_STUDIO_PATH', $oldVcpkgVsPath, 'Process')
    [Environment]::SetEnvironmentVariable('DS_VCPKG_PLATFORM_TOOLSET_VERSION', $oldVcpkgToolset, 'Process')
}

if ($code -eq 0) {
    if ($target -ne 'Clean') {
        $exe = Join-Path $root "build\$Configuration\DisasmStudio.exe"
        Write-Host "`nBuild succeeded -> $exe"
    } else {
        Write-Host "`nClean succeeded."
    }
} else {
    Write-Host "`nBuild FAILED (MSBuild exit code $code)." -ForegroundColor Red
}
exit $code
