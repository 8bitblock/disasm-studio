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
    [string] $Verbosity = 'minimal',
    [switch] $Launch,
    [switch] $PreflightOnly
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$solution = Join-Path $root 'DisasmStudio.sln'
if (-not (Test-Path $solution)) { Write-Error "Solution not found: $solution"; exit 1 }

# Auto-scale compiler worker count on local desktop runs when not explicitly set.
$isCiEnvironment = (-not [string]::IsNullOrWhiteSpace($env:CI)) -or (-not [string]::IsNullOrWhiteSpace($env:GITHUB_ACTIONS))
if (-not $PSBoundParameters.ContainsKey('MaxCompileProcesses') -and -not $isCiEnvironment) {
    $logicalCores = [Math]::Max(1, [Environment]::ProcessorCount)
    $ramCap = 6
    try {
        $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
        if ($osInfo -and $osInfo.TotalVisibleMemorySize) {
            $totalGiB = [double]$osInfo.TotalVisibleMemorySize / (1024.0 * 1024.0)
            $ramCap = [Math]::Max(2, [int][Math]::Floor($totalGiB / 2.5))
        }
    } catch {
        # Keep conservative cap if WMI/CIM is unavailable.
    }
    $MaxCompileProcesses = [Math]::Min(6, [Math]::Min($logicalCores, $ramCap))
    $MaxCompileProcesses = [Math]::Max(2, $MaxCompileProcesses)
}

# One toolchain selection is shared with all test entry points.
. (Join-Path $root 'tools\BuildToolchain.ps1')
$toolchain = Get-DsBuildToolchain -VisualStudioPath $VisualStudioPath
$selectedVisualStudio = $toolchain.VisualStudio
$toolsetVersion = $toolchain.Version
$msbuild = $toolchain.MSBuild

# Check whether MSBuild user-wide vcpkg integration is active, and auto-discover a
# local vcpkg checkout if needed so fresh machines build without extra setup.
$localAppData = [Environment]::GetEnvironmentVariable('LOCALAPPDATA')
$vcpkgUserTargets = if ($localAppData) { Join-Path $localAppData 'vcpkg\vcpkg.user.targets' } else { $null }
$hasIntegratedVcpkg = $false
if ($vcpkgUserTargets -and (Test-Path -LiteralPath $vcpkgUserTargets -PathType Leaf)) {
    $userTargetsText = [IO.File]::ReadAllText($vcpkgUserTargets)
    $m = [regex]::Match($userTargetsText, 'Project="([^"]+vcpkg\.targets)"', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($m.Success -and (Test-Path -LiteralPath $m.Groups[1].Value -PathType Leaf)) {
        $hasIntegratedVcpkg = $true
    }
}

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
} elseif (-not $hasIntegratedVcpkg) {
    $searchCandidates = @(
        [Environment]::GetEnvironmentVariable('VCPKG_ROOT'),
        (Join-Path $root '.vcpkg'),
        (Join-Path $root 'vcpkg'),
        (if ($env:USERPROFILE) { Join-Path $env:USERPROFILE 'vcpkg' } else { $null }),
        'C:\vcpkg',
        'C:\src\vcpkg',
        'C:\dev\vcpkg',
        (Join-Path $selectedVisualStudio 'VC\vcpkg')
    )
    foreach ($cand in $searchCandidates) {
        if ([string]::IsNullOrWhiteSpace($cand)) { continue }
        $fullCand = [IO.Path]::GetFullPath($cand).TrimEnd([char[]]'\/')
        if ((Test-Path -LiteralPath (Join-Path $fullCand 'vcpkg.exe') -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $fullCand 'scripts\buildsystems\msbuild\vcpkg.targets') -PathType Leaf)) {
            $resolvedVcpkgRoot = $fullCand
            break
        }
    }
    if (-not $resolvedVcpkgRoot) {
        Write-Host "ERROR: vcpkg was not found (and MSBuild global vcpkg integration is not configured)." -ForegroundColor Red
        Write-Host "Install and integrate vcpkg once with:" -ForegroundColor Yellow
        Write-Host "  git clone https://github.com/microsoft/vcpkg C:\vcpkg"
        Write-Host "  C:\vcpkg\bootstrap-vcpkg.bat -disableMetrics"
        Write-Host "  C:\vcpkg\vcpkg.exe integrate install"
        Write-Host "Or pass an existing checkout via: .\build.ps1 -VcpkgRoot <path-to-vcpkg>"
        exit 1
    }
}

$installedTree = $null
if ($VcpkgInstalledDir) {
    $installedTree = if ([IO.Path]::IsPathRooted($VcpkgInstalledDir)) { $VcpkgInstalledDir }
                     else { Join-Path $root $VcpkgInstalledDir }
    $installedTree = [IO.Path]::GetFullPath($installedTree).TrimEnd([char[]]'\/')
}

function Get-DsVcpkgHeaderFingerprint {
    param([string]$RepoRoot, [string]$ExplicitInstalledDir)
    $manifestPath = Join-Path $RepoRoot 'vcpkg.json'
    $manifestHash = if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
        (Get-FileHash -Algorithm SHA256 -LiteralPath $manifestPath).Hash
    } else {
        'no-manifest'
    }
    $incRoot = if ($ExplicitInstalledDir) {
        Join-Path $ExplicitInstalledDir 'x64-windows-static\include'
    } else {
        Join-Path $RepoRoot 'vcpkg_installed\x64-windows-static\include'
    }
    if (-not (Test-Path -LiteralPath $incRoot -PathType Container)) {
        return "manifest=$manifestHash|headers=not-installed-yet"
    }
    $headers = @(Get-ChildItem -LiteralPath $incRoot -Recurse -File -Filter '*.h' -ErrorAction SilentlyContinue)
    $latestTicks = 0L
    foreach ($h in $headers) {
        if ($h.LastWriteTimeUtc.Ticks -gt $latestTicks) {
            $latestTicks = $h.LastWriteTimeUtc.Ticks
        }
    }
    return "manifest=$manifestHash|count=$($headers.Count)|latestUtcTicks=$latestTicks"
}

if ($PreflightOnly) {
    Write-Host "=== DisasmStudio Windows Build Preflight ===" -ForegroundColor Cyan
    Write-Host "MSBuild : $msbuild"
    Write-Host "VS root : $selectedVisualStudio"
    Write-Host "v143    : $toolsetVersion"
    if ($resolvedVcpkgRoot) {
        Write-Host "vcpkg   : $resolvedVcpkgRoot (auto-bound)"
    } elseif ($hasIntegratedVcpkg) {
        Write-Host "vcpkg   : MSBuild user integration ($vcpkgUserTargets)"
    }
    $dotnetCmd = Get-Command dotnet.exe -ErrorAction SilentlyContinue
    if ($dotnetCmd) {
        Write-Host ".NET SDK: $($dotnetCmd.Source)"
    } else {
        Write-Host ".NET SDK: not on PATH (optional unless rebuilding managed debugger adapter from source)" -ForegroundColor Yellow
    }
    & (Join-Path $root 'tools\validate_build_sources.ps1') -SourceRoot $root
    Write-Host "`nPreflight PASSED. Run .\build.cmd (or .\build.ps1) to build DisasmStudio.exe." -ForegroundColor Green
    exit 0
}

# --- Pick the target (and guard against stale .obj files after vcpkg header updates) ---
$target = if ($Clean) { 'Clean' } elseif ($Rebuild) { 'Rebuild' } else { 'Build' }
$intRoot = Join-Path $root 'build\int'
$stampFile = Join-Path $intRoot "vcpkg-header-stamp-$Configuration.txt"
$preBuildStamp = Get-DsVcpkgHeaderFingerprint -RepoRoot $root -ExplicitInstalledDir $installedTree
if ($target -eq 'Build' -and (Test-Path -LiteralPath $stampFile -PathType Leaf)) {
    $previousStamp = ([IO.File]::ReadAllText($stampFile)).Trim()
    if ($previousStamp -and $previousStamp -ne $preBuildStamp -and -not $preBuildStamp.EndsWith('not-installed-yet')) {
        Write-Host "Detected vcpkg manifest/header change since last $Configuration build; promoting to Rebuild to avoid stale .obj layouts." -ForegroundColor Yellow
        $target = 'Rebuild'
    }
}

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
    if (-not $hasIntegratedVcpkg) {
        $vcpkgProps = Join-Path $resolvedVcpkgRoot 'scripts\buildsystems\msbuild\vcpkg.props'
        $vcpkgTargets = Join-Path $resolvedVcpkgRoot 'scripts\buildsystems\msbuild\vcpkg.targets'
        if ((Test-Path -LiteralPath $vcpkgProps -PathType Leaf) -and (Test-Path -LiteralPath $vcpkgTargets -PathType Leaf)) {
            $arguments += "/p:ForceImportBeforeCppProps=$vcpkgProps"
            $arguments += "/p:ForceImportAfterCppTargets=$vcpkgTargets"
        }
    }
}
if ($installedTree) {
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
        try {
            New-Item -ItemType Directory -Force -Path $intRoot | Out-Null
            $postBuildStamp = Get-DsVcpkgHeaderFingerprint -RepoRoot $root -ExplicitInstalledDir $installedTree
            [IO.File]::WriteAllText($stampFile, $postBuildStamp, [Text.UTF8Encoding]::new($false))
        } catch {
            # Non-fatal stamp update
        }
        $exe = Join-Path $root "build\$Configuration\DisasmStudio.exe"
        Write-Host "`nBuild succeeded -> $exe" -ForegroundColor Green
        if ($Launch -and (Test-Path -LiteralPath $exe -PathType Leaf)) {
            Write-Host "Launching $exe ..."
            Start-Process -FilePath $exe
        }
    } else {
        if (Test-Path -LiteralPath $stampFile -PathType Leaf) {
            Remove-Item -LiteralPath $stampFile -Force -ErrorAction SilentlyContinue
        }
        Write-Host "`nClean succeeded."
    }
} else {
    Write-Host "`nBuild FAILED (MSBuild exit code $code)." -ForegroundColor Red
    Write-Host "Tip: If dependency headers recently changed, run '.\build.cmd rebuild' (or '.\build.ps1 -Rebuild')." -ForegroundColor Yellow
}
exit $code
