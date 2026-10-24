param([ValidateSet('Release')][string]$Configuration = 'Release', [switch]$CompileOnly,
      [switch]$ReleaseWorkbenchOnly, [switch]$FeatureTabsOnly, [switch]$LiveScrollOnly, [string]$ObjectRoot,
      [string]$DependencyRoot, [string]$OutputRoot, [string]$RuntimeLibrary,
      [ValidateRange(1,86400)][int]$TimeoutSeconds = 900)
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $taskRoot 'tools\BuildToolchain.ps1')
. (Join-Path $PSScriptRoot 'TestProcess.ps1')
$dependencyRoot = if ($DependencyRoot) { [IO.Path]::GetFullPath($DependencyRoot) }
                  else { Join-Path $taskRoot 'vcpkg_installed\x64-windows-static\x64-windows-static' }
$runtimePath = if ($RuntimeLibrary) { [IO.Path]::GetFullPath($RuntimeLibrary) }
               else { Join-Path $taskRoot "build\$Configuration\DisasmStudioRuntime.lib" }
$toolchain = Get-DsBuildToolchain
Import-DsBuildEnvironment $toolchain
$suiteName = if ($FeatureTabsOnly) { 'feature_tabs_ui_test' }
             elseif ($ReleaseWorkbenchOnly) { 'release_workbench_test' }
             elseif ($LiveScrollOnly) { 'live_scroll_test' }
             else { 'static_listing_actions_test' }
$runId = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-' + [Guid]::NewGuid().ToString('N')
$outputRoot = if ($OutputRoot) { Join-Path ([IO.Path]::GetFullPath($OutputRoot)) 'app-objects' }
              else { Join-Path (Join-Path $taskRoot ('build\Tests\' + $suiteName)) $runId }
[IO.Directory]::CreateDirectory($outputRoot) | Out-Null
$source = Join-Path $PSScriptRoot $(if ($FeatureTabsOnly) { 'feature_tabs_ui_test.cpp' } elseif ($ReleaseWorkbenchOnly) { 'release_workbench_test.cpp' } else { 'static_listing_actions_test.cpp' })
$testObject = Join-Path $outputRoot 'static_listing_actions_test.obj'
$executable = Join-Path $outputRoot 'static_listing_actions_test.exe'
$compileLog = Join-Path $outputRoot 'compile.log'
$linkLog = Join-Path $outputRoot 'link.log'
$runLog = Join-Path $outputRoot 'run.log'
Write-Host "Headless listing integration artifacts: $outputRoot"
if ($ReleaseWorkbenchOnly) {
    Write-Host 'Focused release-workbench composition, register editor, and inspector validity checks.'
}
if (!$CompileOnly) {
    $linkRuntime = Join-Path $outputRoot 'DisasmStudioRuntime.lib'
    if ($ObjectRoot) {
        # Compatibility for isolated candidate builds: select exact project inputs,
        # never every loose object left in the supplied directory.
        [xml]$sources = Get-Content -LiteralPath (Join-Path $taskRoot 'DisasmStudio.sources.props') -Raw
        $objectPaths = @($sources.Project.ItemGroup.DsRuntimeSource | ForEach-Object {
            Join-Path ([IO.Path]::GetFullPath($ObjectRoot)) ([IO.Path]::GetFileNameWithoutExtension($_.Include) + '.obj')
        })
        foreach ($objectPath in $objectPaths) {
            if (!(Test-Path -LiteralPath $objectPath -PathType Leaf)) { throw "Missing declared production object: $objectPath" }
        }
        $archiveResponse = Join-Path $outputRoot 'archive.rsp'
        [IO.File]::WriteAllLines($archiveResponse, (@('/NOLOGO', ('/OUT:"' + $linkRuntime + '"')) + @($objectPaths | ForEach-Object { '"' + $_ + '"' })), [Text.Encoding]::ASCII)
        Invoke-DsTestProcess 'lib.exe' @("@$archiveResponse") (Join-Path $outputRoot 'archive.log') -TimeoutSeconds $TimeoutSeconds
    } else {
        if (!(Test-Path -LiteralPath $runtimePath -PathType Leaf)) { throw "Build Release|x64 first. Missing production runtime archive: $runtimePath" }
        $before = Get-Item -LiteralPath $runtimePath
        $beforeLength = $before.Length; $beforeTime = $before.LastWriteTimeUtc
        Copy-Item -LiteralPath $runtimePath -Destination $linkRuntime
        $after = Get-Item -LiteralPath $runtimePath
        if ($after.Length -ne $beforeLength -or $after.LastWriteTimeUtc -ne $beforeTime) { throw 'Runtime archive changed during snapshot; finish the build before integration tests.' }
    }
}
$compileArguments = @('/nologo','/std:c++20','/EHsc','/MT','/Gy','/bigobj','/W4','/DNOMINMAX','/DUNICODE','/D_UNICODE','/DWIN32_LEAN_AND_MEAN','/D_CRT_SECURE_NO_WARNINGS','/I',(Join-Path $taskRoot 'src'),'/I',(Join-Path $dependencyRoot 'include'),'/c',$source,"/Fo$testObject")
Invoke-DsTestProcess 'cl.exe' $compileArguments $compileLog -TimeoutSeconds $TimeoutSeconds
if ($CompileOnly) { Write-Host 'Integration harness compilation passed.'; return }
$linkArguments = @('/NOLOGO', '/LTCG', '/INCREMENTAL:NO', '/OPT:REF', '/OPT:ICF', '/MACHINE:X64', '/SUBSYSTEM:CONSOLE', ('/OUT:"' + $executable + '"'), ('"' + $testObject + '"'))
if ($LiveScrollOnly) {
    # Retain the linker's checked code-generation cache for quick scroll
    # regression retries. The executable still supports the complete suite.
    $linkArguments[1] = '/LTCG:INCREMENTAL'
    $linkArguments += ('/LTCGOUT:"' + (Join-Path $outputRoot 'live_scroll.iobj') + '"')
}
# All shared UI fixtures use normal product symbols through named friendship.
$linkArguments += '"' + $linkRuntime + '"'
foreach ($library in @('imgui', 'Zydis', 'Zycore', 'capstone', 'keystone')) {
    $libraryPath = Join-Path $dependencyRoot ("lib\$library.lib")
    if (!(Test-Path -LiteralPath $libraryPath -PathType Leaf)) { throw "Missing declared dependency: $libraryPath" }
    $linkArguments += '"' + $libraryPath + '"'
}
$linkArguments += @('d3d11.lib','dxgi.lib','d3dcompiler.lib','dwmapi.lib','psapi.lib','iphlpapi.lib','ws2_32.lib','advapi32.lib','shell32.lib','kernel32.lib','user32.lib','gdi32.lib','winspool.lib','comdlg32.lib','ole32.lib','oleaut32.lib','uuid.lib','odbc32.lib','odbccp32.lib')
$responsePath = Join-Path $outputRoot 'link.rsp'
[IO.File]::WriteAllLines($responsePath, $linkArguments, [Text.Encoding]::ASCII)
Invoke-DsTestProcess 'link.exe' @("@$responsePath") $linkLog -TimeoutSeconds $TimeoutSeconds
$priorAppData = $env:APPDATA
$priorProjectsDir = $env:DS_PROJECTS_DIR
$priorFixtureRoot = $env:DS_STATIC_LISTING_TEST_ROOT
$priorLiveScrollOnly = $env:DS_LIVE_SCROLL_ONLY
try {
    # Nested per-suite artifacts can exceed MAX_PATH once atomic project writes
    # append their sibling scratch suffix. Keep the owned persistence profile
    # short and unique, while retaining its location in this run's log.
    $profileRoot = Join-Path $taskRoot ('build\Tests\ui-profiles\' + [Guid]::NewGuid().ToString('N'))
    $env:APPDATA = $profileRoot
    $env:DS_PROJECTS_DIR = Join-Path $profileRoot 'projects'
    Write-Host "Isolated UI persistence profile: $profileRoot"
    $env:DS_STATIC_LISTING_TEST_ROOT = $outputRoot
    if ($LiveScrollOnly) { $env:DS_LIVE_SCROLL_ONLY = '1' }
    [IO.Directory]::CreateDirectory($env:APPDATA) | Out-Null
    Push-Location $taskRoot
    try { Invoke-DsTestProcess $executable @() $runLog -EchoOutput -TimeoutSeconds $TimeoutSeconds } finally { Pop-Location }
} finally {
    $env:APPDATA = $priorAppData
    $env:DS_PROJECTS_DIR = $priorProjectsDir
    $env:DS_STATIC_LISTING_TEST_ROOT = $priorFixtureRoot
    $env:DS_LIVE_SCROLL_ONLY = $priorLiveScrollOnly
}
