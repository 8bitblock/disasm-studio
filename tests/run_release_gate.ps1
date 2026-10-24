<#
.SYNOPSIS
    Required controlled-machine verification of a freshly rebuilt Release x64.
.DESCRIPTION
    Runs the complete declared suite against disposable local debugger fixtures,
    including live scrolling and patch restoration. There are no focus, skip,
    candidate-library or prior-evidence options. A passing report applies only
    to its exact source/configuration fingerprints and artifact hashes.
#>
[CmdletBinding()]
param([string]$PythonExecutable,
      [string]$OutputRoot,
      [switch]$CreateReleasePackage,
      [ValidateRange(1,86400)][int]$BuildTimeoutSeconds = 7200,
      [ValidateRange(1,86400)][int]$SuiteTimeoutSeconds = 7200)

$ErrorActionPreference = 'Stop'
$repository = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
. (Join-Path $PSScriptRoot 'ReleaseGate.ps1')
. (Join-Path $PSScriptRoot 'TestProcess.ps1')
. (Join-Path $repository 'tools\BuildToolchain.ps1')
. (Join-Path $repository 'tools\ReleasePackage.ps1')
$savedEnvironment = @{}
foreach ($item in [Environment]::GetEnvironmentVariables('Process').GetEnumerator()) { $savedEnvironment[$item.Key] = $item.Value }
$runId = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-' + [Guid]::NewGuid().ToString('N')
$directoryId = [Guid]::NewGuid().ToString('N').Substring(0,12)
# Only evidence and test-cache storage move. Sources, declared checks, build configuration
# and artifact verification remain bound to this script's repository.
$evidenceParent = if ($OutputRoot) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot) }
                  else { Join-Path $repository 'build\Tests\release-gate' }
$output = Join-Path $evidenceParent $directoryId
if (Test-Path -LiteralPath $output) { throw "Release gate output collision: $output" }
[IO.Directory]::CreateDirectory($output) | Out-Null
$objectCacheRoot = Join-Path $output 'object-cache'
$reportPath = Join-Path $output 'gate.json'
$report = [ordered]@{
    schema = 1; runId = $runId; status = 'running'; startedUtc = [DateTime]::UtcNow.ToString('o'); finishedUtc = $null
    configuration = 'Release'; platform = 'x64'; repository = $repository; commit = $null
    features = @{ engines=$false; inlineC=$false }
    dependencyRoot = (Join-Path $repository 'vcpkg_installed\x64-windows-static\x64-windows-static')
    objectCacheRoot = $objectCacheRoot
    sourceFiles = @(); dependencyFiles = @(); artifacts = @(); toolchain = $null; python = $null
    requiredEnvironment = @{ DS_REQUIRE_LIVE_DEBUG_TESTS='1'; DS_PATCH_RESTORATION_LIVE_TEST='1'; DS_LIVE_SCROLL_TEST='1' }
    packageRequested = [bool]$CreateReleasePackage; releaseSource = $null; declaredTests = @()
    phases = @(); suiteDirectory = $null; boundaryDirectory = $null; error = $null
}
function Save-GateReport {
    $pending = Join-Path $output 'gate.pending.json'
    [IO.File]::WriteAllText($pending,($report | ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath $reportPath) { [IO.File]::Replace($pending,$reportPath,[NullString]::Value) }
    else { [IO.File]::Move($pending,$reportPath) }
}
Save-GateReport
Write-Host "Controlled release gate evidence: $output"
$shell = if ($PSVersionTable.PSEdition -eq 'Core') { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'powershell.exe' }
function Invoke-GateProgramPhase {
    param([string]$Name,[string]$Program,[string[]]$Arguments=@(),[int]$TimeoutSeconds=600)
    $record = [pscustomobject][ordered]@{ name=$Name; status='running'; log=(Join-Path $output "$Name.log"); startedUtc=[DateTime]::UtcNow.ToString('o'); finishedUtc=$null }
    $report.phases += $record; Save-GateReport
    try {
        Invoke-DsTestProcess $Program $Arguments $record.log -TimeoutSeconds $TimeoutSeconds -EchoOutput
        $record.status = 'passed'
    } catch { $record.status = 'failed'; throw }
    finally { $record.finishedUtc = [DateTime]::UtcNow.ToString('o'); Save-GateReport }
    $record.log
}
function Invoke-GatePhase {
    param([string]$Name,[string]$Script,[string[]]$Arguments=@(),[int]$TimeoutSeconds=600)
    Invoke-GateProgramPhase $Name $shell (@('-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $repository $Script)) + $Arguments) $TimeoutSeconds
}
function Get-GateDependencies {
    $prefix = Join-Path $repository 'vcpkg_installed\x64-windows-static\x64-windows-static'
    $files = @(Get-ChildItem -LiteralPath (Join-Path $prefix 'include') -File -Recurse | ForEach-Object FullName)
    foreach ($name in @('imgui','Zydis','Zycore','capstone','keystone')) { $files += Join-Path $prefix "lib\$name.lib" }
    $share = Join-Path $prefix 'share'
    if (Test-Path -LiteralPath $share -PathType Container) { $files += @(Get-ChildItem -LiteralPath $share -File -Recurse -Filter 'vcpkg.spdx.json' | ForEach-Object FullName) }
    @($files | Sort-Object -Unique | ForEach-Object { Get-DsReleaseGateFile $_ })
}
function Assert-GateObjectCache {
    param($Summary,[string]$ExpectedRoot)
    if (!$Summary.PSObject.Properties['objectCacheRoot'] -or
        [string]::IsNullOrWhiteSpace($Summary.objectCacheRoot) -or
        ![string]::Equals($Summary.objectCacheRoot,$ExpectedRoot,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'The owned Suite All invocation did not use its assigned object cache.'
    }
}
function Assert-GateInputs {
    Assert-DsReleaseGateFilesUnchanged $report.sourceFiles @(Get-DsReleaseGateSources $repository) 'Source/configuration inputs'
    Assert-DsReleaseGateFilesUnchanged $report.dependencyFiles @(Get-GateDependencies) 'Dependency inputs'
}
$mutex = $null; $locked = $false; $failed = $false; $gateFinalized = $false; $packageResult = $null
Push-Location $repository
try {
    Assert-DsReleaseGateEnvironment $savedEnvironment
    Assert-DsReleaseGatePathBudget $output
    # A second gate must not clean/rebuild the same checkout while this one
    # checks artifact ownership. Manual changes are caught by phase fingerprints.
    $digest = [Security.Cryptography.SHA256]::Create()
    try { $key = ([BitConverter]::ToString($digest.ComputeHash([Text.Encoding]::UTF8.GetBytes($repository.ToLowerInvariant())))).Replace('-','') }
    finally { $digest.Dispose() }
    $mutex = [Threading.Mutex]::new($false,('Local\DisasmStudioReleaseGate-' + $key))
    try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (!$locked) { throw 'Another release gate owns this checkout.' }
    $expected = @(& (Join-Path $PSScriptRoot 'validate_test_manifest.ps1') -PassThru)
    foreach ($record in $expected) {
        if ($record.Dependencies -match '(?i)(?:^|\s)/D\s*NDEBUG(?:\s|=|$)') { throw "Assertion-disabled test compilation is not a release gate: $($record.Name)" }
    }
    $report.declaredTests = @($expected | ForEach-Object { [ordered]@{name=$_.Name;kind=$_.Kind;generatedPrograms=$_.GeneratedPrograms} })
    if ($CreateReleasePackage) {
        $report.sourceFiles = @(Get-DsReleaseGateSources $repository)
        $report.releaseSource = Get-DsReleaseSourceIdentity $repository $report.sourceFiles
        $report.commit = $report.releaseSource.commit
    }
    $toolchain = Get-DsBuildToolchain
    $report.toolchain = @{ visualStudio=$toolchain.VisualStudio; version=$toolchain.Version; msbuild=(Get-DsReleaseGateFile $toolchain.MSBuild) }
    $git = Get-Command git.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($git) { $head = & $git.Source -C $repository rev-parse --verify HEAD 2>$null; if ($LASTEXITCODE -eq 0) { $report.commit = [string]$head } }
    $report.sourceFiles = @(Get-DsReleaseGateSources $repository)
    $report.dependencyFiles = @(Get-GateDependencies)
    $pythonProgram = if ($PythonExecutable) { $PythonExecutable } else { $env:DS_TEST_PYTHON }
    $pythonPrefix = @()
    if (!$pythonProgram) {
        $launcher = Get-Command 'py.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($launcher) { $pythonProgram=$launcher.Source; $pythonPrefix=@('-3') }
        else {
            $interpreter = Get-Command 'python.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($interpreter) { $pythonProgram=$interpreter.Source }
        }
    }
    if (!$pythonProgram) { throw 'Controlled release verification requires Python 3 with assertions enabled.' }
    $probeCode = 'import json,sys; print(json.dumps({"executable":sys.executable,"version":sys.version,"optimize":sys.flags.optimize})); sys.exit(0 if sys.version_info.major == 3 and sys.flags.optimize == 0 else 1)'
    $pythonLog = Invoke-GateProgramPhase 'python-runtime' $pythonProgram ($pythonPrefix + @('-c',$probeCode)) 60
    $pythonInfo = Get-Content -LiteralPath $pythonLog -Raw | ConvertFrom-Json
    if ($pythonInfo.optimize -ne 0 -or ![IO.Path]::IsPathRooted($pythonInfo.executable)) { throw 'Python runtime did not prove active assertions and an exact interpreter path.' }
    $report.python = @{ executable=(Get-DsReleaseGateFile $pythonInfo.executable); version=$pythonInfo.version; optimize=$pythonInfo.optimize }
    Save-GateReport
    foreach ($key in $report.requiredEnvironment.Keys) { [Environment]::SetEnvironmentVariable($key,$report.requiredEnvironment[$key],'Process') }
    $null = Invoke-GatePhase 'source-ownership' 'tools\validate_build_sources.ps1'
    $null = Invoke-GatePhase 'ownership-contract' 'tests\build_sources_contract_test.ps1'
    $null = Invoke-GatePhase 'runner-contract' 'tests\test_runner_contract_test.ps1' @('-OutputRoot',(Join-Path $output 'rc')) 1200
    $null = Invoke-GatePhase 'gate-contract' 'tests\release_gate_contract_test.ps1' @('-OutputRoot',(Join-Path $output 'gc')) 120
    $null = Invoke-GatePhase 'package-contract' 'tests\release_package_contract_test.ps1' @('-OutputRoot',(Join-Path $output 'pc')) 240
    Assert-GateInputs
    $null = Invoke-GatePhase 'rebuild' 'build.ps1' @('-Configuration','Release','-Platform','x64','-Rebuild','-VcpkgInstalledDir',(Join-Path $repository 'vcpkg_installed\x64-windows-static')) $BuildTimeoutSeconds
    Assert-GateInputs
    $artifactNames = @('DisasmStudio.exe','DisasmStudio.pdb','GameMakerHelper.dll','DisasmStudioFoundation.lib','DisasmStudioWindowsServices.lib','DisasmStudioUi.lib','DisasmStudioRuntime.lib')
    $report.artifacts = @($artifactNames | ForEach-Object { Get-DsReleaseGateFile (Join-Path $repository "build\Release\$_") })
    $boundaryLog = Invoke-GatePhase 'library-boundaries' 'tests\check_build_boundaries.ps1' @() 1800
    $report.boundaryDirectory = Assert-DsReleaseGateBoundaryEvidence $boundaryLog $repository $report.artifacts
    Assert-GateInputs
    Assert-DsReleaseGateFilesUnchanged $report.artifacts @($report.artifacts | ForEach-Object { Get-DsReleaseGateFile $_.path }) 'Built artifacts'
    # The smoke app and tests receive an owned profile; they cannot reopen or
    # overwrite the analyst's saved application state.
    $env:APPDATA = Join-Path $output 'profile'
    $env:LOCALAPPDATA = Join-Path $output 'local-profile'
    $env:DS_PROJECTS_DIR = Join-Path $env:APPDATA 'projects'
    [IO.Directory]::CreateDirectory($env:DS_PROJECTS_DIR) | Out-Null
    [IO.Directory]::CreateDirectory($env:LOCALAPPDATA) | Out-Null
    $smokeLog = Invoke-GatePhase 'startup-smoke' 'tests\smoke_run.ps1' @() 60
    Assert-DsReleaseGateLog $smokeLog @('(?m)^ALIVE after 5s \(pid [0-9]+\) - startup OK\r?$')
    $suiteOutput = Join-Path $output 'suite'
    [IO.Directory]::CreateDirectory($suiteOutput) | Out-Null
    $suiteArguments = @('-Suite','All','-RequireLiveDebugTests','-OutputRoot',$suiteOutput,'-ObjectCacheRoot',$objectCacheRoot,'-PythonExecutable',$report.python.executable.path)
    $null = Invoke-GatePhase 'all-tests' 'tests\run_core_tests.ps1' $suiteArguments $SuiteTimeoutSeconds
    $summaries = @(Get-ChildItem -LiteralPath $suiteOutput -Directory | ForEach-Object { Join-Path $_.FullName 'summary.json' } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
    if ($summaries.Count -ne 1) { throw 'The owned Suite All invocation did not produce exactly one summary.' }
    $summary = Get-Content -LiteralPath $summaries[0] -Raw | ConvertFrom-Json
    Assert-DsReleaseGateSummary $summary $expected
    Assert-GateObjectCache $summary $objectCacheRoot
    $report.suiteDirectory = Split-Path -Parent $summaries[0]
    $runtime = @($report.artifacts | Where-Object { [IO.Path]::GetFileName($_.path) -eq 'DisasmStudioRuntime.lib' })[0]
    Assert-DsReleaseGateEvidence $report.suiteDirectory $runtime.sha256
    foreach ($result in $summary.results) { Assert-DsGeneratedEvidence $result (Join-Path $report.suiteDirectory $result.name) }
    Assert-GateInputs
    Assert-DsReleaseGateFilesUnchanged $report.artifacts @($report.artifacts | ForEach-Object { Get-DsReleaseGateFile $_.path }) 'Built artifacts'
    Assert-DsReleaseGateFilesUnchanged @($report.python.executable) @((Get-DsReleaseGateFile $report.python.executable.path)) 'Python interpreter'
    $report.status = 'passed'
    $report.finishedUtc = [DateTime]::UtcNow.ToString('o')
    Save-GateReport
    $gateFinalized = $true
    if ($CreateReleasePackage) {
        # The checkout mutex and this invocation's final report remain owned until
        # the verified snapshot/archive and its atomic completion receipt exist.
        $packageResult = New-DsControlledReleasePackage -Gate $report -GateRecord (Get-DsReleaseGateFile $reportPath) -Expected $expected -OutputDirectory $output -VerifyInputs {
            Assert-GateInputs
            Assert-DsReleaseGateFilesUnchanged $report.artifacts @($report.artifacts | ForEach-Object { Get-DsReleaseGateFile $_.path }) 'Built artifacts'
            Assert-DsReleaseSourceIdentity $report.releaseSource (Get-DsReleaseSourceIdentity $repository $report.sourceFiles)
        }
    }
} catch {
    $failed = $true
    if ($gateFinalized) {
        # A packaging failure cannot rewrite an already fingerprinted valid gate.
        $packageFailure = [ordered]@{schema=1;status='failed';runId=$report.runId;error=$_.Exception.Message}
        Write-DsReleaseJson (Join-Path $output 'package.failed.json') $packageFailure
        Write-Host "Controlled release package FAILED: $($packageFailure.error)" -ForegroundColor Red
    } else {
        $report.status = 'failed'; $report.error = $_.Exception.Message
        Write-Host "Controlled release gate FAILED: $($report.error)" -ForegroundColor Red
    }
} finally {
    try {
        if (!$gateFinalized) { $report.finishedUtc = [DateTime]::UtcNow.ToString('o'); Save-GateReport }
    } finally {
        if ($locked) { $mutex.ReleaseMutex() }
        if ($mutex) { $mutex.Dispose() }
    }
    foreach ($key in @([Environment]::GetEnvironmentVariables('Process').Keys)) {
        if (!$savedEnvironment.ContainsKey($key)) { [Environment]::SetEnvironmentVariable($key,$null,'Process') }
    }
    foreach ($entry in $savedEnvironment.GetEnumerator()) { [Environment]::SetEnvironmentVariable($entry.Key,$entry.Value,'Process') }
    Pop-Location
}
if ($packageResult) { Write-Host "Controlled release package complete: $($packageResult.receipt)" }
Write-Host "Controlled release gate $($report.status): $reportPath"
if ($failed) { exit 1 }
exit 0
