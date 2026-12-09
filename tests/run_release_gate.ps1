[CmdletBinding()]
param(
    [string]$PythonExecutable,
    [string]$OutputRoot,
    [switch]$CreateReleasePackage,
    [int]$BuildTimeoutSeconds = 3600,
    [int]$SuiteTimeoutSeconds = 7200
)

$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
. (Join-Path $PSScriptRoot 'ReleaseGate.ps1')
. (Join-Path $PSScriptRoot 'TestProcess.ps1')
. (Join-Path $root 'tools\BuildToolchain.ps1')
. (Join-Path $root 'tools\ReleasePackage.ps1')

function Assert-GateObjectCache {
    param([Parameter(Mandatory)]$Summary, [Parameter(Mandatory)][string]$ExpectedCacheRoot)
    if ('objectCacheRoot' -notin $Summary.PSObject.Properties.Name -or [string]::IsNullOrWhiteSpace([string]$Summary.objectCacheRoot)) {
        throw 'Suite summary omitted required run-owned objectCacheRoot evidence.'
    }
    if ([IO.Path]::GetFullPath([string]$Summary.objectCacheRoot) -ne [IO.Path]::GetFullPath($ExpectedCacheRoot)) {
        throw "Suite used foreign object cache '$($Summary.objectCacheRoot)' instead of '$ExpectedCacheRoot'."
    }
}

$baseOutput = if ($OutputRoot) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
} else {
    Join-Path $root 'build\Tests\release-gate'
}
$runId = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
$output = Join-Path $baseOutput $runId
[IO.Directory]::CreateDirectory($output) | Out-Null

$objectCacheRoot = Join-Path $output 'object-cache'
$suiteOutput = Join-Path $output 'suite'
$gatePath = Join-Path $output 'gate.json'
$gateFinalized = $false

$report = [ordered]@{
    schema = 1
    runId = $runId
    status = 'running'
    startedUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    finishedUtc = $null
    error = $null
    configuration = 'Release'
    platform = 'x64'
    repository = $root
    commit = $null
    releaseSource = $null
    packageRequested = [bool]$CreateReleasePackage
    objectCacheRoot = $objectCacheRoot
    features = [ordered]@{ engines = $false; inlineC = $false }
    requiredEnvironment = [ordered]@{
        DS_REQUIRE_LIVE_DEBUG_TESTS = '1'
        DS_PATCH_RESTORATION_LIVE_TEST = '1'
        DS_LIVE_SCROLL_TEST = '1'
    }
    sourceFiles = @()
    dependencyRoot = $null
    dependencyFiles = @()
    artifacts = @()
    toolchain = $null
    python = $null
    declaredTests = @()
    phases = @()
    suiteDirectory = $suiteOutput
    boundaryDirectory = $null
}

$shellExe = if ($PSVersionTable.PSEdition -eq 'Core') { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'powershell.exe' }

function Invoke-GatePhase {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Script,
        [string[]]$Arguments = @(),
        [int]$TimeoutSeconds = 1800
    )
    $phaseLog = Join-Path $output ($Name + '.log')
    $started = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $scriptPath = Join-Path $root $Script
    $fullArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $scriptPath) + $Arguments
    Invoke-DsTestProcess $shellExe $fullArgs $phaseLog -TimeoutSeconds $TimeoutSeconds | Out-Null
    $finished = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $entry = [ordered]@{
        name = $Name
        status = 'passed'
        log = $phaseLog
        startedUtc = $started
        finishedUtc = $finished
    }
    $report.phases += $entry
    return $phaseLog
}

$mutexName = 'Local\DisasmStudioReleaseGate_' + ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($root.ToLowerInvariant()))).Replace('-', '').Substring(0, 24))
$mutex = [Threading.Mutex]::new($false, $mutexName)
$ownsMutex = $false

try {
    $envSnapshot = @{}
    foreach ($entry in [Environment]::GetEnvironmentVariables().GetEnumerator()) {
        $envSnapshot[[string]$entry.Key] = [string]$entry.Value
    }
    Assert-DsReleaseGateEnvironment $envSnapshot
    Assert-DsReleaseGatePathBudget $output

    $ownsMutex = $mutex.WaitOne(0)
    if (!$ownsMutex) {
        throw 'Another release gate instance already holds checkout ownership.'
    }

    if ($CreateReleasePackage) {
        $report.sourceFiles = @(Get-DsReleaseGateSources $root)
        $identity = Get-DsReleaseSourceIdentity $root $report.sourceFiles
        $report.releaseSource = $identity
        $report.commit = $identity.commit
    } else {
        $report.sourceFiles = @(Get-DsReleaseGateSources $root)
    }

    $pythonCmd = if ($PythonExecutable) { $PythonExecutable } elseif ($env:DS_TEST_PYTHON) { $env:DS_TEST_PYTHON } else { (Get-Command python -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source }
    $report.python = [ordered]@{
        executable = (Get-DsReleaseGateFile $pythonCmd)
        optimize = 0
    }

    $expected = @(& (Join-Path $PSScriptRoot 'validate_test_manifest.ps1') -PassThru)
    $report.declaredTests = @($expected | ForEach-Object { [ordered]@{ name = $_.Name; kind = $_.Kind; generatedPrograms = $_.GeneratedPrograms } })

    Invoke-GatePhase 'manifest-contract' 'tests\validate_test_manifest.ps1' @() 300 | Out-Null
    Invoke-GatePhase 'docs-contract' 'tools\maintain_docs.ps1' @('-Check') 600 | Out-Null
    Invoke-GatePhase 'build-sources-contract' 'tests\build_sources_contract_test.ps1' @() 600 | Out-Null
    Invoke-GatePhase 'runner-contract' 'tests\test_runner_contract_test.ps1' @('-OutputRoot', (Join-Path $output 'rc')) 900 | Out-Null
    Invoke-GatePhase 'gate-contract' 'tests\release_gate_contract_test.ps1' @('-OutputRoot', (Join-Path $output 'gc')) 900 | Out-Null
    Invoke-GatePhase 'clean-release-build' 'build.ps1' @('-Configuration', 'Release', '-Platform', 'x64', '-Clean') $BuildTimeoutSeconds | Out-Null

    $artifactNames = @('DisasmStudio.exe','DisasmStudio.pdb','GameMakerHelper.dll','DisasmStudioFoundation.lib','DisasmStudioWindowsServices.lib','DisasmStudioUi.lib','DisasmStudioRuntime.lib')
    $report.artifacts = @($artifactNames | ForEach-Object { Get-DsReleaseGateFile (Join-Path $root "build\Release\$_") })

    $boundaryLog = Invoke-GatePhase 'library-boundaries' 'tests\check_build_boundaries.ps1' @() 1200
    $report.boundaryDirectory = Assert-DsReleaseGateBoundaryEvidence $boundaryLog $root $report.artifacts

    $suiteArguments = @('-Suite', 'All', '-RequireLiveDebugTests', '-OutputRoot', $suiteOutput, '-ObjectCacheRoot', $objectCacheRoot, '-PythonExecutable', $report.python.executable.path)
    Invoke-GatePhase 'all-tests' 'tests\run_core_tests.ps1' $suiteArguments $SuiteTimeoutSeconds | Out-Null

    $summaryFiles = @(Get-ChildItem -LiteralPath $suiteOutput -Recurse -Filter 'summary.json' -File)
    if ($summaryFiles.Count -ne 1) { throw 'Expected exactly one Suite All summary.json.' }
    $report.suiteDirectory = $summaryFiles[0].DirectoryName
    $summary = Get-Content -LiteralPath $summaryFiles[0].FullName -Raw | ConvertFrom-Json
    Assert-GateObjectCache $summary $objectCacheRoot
    Assert-DsReleaseGateSummary $summary $expected

    $runtimeRecord = @($report.artifacts | Where-Object { [IO.Path]::GetFileName($_.path) -eq 'DisasmStudioRuntime.lib' })[0]
    Assert-DsReleaseGateEvidence $report.suiteDirectory $runtimeRecord.sha256

    Invoke-GatePhase 'smoke-launch' 'tests\smoke_run.ps1' @() 300 | Out-Null

    Assert-DsReleaseGateFilesUnchanged $report.sourceFiles @(Get-DsReleaseGateSources $root) 'Effective source files'
    Assert-DsReleaseGateFilesUnchanged $report.artifacts @($report.artifacts | ForEach-Object { Get-DsReleaseGateFile $_.path }) 'Release artifacts'

    $report.status = 'passed'
    $report.finishedUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    Write-DsReleaseJson $gatePath $report
    $gateFinalized = $true

    if ($CreateReleasePackage) {
        $gateRecord = Get-DsReleaseGateFile $gatePath
        $verifyCallback = {
            Assert-DsReleaseGateFilesUnchanged $report.sourceFiles @(Get-DsReleaseGateSources $root)
            Assert-DsReleaseGateFilesUnchanged $report.artifacts @($report.artifacts | ForEach-Object { Get-DsReleaseGateFile $_.path })
            Assert-DsReleaseSourceIdentity $report.releaseSource (Get-DsReleaseSourceIdentity $root $report.sourceFiles)
        }
        New-DsControlledReleasePackage -Gate $report -GateRecord $gateRecord -Expected $expected -OutputDirectory $output -VerifyInputs $verifyCallback | Out-Null
    }
} catch {
    if (!$gateFinalized) {
        $report.status = 'failed'
        $report.error = $_.Exception.Message
        $report.finishedUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        Write-DsReleaseJson $gatePath $report
    }
    throw
} finally {
    if ($ownsMutex) {
        $mutex.ReleaseMutex()
    }
    $mutex.Dispose()
}
