[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ReleaseGate.ps1')
. (Join-Path $PSScriptRoot 'TestProcess.ps1')
$root = Split-Path -Parent $PSScriptRoot
$fixtureParent = if ($OutputRoot) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot) }
                 else { Join-Path $root 'build\Tests\release-gate-contract' }
$output = Join-Path $fixtureParent ([Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($output) | Out-Null
$checks = 0
function Require {
    param([bool]$Condition,[string]$Message)
    if (!$Condition) { throw $Message }; $script:checks++
}
function Reject {
    param([scriptblock]$Action,[string]$Message)
    $rejected = $false
    try { & $Action | Out-Null } catch { $rejected = $true }
    Require $rejected $Message
}
function Write-Fixture {
    param([string]$Path,[string]$Text)
    [IO.Directory]::CreateDirectory((Split-Path -Parent $Path)) | Out-Null
    [IO.File]::WriteAllText($Path,$Text,[Text.UTF8Encoding]::new($false))
}
function Clone-Fixture { param($Value) $Value | ConvertTo-Json -Depth 12 | ConvertFrom-Json }

Assert-DsReleaseGateEnvironment @{ DS_REQUIRE_LIVE_DEBUG_TESTS='0'; DS_LIVE_SCROLL_TEST='1'; PATH='fixture'; DS_TEST_PYTHON='python.exe' }
Assert-DsReleaseGatePathBudget (Join-Path $root 'build\Tests\release-gate\123456789abc')
Reject { Assert-DsReleaseGatePathBudget (Join-Path $output ('long' * 40)) } 'Overlong native fixture path passed preflight.'
$runId=[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-' + [Guid]::NewGuid().ToString('N')
$nativeSuffix='suite\' + $runId + '\static_listing_actions_test\app-objects\static_listing_actions_test.exe'
$drive=[IO.Path]::GetPathRoot($output)
$exact259=$drive + ('x' * (259-$drive.Length-1-$nativeSuffix.Length))
Require ((Join-Path $exact259 $nativeSuffix).Length -eq 259) 'Path boundary fixture is not exactly 259 characters.'
Assert-DsReleaseGatePathBudget $exact259
Reject { Assert-DsReleaseGatePathBudget ($exact259+'x') } 'Exactly 260 native path characters were admitted.'
foreach ($name in @('DS_LIVE_SCROLL_ONLY','DS_X64_ACTION_CAPTURE_ONLY','DS_X64_BACKTRACE_ONLY','DS_X64_EXECUTION_HISTORY_ONLY','DS_X64_BREAKPOINT_PAUSE_ONLY','DS_WOW64_ACTION_CAPTURE_ONLY','DS_X64_DEBUGGEE','DS_PATCH_RESTORATION_CHILD','DS_AUTHORIZATION_WATCH_TEST_CHILD','DS_X64_FIXTURE_WORKERS','DS_X64_FIXTURE_READY','DS_X64_NETWORK_RELEASE','DS_CRACKME_ACCEPTANCE_TARGET','DS_NUBBY_RUNNER','DS_UI_CAPTURE_DIR','DS_FUTURE_FOCUS_FLAG','DS_LIVE_TEXT_CHILD','CL','_CL_','LINK','_LINK_','PYTHONOPTIMIZE','DsEngines','DsInlineC','DsRuntimeBuild','VcpkgInstalledDir','VcpkgManifestFeatures','VCPKG_OVERLAY_TRIPLETS','VCPKG_OVERLAY_PORTS','OutDir','DesignTimeBuild')) {
    $candidate = @{}; $candidate[$name] = '1'
    Reject { Assert-DsReleaseGateEnvironment $candidate } "Inherited $name was allowed."
}

$names = @('x64_debug_test','wow64_debug_test','authorization_watch_live_test','static_listing_actions_test','release_workbench_test','feature_tabs_ui_test','live_text_inspection_ui_test','native_watch_observation_ui_test','native_stack_observation_ui_test','decompiler_presentation_test')
$expected = @($names | ForEach-Object {
    [pscustomobject]@{ Name=$_; Kind=if ($_ -in $names[0..2]) { 'LIVE_TEST' } elseif ($_ -in $names[3..8]) { 'INTEGRATION_TEST' } else { 'TEST' }; GeneratedPrograms=@() }
})
$valid = [pscustomobject]@{ suite='All'; complete=$true; setupFailure=$null; selected=$expected.Count; declared=$expected.Count; excluded=@(); results=@($expected | ForEach-Object { [pscustomobject]@{name=$_.Name;kind=$_.Kind;status='passed';phase='complete';error=$null;generatedPrograms=@()} }) }
Assert-DsReleaseGateSummary $valid $expected
foreach ($field in @('suite','complete','setupFailure','selected','declared','excluded')) {
    $candidate = Clone-Fixture $valid
    switch ($field) {
        suite { $candidate.suite='Core' }
        complete { $candidate.complete=$false }
        setupFailure { $candidate.setupFailure='setup failed' }
        selected { $candidate.selected-- }
        declared { $candidate.declared++ }
        excluded { $candidate.excluded=@('x64_debug_test') }
    }
    Reject { Assert-DsReleaseGateSummary $candidate $expected } "Invalid summary $field was allowed."
}
foreach ($status in @('running','failed','timed_out','skipped')) {
    $candidate = Clone-Fixture $valid; $candidate.results[0].status=$status
    Reject { Assert-DsReleaseGateSummary $candidate $expected } "Invalid result status $status was allowed."
}
$candidate=Clone-Fixture $valid; $candidate.results[0].phase='generated-python'
Reject { Assert-DsReleaseGateSummary $candidate $expected } 'Incomplete emitted-language verification was allowed.'
$candidate=Clone-Fixture $valid; $candidate.results[0].error='unexpected error'
Reject { Assert-DsReleaseGateSummary $candidate $expected } 'Passing result carrying an error was allowed.'
$candidate=Clone-Fixture $valid; $candidate.results[0].name=$candidate.results[1].name; $candidate.results[0].kind=$candidate.results[1].kind
Reject { Assert-DsReleaseGateSummary $candidate $expected } 'Duplicate result concealed an omitted declaration.'
$candidate=Clone-Fixture $valid; $candidate.results[0].kind='TEST'
Reject { Assert-DsReleaseGateSummary $candidate $expected } 'A Core result masqueraded as a live fixture.'
$candidate=Clone-Fixture $valid; $candidate.results[0].name='unknown_test'
Reject { Assert-DsReleaseGateSummary $candidate $expected } 'Unknown test was allowed.'
$candidate=Clone-Fixture $valid; $candidate.results=@($candidate.results | Select-Object -Skip 1)
Reject { Assert-DsReleaseGateSummary $candidate $expected } 'Omitted test was allowed.'
$candidate=Clone-Fixture $valid; $candidate.PSObject.Properties.Remove('setupFailure')
Reject { Assert-DsReleaseGateSummary $candidate $expected } 'Missing setup status was treated as successful setup.'
$candidate=Clone-Fixture $valid; $candidate.results[0].PSObject.Properties.Remove('error')
Reject { Assert-DsReleaseGateSummary $candidate $expected } 'Missing result error field was accepted.'
$candidate=Clone-Fixture $valid; $changedExpected=@($expected | ForEach-Object { Clone-Fixture $_ }); $changedExpected[0].Kind='TEST'; $candidate.results[0].kind='TEST'
Reject { Assert-DsReleaseGateSummary $candidate $changedExpected } 'A mandatory live declaration was downgraded consistently in manifest and summary.'

$suite = Join-Path $output 'suite'
$runtime = Join-Path $output 'DisasmStudioRuntime.lib'; Write-Fixture $runtime 'matching runtime bytes'
$runtimeRecord = Get-DsReleaseGateFile $runtime
foreach ($name in $names[3..5]) { Write-Fixture (Join-Path $suite "$name\app-objects\DisasmStudioRuntime.lib") 'matching runtime bytes' }
Write-Fixture (Join-Path $suite 'live_text_inspection_ui_test\DisasmStudioRuntime.lib') 'matching runtime bytes'
Write-Fixture (Join-Path $suite 'native_watch_observation_ui_test\DisasmStudioRuntime.lib') 'matching runtime bytes'
Write-Fixture (Join-Path $suite 'native_stack_observation_ui_test\DisasmStudioRuntime.lib') 'matching runtime bytes'
$logs = @{
    'x64_debug_test\run.log' = "x64_debug_test: all checks passed (full fixture)`n"
    'wow64_debug_test\run.log' = "wow64_debug_test: all checks passed (full fixture)`n"
    'authorization_watch_live_test\run.log' = "authorization_watch_test: all checks passed`n"
    'static_listing_actions_test\app-objects\run.log' = "Live patch restoration: passed (0 new failure(s))`nLive assembly scrolling: passed (0 new failure(s), 26 stable refills)`nstatic_listing_actions_test: passed (0 failure(s))`n"
    'live_text_inspection_ui_test\run.log' = "live_text_inspection_ui_test: 0 failures`n"
    'native_watch_observation_ui_test\run.log' = "native_watch_observation_ui_test: 0 failures`n"
    'native_stack_observation_ui_test\run.log' = "native_stack_observation_ui_test: 0 failures`n"
    'decompiler_presentation_test\generated-c.run.log' = "PASS typed C semantics: 67200 cases`n"
    'decompiler_presentation_test\generated-python.run.log' = "PASS typed Python semantics: 67200 cases`n"
}
foreach ($entry in $logs.GetEnumerator()) { Write-Fixture (Join-Path $suite $entry.Key) $entry.Value }
Assert-DsReleaseGateEvidence $suite $runtimeRecord.sha256
foreach ($entry in $logs.GetEnumerator()) {
    Write-Fixture (Join-Path $suite $entry.Key) 'process exited 0 without completion'
    Reject { Assert-DsReleaseGateEvidence $suite $runtimeRecord.sha256 } "Missing positive evidence allowed: $($entry.Key)"
    Write-Fixture (Join-Path $suite $entry.Key) $entry.Value
}
$scrollLog=Join-Path $suite 'static_listing_actions_test\app-objects\run.log'
Write-Fixture $scrollLog ($logs['static_listing_actions_test\app-objects\run.log'] + "SKIP live assembly scrolling`n")
Reject { Assert-DsReleaseGateEvidence $suite $runtimeRecord.sha256 } 'Mandatory live SKIP was accepted alongside a passing marker.'
Write-Fixture $scrollLog $logs['static_listing_actions_test\app-objects\run.log']
$copy=Join-Path $suite 'release_workbench_test\app-objects\DisasmStudioRuntime.lib'; Write-Fixture $copy 'stale runtime bytes'
Reject { Assert-DsReleaseGateEvidence $suite $runtimeRecord.sha256 } 'A different integration runtime archive passed.'
Write-Fixture $copy 'matching runtime bytes'

foreach ($name in @('live_text_inspection_ui_test','native_watch_observation_ui_test','native_stack_observation_ui_test')) {
    $inspectionCopy=Join-Path $suite "$name\DisasmStudioRuntime.lib"
    Write-Fixture $inspectionCopy 'stale runtime bytes'
    Reject { Assert-DsReleaseGateEvidence $suite $runtimeRecord.sha256 } "A different runtime archive passed: $name"
    Write-Fixture $inspectionCopy 'matching runtime bytes'
    $inspectionLog=Join-Path $suite "$name\run.log"
    Write-Fixture $inspectionLog ($logs["$name\run.log"] + "SKIP native inspection`n")
    Reject { Assert-DsReleaseGateEvidence $suite $runtimeRecord.sha256 } "Skipped native inspection was accepted beside a passing marker: $name"
    Write-Fixture $inspectionLog $logs["$name\run.log"]
}

$sourceRoot=Join-Path $output 'source-fixture'
foreach ($path in @('src\a.cpp','tests\a_test.cpp','tools\build.ps1','triplets\x64-windows-static.cmake','.github\workflows\build.yml','DisasmStudio.sources.props','build.ps1','vcpkg.json')) { Write-Fixture (Join-Path $sourceRoot $path) 'initial input' }
$before=@(Get-DsReleaseGateSources $sourceRoot)
Assert-DsReleaseGateFilesUnchanged $before @(Get-DsReleaseGateSources $sourceRoot)
Write-Fixture (Join-Path $sourceRoot 'src\a.cpp') 'changed input'
Reject { Assert-DsReleaseGateFilesUnchanged $before @(Get-DsReleaseGateSources $sourceRoot) } 'Source-content change was accepted.'
$before=@(Get-DsReleaseGateSources $sourceRoot)
Write-Fixture (Join-Path $sourceRoot 'src\new.h') 'new compiler input'
Reject { Assert-DsReleaseGateFilesUnchanged $before @(Get-DsReleaseGateSources $sourceRoot) } 'Added source was accepted.'
$before=@(Get-DsReleaseGateSources $sourceRoot)
Write-Fixture (Join-Path $sourceRoot 'triplets\x64-windows-static.cmake') 'changed ABI selection'
Reject { Assert-DsReleaseGateFilesUnchanged $before @(Get-DsReleaseGateSources $sourceRoot) } 'Changed overlay triplet was accepted.'
$before=@(Get-DsReleaseGateSources $sourceRoot)
(Get-Item -LiteralPath (Join-Path $sourceRoot 'src\a.cpp')).LastWriteTimeUtc=[DateTime]::UtcNow.AddMinutes(1)
Reject { Assert-DsReleaseGateFilesUnchanged $before @(Get-DsReleaseGateSources $sourceRoot) } 'A changed-and-restored input timestamp was accepted.'
$before=@(Get-DsReleaseGateFile $runtime); Write-Fixture $runtime 'relinked runtime'
Reject { Assert-DsReleaseGateFilesUnchanged $before @((Get-DsReleaseGateFile $runtime)) } 'Built artifact replacement was accepted.'

$boundaryRoot=Join-Path $sourceRoot 'build\Tests\library-boundaries\owned'
$archives=@('Foundation','WindowsServices','Ui','Runtime') | ForEach-Object {
    $path=Join-Path $sourceRoot "build\Release\DisasmStudio$_.lib"; Write-Fixture $path "$_ archive"; Get-DsReleaseGateFile $path
}
$inputs=@($archives | ForEach-Object { @{path=$_.path;sha256=$_.sha256} })
Write-Fixture (Join-Path $boundaryRoot 'inputs.json') ($inputs | ConvertTo-Json)
$boundaryLog=Join-Path $output 'boundary.log'
Write-Fixture $boundaryLog "Foundation whole-archive boundary passed.`nWindowsServices whole-archive boundary passed.`nLibrary boundary artifacts: $boundaryRoot`n"
$null=Assert-DsReleaseGateBoundaryEvidence $boundaryLog $sourceRoot $archives
$inputs[0].sha256='STALE'; Write-Fixture (Join-Path $boundaryRoot 'inputs.json') ($inputs | ConvertTo-Json)
Reject { Assert-DsReleaseGateBoundaryEvidence $boundaryLog $sourceRoot $archives } 'Unrelated boundary-checked library bytes were accepted.'

# Exercise the real public preflight on a disposable repository-shaped tree.
# Even a broken refusal can only reach its sentinel build script, never the
# application's active Release build.
$publicRoot=Join-Path $output 'public-preflight'
foreach ($path in @('tests\run_release_gate.ps1','tests\ReleaseGate.ps1','tests\GeneratedPrograms.ps1','tests\TestProcess.ps1','tests\TestProcessNative.cs','tools\BuildToolchain.ps1','tools\ReleasePackage.ps1')) {
    $destination=Join-Path $publicRoot $path
    [IO.Directory]::CreateDirectory((Split-Path -Parent $destination)) | Out-Null
    Copy-Item -LiteralPath (Join-Path $root $path) -Destination $destination
}
Write-Fixture (Join-Path $publicRoot 'build.ps1') "throw 'Public gate must never reach build under an inherited child selector.'"
$shell=if ($PSVersionTable.PSEdition -eq 'Core') { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'powershell.exe' }
$priorChild=$env:DS_X64_DEBUGGEE
try {
    $env:DS_X64_DEBUGGEE='1'
    Reject { Invoke-DsTestProcess $shell @('-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $publicRoot 'tests\run_release_gate.ps1')) (Join-Path $output 'public-preflight.log') -TimeoutSeconds 60 } 'Public gate accepted a child selector.'
} finally { $env:DS_X64_DEBUGGEE=$priorChild }
$reports=@(Get-ChildItem -LiteralPath (Join-Path $publicRoot 'build\Tests\release-gate') -Recurse -Filter 'gate.json' -File)
Require ($reports.Count -eq 1) 'Public preflight omitted its failure report.'
$report=Get-Content -LiteralPath $reports[0].FullName -Raw | ConvertFrom-Json
Require ($report.status -eq 'failed' -and @($report.phases).Count -eq 0 -and $report.error -match 'DS_X64_DEBUGGEE') 'Public preflight did not fail closed before build/launch phases.'
# Relocating output must not relocate source authority or bypass preflight.
$externalEvidence = Join-Path $output 'separate-evidence'
try {
    $env:DS_X64_DEBUGGEE='1'
    Reject { Invoke-DsTestProcess $shell @('-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $publicRoot 'tests\run_release_gate.ps1'),'-OutputRoot',$externalEvidence) (Join-Path $output 'external-preflight.log') -TimeoutSeconds 60 } 'Relocated gate output bypassed inherited-selector rejection.'
} finally { $env:DS_X64_DEBUGGEE=$priorChild }
$externalReports=@(Get-ChildItem -LiteralPath $externalEvidence -Recurse -Filter 'gate.json' -File)
Require ($externalReports.Count -eq 1) 'Relocated output omitted its failure report.'
$externalReport=Get-Content -LiteralPath $externalReports[0].FullName -Raw | ConvertFrom-Json
Require ($externalReport.repository -eq [IO.Path]::GetFullPath($publicRoot)) 'Output location changed the verified source repository.'
Require ($externalReport.status -eq 'failed' -and @($externalReport.phases).Count -eq 0 -and $externalReport.error -match 'DS_X64_DEBUGGEE') 'Relocated gate did not fail closed before build/launch phases.'

Require ($externalReport.objectCacheRoot -eq (Join-Path $externalReports[0].DirectoryName 'object-cache')) 'Gate cache was not owned by the relocated run directory.'
Require (!(Test-Path -LiteralPath $externalReport.objectCacheRoot)) 'Refused preflight created a compilation cache.'
Require ($report.objectCacheRoot -eq (Join-Path $reports[0].DirectoryName 'object-cache')) 'Default gate did not assign a run-owned cache.'

# Execute the public gate's actual dispatch statements and cache acceptance
# function in isolation. This checks argument forwarding without launching its
# clean rebuild or replacing its environment/source/artifact verification.
$parseTokens=$null; $parseErrors=$null
$gateAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'run_release_gate.ps1'),[ref]$parseTokens,[ref]$parseErrors)
Require (@($parseErrors).Count -eq 0) 'Public gate failed to parse.'
$cacheFunction=@($gateAst.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-GateObjectCache'},$true))
Require ($cacheFunction.Count -eq 1) 'Gate cache ownership check is missing or ambiguous.'
. ([scriptblock]::Create($cacheFunction[0].Extent.Text))
$ownedCache=Join-Path $output 'owned-cache'
Assert-GateObjectCache ([pscustomobject]@{objectCacheRoot=$ownedCache}) $ownedCache
Reject { Assert-GateObjectCache ([pscustomobject]@{}) $ownedCache } 'Missing child cache evidence was accepted.'
Reject { Assert-GateObjectCache ([pscustomobject]@{objectCacheRoot=$null}) $ownedCache } 'Disabled child cache was accepted by the gate.'
Reject { Assert-GateObjectCache ([pscustomobject]@{objectCacheRoot=(Join-Path $root 'build\Tests\object-cache')}) $ownedCache } 'Foreign child cache evidence was accepted.'
$dispatch=@($gateAst.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Invoke-GatePhase' -and $node.CommandElements[1].Extent.Text -in @("'runner-contract'","'gate-contract'","'all-tests'")},$true))
Require ($dispatch.Count -eq 3) 'Gate owned-output dispatch is missing or ambiguous.'
$argumentAssignment=@($gateAst.FindAll({param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$suiteArguments'},$true))
Require ($argumentAssignment.Count -eq 1) 'Gate Suite All arguments are missing or ambiguous.'
$captured=@(& {
    $objectCacheRoot=$ownedCache
    $suiteOutput=Join-Path $output 'owned-suite'
    $SuiteTimeoutSeconds=7199
    $report=@{python=@{executable=@{path='owned-python.exe'}}}
    function Invoke-GatePhase { param($Name,$Script,$Arguments,$TimeoutSeconds) [pscustomobject]@{name=$Name;script=$Script;arguments=$Arguments;timeout=$TimeoutSeconds} }
    . ([scriptblock]::Create($argumentAssignment[0].Extent.Text))
    foreach ($statement in $dispatch) { . ([scriptblock]::Create($statement.Extent.Text)) }
})
$all=@($captured | Where-Object name -eq 'all-tests')
$expectedArguments=@('-Suite','All','-RequireLiveDebugTests','-OutputRoot',(Join-Path $output 'owned-suite'),'-ObjectCacheRoot',$ownedCache,'-PythonExecutable','owned-python.exe')
Require ($all.Count -eq 1 -and $all[0].script -eq 'tests\run_core_tests.ps1' -and ($all[0].arguments -join "`0") -ceq ($expectedArguments -join "`0") -and $all[0].timeout -eq 7199) 'Gate did not forward the exact owned cache and complete mandatory suite arguments.'
foreach ($phase in @('runner-contract','gate-contract')) {
    $child = if ($phase -eq 'runner-contract') { 'rc' } else { 'gc' }
    $record=@($captured | Where-Object name -eq $phase)
    Require ($record.Count -eq 1 -and ($record[0].arguments -join "`0") -ceq (@('-OutputRoot',(Join-Path $output $child)) -join "`0")) "Gate left $phase fixtures beside the source tree."
}

Write-Host "Release gate contracts passed: $checks rejection/ownership checks ($($PSVersionTable.PSVersion)). Artifacts: $output"
