param([string]$OutputRoot)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'GeneratedPrograms.ps1')
$parent=if ($OutputRoot) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot) }
        else { Join-Path (Split-Path -Parent $PSScriptRoot) 'build\Tests\generated-contract' }
$fixture=Join-Path $parent ([Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($fixture) | Out-Null
$checks=0
function Require([bool]$Condition,[string]$Message) { if (!$Condition) { throw $Message }; $script:checks++ }
function Reject([scriptblock]$Action,[string]$Message) {
    $failed=$false; try { & $Action | Out-Null } catch { $failed=$true }
    Require $failed $Message
}
function Clone($Value) { $Value | ConvertTo-Json -Depth 12 | ConvertFrom-Json }
$manifest=[IO.File]::ReadAllLines((Join-Path $PSScriptRoot 'tests.manifest'))
$declared=@(Get-DsGeneratedDeclarations $manifest)
# These established executable corpora must not silently lose standard-suite coverage.
$required=@(
    'decompiler_presentation_test|generated-c|C11|--emit-c',
    'decompiler_presentation_test|generated-python|Python3|--emit-python',
    'dataflow_typed_test|generated-c|C11|--emit-c',
    'dataflow_typed_test|generated-python|Python3|--emit-python',
    'dataflow_memory_test|generated-c|Cpp20|--emit-c',
    'dataflow_memory_test|generated-python|Python3|--emit-python',
    'dataflow_memory_test|generated-memory-c|Cpp20|--emit-memory-c',
    'dataflow_memory_test|generated-memory-python|Python3|--emit-memory-python',
    'dataflow_memory_test|generated-boundary-c|Cpp20|--emit-boundary-c',
    'dataflow_memory_test|generated-boundary-python|Python3|--emit-boundary-python',
    'dataflow_call_predicate_test|generated-c|C11|--emit-c',
    'dataflow_call_predicate_test|generated-python|Python3|--emit-python'
)
foreach ($row in $required) { Require (($manifest | Where-Object { $_ -ceq ('GENERATED|'+$row) }).Count -eq 1) "Missing established corpus: $row" }
foreach ($row in @(
    'GENERATED|f|generated-c|C99|--emit-c', 'GENERATED|f|generated-c|C11|--emit-c|extra',
    'GENERATED|f|../escape|C11|--emit-c','GENERATED|f|generated-c|C11|--emit-c extra',
    'GENERATED|f|generated-c|C11|--emit-c;exit','GENERATED|f|run|C11|--emit-c',
    'GENERATED|f|generated-C|C11|--emit-c','GENERATED|f|generated-c|python3|--emit-c',
    'generated|f|generated-c|C11|--emit-c','Generated|f|generated-c|C11|--emit-c'
)) { Reject { Get-DsGeneratedDeclarations @($row) } "Unsafe declaration admitted: $row" }
Reject { Get-DsGeneratedDeclarations @('GENERATED|f|generated-c|C11|--emit-c','GENERATED|F|generated-c|C11|--emit-c') } 'Duplicate phase admitted.'
foreach ($extra in @('GENERATED|absent_test|generated-c|C11|--emit-c','GENERATED|x64_debug_test|generated-c|C11|--emit-c','GENERATED|feature_tabs_ui_test|generated-c|C11|--emit-c','generated|dataflow_typed_test|generated-hidden|C11|--emit-c')) {
    $path=Join-Path $fixture ([Guid]::NewGuid().ToString('N')+'.manifest')
    [IO.File]::WriteAllLines($path,($manifest+@($extra)))
    Reject { & (Join-Path $PSScriptRoot 'validate_test_manifest.ps1') -ManifestPath $path -PassThru } 'Orphan/non-Core generated phase admitted.'
}
$records=@(& (Join-Path $PSScriptRoot 'validate_test_manifest.ps1') -PassThru)
Require (@($records | ForEach-Object { $_.GeneratedPrograms }).Count -eq $declared.Count) 'Validator lost generated declarations.'

# Faults at each real orchestration boundary must prevent a passing phase.
# The native process primitive is replaced here; actual programs run in focused suite validation.
$script:calls=[Collections.Generic.List[object]]::new()
$script:failAt=''; $script:emptyEmit=$false; $script:timeoutAt=''
function Invoke-DsTestProcess {
    param([string]$Program,[string[]]$Arguments,[string]$LogPath,[int]$TimeoutSeconds,[switch]$EchoOutput)
    $script:calls.Add([pscustomobject]@{program=$Program;arguments=$Arguments;log=$LogPath;timeout=$TimeoutSeconds})
    $phase=if ($LogPath.EndsWith('.emit.log')) {'emit'} elseif ($LogPath.EndsWith('.build.log')) {'build'} elseif ($LogPath.EndsWith('.runtime.log')) {'python-runtime'} else {'run'}
    [IO.File]::WriteAllText($LogPath,'fixture output')
    if ($phase -eq $script:timeoutAt) { throw [TimeoutException]::new('owned timeout') }
    if ($phase -eq $script:failAt) { throw "injected $phase failure" }
    if ($phase -eq 'emit' -and !$script:emptyEmit) { [IO.File]::WriteAllText($Arguments[1],'fixture source') }
    if ($phase -eq 'build') {
        $output=@($Arguments | Where-Object { $_.StartsWith('/Fe') })[0].Substring(3)
        [IO.File]::WriteAllText($output,'fixture executable')
    }
}
function Run-Fixture($Declaration) {
    $directory=Join-Path $fixture ([Guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($directory) | Out-Null
    $script:lastDirectory=$directory; $script:lastResult=New-DsGeneratedResult $Declaration
    $script:calls.Clear()
    Invoke-DsGeneratedProgram $Declaration $script:lastResult 'fixture-emitter.exe' $directory 17 29 'fixture-python.exe'
}
foreach ($language in @('C11','Cpp20','Python3')) {
    $d=@(Get-DsGeneratedDeclarations @("GENERATED|fixture|generated-check|$language|--emit-check"))[0]
    Run-Fixture $d
    $result=[pscustomobject]@{name='fixture';generatedPrograms=@($script:lastResult)}
    Assert-DsGeneratedSummary $result @($d)
    Assert-DsGeneratedEvidence $result $script:lastDirectory
    Require ($script:lastResult.status -eq 'passed' -and $script:calls.Count -eq 3) 'Required emit/compile-or-probe/run calls were not completed.'
    Require ($script:calls[0].arguments[0] -ceq '--emit-check' -and $script:calls[0].timeout -eq 17) 'Emitter declaration/deadline was lost.'
    if ($language -eq 'Python3') {
        Require (($script:calls[1].arguments -join ' ') -match 'not __debug__') 'Python assertion-disable guard omitted.'
    } else {
        $mode=if($language -eq 'C11') {'/TC'} else {'/TP'}
        Require ($mode -in $script:calls[1].arguments -and $script:calls[1].timeout -eq 29) 'Generated compiler mode/deadline differs.'
    }
    foreach ($change in @('missing','duplicate','language','emitter','status','phase','error')) {
        $bad=Clone $result
        switch ($change) {
            missing {$bad.generatedPrograms=@()}
            duplicate {$bad.generatedPrograms+=@($bad.generatedPrograms[0])}
            language {$bad.generatedPrograms[0].language='C99'}
            emitter {$bad.generatedPrograms[0].emitter='--emit-other'}
            status {$bad.generatedPrograms[0].status='running'}
            phase {$bad.generatedPrograms[0].phase='run'}
            error {$bad.generatedPrograms[0].error='failed'}
        }
        Reject { Assert-DsGeneratedSummary $bad @($d) } "Invalid generated $change passed."
    }
    $bad=Clone $result; $bad.generatedPrograms[0].artifacts[0].name='../escape'
    Reject { Assert-DsGeneratedEvidence $bad $script:lastDirectory } 'Artifact path escape accepted.'
    $bad=Clone $result; $bad.generatedPrograms[0].artifacts[0].sha256=('0'*64)
    Reject { Assert-DsGeneratedEvidence $bad $script:lastDirectory } 'Changed generated artifact accepted.'
    $bad=Clone $result; $bad.generatedPrograms[0].artifacts=@()
    Reject { Assert-DsGeneratedEvidence $bad $script:lastDirectory } 'Missing generated artifact accepted.'
    $stages=if ($language -eq 'Python3') {@('emit','python-runtime','run')} else {@('emit','build','run')}
    foreach ($phase in $stages) {
        $script:failAt=$phase
        Reject { Run-Fixture $d } "Failure at $phase disappeared."
        Require ($script:lastResult.status -eq 'failed' -and $script:lastResult.phase -eq $phase) 'Failure phase was not preserved.'
        $lastLog=[IO.Path]::GetFileName($script:calls[$script:calls.Count-1].log)
        Require (@($script:lastResult.artifacts | Where-Object name -CEQ $lastLog).Count -eq 1) 'Failed stage log has no hash evidence.'
        $script:failAt=''; $script:timeoutAt=$phase
        Reject { Run-Fixture $d } "Timeout at $phase disappeared."
        Require ($script:lastResult.status -eq 'timed_out' -and $script:lastResult.phase -eq $phase) 'Timeout phase was not preserved.'
        $lastLog=[IO.Path]::GetFileName($script:calls[$script:calls.Count-1].log)
        Require (@($script:lastResult.artifacts | Where-Object name -CEQ $lastLog).Count -eq 1) 'Timed-out stage log has no hash evidence.'
        $script:timeoutAt=''
    }
    $script:emptyEmit=$true
    Reject { Run-Fixture $d } 'Empty/missing emitted program was accepted.'
    Require ($script:calls.Count -eq 1 -and $script:lastResult.status -eq 'failed') 'Empty emission reached compilation/runtime.'
    $script:emptyEmit=$false
}
Write-Host "Generated-program contracts: $checks checks passed."
