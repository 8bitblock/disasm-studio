<#
.SYNOPSIS
    Compile and execute declared tests with the application's exact v143 toolset.
.DESCRIPTION
    The default Core suite reports environment-dependent and app-object tests as
    excluded. All executes every declaration, requiring live debugger support.
    Build Release|x64 before Integration or All. A positional test name preserves
    the batch runner's focused-test interface. Logs and summary.json are retained
    beneath build/Tests/results; a nonzero exit means a build, test or setup failed.
    OutputRoot relocates results and their object cache. ObjectCacheRoot overrides
    cache storage independently; neither option changes source or dependency inputs.
.EXAMPLE
    tests\run_core_tests.bat -Suite All
.EXAMPLE
    tests\run_core_tests.bat patch_set_test
.EXAMPLE
    .\tests\run_core_tests.ps1 -Suite Integration -ListOnly
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$TestName,
    [ValidateSet('Core', 'Live', 'Integration', 'All')][string]$Suite = 'Core',
    [switch]$ListOnly,
    [switch]$RequireLiveDebugTests,
    [string]$OutputRoot,
    [string]$ObjectCacheRoot,
    [string]$DependencyRoot,
    [string]$PythonExecutable,
    [ValidateRange(1,86400)][int]$BuildTimeoutSeconds = 600,
    [ValidateRange(0,86400)][int]$TestTimeoutSeconds = 0,
    [switch]$NoObjectCache
)

$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $taskRoot 'tools\BuildToolchain.ps1')
. (Join-Path $PSScriptRoot 'TestProcess.ps1')
. (Join-Path $PSScriptRoot 'TestObjectCache.ps1')
. (Join-Path $PSScriptRoot 'GeneratedPrograms.ps1')
$dependencyPrefix = 'vcpkg_installed\x64-windows-static\x64-windows-static'
$resolvedDependencyRoot = if ($DependencyRoot) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DependencyRoot) }
                          else { Join-Path $taskRoot $dependencyPrefix }
$configuredPython = if ($PythonExecutable) { $PythonExecutable } else { $env:DS_TEST_PYTHON }
if ($configuredPython -and ($configuredPython -match '[/\\]' -or [IO.Path]::IsPathRooted($configuredPython))) {
    $configuredPython = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($configuredPython)
}
$records = @(& (Join-Path $PSScriptRoot 'validate_test_manifest.ps1') -PassThru)
if ($TestName -and $PSBoundParameters.ContainsKey('Suite')) {
    throw 'Choose one test name or a suite, not both.'
}
$kindBySuite = @{ Core = 'TEST'; Live = 'LIVE_TEST'; Integration = 'INTEGRATION_TEST' }
$selected = @($records | Where-Object {
    if ($TestName) { $_.Name -eq $TestName }
    elseif ($Suite -eq 'All') { $true }
    else { $_.Kind -eq $kindBySuite[$Suite] }
})
if (!$selected.Count) { throw "No declared test matches '$TestName'." }
$excluded = @($records | Where-Object { $_ -notin $selected })
if ($ListOnly) {
    foreach ($record in $selected) { Write-Host "SELECT [$($record.Kind)]: $($record.Name)" }
}
Write-Host "Selected $($selected.Count) of $($records.Count) declared tests; $($excluded.Count) excluded by selection."
if ($ListOnly) { exit 0 }

$runId = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-' + [Guid]::NewGuid().ToString('N')
$resultsParent = if ($OutputRoot) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot) }
                 else { Join-Path $taskRoot 'build\Tests\results' }
# Resolve caller-relative storage before entering the source repository.
$resolvedObjectCacheRoot = if ($ObjectCacheRoot) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ObjectCacheRoot) }
                          elseif ($OutputRoot) { Join-Path $resultsParent 'object-cache' }
                          else { Join-Path $taskRoot 'build\Tests\object-cache' }
$resultsRoot = Join-Path $resultsParent $runId
[IO.Directory]::CreateDirectory($resultsRoot) | Out-Null
$results = [Collections.Generic.List[object]]::new()
$setupFailure = $null
$selectedVisualStudio = $null
$toolsetVersion = $null
$savedEnvironment = @{}
foreach ($entry in [Environment]::GetEnvironmentVariables('Process').GetEnumerator()) {
    $savedEnvironment[$entry.Key] = $entry.Value
}
Write-Host "Test results: $resultsRoot"

function Invoke-CheckedNative {
    param([string]$Program, [string[]]$Arguments, [string]$LogPath, [switch]$EchoOutput,
          [int]$TimeoutSeconds = $BuildTimeoutSeconds)
    Invoke-DsTestProcess $Program $Arguments $LogPath -EchoOutput:$EchoOutput -TimeoutSeconds $TimeoutSeconds
}

function Save-TestSummary {
    param([bool]$Complete = $false)
    $summary = [ordered]@{
        suite = if ($TestName) { $TestName } else { $Suite }
        declared = $records.Count; selected = $selected.Count
        excluded = @($excluded | ForEach-Object { $_.Name })
        visualStudio = $selectedVisualStudio; toolset = $toolsetVersion
        dependencyRoot = $resolvedDependencyRoot; setupFailure = $setupFailure
        objectCacheRoot = if ($NoObjectCache) { $null } else { $resolvedObjectCacheRoot }
        complete = $Complete; updatedUtc = [DateTime]::UtcNow.ToString('o')
        results = $results.ToArray()
    }
    $destination = Join-Path $resultsRoot 'summary.json'
    $pending = Join-Path $resultsRoot 'summary.pending.json'
    [IO.File]::WriteAllText($pending, ($summary | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath $destination) { [IO.File]::Replace($pending, $destination, [NullString]::Value) }
    else { [IO.File]::Move($pending, $destination) }
}
Save-TestSummary
Push-Location $taskRoot
try {
    $toolchain = Get-DsBuildToolchain
    Import-DsBuildEnvironment $toolchain
    $selectedVisualStudio = $toolchain.VisualStudio
    $toolsetVersion = $toolchain.Version
    if ($RequireLiveDebugTests -or $Suite -in @('All', 'Live')) { $env:DS_REQUIRE_LIVE_DEBUG_TESTS = '1' }
    if ($RequireLiveDebugTests -or $Suite -eq 'All') { $env:DS_PATCH_RESTORATION_LIVE_TEST = '1' }
    Write-Host "Toolset: v143 $toolsetVersion ($selectedVisualStudio)"
    if (@($selected | Where-Object Kind -eq 'INTEGRATION_TEST').Count) {
        foreach ($required in @('build\Release\DisasmStudio.exe', 'build\Release\DisasmStudioRuntime.lib')) {
            if (!(Test-Path -LiteralPath (Join-Path $taskRoot $required) -PathType Leaf)) {
                throw "Build Release|x64 before app-object integration tests. Missing: $required"
            }
        }
    }

    foreach ($record in $selected) {
        $testRoot = Join-Path $resultsRoot $record.Name
        [IO.Directory]::CreateDirectory($testRoot) | Out-Null
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $timeout = if ($TestTimeoutSeconds) { $TestTimeoutSeconds } else { $record.TimeoutSeconds }
        $result = [pscustomobject][ordered]@{ name = $record.Name; kind = $record.Kind; status = 'running'; phase = 'build'; seconds = 0; timeoutSeconds = $timeout; error = $null; generatedPrograms = @() }
        $results.Add($result)
        Save-TestSummary
        Write-Host "`n---- $($record.Name) [$($record.Kind)] ----"
        $managedEnvironment = $null
        try {
            if ($record.Kind -eq 'INTEGRATION_TEST') {
                $result.phase = 'integration'
                $shell = if ($PSVersionTable.PSEdition -eq 'Core') { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'powershell.exe' }
                Invoke-CheckedNative $shell @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $taskRoot $record.Dependencies), '-OutputRoot', $testRoot, '-DependencyRoot', $resolvedDependencyRoot) (Join-Path $testRoot 'integration.log') -EchoOutput -TimeoutSeconds $timeout
            } else {
                $dependencies = @($record.Dependencies -split '\s+' | Where-Object { $_ })
                $dependencies = @($dependencies | ForEach-Object {
                    if ($_.StartsWith($dependencyPrefix + '\', [StringComparison]::OrdinalIgnoreCase)) {
                        Join-Path $resolvedDependencyRoot $_.Substring($dependencyPrefix.Length + 1)
                    } else { $_ }
                })
                if ($record.Name -eq 'x64_debug_test') {
                    # The declared full x64 test always exercises an owned DLL's
                    # actual unload/reload and mapped-hit restoration. Build its
                    # exact companion here; absent prerequisites fail this test.
                    $ownedDll = Join-Path $testRoot 'owned-unload-target.dll'
                    Invoke-CheckedNative 'cl.exe' @('/nologo', '/std:c++20', '/EHsc', '/LD', '/MT', '/Od',
                        'tests\fixtures\dll_unload_target.cpp', "/Fo$(Join-Path $testRoot 'dll_unload_target.obj')",
                        "/Fe$ownedDll", '/link', "/IMPLIB:$(Join-Path $testRoot 'owned-unload-target.lib')") `
                        (Join-Path $testRoot 'dll-build.log')
                    $env:DS_DLL_OWNER_PATH = $ownedDll
                }
                if ($record.Name -eq 'managed_debugger_live_test') {
                    # A declared live test owns its portable-PDB .NET fixture
                    # and the same pinned private adapter as the application.
                    $resourceFile = Join-Path $testRoot 'ManagedDebuggerResource.rc'
                    $resourceObject = Join-Path $testRoot 'ManagedDebuggerResource.res'
                    & (Join-Path $taskRoot 'tools\prepare_managed_debugger.ps1') -ResourceFile $resourceFile
                    Invoke-CheckedNative 'rc.exe' @('/nologo', "/fo$resourceObject", $resourceFile) (Join-Path $testRoot 'resource-build.log')
                    $dependencies += $resourceObject
                    $managedFixture = Join-Path $testRoot 'fixture'
                    Invoke-CheckedNative 'dotnet.exe' @('build', 'tests\fixtures\managed_debuggee\managed_debuggee.csproj',
                        '--configuration', 'Debug', '--output', $managedFixture,
                        "-p:BaseIntermediateOutputPath=$testRoot/fixture-obj/") (Join-Path $testRoot 'fixture-build.log')
                    $managedEnvironment = @{
                        DS_MANAGED_PROGRAM = $env:DS_MANAGED_PROGRAM
                        DS_MANAGED_SOURCE = $env:DS_MANAGED_SOURCE
                    }
                    $env:DS_MANAGED_PROGRAM = Join-Path $managedFixture 'managed_debuggee.dll'
                    $env:DS_MANAGED_SOURCE = Join-Path $taskRoot 'tests\fixtures\managed_debuggee\Program.cs'
                }
                if ($record.Name -eq 'gamemaker_helper_gate_test') {
                    foreach ($assembly in @(
                        @{ source = 'src\GameMakerHelper\GameMakerGates.asm'; name = 'gamemaker_gates' },
                        @{ source = 'tests\gamemaker_helper_gate_test.asm'; name = 'gamemaker_gate_fixture' }
                    )) {
                        $objectPath = Join-Path $testRoot ($assembly.name + '.obj')
                        Invoke-CheckedNative 'ml64.exe' @('/nologo', '/c', "/Fo$objectPath", $assembly.source) (Join-Path $testRoot ($assembly.name + '.build.log'))
                        $dependencies += $objectPath
                    }
                }
                if ($dependencies -contains 'src\Core\JavaScriptSyntax.cpp') {
                    # cl's unqualified default is the static multithreaded CRT,
                    # matching the ordinary C++ test objects below.
                    $syntaxRuntime = '/MT'
                    foreach ($candidate in @('/MT', '/MTd', '/MD', '/MDd')) {
                        if ($dependencies -contains $candidate) { $syntaxRuntime = $candidate; break }
                    }
                    foreach ($syntaxName in @('TreeSitterRuntime', 'TreeSitterJavaScript', 'TreeSitterJavaScriptScanner')) {
                        $syntaxObject = Join-Path $testRoot ($syntaxName + '.obj')
                        Invoke-CheckedNative 'cl.exe' @('/nologo', '/std:c11', '/TC', '/O2', $syntaxRuntime, '/W0',
                            '/D_CRT_SECURE_NO_WARNINGS', '/DTREE_SITTER_HIDE_SYMBOLS',
                            '/I', 'third_party\tree-sitter\lib\include',
                            '/I', 'third_party\tree-sitter-javascript\src',
                            '/c', "/Fo$syntaxObject", "src\Core\$syntaxName.c") `
                            (Join-Path $testRoot ($syntaxName + '.object.log')) -TimeoutSeconds $BuildTimeoutSeconds
                        $dependencies += $syntaxObject
                    }
                }
                if (!$NoObjectCache) {
                    $sourceDependencies = @($dependencies | Where-Object { $_ -match '\.cpp$' })
                    $compileOptions = @('/nologo', '/std:c++20', '/EHsc', '/I', 'src')
                    for ($argumentIndex = 0; $argumentIndex -lt $dependencies.Count; ++$argumentIndex) {
                        $argument = $dependencies[$argumentIndex]
                        if ($argument.StartsWith('/')) {
                            $compileOptions += $argument
                            if ($argument -in @('/I', '/D', '/U', '/FI')) { $compileOptions += $dependencies[++$argumentIndex] }
                        }
                    }
                    $objects = @()
                    foreach ($dependencySource in $sourceDependencies) {
                        $objectLog = Join-Path $testRoot (([IO.Path]::GetFileNameWithoutExtension($dependencySource)) + '.object.log')
                        $objects += Get-DsCachedTestObject -Source $dependencySource -CompileArguments $compileOptions -CacheRoot $resolvedObjectCacheRoot -LogPath $objectLog -TimeoutSeconds $BuildTimeoutSeconds
                    }
                    $dependencies = @($dependencies | Where-Object { $_ -notmatch '\.cpp$' }) + $objects
                }
                $exe = Join-Path $testRoot ($record.Name + '.exe')
                $compilerArgs = @('/nologo', '/std:c++20', '/EHsc', '/I', 'src', ('tests\' + $record.Name + '.cpp')) + $dependencies + @("/Fo$testRoot\", "/Fe$exe")
                Invoke-CheckedNative 'cl.exe' $compilerArgs (Join-Path $testRoot 'build.log')
                if ($record.Name -eq 'managed_debugger_live_test') {
                    & (Join-Path $PSScriptRoot 'verify_managed_debugger_resource.ps1') -Executable $exe
                }
                $result.phase = 'run'
                Invoke-CheckedNative $exe @() (Join-Path $testRoot 'run.log') -EchoOutput -TimeoutSeconds $timeout
                if ($record.Name -eq 'wow64_debug_test') {
                    # External process termination can report exit code zero.
                    # Require the harness's own terminal verdict before PASS.
                    $wow64Output = Get-Content -LiteralPath (Join-Path $testRoot 'run.log') -Raw
                    $wow64Completed = $wow64Output -match '(?m)^wow64_debug_test: all checks passed'
                    if ($env:DS_WOW64_WAKE_ONLY -eq '1') {
                        $wow64Completed = $wow64Output -match '(?m)^wow64_debug_test internal wake: 0 failure\(s\)'
                    } elseif ($env:DS_WOW64_ACTION_CAPTURE_ONLY -eq '1') {
                        $wow64Completed = $wow64Output -match '(?m)^wow64_debug_test action capture: 0 failure\(s\)'
                    }
                    if (!$wow64Completed) { throw 'WOW64 harness exited without its successful completion marker; inspect run.log and host process/security events.' }
                }
                foreach ($program in $record.GeneratedPrograms) {
                    $result.phase = $program.Name
                    $generatedResult = New-DsGeneratedResult $program
                    $result.generatedPrograms += $generatedResult
                    Save-TestSummary
                    Invoke-DsGeneratedProgram $program $generatedResult $exe $testRoot $timeout $BuildTimeoutSeconds $configuredPython -SaveProgress { Save-TestSummary }
                }
            }
            $result.status = 'passed'
            $result.phase = 'complete'
            Write-Host "PASS: $($record.Name)"
        } catch {
            $result.status = if ($_.Exception -is [TimeoutException]) { 'timed_out' } else { 'failed' }
            $result.error = $_.Exception.Message
            Write-Host "FAIL: $($record.Name): $($result.error)" -ForegroundColor Red
        } finally {
            if ($managedEnvironment) {
                foreach ($entry in $managedEnvironment.GetEnumerator()) {
                    [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process')
                }
            }
            $result.seconds = [Math]::Round($timer.Elapsed.TotalSeconds, 3)
            Save-TestSummary
        }
    }
} catch {
    $setupFailure = $_.Exception.Message
    Write-Host "TEST SETUP FAILED: $setupFailure" -ForegroundColor Red
} finally {
    Pop-Location
    foreach ($key in @([Environment]::GetEnvironmentVariables('Process').Keys)) {
        if (!$savedEnvironment.ContainsKey($key)) { [Environment]::SetEnvironmentVariable($key, $null, 'Process') }
    }
    foreach ($entry in $savedEnvironment.GetEnumerator()) { [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process') }
    Save-TestSummary -Complete $true
}
$failed = @($results | Where-Object { $_.status -in @('failed', 'timed_out') }).Count
$passed = @($results | Where-Object status -eq 'passed').Count
Write-Host "`n===== $passed PASSED, $failed FAILED, $($selected.Count - $results.Count) NOT RUN; $($excluded.Count) EXCLUDED BY SELECTION ====="
Write-Host "Logs and summary: $resultsRoot"
if ($setupFailure -or $failed -or $results.Count -ne $selected.Count) { exit 1 }
exit 0
