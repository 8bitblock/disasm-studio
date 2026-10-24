# Keep the focused entry point on the shared runner's declared dependencies and toolset.
param([string]$OutputRoot, [string]$DependencyRoot)
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
$resultsParent = if ($OutputRoot) { [IO.Path]::GetFullPath($OutputRoot) }
                 else { Join-Path $taskRoot 'build\Tests\function_namer_test' }
& (Join-Path $PSScriptRoot 'run_core_tests.ps1') -TestName function_namer_test `
    -OutputRoot $resultsParent -DependencyRoot $DependencyRoot
exit $LASTEXITCODE
