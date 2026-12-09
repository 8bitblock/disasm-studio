[CmdletBinding()]
param([string]$OutputRoot)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'TestProcess.ps1')

$fixtureParent = if ($OutputRoot) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
} else {
    Join-Path $root 'build\Tests\runner-contract'
}
$output = Join-Path $fixtureParent ([Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($output) | Out-Null

$runnerPath = Join-Path $PSScriptRoot 'run_core_tests.ps1'
if (!(Test-Path -LiteralPath $runnerPath)) {
    throw "Missing test runner: $runnerPath"
}

$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($runnerPath, [ref]$tokens, [ref]$errors)
if (@($errors).Count -ne 0) {
    throw "run_core_tests.ps1 failed to parse cleanly ($($errors.Count) error(s))."
}

$params = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
foreach ($requiredParam in @('Suite', 'ListOnly', 'OutputRoot', 'ObjectCacheRoot')) {
    if ($requiredParam -notin $params) {
        throw "run_core_tests.ps1 is missing required parameter -$requiredParam"
    }
}

$shellExe = if ($PSVersionTable.PSEdition -eq 'Core') { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'powershell.exe' }
$quotedLog = Join-Path $output 'quoting.log'
Invoke-DsTestProcess $shellExe @('-NoProfile', '-Command', "Write-Output 'arg with spaces & quotes ok'") $quotedLog -TimeoutSeconds 30 | Out-Null
$text = [IO.File]::ReadAllText($quotedLog)
if ($text -notmatch 'arg with spaces & quotes ok') {
    throw "Process runner quoting check failed: $text"
}

$timeoutRejected = $false
$timeoutLog = Join-Path $output 'timeout.log'
try {
    Invoke-DsTestProcess $shellExe @('-NoProfile', '-Command', 'Start-Sleep -Seconds 10') $timeoutLog -TimeoutSeconds 1 | Out-Null
} catch {
    $timeoutRejected = $true
}
if (!$timeoutRejected) {
    throw 'Invoke-DsTestProcess did not enforce process timeout.'
}

Write-Host "Test runner contract passed (AST parameters, quoting, and timeout verified). Artifacts: $output"
