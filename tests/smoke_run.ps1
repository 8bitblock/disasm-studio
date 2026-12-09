# Launch build/Release/DisasmStudio.exe in isolation, verify it remains alive for 5 seconds, and stop only that spawned process.
[CmdletBinding()]
param(
    [string]$Executable,
    [ValidateRange(1, 60)][int]$HoldSeconds = 5
)

$ErrorActionPreference = 'Stop'
$scriptDir = $PSScriptRoot
if (-not $scriptDir) { $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$repoRoot = Split-Path -Parent $scriptDir

if (-not $Executable) {
    $Executable = Join-Path $repoRoot 'build\Release\DisasmStudio.exe'
}
$exePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Executable)
if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
    throw "Release executable not found for smoke test: $exePath"
}

$profileDir = Join-Path $repoRoot ('build\Tests\smoke-run\' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($profileDir) | Out-Null

$psi = [Diagnostics.ProcessStartInfo]::new($exePath)
$psi.WorkingDirectory = $profileDir
$psi.UseShellExecute = $false
$psi.EnvironmentVariables['APPDATA'] = $profileDir
$psi.EnvironmentVariables['LOCALAPPDATA'] = $profileDir

$proc = [Diagnostics.Process]::Start($psi)
if (-not $proc) { throw "Failed to start process: $exePath" }
try {
    $exitedEarly = $proc.WaitForExit($HoldSeconds * 1000)
    if ($exitedEarly) {
        throw "DisasmStudio.exe exited prematurely during startup smoke check (exit code $($proc.ExitCode))."
    }
    Write-Host "Smoke launch passed: PID $($proc.Id) stayed alive for ${HoldSeconds}s."
} finally {
    if (-not $proc.HasExited) {
        try {
            if ($proc.CloseMainWindow()) {
                [void]$proc.WaitForExit(3000)
            }
        } catch {}
        if (-not $proc.HasExited) {
            $proc.Kill()
            [void]$proc.WaitForExit(5000)
        }
    }
    $proc.Dispose()
}
