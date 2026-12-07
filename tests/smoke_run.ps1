# Launch built DisasmStudio.exe hidden for 5 seconds and confirm it stays alive without crashing.
[CmdletBinding()]
param(
    [string]$Executable,
    [ValidateRange(1, 120)]
    [int]$DurationSeconds = 5
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Executable)) {
    $Executable = Join-Path $repo 'build\Release\DisasmStudio.exe'
}
$exePath = [IO.Path]::GetFullPath($Executable)
if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
    throw "Release executable not found for smoke test: $exePath"
}

$profileDir = Join-Path $repo ('build\Tests\smoke-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($profileDir) | Out-Null

$oldAppData = [Environment]::GetEnvironmentVariable('APPDATA', 'Process')
$oldLocalAppData = [Environment]::GetEnvironmentVariable('LOCALAPPDATA', 'Process')
$proc = $null
try {
    [Environment]::SetEnvironmentVariable('APPDATA', $profileDir, 'Process')
    [Environment]::SetEnvironmentVariable('LOCALAPPDATA', $profileDir, 'Process')
    $proc = Start-Process -FilePath $exePath -WorkingDirectory $profileDir -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds $DurationSeconds
    $proc.Refresh()
    if ($proc.HasExited) {
        throw "DisasmStudio.exe exited prematurely during startup smoke (exit code $($proc.ExitCode))."
    }
    Write-Host "Smoke check passed: $exePath stayed alive for $DurationSeconds seconds (PID $($proc.Id))."
} finally {
    [Environment]::SetEnvironmentVariable('APPDATA', $oldAppData, 'Process')
    [Environment]::SetEnvironmentVariable('LOCALAPPDATA', $oldLocalAppData, 'Process')
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        $proc.WaitForExit(5000) | Out-Null
    }
}
