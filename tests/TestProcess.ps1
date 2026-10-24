# Process execution shared by the runner and integration harness (PowerShell 5/7).
if (!('DsOwnedTestProcess' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'TestProcessNative.cs')
}
function ConvertTo-DsProcessArgument {
    param([AllowEmptyString()][string]$Value)
    if ($Value -ne '' -and $Value -notmatch '[\s"]') { return $Value }
    # CommandLineToArgvW quoting: double backslashes preceding quotes and the end.
    return '"' + ([regex]::Replace([regex]::Replace($Value, '(\\*)"', '$1$1\"'), '(\\+)$', '$1$1')) + '"'
}

function Invoke-DsTestProcess {
    param([Parameter(Mandatory)][string]$Program, [string[]]$Arguments = @(),
          [Parameter(Mandatory)][string]$LogPath, [ValidateRange(1, 86400)][int]$TimeoutSeconds = 600,
          [switch]$EchoOutput)
    $resolved = (Get-Command $Program -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $commandArguments = ($Arguments | ForEach-Object { ConvertTo-DsProcessArgument $_ }) -join ' '
    $process = [DsOwnedTestProcess]::Start($resolved, $commandArguments, (Get-Location).ProviderPath)
    $timedOut = $false
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit($TimeoutSeconds * 1000)) {
            $timedOut = $true
        }
        $remaining = [Math]::Max(0, $TimeoutSeconds * 1000 - [int]$timer.ElapsedMilliseconds)
        if (!$timedOut -and ![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout,$stderr), $remaining)) { $timedOut = $true }
        # A normal root exit and drained pipes do not prove its descendants have
        # exited: a child may close both streams and continue running.
        try { $process.TerminateAndWait(10000) }
        catch {
            [IO.File]::AppendAllText($LogPath, "`nOWNED PROCESS CLEANUP FAILED: $($_.Exception.Message)`n", [Text.UTF8Encoding]::new($false))
            throw
        }
        if ($timedOut) {
            if (![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout,$stderr), 10000)) { throw [TimeoutException]::new("$Program output pipes did not close after owned-job termination.") }
        }
        $output = $stdout.GetAwaiter().GetResult() + $stderr.GetAwaiter().GetResult()
        if ($timedOut) { $output += "`nTIMEOUT after $TimeoutSeconds seconds.`n" }
        [IO.File]::WriteAllText($LogPath, $output, [Text.UTF8Encoding]::new($false))
        if ($EchoOutput -or $process.ExitCode -or $timedOut) {
            $lines = @($output -split '\r?\n')
            $limit = if ($process.ExitCode -or $timedOut) { 80 } else { 20 }
            if ($lines.Count -gt $limit) { Write-Host "Showing final $limit of $($lines.Count) lines; full output: $LogPath" }
            Write-Host (($lines | Select-Object -Last $limit) -join [Environment]::NewLine)
        }
        if ($timedOut) { throw [TimeoutException]::new("$Program timed out after $TimeoutSeconds seconds; see $LogPath") }
        if ($process.ExitCode) { throw "$Program failed with exit code $($process.ExitCode); see $LogPath" }
    } finally {
        try { $process.Dispose() }
        catch {
            [IO.File]::AppendAllText($LogPath, "`nOWNED PROCESS CLEANUP FAILED: $($_.Exception.Message)`n", [Text.UTF8Encoding]::new($false))
            throw
        }
    }
}
