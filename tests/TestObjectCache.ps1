# Reuse source objects across tests without changing their compiler/CRT flags.
# MSVC's dependency report tracks the actual transitive headers for invalidation.
function Get-DsCachedTestObject {
    param([Parameter(Mandatory)][string]$Source, [string[]]$CompileArguments,
          [Parameter(Mandatory)][string]$CacheRoot, [Parameter(Mandatory)][string]$LogPath,
          [ValidateRange(1,86400)][int]$TimeoutSeconds = 600)
    $compiler = (Get-Command cl.exe -CommandType Application | Select-Object -First 1).Source
    # Native processes use the current PowerShell location (see TestProcess),
    # which need not be Environment.CurrentDirectory after Push-Location.
    $workingDirectory = (Get-Location).ProviderPath
    $sourcePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Source)
    $CacheRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CacheRoot)
    $LogPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogPath)
    $identity = @('cache-v3', $compiler, (Get-FileHash -LiteralPath $compiler -Algorithm SHA256).Hash,
        $sourcePath, $workingDirectory, $env:INCLUDE, $env:CL, $env:_CL_) + $CompileArguments
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $key = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($identity -join "`n")))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    $entry = Join-Path $CacheRoot $key
    [IO.Directory]::CreateDirectory($entry) | Out-Null
    $metadata = Join-Path $entry 'dependencies.json'
    $mutex = [Threading.Mutex]::new($false, ('Local\DisasmStudioTestObject-' + $key))
    $locked = $false
    try {
        try { $locked = $mutex.WaitOne($TimeoutSeconds * 1000) } catch [Threading.AbandonedMutexException] { $locked = $true }
        if (!$locked) { throw "Timed out waiting for test-object cache: $Source" }
        $valid = Test-Path -LiteralPath $metadata -PathType Leaf
        if ($valid) {
            try {
                $prior = Get-Content -LiteralPath $metadata -Raw | ConvertFrom-Json
                $valid = $prior.schema -eq 2 -and $prior.inputs.Count -gt 0 -and $prior.object -match '^[0-9a-f]{32}\.obj$'
                if ($valid) {
                    $object = Join-Path $entry $prior.object
                    $valid = (Test-Path -LiteralPath $object -PathType Leaf) -and
                        (Get-FileHash -LiteralPath $object -Algorithm SHA256).Hash -eq $prior.objectHash
                }
                foreach ($inputFile in $prior.inputs) {
                    if (!(Test-Path -LiteralPath $inputFile.path -PathType Leaf) -or
                        (Get-FileHash -LiteralPath $inputFile.path -Algorithm SHA256).Hash -ne $inputFile.hash) { $valid = $false; break }
                }
            } catch { $valid = $false }
        }
        if ($valid) {
            [IO.File]::WriteAllText($LogPath, "CACHE HIT: $Source`n", [Text.UTF8Encoding]::new($false))
            return $object
        }
        $token = [Guid]::NewGuid().ToString('N')
        $pendingObject = Join-Path $entry ($token + '.obj')
        $report = Join-Path $entry ($token + '.includes.json')
        $sourceBefore = (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash
        $compileStarted = [DateTime]::UtcNow
        Invoke-DsTestProcess 'cl.exe' ($CompileArguments + @('/c', $sourcePath, "/Fo$pendingObject", '/sourceDependencies', $report)) $LogPath -TimeoutSeconds $TimeoutSeconds
        $dependencyReport = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
        $inputs = @($sourcePath) + @($dependencyReport.Data.Includes)
        $hashes = @($inputs | Sort-Object -Unique | ForEach-Object {
            if ((Get-Item -LiteralPath $_).LastWriteTimeUtc -gt $compileStarted) { throw "Compiler input changed during compilation: $_" }
            $inputHash = (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash
            if ((Get-Item -LiteralPath $_).LastWriteTimeUtc -gt $compileStarted) { throw "Compiler input changed while recording dependencies: $_" }
            [pscustomobject]@{ path = $_; hash = $inputHash }
        })
        if ((Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash -ne $sourceBefore) { throw "Source changed while compiling: $Source" }
        # Object generations are immutable: older linkers and old metadata keep
        # their original object even when another test refreshes this cache key.
        $pendingMetadata = Join-Path $entry ($token + '.metadata.json')
        $record = @{schema=2; inputs=$hashes; object=([IO.Path]::GetFileName($pendingObject)); objectHash=(Get-FileHash -LiteralPath $pendingObject -Algorithm SHA256).Hash}
        # Cache publication is optional. The compiler, dependency/source hashes
        # and immutable object hash above already establish this invocation's
        # result. A scanner or concurrent reader may temporarily deny replacement.
        # Keep all generations and old metadata; never delete or overwrite to
        # bypass that denial. Later lookups still verify every recorded input.
        try {
            [IO.File]::WriteAllText($pendingMetadata, ($record | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
            if (Test-Path -LiteralPath $metadata) { [IO.File]::Replace($pendingMetadata, $metadata, [NullString]::Value) }
            else { [IO.File]::Move($pendingMetadata, $metadata) }
        } catch {
            $publicationFailure = $_.Exception.GetBaseException()
            if ($publicationFailure -isnot [IO.IOException] -and $publicationFailure -isnot [UnauthorizedAccessException]) { throw }
            $diagnostic = "CACHE PUBLICATION UNAVAILABLE: $Source; using the verified immutable object '$pendingObject'. $($publicationFailure.Message)"
            try { [IO.File]::AppendAllText($LogPath, "`n$diagnostic`n", [Text.UTF8Encoding]::new($false)) } catch {}
            Write-Warning -Message $diagnostic -WarningAction Continue
        }
        return $pendingObject
    } finally { if ($locked) { $mutex.ReleaseMutex() }; $mutex.Dispose() }
}
