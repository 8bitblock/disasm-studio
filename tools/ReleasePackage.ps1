# Controlled release packaging helpers for DisasmStudio.
# Performs fail-closed source identity, gate evidence, and archive receipt verification.

function Write-DsReleaseJson {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Value, [int]$Depth = 16)
    $directory = Split-Path -Parent $Path
    if ($directory) { [IO.Directory]::CreateDirectory($directory) | Out-Null }
    $json = $Value | ConvertTo-Json -Depth $Depth
    [IO.File]::WriteAllText($Path, $json, [Text.UTF8Encoding]::new($false))
}

function Invoke-DsReleaseGit {
    param([Parameter(Mandatory)][string]$Repository, [Parameter(Mandatory)][string[]]$Arguments)
    foreach ($forbidden in @('GIT_INDEX_FILE', 'GIT_DIR', 'GIT_WORK_TREE', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES')) {
        if (![string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($forbidden))) {
            throw "Release Git invocation refuses inherited environment override: $forbidden"
        }
    }
    $gitExe = (Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $psi = [Diagnostics.ProcessStartInfo]::new($gitExe)
    $psi.WorkingDirectory = [IO.Path]::GetFullPath($Repository)
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $quoted = @('-C', $psi.WorkingDirectory) + $Arguments
    $psi.Arguments = (($quoted | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_.Replace('"', '\"')) + '"' } else { $_ }
    }) -join ' ')
    $proc = [Diagnostics.Process]::Start($psi)
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    if ($proc.ExitCode -ne 0) {
        throw "git $($Arguments -join ' ') failed ($($proc.ExitCode)): $stderr"
    }
    return $stdout
}

function Get-DsReleaseSourceIdentity {
    param([Parameter(Mandatory)][string]$Repository, [Parameter(Mandatory)][object[]]$SourceFiles)
    $root = [IO.Path]::GetFullPath($Repository).TrimEnd([char[]]'\/')
    $commit = (Invoke-DsReleaseGit $root @('rev-parse', '--verify', 'HEAD')).Trim()
    $remoteRaw = (Invoke-DsReleaseGit $root @('config', '--get', 'remote.origin.url')).Trim()
    $repoSlug = $remoteRaw
    if ($remoteRaw -match 'github\.com[:/]([^/]+/[^/]+?)(?:\.git)?$') {
        $repoSlug = $Matches[1]
    }
    $headEntries = @{}
    $lsTree = Invoke-DsReleaseGit $root @('ls-tree', '-r', '--full-tree', 'HEAD')
    foreach ($line in ($lsTree -split "`r?`n")) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^[0-9]+\s+blob\s+([0-9a-f]{40})\t(.+)$') {
            $headEntries[$Matches[2].Replace('\', '/')] = $Matches[1]
        }
    }
    $indexEntries = @{}
    $lsFiles = Invoke-DsReleaseGit $root @('ls-files', '--stage', '-v')
    foreach ($line in ($lsFiles -split "`r?`n")) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^([A-Za-z])\s+[0-9]+\s+([0-9a-f]{40})\s+[0-9]+\t(.+)$') {
            $flag = $Matches[1]
            $blob = $Matches[2]
            $rel = $Matches[3].Replace('\', '/')
            if ($flag -cne 'H') {
                throw "Effective source carries assume-unchanged or skip-worktree index flag ($flag): $rel"
            }
            $indexEntries[$rel] = $blob
        }
    }

    $verifiedFiles = @()
    foreach ($record in $SourceFiles) {
        $full = [IO.Path]::GetFullPath($record.path)
        $rel = $full.Substring($root.Length).TrimStart([char[]]'\/').Replace('\', '/')
        if (!$headEntries.ContainsKey($rel) -or !$indexEntries.ContainsKey($rel)) {
            throw "Untracked, ignored, or renamed effective build input: $rel"
        }
        if ($headEntries[$rel] -cne $indexEntries[$rel]) {
            throw "Staged index differs from HEAD for effective build input: $rel"
        }
        $workBlob = (Invoke-DsReleaseGit $root @('hash-object', '--no-filters', '--', $rel)).Trim()
        if ($workBlob -cne $headEntries[$rel]) {
            $filteredBlob = (Invoke-DsReleaseGit $root @('hash-object', '--path', $rel, '--', $full)).Trim()
            if ($filteredBlob -cne $headEntries[$rel]) {
                throw "Working tree bytes differ from committed HEAD for effective build input: $rel"
            }
        }
        $verifiedFiles += [ordered]@{
            path = $rel
            blob = $headEntries[$rel]
            sha256 = $record.sha256
            length = $record.length
        }
    }

    foreach ($trackedRel in $headEntries.Keys) {
        $isEffectiveScope = ($trackedRel -match '^(src|tests|tools|triplets|\.github/workflows)/') -or
            ($trackedRel -notmatch '/' -and ($trackedRel -match '\.(sln|vcxproj|props|targets)$' -or
                $trackedRel -in @('build.ps1','vcpkg.json','vcpkg-configuration.json','Directory.Build.props','Directory.Build.targets','.gitattributes','.gitmodules')))
        if ($isEffectiveScope) {
            $expectedFull = Join-Path $root ($trackedRel.Replace('/', [IO.Path]::DirectorySeparatorChar))
            if (!($SourceFiles | Where-Object { [IO.Path]::GetFullPath($_.path) -eq $expectedFull })) {
                throw "Committed effective build input missing or renamed on disk: $trackedRel"
            }
        }
    }

    return [pscustomobject][ordered]@{
        repository = $repoSlug
        commit = $commit
        files = $verifiedFiles
    }
}

function Assert-DsReleaseSourceIdentity {
    param([Parameter(Mandatory)]$Before, [Parameter(Mandatory)]$After)
    if ($Before.repository -cne $After.repository -or $Before.commit -cne $After.commit -or @($Before.files).Count -ne @($After.files).Count) {
        throw 'Release source identity changed during verification or packaging.'
    }
    for ($i = 0; $i -lt @($Before.files).Count; $i++) {
        $a = $Before.files[$i]
        $b = $After.files[$i]
        if ($a.path -cne $b.path -or $a.blob -cne $b.blob -or $a.sha256 -cne $b.sha256 -or $a.length -ne $b.length) {
            throw "Release source file changed during packaging: $($a.path)"
        }
    }
}

function Get-DsReleasePackagePhases {
    return @(
        'manifest-contract',
        'docs-contract',
        'build-sources-contract',
        'runner-contract',
        'gate-contract',
        'clean-release-build',
        'library-boundaries',
        'all-tests',
        'smoke-launch'
    )
}

function Assert-DsReleaseEntryName {
    param([Parameter(Mandatory)][string]$EntryName)
    if ([string]::IsNullOrWhiteSpace($EntryName) -or
        $EntryName.StartsWith('/') -or
        $EntryName.Contains('\') -or
        $EntryName.Contains('//') -or
        $EntryName -match '^[A-Za-z]:') {
        throw "Unsafe archive entry path: $EntryName"
    }
    $segments = $EntryName.Split('/')
    $reserved = @('CON','PRN','AUX','NUL','COM1','COM2','COM3','COM4','COM5','COM6','COM7','COM8','COM9','LPT1','LPT2','LPT3','LPT4','LPT5','LPT6','LPT7','LPT8','LPT9')
    foreach ($seg in $segments) {
        if ($seg -eq '' -or $seg -eq '.' -or $seg -eq '..' -or $seg.EndsWith('.') -or $seg.EndsWith(' ')) {
            throw "Unsafe archive path segment '$seg' in $EntryName"
        }
        $stem = ($seg.Split('.')[0]).ToUpperInvariant()
        if ($stem -in $reserved) {
            throw "Reserved Windows device name in archive entry: $EntryName"
        }
    }
}

function Copy-DsReleaseVerifiedFile {
    param([Parameter(Mandatory)]$Record, [Parameter(Mandatory)][string]$AllowedRoot, [Parameter(Mandatory)][string]$Destination)
    $fullSource = [IO.Path]::GetFullPath($Record.path)
    $rootPrefix = [IO.Path]::GetFullPath($AllowedRoot).TrimEnd([char[]]'\/') + [IO.Path]::DirectorySeparatorChar
    if (!$fullSource.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Verified copy source is outside allowed root: $fullSource"
    }
    $directory = Split-Path -Parent $Destination
    if ($directory) { [IO.Directory]::CreateDirectory($directory) | Out-Null }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $inStream = [IO.File]::Open($fullSource, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try {
            $item = Get-Item -LiteralPath $fullSource -ErrorAction Stop
            if ($inStream.Length -ne [int64]$Record.length -or $item.LastWriteTimeUtc.Ticks -ne [int64]$Record.modifiedTicks) {
                throw "Verified input metadata changed prior to copy: $fullSource"
            }
            $outStream = [IO.File]::Open($Destination, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try {
                $buffer = New-Object byte[] 65536
                while (($read = $inStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    $null = $sha.TransformBlock($buffer, 0, $read, $null, 0)
                    $outStream.Write($buffer, 0, $read)
                }
                $null = $sha.TransformFinalBlock((New-Object byte[] 0), 0, 0)
            } finally {
                $outStream.Dispose()
            }
            $digest = ([BitConverter]::ToString($sha.Hash)).Replace('-', '')
            if ($digest -notmatch "^(?i)$([regex]::Escape($Record.sha256))$") {
                if (Test-Path -LiteralPath $Destination) { [IO.File]::Delete($Destination) }
                throw "Verified input SHA-256 mismatch while copying: $fullSource"
            }
        } finally {
            $inStream.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
}

function Assert-DsReleasePackageGate {
    param([Parameter(Mandatory)]$Gate, [Parameter(Mandatory)][object[]]$Expected)
    if ($Gate.schema -ne 1 -or $Gate.status -cne 'passed' -or [string]::IsNullOrWhiteSpace([string]$Gate.finishedUtc) -or
        $null -ne $Gate.error -or !$Gate.packageRequested -or [string]::IsNullOrWhiteSpace([string]$Gate.commit) -or
        $null -eq $Gate.releaseSource -or $Gate.commit -cne $Gate.releaseSource.commit) {
        throw 'Release packaging requires a completed, passing schema-1 gate report with committed release source authority.'
    }
    foreach ($envKey in @('DS_REQUIRE_LIVE_DEBUG_TESTS','DS_PATCH_RESTORATION_LIVE_TEST','DS_LIVE_SCROLL_TEST')) {
        if ([string]$Gate.requiredEnvironment.$envKey -cne '1') {
            throw "Release gate missing mandatory live test flag: $envKey"
        }
    }
    $expectedPhases = @(Get-DsReleasePackagePhases)
    if (@($Gate.phases).Count -ne $expectedPhases.Count) {
        throw 'Release gate phase count differs from required release phases.'
    }
    for ($i = 0; $i -lt $expectedPhases.Count; $i++) {
        $phase = $Gate.phases[$i]
        if ($phase.name -cne $expectedPhases[$i] -or $phase.status -cne 'passed' -or [string]::IsNullOrWhiteSpace([string]$phase.finishedUtc)) {
            throw "Release gate phase invalid or incomplete: $($expectedPhases[$i])"
        }
    }
    if (@($Gate.declaredTests).Count -ne $Expected.Count) {
        throw 'Release gate declared test inventory differs from current manifest.'
    }
    $summaryPath = Join-Path ([string]$Gate.suiteDirectory) 'summary.json'
    $summary = Get-Content -LiteralPath $summaryPath -Raw | ConvertFrom-Json
    Assert-DsReleaseGateSummary $summary $Expected
    $runtime = @($Gate.artifacts | Where-Object { [IO.Path]::GetFileName($_.path) -eq 'DisasmStudioRuntime.lib' })
    if ($runtime.Count -ne 1) { throw 'Release gate missing unique DisasmStudioRuntime.lib artifact record.' }
    Assert-DsReleaseGateEvidence ([string]$Gate.suiteDirectory) ([string]$runtime[0].sha256)
}

function Assert-DsReleaseArchive {
    param([Parameter(Mandatory)][string]$ArchivePath, [Parameter(Mandatory)][object[]]$Payload)
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    if (!(Test-Path -LiteralPath $ArchivePath -PathType Leaf)) {
        throw "Release archive does not exist: $ArchivePath"
    }
    $seenExact = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $seenFolded = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $expectedMap = @{}
    foreach ($item in $Payload) {
        Assert-DsReleaseEntryName ([string]$item.path)
        if (!$seenExact.Add([string]$item.path) -or !$seenFolded.Add([string]$item.path)) {
            throw "Duplicate or case-colliding payload entry: $($item.path)"
        }
        $expectedMap[[string]$item.path] = $item
    }

    $zip = [IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        if ($zip.Entries.Count -ne $expectedMap.Count) {
            throw "Archive entry count ($($zip.Entries.Count)) differs from payload inventory ($($expectedMap.Count))."
        }
        foreach ($entry in $zip.Entries) {
            Assert-DsReleaseEntryName $entry.FullName
            if (!$expectedMap.ContainsKey($entry.FullName)) {
                throw "Unexpected entry in release archive: $($entry.FullName)"
            }
            $expectedItem = $expectedMap[$entry.FullName]
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                $stream = $entry.Open()
                try {
                    $hashBytes = $sha.ComputeHash($stream)
                } finally {
                    $stream.Dispose()
                }
                $digest = ([BitConverter]::ToString($hashBytes)).Replace('-', '').ToLowerInvariant()
                if ($digest -cne ([string]$expectedItem.sha256).ToLowerInvariant()) {
                    throw "Archive entry SHA-256 mismatch for $($entry.FullName)"
                }
            } finally {
                $sha.Dispose()
            }
            $expectedMap.Remove($entry.FullName)
        }
        if ($expectedMap.Count -ne 0) {
            throw 'Archive omitted expected payload entries.'
        }
    } finally {
        $zip.Dispose()
    }
}

function Assert-DsReleasePackageReceipt {
    param([Parameter(Mandatory)][string]$ReceiptPath)
    $receipt = Get-Content -LiteralPath $ReceiptPath -Raw | ConvertFrom-Json
    if ($receipt.status -cne 'complete' -or [string]::IsNullOrWhiteSpace([string]$receipt.gateSha256)) {
        throw 'Invalid release package receipt status or gate digest.'
    }
    $dir = Split-Path -Parent ([IO.Path]::GetFullPath($ReceiptPath))
    $gatePath = Join-Path $dir 'gate.json'
    $gateRecord = Get-DsReleaseGateFile $gatePath
    if ($gateRecord.sha256.ToLowerInvariant() -cne ([string]$receipt.gateSha256).ToLowerInvariant()) {
        throw 'Receipt gateSha256 does not match gate.json on disk.'
    }
    $archivePath = [string]$receipt.archive.path
    $archiveRecord = Get-DsReleaseGateFile $archivePath
    if ($archiveRecord.sha256.ToLowerInvariant() -cne ([string]$receipt.archive.sha256).ToLowerInvariant()) {
        throw 'Receipt archive SHA-256 does not match archive on disk.'
    }
    Assert-DsReleaseArchive $archivePath @($receipt.payload)
}

function New-DsControlledReleasePackage {
    param(
        [Parameter(Mandatory)]$Gate,
        [Parameter(Mandatory)]$GateRecord,
        [Parameter(Mandatory)][object[]]$Expected,
        [Parameter(Mandatory)][string]$OutputDirectory,
        [Parameter(Mandatory)][scriptblock]$VerifyInputs
    )
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $ownedOut = [IO.Path]::GetFullPath($OutputDirectory)
    $receiptPath = Join-Path $ownedOut 'package.complete.json'
    if (Test-Path -LiteralPath $receiptPath) {
        throw "Refusing to overwrite existing completed release package receipt: $receiptPath"
    }
    $expectedGatePath = Join-Path $ownedOut 'gate.json'
    if ([IO.Path]::GetFullPath([string]$GateRecord.path) -ne $expectedGatePath) {
        throw 'Gate record is not owned by OutputDirectory.'
    }
    $diskGateRecord = Get-DsReleaseGateFile $expectedGatePath
    if ($diskGateRecord.sha256 -cne $GateRecord.sha256) {
        throw 'On-disk gate.json changed since GateRecord was captured.'
    }
    $diskGate = Get-Content -LiteralPath $expectedGatePath -Raw | ConvertFrom-Json
    if ([string]$diskGate.runId -cne [string]$Gate.runId -or [string]$diskGate.commit -cne [string]$Gate.commit) {
        throw 'In-memory Gate identity differs from finalized gate.json on disk.'
    }

    & $VerifyInputs
    Assert-DsReleasePackageGate $Gate $Expected

    $repoRoot = [IO.Path]::GetFullPath([string]$Gate.repository)
    $pkgDir = Join-Path $ownedOut 'package'
    if (Test-Path -LiteralPath $pkgDir) { Remove-Item -LiteralPath $pkgDir -Recurse -Force }
    [IO.Directory]::CreateDirectory($pkgDir) | Out-Null

    $exeRecord = @($Gate.artifacts | Where-Object { [IO.Path]::GetFileName($_.path) -eq 'DisasmStudio.exe' })[0]
    $pdbRecord = @($Gate.artifacts | Where-Object { [IO.Path]::GetFileName($_.path) -eq 'DisasmStudio.pdb' })[0]
    if (!$exeRecord -or !$pdbRecord) { throw 'Gate artifacts missing DisasmStudio.exe or DisasmStudio.pdb.' }

    Copy-DsReleaseVerifiedFile $exeRecord $repoRoot (Join-Path $pkgDir 'DisasmStudio.exe')
    Copy-DsReleaseVerifiedFile $pdbRecord $repoRoot (Join-Path $pkgDir 'DisasmStudio.pdb')

    $vcpkgRecord = @($Gate.sourceFiles | Where-Object { [IO.Path]::GetFileName($_.path) -eq 'vcpkg.json' })[0]
    if ($vcpkgRecord) {
        Copy-DsReleaseVerifiedFile $vcpkgRecord $repoRoot (Join-Path $pkgDir 'vcpkg.json')
    }

    $depOut = Join-Path $pkgDir 'sbom/vcpkg'
    [IO.Directory]::CreateDirectory($depOut) | Out-Null
    $depSboms = @()
    foreach ($depFile in @($Gate.dependencyFiles)) {
        $depName = Split-Path (Split-Path ([string]$depFile.path) -Parent) -Leaf
        $dest = Join-Path $depOut ($depName + '.spdx.json')
        Copy-DsReleaseVerifiedFile $depFile $repoRoot $dest
        $depSboms += [ordered]@{
            package = $depName
            document = "vcpkg/$depName.spdx.json"
        }
    }

    $createdUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $appSbom = [ordered]@{
        spdxVersion = 'SPDX-2.3'
        dataLicense = 'CC0-1.0'
        SPDXID = 'SPDXRef-DOCUMENT'
        name = 'DisasmStudio'
        creationInfo = [ordered]@{ created = $createdUtc; creators = @('Tool: DisasmStudio controlled release gate') }
        packages = @([ordered]@{ name = 'DisasmStudio'; SPDXID = 'SPDXRef-Package-DisasmStudio' })
    }
    Write-DsReleaseJson (Join-Path $pkgDir 'sbom/disasmstudio.spdx.json') $appSbom
    Write-DsReleaseJson (Join-Path $pkgDir 'sbom/index.json') ([ordered]@{
        application = 'disasmstudio.spdx.json'
        dependencies = $depSboms
    })

    $metadata = [ordered]@{
        name = 'DisasmStudio'
        verificationKind = 'controlled-release'
        controlledReleaseGate = $true
        repository = [string]$Gate.releaseSource.repository
        commit = [string]$Gate.commit
        createdUtc = $createdUtc
        declaredTests = @($Gate.declaredTests)
    }
    Write-DsReleaseJson (Join-Path $pkgDir 'build-metadata.json') $metadata

    # Post-copy re-verification before sealing archive or publishing complete receipt
    & $VerifyInputs
    Assert-DsReleasePackageGate $Gate $Expected
    if ((Get-DsReleaseGateFile $expectedGatePath).sha256 -cne $GateRecord.sha256) {
        throw 'Gate evidence changed during packaging.'
    }

    $payload = @()
    $filesToZip = @(Get-ChildItem -LiteralPath $pkgDir -File -Recurse | Sort-Object FullName)
    $archivePath = Join-Path $ownedOut 'DisasmStudio-x64-Release.zip'
    if (Test-Path -LiteralPath $archivePath) { [IO.File]::Delete($archivePath) }
    $zipStream = [IO.File]::Open($archivePath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        $archive = [IO.Compression.ZipArchive]::new($zipStream, [IO.Compression.ZipArchiveMode]::Create, $false)
        try {
            foreach ($file in $filesToZip) {
                $rel = $file.FullName.Substring($pkgDir.Length).TrimStart([char[]]'\/').Replace('\', '/')
                Assert-DsReleaseEntryName $rel
                $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                $entry = $archive.CreateEntry($rel, [IO.Compression.CompressionLevel]::Optimal)
                $inFile = [IO.File]::OpenRead($file.FullName)
                $entryOut = $entry.Open()
                try {
                    $inFile.CopyTo($entryOut)
                } finally {
                    $entryOut.Dispose()
                    $inFile.Dispose()
                }
                $payload += [pscustomobject][ordered]@{
                    path = $rel
                    length = $file.Length
                    sha256 = $hash
                }
            }
        } finally {
            $archive.Dispose()
        }
    } finally {
        $zipStream.Dispose()
    }

    Assert-DsReleaseArchive $archivePath $payload
    $archiveRecord = Get-DsReleaseGateFile $archivePath
    $receipt = [ordered]@{
        schema = 1
        status = 'complete'
        createdUtc = $createdUtc
        gateSha256 = $GateRecord.sha256
        archive = [ordered]@{
            path = $archiveRecord.path
            length = $archiveRecord.length
            sha256 = $archiveRecord.sha256
        }
        payload = $payload
    }
    Write-DsReleaseJson $receiptPath $receipt
    return [pscustomobject]@{
        archive = $archivePath
        receipt = $receiptPath
        payload = $payload
    }
}
