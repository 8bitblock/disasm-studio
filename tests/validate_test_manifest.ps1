param(
    [Parameter(Mandatory = $false)]
    [string]$ManifestPath,
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    $ManifestPath = Join-Path $PSScriptRoot 'tests.manifest'
}

$manifest = (Resolve-Path -LiteralPath $ManifestPath).Path
$testsRoot = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$records = [System.Collections.Generic.List[object]]::new()
$lineNumber = 0
$dependencySets = @{}
$manifestLines = [IO.File]::ReadAllLines($manifest)
. (Join-Path $PSScriptRoot 'GeneratedPrograms.ps1')
$generated = @(Get-DsGeneratedDeclarations $manifestLines)
foreach ($line in $manifestLines) {
    if ($line -match '^SET\|([A-Za-z0-9_]+)\|([^|]+)$') {
        if ($dependencySets.ContainsKey($Matches[1])) { throw "Duplicate dependency set '$($Matches[1])'." }
        $dependencySets[$Matches[1]] = $Matches[2]
    } elseif ($line -match '^SET\|') { throw "Malformed dependency set: $line" }
}

foreach ($line in $manifestLines) {
    $lineNumber++
    if ($line -notmatch '^(?:rem )?(TEST|LIVE_TEST|INTEGRATION_TEST)\|([^|]+)\|([^|]*)(?:\|([0-9]+))?$') {
        if ($line -match '^(?:rem )?(?:TEST|LIVE_TEST|INTEGRATION_TEST)\|' -or
            ($line.Trim() -and $line -notmatch '^(#|SET\||GENERATED\||rem |@|set|where|if|"|exit)')) {
            throw "Malformed test manifest record at ${manifest}:$lineNumber"
        }
        continue
    }

    $kind = $Matches[1]
    $name = $Matches[2]
    $dependencies = $Matches[3]
    $timeoutSeconds = if ($Matches[4]) { [int]$Matches[4] }
                      elseif ($kind -eq 'LIVE_TEST') { 300 }
                      elseif ($kind -eq 'INTEGRATION_TEST') { 900 } else { 120 }
    if ($timeoutSeconds -lt 1 -or $timeoutSeconds -gt 86400) { throw "Invalid timeout for '$name'." }
    $dependencies = [regex]::Replace($dependencies, '(?<!\S)@([A-Za-z0-9_]+)(?!\S)', {
        param($match)
        $setName = $match.Groups[1].Value
        if (!$dependencySets.ContainsKey($setName)) { throw "Unknown dependency set '$setName' at ${manifest}:$lineNumber" }
        $dependencySets[$setName]
    })
    if ($dependencies -match '(?<!\S)@') { throw "Nested or invalid dependency set at ${manifest}:$lineNumber" }
    if ($name -notmatch '^[A-Za-z0-9_]+$') {
        throw "Unsafe test name '$name' at ${manifest}:$lineNumber"
    }

    $source = Join-Path $testsRoot ($name + '.cpp')
    if (!(Test-Path -LiteralPath $source -PathType Leaf)) {
        throw "Manifest record '$name' has no source file: $source"
    }
    if ($kind -eq 'INTEGRATION_TEST') {
        if ($dependencies -notmatch '^tests\\run_[A-Za-z0-9_]+\.ps1$' -or
            !(Test-Path -LiteralPath (Join-Path (Split-Path -Parent $testsRoot) $dependencies) -PathType Leaf)) {
            throw "Integration record '$name' requires an existing tests\\run_*.ps1 runner."
        }
    }

    foreach ($match in [regex]::Matches($dependencies, '(?:^|\s)((?:src|tests)\\[^\s]+\.cpp)(?=\s|$)', 'IgnoreCase')) {
        $dependencySource = Join-Path (Split-Path -Parent $testsRoot) $match.Groups[1].Value
        if (!(Test-Path -LiteralPath $dependencySource -PathType Leaf)) {
            throw "Manifest record '$name' references a missing source: $($match.Groups[1].Value)"
        }
    }

    $records.Add([pscustomobject]@{
        Kind = $kind
        Name = $name
        Line = $lineNumber
        Dependencies = $dependencies
        TimeoutSeconds = $timeoutSeconds
        GeneratedPrograms = @()
    })
}

if ($records.Count -eq 0) {
    throw "No test records were found in $manifest"
}

$duplicates = @($records | Group-Object { $_.Name.ToLowerInvariant() } | Where-Object Count -ne 1)
if ($duplicates.Count -ne 0) {
    $details = $duplicates | ForEach-Object {
        $entries = $_.Group | ForEach-Object { "$($_.Name) (line $($_.Line))" }
        $entries -join ', '
    }
    throw "Duplicate test manifest record(s): $($details -join '; ')"
}

foreach ($program in $generated) {
    $owner = @($records | Where-Object Name -CEQ $program.TestName)
    if ($owner.Count -ne 1 -or $owner[0].Kind -cne 'TEST') { throw "Generated program requires an exact Core declaration: $($program.TestName)" }
    $owner[0].GeneratedPrograms += $program
}

$declared = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($record in $records) {
    $null = $declared.Add($record.Name)
}

$sources = @(Get-ChildItem -LiteralPath $testsRoot -Filter '*.cpp' -File)
$undeclared = @($sources | Where-Object { !$declared.Contains($_.BaseName) } | Sort-Object Name)
if ($undeclared.Count -ne 0) {
    throw "Undeclared C++ test source(s): $((@($undeclared.Name) -join ', ')). Add each source to tests/tests.manifest."
}

$liveCount = @($records | Where-Object Kind -eq 'LIVE_TEST').Count
$integrationCount = @($records | Where-Object Kind -eq 'INTEGRATION_TEST').Count
$eligibleCount = $records.Count - $liveCount - $integrationCount
Write-Host "Test manifest OK: $($records.Count) declared ($eligibleCount eligible, $liveCount live/environment-dependent, $integrationCount app-object integration)."
if ($PassThru) { $records.ToArray() }
