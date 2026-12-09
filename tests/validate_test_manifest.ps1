# Parse and validate tests/tests.manifest (or discover available test sources in partial checkouts).
[CmdletBinding()]
param(
    [string]$ManifestPath,
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
$scriptDir = $PSScriptRoot
if (-not $scriptDir) { $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$repoRoot = Split-Path -Parent $scriptDir
if (-not $ManifestPath) {
    $ManifestPath = Join-Path $scriptDir 'tests.manifest'
}

$records = [Collections.Generic.List[object]]::new()
$defaultTimeouts = @{ TEST = 120; LIVE_TEST = 300; INTEGRATION_TEST = 900 }

if (Test-Path -LiteralPath $ManifestPath -PathType Leaf) {
    $sets = @{}
    $byName = @{}
    foreach ($rawLine in (Get-Content -LiteralPath $ManifestPath)) {
        $line = $rawLine.Trim()
        if (-not $line -or $line.StartsWith('#')) { continue }
        $parts = $line.Split('|')
        $tag = $parts[0].Trim()
        if ($tag -eq 'SET') {
            if ($parts.Count -lt 3) { throw "Invalid SET declaration: $line" }
            $sets[$parts[1].Trim()] = $parts[2].Trim()
        } elseif ($tag -in @('TEST', 'LIVE_TEST', 'INTEGRATION_TEST')) {
            if ($parts.Count -lt 3) { throw "Invalid test declaration: $line" }
            $name = $parts[1].Trim()
            $depsRaw = $parts[2].Trim()
            foreach ($setKey in $sets.Keys) {
                $depsRaw = [regex]::Replace($depsRaw, "(?<!\S)@$([regex]::Escape($setKey))(?!\S)", $sets[$setKey])
            }
            $timeout = if ($parts.Count -ge 4 -and $parts[3].Trim()) { [int]$parts[3].Trim() } else { $defaultTimeouts[$tag] }
            $rec = [pscustomobject][ordered]@{
                Kind              = $tag
                Name              = $name
                Dependencies      = $depsRaw
                TimeoutSeconds    = $timeout
                GeneratedPrograms = @()
            }
            $byName[$name] = $rec
            $records.Add($rec)
        } elseif ($tag -eq 'GENERATED') {
            if ($parts.Count -lt 5) { throw "Invalid GENERATED declaration: $line" }
            $owner = $parts[1].Trim()
            if (-not $byName.ContainsKey($owner)) { throw "GENERATED references unknown test '$owner'" }
            $byName[$owner].GeneratedPrograms += [pscustomobject][ordered]@{
                Name     = $parts[2].Trim()
                Language = $parts[3].Trim()
                Flag     = $parts[4].Trim()
            }
        } else {
            throw "Unknown manifest directive '$tag': $line"
        }
    }
} else {
    foreach ($file in (Get-ChildItem -LiteralPath $scriptDir -Filter '*_test.cpp' -File | Sort-Object Name)) {
        $name = [IO.Path]::GetFileNameWithoutExtension($file.Name)
        $kind = if ($name -like '*_live_test') { 'LIVE_TEST' } elseif ($name -like '*_ui_test' -or $name -eq 'release_workbench_test') { 'INTEGRATION_TEST' } else { 'TEST' }
        $records.Add([pscustomobject][ordered]@{
            Kind              = $kind
            Name              = $name
            Dependencies      = ''
            TimeoutSeconds    = $defaultTimeouts[$kind]
            GeneratedPrograms = @()
        })
    }
}

if ($PassThru) {
    $records.ToArray()
} else {
    Write-Host "Validated $($records.Count) test declarations."
}
