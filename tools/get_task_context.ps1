# Parse docs/current/SOURCE_MAP.md task routes for developer lookup (`-List` or `-Task <id>`).
[CmdletBinding()]
param(
    [string]$Task,
    [switch]$List
)

$ErrorActionPreference = 'Stop'
$scriptDir = $PSScriptRoot
if (-not $scriptDir) { $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$repoRoot = Split-Path -Parent $scriptDir
$mapPath = Join-Path $repoRoot 'docs\current\SOURCE_MAP.md'
if (-not (Test-Path -LiteralPath $mapPath -PathType Leaf)) {
    throw "Canonical source map not found: $mapPath"
}

$lines = Get-Content -LiteralPath $mapPath
if ($List -or -not $Task) {
    foreach ($line in $lines) {
        if ($line -match '^\|' -or $line -match '^##') {
            Write-Output $line
        }
    }
    exit 0
}

$matched = $false
foreach ($line in $lines) {
    if ($line.IndexOf($Task, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        Write-Output $line
        $matched = $true
    }
}
if (-not $matched) {
    throw "No task route matched '$Task' in docs/current/SOURCE_MAP.md."
}
