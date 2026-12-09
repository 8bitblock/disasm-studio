# Validate active documentation entrypoint budgets and DisasmStudio.sources.props consistency.
[CmdletBinding()]
param(
    [switch]$Check
)

$ErrorActionPreference = 'Stop'
$scriptDir = $PSScriptRoot
if (-not $scriptDir) { $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$repoRoot = Split-Path -Parent $scriptDir

$agentsPath = Join-Path $repoRoot 'AGENTS.md'
if (-not (Test-Path -LiteralPath $agentsPath -PathType Leaf)) {
    throw "Missing AGENTS.md: $agentsPath"
}
$agentsBytes = (Get-Item -LiteralPath $agentsPath).Length
if ($agentsBytes -gt 8192) {
    throw "AGENTS.md exceeds 8 KiB instruction entrypoint budget ($agentsBytes bytes)."
}

foreach ($required in @(
    'docs\current\INDEX.md',
    'docs\current\SOURCE_MAP.md',
    'docs\current\OWNERSHIP.md',
    'docs\current\VALIDATION.md',
    'docs\BUILD_AND_TEST_TARGETS.md'
)) {
    $full = Join-Path $repoRoot $required
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "Required active contract document is missing: $required"
    }
}

& (Join-Path $scriptDir 'validate_build_sources.ps1') -SourceRoot $repoRoot | Out-Null
Write-Host "Documentation and source-map checks passed (AGENTS.md = $agentsBytes bytes)."
