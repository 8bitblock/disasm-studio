<#
.SYNOPSIS
    Check the exact documented ripgrep discovery forms without loading their contents.
.DESCRIPTION
    Read-only regression for basename ignore rules. Literal multi-root discovery
    previously exposed archived instructions and the generated overview here.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
if (!(Get-Command rg -ErrorAction SilentlyContinue)) {
    throw 'Context discovery validation requires rg on PATH.'
}
$required = @('src', 'tests', 'docs', 'tools', 'docs/history/2026-09-25-context/AGENTS.md',
              'docs/PROJECT_OVERVIEW.md', 'additions.md')
foreach ($relative in $required) {
    if (!(Test-Path -LiteralPath (Join-Path $taskRoot $relative))) {
        throw "Context discovery fixture is missing: $relative"
    }
}
Push-Location $taskRoot
try {
    # Keep these as literal invocations: do not replace them with a splatted path
    # array. The regression is about the actual documented command forms.
    $all = @(rg --files)
    if ($LASTEXITCODE -ne 0) { throw 'rg --files failed.' }
    $docs = @(rg --files docs)
    if ($LASTEXITCODE -ne 0) { throw 'rg --files docs failed.' }
    $scoped = @(rg --files src tests docs tools)
    if ($LASTEXITCODE -ne 0) { throw 'rg --files src tests docs tools failed.' }
    $cases = @(
        @{ Name = 'rg --files'; Paths = $all },
        @{ Name = 'rg --files docs'; Paths = $docs },
        @{ Name = 'rg --files src tests docs tools'; Paths = $scoped }
    )
    foreach ($case in $cases) {
        $leaks = @($case.Paths | Where-Object {
            $_ -match '(^|[\\/])(history|graphify-out)([\\/]|$)' -or
            $_ -match '(^|[\\/])(PROJECT_OVERVIEW|additions)\.md$'
        })
        if ($leaks.Count) { throw "$($case.Name) exposed excluded context: $($leaks -join ', ')" }
        if (!($case.Paths -match '^docs[\\/]current[\\/]SOURCE_MAP\.md$') -or
            !($case.Paths -match '^docs[\\/]current[\\/]contracts[\\/]native-execution\.md$')) {
            throw "$($case.Name) hid current task routes or semantic contracts."
        }
        Write-Host "$($case.Name): $($case.Paths.Count) paths, no archived/generated context."
    }
    foreach ($expected in @('src/Core/Debugger.cpp','tests/tests.manifest','tools/maintain_docs.ps1')) {
        if (!($scoped | Where-Object { $_.Replace('\','/') -ceq $expected })) {
            throw "Scoped discovery hid an active owner: $expected"
        }
    }
    # An explicit history read remains possible and is not permission to load it
    # in ordinary coding context.
    $deliberate = @(rg --files --no-ignore docs/history)
    if ($LASTEXITCODE -ne 0 -or
        !($deliberate -match '2026-09-25-context[\\/]AGENTS\.md$')) {
        throw 'Explicit --no-ignore history discovery is unavailable.'
    }
} finally {
    Pop-Location
}
