<#
.SYNOPSIS
    Measure and bound unique declared documentation dependencies for canonical tasks.
.DESCRIPTION
    All routes are checked by default, both with and without conditional ownership.
    -Task selects representative tasks using the same IDs as get_task_context.ps1.
    Whole-selected-file and section-union bytes are separate current-snapshot metrics.
    Each input includes exact raw SHA256 and selected ranges. These are declared
    retrieval scenarios, not observed agent sessions, tokens or billing savings.
#>
[CmdletBinding()]
param([string[]]$Task, [switch]$PassThru)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ContextRoutes.ps1')
$root=Split-Path -Parent $PSScriptRoot
$routes=@(Get-DsContextRoutes $root)
if ($Task) { $routes=@($Task | ForEach-Object { Select-DsContextRoute $routes $_ }) }
$result=[Collections.Generic.List[object]]::new()
foreach ($route in $routes) {
    foreach ($ownership in @($false,$true)) {
        $selection=Get-DsContextSelection $root $route -Ownership:$ownership
        # Text is for opt-in lookup, not needed in a reproducible measurement receipt.
        foreach ($input in $selection.Inputs) { $input.PSObject.Properties.Remove('Text') }
        $result.Add($selection)
    }
}
if ($PassThru) { $result.ToArray() }
else {
    $result | Select-Object Task,Ownership,UniqueBytes,UniqueLines,WholeSelectedFileBytes,MaximumUniqueBytes | Format-Table -AutoSize
    'Normalized UTF-8 bytes/lines, with LF after each selected line. Shared/overlapping lines count once. Not tokens or billing.'
}
