<#
.SYNOPSIS
    Check canonical task contracts, tests and conservative source/method definitions.
.DESCRIPTION
    -SourceRoot checks private docs against their intended source checkout.
    This bounded textual signature check is not a C++ parser or runtime proof.
#>
[CmdletBinding()]
param([string]$SourceRoot, [switch]$PassThru)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ContextRoutes.ps1')
$root=Split-Path -Parent $PSScriptRoot
if (!$SourceRoot) { $SourceRoot=$root }
$evidence=[Collections.Generic.List[object]]::new()
foreach ($route in @(Get-DsContextRoutes $root)) {
    $null=Get-DsContextSelection $root $route
    foreach ($method in @(Get-DsContextMethods $SourceRoot $route)) { $evidence.Add($method) }
}
if (!$evidence.Count) { throw 'Task routes contain no checked source/method entries.' }
Write-Host "Task routes: $($evidence.Count) named method definitions checked (bounded textual signatures); contracts and tests resolved."
if ($PassThru) { $evidence.ToArray() }
