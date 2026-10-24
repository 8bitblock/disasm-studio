<#
.SYNOPSIS
    Look up one canonical task route; source snippets are explicitly opt-in.
.DESCRIPTION
    Defaults to links, current source locations and starting tests. -IncludeContracts
    returns the complete declared unique section union or fails its byte budget;
    links inside those sections are conditional further reads, not auto-expanded.
    -SourceExcerpts adds bounded location aids, never complete method bodies.
    -LoadedRootSha256 omits AGENTS.md only when the caller has already loaded
    those exact raw file bytes. The full dependency budget remains enforced.
#>
[CmdletBinding()]
param([string]$Task, [switch]$List, [switch]$Ownership, [switch]$IncludeContracts,
      [switch]$SourceExcerpts, [int]$LinesPerSnippet=12, [switch]$AsJson,
      [string]$LoadedRootSha256)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ContextRoutes.ps1')
$root=Split-Path -Parent $PSScriptRoot
$routes=@(Get-DsContextRoutes $root)
if ($List) {
    if ($Task -or $Ownership -or $IncludeContracts -or $SourceExcerpts -or $PSBoundParameters.ContainsKey('LinesPerSnippet') -or $PSBoundParameters.ContainsKey('LoadedRootSha256')) { throw '-List cannot be combined with task selection.' }
    if ($AsJson) { $routes | Select-Object Id,Task | ConvertTo-Json -Depth 4 }
    else { $routes | ForEach-Object { "$($_.Id) : $($_.Task)" } }
    return
}
if (!$SourceExcerpts -and $PSBoundParameters.ContainsKey('LinesPerSnippet')) { throw '-LinesPerSnippet requires -SourceExcerpts.' }
$route=Select-DsContextRoute $routes $Task
$selection=Get-DsContextSelection $root $route -Ownership:$Ownership
$alreadyLoaded=@()
$deliveredInputs=@($selection.Inputs)
if ($PSBoundParameters.ContainsKey('LoadedRootSha256')) {
    if ($LoadedRootSha256 -notmatch '^[0-9a-fA-F]{64}$') { throw '-LoadedRootSha256 requires an exact 64-digit SHA256 of already loaded AGENTS.md bytes.' }
    $rootInput=@($selection.Inputs | Where-Object Path -CEQ 'AGENTS.md')
    if ($rootInput.Count -ne 1 -or $rootInput[0].Sha256 -ine $LoadedRootSha256) {
        throw 'Already loaded AGENTS.md hash does not match the current root instructions. Reload them before omitting their text.'
    }
    $alreadyLoaded=@([pscustomobject]@{ Path='AGENTS.md'; Sha256=$rootInput[0].Sha256
        Bytes=$rootInput[0].Bytes; Lines=$rootInput[0].Lines; Reason='Caller supplied the exact hash of already loaded root instructions' })
    $deliveredInputs=@($selection.Inputs | Where-Object Path -CNE 'AGENTS.md')
}
$deliveredBytes=0; $deliveredLines=0
foreach ($input in $deliveredInputs) { $deliveredBytes+=$input.Bytes; $deliveredLines+=$input.Lines }
$methods=@(Get-DsContextMethods $root $route)
$excerpts=@()
if ($SourceExcerpts) { $excerpts=@(Get-DsContextExcerpts $methods $LinesPerSnippet) }
$contracts=@()
if ($IncludeContracts) { $contracts=@($deliveredInputs) }
$links=@($deliveredInputs | ForEach-Object {
    $input=$_
    foreach ($range in $input.Ranges) { [pscustomobject]@{ Path=$input.Path; First=$range.First; Last=$range.Last
        Link="$($input.AbsolutePath.Replace('\','/')):$($range.First)" } }
})
$output=[pscustomobject]@{ Task=$route.Id; Caption=$route.Task; Source=$route.Source; Tests=$route.Tests
    Links=$links; Methods=@($methods | Select-Object Path,AbsolutePath,Method,Line,Sha256); UniqueBytes=$deliveredBytes; UniqueLines=$deliveredLines
    DeclaredUniqueBytes=$selection.UniqueBytes; DeclaredUniqueLines=$selection.UniqueLines; AlreadyLoaded=$alreadyLoaded
    Metric='Normalized UTF-8 bytes/lines; not token or billing measurement'; Ownership=[bool]$Ownership
    SourceExcerpts=@($excerpts); Contracts=@($contracts) }
if ($AsJson) { $output | ConvertTo-Json -Depth 10; return }
"Task: $($route.Task) [$($route.Id)]"
"Source: $($route.Source)"
foreach ($method in $methods) { "[$($method.Method)](<$($method.AbsolutePath.Replace('\','/')):$($method.Line)>)" }
"Starting tests: $($route.Tests -join ', ')"
foreach ($link in $links) { "[$($link.Path):$($link.First)-$($link.Last)](<$($link.Link)>)" }
"Declared unique context: $($selection.UniqueBytes) normalized UTF-8 bytes / $($selection.UniqueLines) lines; not tokens."
foreach ($loaded in $alreadyLoaded) { "Already loaded: $($loaded.Path) (SHA256 $($loaded.Sha256)); additional context: $deliveredBytes bytes / $deliveredLines lines. Full dependency budget still checked." }
if (!$Ownership) { 'For image/job/publication boundaries, add -Ownership. Follow conditional requirements when the scope crosses their boundary.' }
foreach ($excerpt in $excerpts) { "Source location excerpt (not the method body): $($excerpt.Path):$($excerpt.First)-$($excerpt.Last)"; $excerpt.Text }
if ($SourceExcerpts -and !$methods.Count) { 'This route has no explicitly checked method pairs; use its scoped source hints. No guessed excerpts were emitted.' }
if ($IncludeContracts) {
    foreach ($input in $deliveredInputs) { "Context: $($input.Path) (complete selected ranges)"; $input.Text }
}
