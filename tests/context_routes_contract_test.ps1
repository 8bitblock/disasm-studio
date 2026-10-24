<#
.SYNOPSIS
    Verify task-context lookup, precise section unions and bounded refusal behavior.
.DESCRIPTION
    Uses disposable text/source fixtures. Does not build or execute the application.
    All output, including failed fixtures, is retained in a unique test directory.
#>
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'tools/ContextRoutes.ps1')
if (!$OutputRoot) { $OutputRoot=Join-Path $root 'build/Tests/context-routes-contract' }
$run=Join-Path $OutputRoot ([guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $run
$checks=[Collections.Generic.List[string]]::new()
function Assert-Context([bool]$Condition,[string]$Name) {
    if (!$Condition) { throw "Contract failed: $Name" }
    $checks.Add($Name)
}
function Refuse-Context([scriptblock]$Action,[string]$Pattern,[string]$Name) {
    $errorMessage=''; $unexpected=@()
    try { $unexpected=@(& $Action) } catch { $errorMessage=$_.Exception.Message }
    Assert-Context ($errorMessage -match $Pattern) "$Name (refused with expected reason)"
    Assert-Context ($unexpected.Count -eq 0) "$Name (no partial success output)"
}
function Write-Context([string]$Path,[string]$Value) {
    $null=New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force
    [IO.File]::WriteAllText($Path,$Value,[Text.UTF8Encoding]::new($false))
}
$routes=@(Get-DsContextRoutes $root)
$methodCount=0
foreach ($route in $routes) {
    $selection=Get-DsContextSelection $root $route -Ownership
    $methods=@(Get-DsContextMethods $root $route); $methodCount+=$methods.Count
    Assert-Context ($selection.UniqueBytes -le (Get-DsContextPolicy).MaximumUniqueBytes) "bounded current route $($route.Id)"
}
Assert-Context ($methodCount -gt 0) 'current routes contain checked source definitions'
$loader=Select-DsContextRoute $routes 'loaders-raw-mappings-metadata'
$register=Select-DsContextRoute $routes 'execution-registers-thread-control'
$static=Select-DsContextRoute $routes 'static-decompile-requests-and-display'
$strict=Get-DsContextSelection $root (Select-DsContextRoute $routes 'strict-typed-presentation-and-writers')
$general=Get-DsContextSelection $root (Select-DsContextRoute $routes 'general-typed-producers')
Assert-Context (($strict.Inputs.Text -join "`n") -match 'Strict typed presentation' -and ($strict.Inputs.Text -join "`n") -notmatch '## General typed producer migration|## LIVE request and display ownership') 'strict producer route excludes unrelated general and LIVE owner sections'
Assert-Context (($general.Inputs.Text -join "`n") -match '## General typed producer migration' -and ($general.Inputs.Text -join "`n") -notmatch '### Strict typed presentation|## Static request and display ownership') 'general producer route excludes unrelated strict and static controller sections'
Assert-Context ((Select-DsContextRoute $routes $loader.Task).Id -ceq $loader.Id) 'exact caption matches canonical task ID'
Refuse-Context { Select-DsContextRoute $routes 'register' } 'one match' 'ambiguous task'
Refuse-Context { Select-DsContextRoute $routes 'does-not-exist' } 'one match' 'unknown task'
Refuse-Context { Select-DsContextRoute $routes '' } 'Specify a task' 'empty task'

$single=Get-DsContextSelection $root $loader
$duplicate=$loader.PSObject.Copy(); $duplicate.Contracts=@($loader.Contracts)+@($loader.Contracts)
$dedup=Get-DsContextSelection $root $duplicate
Assert-Context ($single.UniqueBytes -eq $dedup.UniqueBytes -and $single.UniqueLines -eq $dedup.UniqueLines) 'shared dependencies count once'
$listing=Select-DsContextRoute $routes 'listing-topology-rows-and-selection'
$parent=$listing.PSObject.Copy(); $parent.Contracts=@('contracts/analysis.md#background-analysis-and-export')
$parentSelection=Get-DsContextSelection $root $parent
$parent.Contracts+=@('contracts/analysis.md#selected-instruction-ownership')
$overlap=Get-DsContextSelection $root $parent
Assert-Context ($parentSelection.UniqueBytes -eq $overlap.UniqueBytes) 'parent and child section overlap counts once'
Assert-Context ($single.WholeSelectedFileBytes -gt $single.UniqueBytes) 'whole-file measure remains distinct from section measure'
$owned=Get-DsContextSelection $root $loader -Ownership
$ownerBytes=(Get-DsContextSelection $root $loader -Ownership).Inputs | Where-Object Path -eq 'docs/current/OWNERSHIP.md' | Select-Object -ExpandProperty Bytes
Assert-Context ($owned.UniqueBytes -eq $single.UniqueBytes+$ownerBytes) 'conditional ownership dependency is explicit and charged once'

$tool=Join-Path $root 'tools/get_task_context.ps1'
$plain=(& $tool -Task $loader.Id) -join "`n"
Assert-Context ([Text.Encoding]::UTF8.GetByteCount($plain) -lt 4096) 'default lookup is smaller than 4 KiB for representative loader'
Assert-Context ($plain -notmatch 'Source location excerpt|void BinaryFile|bool BinaryFile') 'default lookup does not emit source bodies'
Assert-Context ($plain -match '\]\(<[A-Za-z]:/[^>]+:\d+>\)') 'Windows file links use absolute forward-slash targets protected for spaces'
$defaultJson=(& $tool -Task $loader.Id -AsJson) | ConvertFrom-Json
Assert-Context ($defaultJson.SourceExcerpts.Count -eq 0 -and $defaultJson.Contracts.Count -eq 0 -and !$defaultJson.Methods[0].PSObject.Properties['Evidence']) 'default JSON contains locations without implicit source or contract text'
$json=(& $tool -Task $loader.Id -SourceExcerpts -IncludeContracts -AsJson) | ConvertFrom-Json
Assert-Context ($json.SourceExcerpts.Count -eq 2 -and $json.Contracts.Count -gt 0) 'explicit excerpts and complete declared contracts are available'
Assert-Context (@($json.SourceExcerpts | Where-Object { !$_.LocationOnly -or $_.Last-$_.First+1 -gt 12 }).Count -eq 0) 'source excerpts are labeled and individually capped'
Assert-Context ($json.Contracts.Text -join "`n" -match 'Before running checks') 'opt-in contracts include verification obligations'
$rootHash=(Get-FileHash -LiteralPath (Join-Path $root 'AGENTS.md') -Algorithm SHA256).Hash
$loaded=(& $tool -Task $loader.Id -IncludeContracts -AsJson -LoadedRootSha256 $rootHash) | ConvertFrom-Json
Assert-Context ($loaded.AlreadyLoaded.Count -eq 1 -and $loaded.AlreadyLoaded[0].Sha256 -ieq $rootHash) 'root omission records the exact already loaded identity'
Assert-Context (@($loaded.Contracts | Where-Object Path -CEQ 'AGENTS.md').Count -eq 0 -and @($loaded.Links | Where-Object Path -CEQ 'AGENTS.md').Count -eq 0) 'root omission removes only the duplicate text and its retrieval link'
Assert-Context ($loaded.UniqueBytes+$loaded.AlreadyLoaded[0].Bytes -eq $json.UniqueBytes -and $loaded.DeclaredUniqueBytes -eq $json.UniqueBytes) 'omission accounts for delivered bytes separately from the full required budget'
Assert-Context (($loaded.Contracts | Where-Object Path -CNE 'AGENTS.md' | ConvertTo-Json -Depth 9 -Compress) -ceq ($json.Contracts | Where-Object Path -CNE 'AGENTS.md' | ConvertTo-Json -Depth 9 -Compress)) 'omission preserves every other contract byte and range'
Assert-Context ($defaultJson.AlreadyLoaded.Count -eq 0 -and @($json.Contracts | Where-Object Path -CEQ 'AGENTS.md').Count -eq 1) 'default lookup still includes root obligations'
Refuse-Context { & $tool -Task $loader.Id -LoadedRootSha256 '' } '64-digit SHA256' 'empty loaded-root hash'
Refuse-Context { & $tool -Task $loader.Id -LoadedRootSha256 'hash' } '64-digit SHA256' 'malformed loaded-root hash'
Refuse-Context { & $tool -Task $loader.Id -LoadedRootSha256 ('0'*64) } 'does not match' 'stale loaded-root hash'
Refuse-Context { & $tool -List -LoadedRootSha256 $rootHash } 'cannot be combined' 'loaded-root option with list'
Refuse-Context { & $tool -List -Task $loader.Id } 'cannot be combined' 'list and task conflict'
Refuse-Context { & $tool -List -LinesPerSnippet 2 } 'cannot be combined' 'list and source option conflict'
Refuse-Context { & $tool -Task $loader.Id -LinesPerSnippet 2 } 'requires -SourceExcerpts' 'unused source option'
Refuse-Context { & $tool -Task $loader.Id -SourceExcerpts -LinesPerSnippet 25 } '1..24' 'per-snippet line overflow'
$save=Select-DsContextRoute $routes 'owned-saves-and-image-transitions'
Refuse-Context { & $tool -Task $save.Id -SourceExcerpts -LinesPerSnippet 24 } 'Total source excerpt budget' 'aggregate excerpt line overflow'
$excerpt=Join-Path $run 'long-source.cpp'; Write-Context $excerpt ('x'*9000)
$fakeMethod=[pscustomobject]@{AbsolutePath=$excerpt;Path='long-source.cpp';Method='Fixture::run';Line=1;Sha256='fixture'}
Refuse-Context { Get-DsContextExcerpts @($fakeMethod) 1 } 'Total source excerpt budget' 'aggregate excerpt byte overflow'

# Fixture copies only the dependencies selected by the current route, then changes
# one input at a time. No original source or documentation is changed.
$fixture=Join-Path $run 'fixture'
foreach ($input in $single.Inputs) {
    $dst=Join-Path $fixture $input.Path; $null=New-Item -ItemType Directory -Path (Split-Path -Parent $dst) -Force
    Copy-Item -LiteralPath $input.AbsolutePath -Destination $dst
}
Write-Context (Join-Path $fixture 'tests/tests.manifest') (Get-DsContextText (Join-Path $root 'tests/tests.manifest'))
$mapPath=Join-Path $fixture 'docs/current/SOURCE_MAP.md'; $mapOriginal=Get-DsContextText $mapPath
Write-Context $mapPath ($mapOriginal+"`n"+$loader.Row+"`n")
Refuse-Context { Get-DsContextRoutes $fixture } 'Duplicate/empty task ID' 'duplicate route ID'
Write-Context $mapPath ($mapOriginal.Replace($loader.Contracts[0],'broken contract'))
Refuse-Context { Get-DsContextRoutes $fixture } 'malformed contract link' 'malformed link cannot silently drop obligations'
Write-Context $mapPath $mapOriginal
$missing=$loader.PSObject.Copy(); $missing.Contracts=@('contracts/image-loading.md#missing-anchor')
Refuse-Context { Get-DsContextSelection $fixture $missing } 'Missing context anchor' 'missing contract anchor'
$missing.Contracts=@('contracts/image-loading.md#IMAGE-loading-and-assembly')
Refuse-Context { Get-DsContextSelection $fixture $missing } 'Missing context anchor' 'anchor case mismatch'
$missing.Contracts=@('contracts/not-present.md')
Refuse-Context { Get-DsContextSelection $fixture $missing } 'Missing context input' 'missing contract file'
$missing.Tests=@('unregistered_context_test')
Refuse-Context { Get-DsContextSelection $fixture $missing } 'undeclared test' 'undeclared starting test'
$missing.Tests=@('absent_context_test.ps1')
Refuse-Context { Get-DsContextSelection $fixture $missing } 'Missing context input' 'missing script starting test'
Refuse-Context { Get-DsContextSection $fixture '../../../outside.md' } 'escapes checkout' 'escaping dependency'
Refuse-Context { Get-DsContextSection $fixture '%2e%2e/%2e%2e/%2e%2e/outside.md' } 'escapes checkout' 'encoded escaping dependency'
Refuse-Context { Get-DsContextSection $fixture 'C:/outside.md' } 'Unsafe context path' 'absolute dependency'
Refuse-Context { Get-DsContextSection $fixture 'https://example.com/rules.md' } 'Unsafe context path' 'remote dependency'
Refuse-Context { Get-DsContextSection $fixture 'contracts/image-loading.md#' } 'Empty context anchor' 'empty anchor'

$leaf=Join-Path $fixture 'docs/current/contracts/image-loading.md'; $leafOriginal=Get-DsContextText $leaf
Write-Context $leaf ($leafOriginal+"`n"+('large obligation '*4000))
Refuse-Context { Get-DsContextSelection $fixture $loader } 'unique dependency budget exceeded' 'oversized dependency union'
Write-Context $leaf $leafOriginal
$sectionFile=Join-Path $fixture 'docs/current/section.md'
Write-Context $sectionFile @'
# Fixture
## Parent
parent
### Child
child
```text
## Hidden heading
```
## Sibling
sibling
<a id="explicit"></a>
## Explicit owner
tail
## Sibling
duplicate heading
'@
$section=Get-DsContextSection $fixture 'section.md#parent'
Assert-Context ($section.First -eq 2 -and $section.Last -eq 8) 'section ends before sibling, including nested child and fenced heading'
$section=Get-DsContextSection $fixture 'section.md#explicit'
Assert-Context ($section.First -eq 11 -and $section.Last -eq 13) 'explicit compatibility anchor selects its following heading'
$section=Get-DsContextSection $fixture 'section.md#sibling-1'
Assert-Context ($section.First -eq 14) 'duplicate heading suffix matches Markdown'
Write-Context $sectionFile "# Fixture`n<a id=`"duplicate`"></a>`n<a id=`"duplicate`"></a>`n## Next`n"
Refuse-Context { Get-DsContextSection $fixture 'section.md#duplicate' } 'Duplicate explicit' 'ambiguous explicit anchor'
Write-Context $sectionFile "# Fixture`n<a id=`"loose`"></a>`nintervening obligation`n## Next`n"
Refuse-Context { Get-DsContextSection $fixture 'section.md#loose' } 'immediately precede' 'loose anchor cannot omit intervening obligations'
Write-Context $sectionFile @'
# Fixture
## Parent
````text
```inner
## Hidden
```
````
## Sibling
'@
$section=Get-DsContextSection $fixture 'section.md#parent'
Assert-Context ($section.First -eq 2 -and $section.Last -eq 7) 'shorter inner fence does not expose hidden headings'

$sourcePath=Join-Path $fixture 'src/Core/Fixture.cpp'
Write-Context $sourcePath "bool Fixture::run(int value) const noexcept { return value != 0; }`n"
$sourceRoute=$loader.PSObject.Copy(); $sourceRoute.Source='`src/Core/Fixture.cpp`: `Fixture::run`'
$methods=@(Get-DsContextMethods $fixture $sourceRoute)
Assert-Context ($methods.Count -eq 1 -and $methods[0].Line -eq 1) 'real qualified source definition is located'
foreach ($source in @('// bool Fixture::run(int value) { return true; }','const char* text = "bool Fixture::run(int value) {";',
                     'bool Fixture::run(int value);','return Fixture::run(value);','auto Fixture::run(int value) -> bool { return true; }')) {
    Write-Context $sourcePath $source
    Refuse-Context { Get-DsContextMethods $fixture $sourceRoute } 'definition is absent' "non-definition or unsupported signature: $source"
}
$sourceRoute.Source='`src/Core/Fixture.cpp`: `run`'
Refuse-Context { Get-DsContextMethods $fixture $sourceRoute } 'must be qualified' 'unqualified method'
$sourceRoute.Source='`src/Core/Fixture.cpp`: Fixture::run'
Refuse-Context { Get-DsContextMethods $fixture $sourceRoute } 'Malformed explicit' 'malformed source method pair'

$measures=@(& (Join-Path $root 'tools/measure_context_routes.ps1') -Task @($loader.Id,$register.Id,$static.Id) -PassThru)
Assert-Context ($measures.Count -eq 6) 'tracked representative scenarios include explicit ownership variants'
Assert-Context (@($measures.Inputs | Where-Object { $_.Sha256 -notmatch '^[0-9a-f]{64}$' -or !$_.Ranges.Count }).Count -eq 0) 'measurements retain exact input hashes and selectors'
$receipt=[ordered]@{ Passed=$true; PowerShell=$PSVersionTable.PSVersion.ToString(); Checks=$checks.Count; Names=$checks.ToArray()
    ApplicationExecution=$false; Metric='Normalized UTF-8 bytes and lines, not token savings'; Scenarios=$measures }
$receipt | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $run 'contract.json') -Encoding UTF8
Write-Host "Context route contract passed: $($checks.Count) checks. Evidence: $run"
