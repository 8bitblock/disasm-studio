# Validate the single source inventory and the headers crossing library boundaries.
[CmdletBinding()]
param([switch]$PassThru, [string]$SourceRoot)
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in param defaults.
if (!$SourceRoot) { $SourceRoot = Split-Path -Parent $PSScriptRoot }
$repo = [IO.Path]::GetFullPath($SourceRoot).TrimEnd([char[]]'\/')
[xml]$inventory = Get-Content -LiteralPath (Join-Path $repo 'DisasmStudio.sources.props') -Raw
$items = @($inventory.Project.ItemGroup.DsRuntimeSource)
$known = @('Foundation', 'WindowsServices', 'Ui')
$registered = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$objectNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$includes = @{}
$seenByComponent = @{}
foreach ($component in $known) {
    $seenByComponent[$component] = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
}
$nativeHeaders = @('windows.h','windef.h','winbase.h','winnt.h','winternl.h','dbghelp.h','psapi.h','tlhelp32.h','winsock.h','winsock2.h','ws2tcpip.h','wininet.h','winhttp.h','iphlpapi.h','evntrace.h','tdh.h','shlobj.h','shellapi.h','intrin.h','d3d11.h','dxgi.h')
function Test-ComponentHeaders {
    param([string]$Path, [string]$Component, [Collections.Generic.HashSet[string]]$Seen, [string]$Owner)
    if (!$Seen.Add($Path)) { return }
    if (!$includes.ContainsKey($Path)) {
        $includes[$Path] = @([regex]::Matches([IO.File]::ReadAllText($Path), '(?m)^\s*#\s*include\s*[<"]([^>"]+)[>"]') | ForEach-Object { $_.Groups[1].Value })
    }
    foreach ($include in $includes[$Path]) {
        $lower = $include.ToLowerInvariant()
        if ($Component -eq 'Foundation' -and $lower -in $nativeHeaders) { throw "$Owner crosses the Foundation/native boundary through ${Path}: $include" }
        if ($Component -ne 'Ui' -and $lower -match '(^|/)imgui') { throw "$Owner crosses the renderer boundary through ${Path}: $include" }
        $candidate = [IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $Path) $include))
        if (!(Test-Path -LiteralPath $candidate -PathType Leaf)) { $candidate = [IO.Path]::GetFullPath((Join-Path (Join-Path $repo 'src') $include)) }
        if (!(Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        if (!$candidate.StartsWith($repo + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $relative = $candidate.Substring($repo.Length + 1).Replace('\','/')
        if ($Component -ne 'Ui' -and ($relative -match '^src/(Ui|Tabs)/' -or $relative -eq 'src/App.h')) { throw "$Owner includes UI-owned header $relative through $Path" }
        Test-ComponentHeaders $candidate $Component $Seen $Owner
    }
}
foreach ($item in $items) {
    $source = [string]$item.Include
    if ([string]$item.Component -notin $known) { throw "Declare a library component for $source (Foundation, WindowsServices or Ui)." }
    if (!$registered.Add($source.Replace('/','\'))) { throw "Duplicate production source: $source" }
    if (!$objectNames.Add([IO.Path]::GetFileNameWithoutExtension($source))) { throw "Production object basename must be unique across runtime archives: $source" }
    $path = Join-Path $repo $source
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing production source: $source" }
    Test-ComponentHeaders $path ([string]$item.Component) $seenByComponent[[string]$item.Component] $source
}
foreach ($file in Get-ChildItem -LiteralPath (Join-Path $repo 'src') -File -Recurse -Filter '*.cpp') {
    $relative = $file.FullName.Substring($repo.Length + 1).Replace('/','\')
    if ($relative -eq 'src\main.cpp' -or $relative.StartsWith('src\GameMakerHelper\')) { continue }
    if (!$registered.Contains($relative)) { throw "Production source is absent from DisasmStudio.sources.props: $relative" }
}
Write-Host ("Production source boundaries OK: {0} sources ({1})." -f $items.Count, (($items | Group-Object Component | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', '))
if ($PassThru) { $items }
