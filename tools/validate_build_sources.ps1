# Validate canonical DisasmStudio.sources.props registration, unique object names,
# and transitive header component boundaries (Foundation -> WindowsServices -> Ui).
[CmdletBinding()]
param(
    [string]$SourceRoot,
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
if (-not $SourceRoot) {
    $scriptDir = $PSScriptRoot
    if (-not $scriptDir) { $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
    $SourceRoot = Split-Path -Parent $scriptDir
}
$root = [IO.Path]::GetFullPath($SourceRoot).TrimEnd([char[]]'\/')
$propsPath = Join-Path $root 'DisasmStudio.sources.props'
if (-not (Test-Path -LiteralPath $propsPath -PathType Leaf)) {
    throw "Source inventory not found: $propsPath"
}

[xml]$xml = [IO.File]::ReadAllText($propsPath)
$ns = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
$ns.AddNamespace('msb', 'http://schemas.microsoft.com/developer/msbuild/2003')
$nodes = $xml.SelectNodes('//msb:DsRuntimeSource', $ns)

$validComponents = @('Foundation', 'WindowsServices', 'Ui')
$records = [Collections.Generic.List[object]]::new()
$declaredRelPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$objectBasenames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

foreach ($node in $nodes) {
    $includeRaw = $node.GetAttribute('Include')
    $component = $node.GetAttribute('Component')
    if ([string]::IsNullOrWhiteSpace($includeRaw)) {
        throw 'DsRuntimeSource item is missing Include.'
    }
    if ($component -notin $validComponents) {
        throw "DsRuntimeSource '$includeRaw': Declare a library component (Foundation, WindowsServices, or Ui), got '$component'."
    }
    $normalized = $includeRaw.Replace('/', '\')
    $fullPath = Join-Path $root $normalized
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw "Declared runtime source does not exist: $normalized"
    }
    if (-not $declaredRelPaths.Add($normalized)) {
        throw "Duplicate DsRuntimeSource entry: $normalized"
    }
    $basename = [IO.Path]::GetFileNameWithoutExtension($normalized)
    if (-not $objectBasenames.Add($basename)) {
        throw "Runtime source '$normalized': object basename must be unique ('$basename.obj')."
    }
    $records.Add([pscustomobject][ordered]@{
        Include   = $normalized
        Component = $component
        FullPath  = [IO.Path]::GetFullPath($fullPath)
    })
}

$srcDir = Join-Path $root 'src'
if (Test-Path -LiteralPath $srcDir -PathType Container) {
    $allSources = Get-ChildItem -LiteralPath $srcDir -Recurse -File | Where-Object {
        $_.Extension -in @('.cpp', '.c')
    }
    foreach ($file in $allSources) {
        $rel = $file.FullName.Substring($root.Length).TrimStart('\', '/').Replace('/', '\')
        if ($rel -ieq 'src\main.cpp' -or $rel.StartsWith('src\GameMakerHelper\', [StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
        if (-not $declaredRelPaths.Contains($rel)) {
            throw "Production source '$rel' is absent from DisasmStudio.sources.props."
        }
    }
}

$nativeHeaders = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($h in @(
    'windows.h', 'windowsx.h', 'winternl.h', 'winnt.h', 'winbase.h', 'winuser.h',
    'tlhelp32.h', 'dbghelp.h', 'psapi.h', 'winsock2.h', 'ws2tcpip.h', 'iphlpapi.h',
    'sddl.h', 'aclapi.h', 'shlobj.h', 'shellapi.h', 'objbase.h', 'comdef.h',
    'd3d11.h', 'dxgi.h', 'd3dcompiler.h', 'dwmapi.h'
)) {
    [void]$nativeHeaders.Add($h)
}

$includeCache = @{}
$includeRegex = [regex]'(?m)^\s*#\s*include\s*([<"])([^>"]+)[>"]'

function Get-FileDirectIncludes {
    param([string]$FilePath)
    if ($includeCache.ContainsKey($FilePath)) {
        return $includeCache[$FilePath]
    }
    $list = [Collections.Generic.List[object]]::new()
    if (Test-Path -LiteralPath $FilePath -PathType Leaf) {
        $text = [IO.File]::ReadAllText($FilePath)
        $dir = Split-Path -Parent $FilePath
        foreach ($m in $includeRegex.Matches($text)) {
            $kind = $m.Groups[1].Value
            $spec = $m.Groups[2].Value.Trim()
            $resolved = $null
            if ($kind -eq '"') {
                $cand1 = [IO.Path]::GetFullPath((Join-Path $dir $spec))
                $cand2 = [IO.Path]::GetFullPath((Join-Path $srcDir $spec))
                if (Test-Path -LiteralPath $cand1 -PathType Leaf) { $resolved = $cand1 }
                elseif (Test-Path -LiteralPath $cand2 -PathType Leaf) { $resolved = $cand2 }
            } else {
                $candSrc = [IO.Path]::GetFullPath((Join-Path $srcDir $spec))
                if (Test-Path -LiteralPath $candSrc -PathType Leaf) { $resolved = $candSrc }
            }
            $list.Add([pscustomobject]@{
                Spec     = $spec
                Leaf     = [IO.Path]::GetFileName($spec)
                Resolved = $resolved
            })
        }
    }
    $includeCache[$FilePath] = $list
    return $list
}

$srcPrefix = ([IO.Path]::GetFullPath($srcDir)).TrimEnd([char[]]'\/') + [IO.Path]::DirectorySeparatorChar

foreach ($rec in $records) {
    if ($rec.Component -eq 'Ui') { continue }
    $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $queue = [Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($rec.FullPath)
    [void]$visited.Add($rec.FullPath)

    while ($queue.Count -gt 0) {
        $current = $queue.Dequeue()
        foreach ($inc in (Get-FileDirectIncludes $current)) {
            $leafLower = $inc.Leaf.ToLowerInvariant()
            if ($leafLower -eq 'imgui.h' -or $leafLower -eq 'imgui_internal.h' -or $leafLower.StartsWith('imgui_impl_')) {
                throw "$($rec.Include) ($($rec.Component)) includes '$($inc.Spec)', violating the renderer boundary."
            }
            if ($rec.Component -eq 'Foundation' -and $nativeHeaders.Contains($inc.Leaf)) {
                throw "$($rec.Include) (Foundation) includes '$($inc.Spec)', violating the Foundation/native boundary."
            }
            if ($inc.Resolved -and $inc.Resolved.StartsWith($srcPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                $relHeader = $inc.Resolved.Substring($root.Length).TrimStart('\', '/').Replace('/', '\')
                if ($relHeader.StartsWith('src\Ui\', [StringComparison]::OrdinalIgnoreCase) -or
                    $relHeader.StartsWith('src\Tabs\', [StringComparison]::OrdinalIgnoreCase) -or
                    $relHeader -ieq 'src\App.h') {
                    throw "$($rec.Include) ($($rec.Component)) includes UI-owned header '$relHeader'."
                }
                if ($visited.Add($inc.Resolved)) {
                    $queue.Enqueue($inc.Resolved)
                }
            }
        }
    }
}

if ($PassThru) {
    $records.ToArray()
} else {
    $byComp = $records | Group-Object Component
    $summary = ($byComp | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', '
    Write-Host "Validated $($records.Count) runtime sources ($summary)."
}
