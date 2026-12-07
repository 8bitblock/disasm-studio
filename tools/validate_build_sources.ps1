# Validate canonical runtime source ownership, unique object basenames, and transitive include boundaries.
[CmdletBinding()]
param(
    [string]$SourceRoot,
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($SourceRoot)) {
    $SourceRoot = Split-Path -Parent $PSScriptRoot
}
$root = [IO.Path]::GetFullPath($SourceRoot).TrimEnd([char[]]'\/')

$propsPath = Join-Path $root 'DisasmStudio.sources.props'
if (-not (Test-Path -LiteralPath $propsPath -PathType Leaf)) {
    throw "Canonical source inventory not found: $propsPath"
}

$srcDir = Join-Path $root 'src'
if (-not (Test-Path -LiteralPath $srcDir -PathType Container)) {
    throw "Source directory not found: $srcDir"
}

[xml]$xml = Get-Content -LiteralPath $propsPath -Raw
$validComponents = @('Foundation', 'WindowsServices', 'Ui')
$records = [Collections.Generic.List[object]]::new()
$declaredRelPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$objectBasenames = @{}

$nsNodes = $xml.SelectNodes('//*[local-name()="DsRuntimeSource"]')
foreach ($node in $nsNodes) {
    $incAttr = [string]$node.GetAttribute('Include')
    $compAttr = [string]$node.GetAttribute('Component')
    if ([string]::IsNullOrWhiteSpace($incAttr)) {
        throw 'DisasmStudio.sources.props contains a DsRuntimeSource entry with an empty Include.'
    }
    if ($compAttr -notin $validComponents) {
        throw "$($incAttr): Declare a library component (Foundation, WindowsServices, or Ui)."
    }

    $normalizedRel = ($incAttr -replace '/', '\').TrimStart('\')
    $fullFile = Join-Path $root ($normalizedRel -replace '\\', [IO.Path]::DirectorySeparatorChar)
    if (-not (Test-Path -LiteralPath $fullFile -PathType Leaf)) {
        throw "Declared DsRuntimeSource does not exist on disk: $normalizedRel"
    }

    if (-not $declaredRelPaths.Add($normalizedRel)) {
        throw "Duplicate DsRuntimeSource path in DisasmStudio.sources.props: $normalizedRel"
    }

    $baseName = [IO.Path]::GetFileNameWithoutExtension($normalizedRel)
    $baseKey = $baseName.ToLowerInvariant()
    if ($objectBasenames.ContainsKey($baseKey)) {
        throw "Duplicate archive member '$baseName.obj' ('$($objectBasenames[$baseKey])' vs '$normalizedRel'): object basename must be unique."
    }
    $objectBasenames[$baseKey] = $normalizedRel

    $records.Add([pscustomobject]@{
        Include   = $normalizedRel
        Component = $compAttr
        FullPath  = [IO.Path]::GetFullPath($fullFile)
    })
}

# Every runtime translation unit under src/ (except main.cpp and GameMakerHelper/*) must be registered.
$allSourceFiles = Get-ChildItem -LiteralPath $srcDir -Recurse -File | Where-Object {
    $_.Extension -in @('.cpp', '.c')
}
foreach ($file in $allSourceFiles) {
    $rel = $file.FullName.Substring($root.Length).TrimStart([char[]]'\/') -replace '/', '\'
    if ($rel -ieq 'src\main.cpp') { continue }
    if ($rel -imatch '^src\\GameMakerHelper\\') { continue }
    if (-not $declaredRelPaths.Contains($rel)) {
        throw "Unregistered translation unit '$rel' is absent from DisasmStudio.sources.props."
    }
}

$rendererHeaders = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($h in @(
    'imgui.h', 'imgui_internal.h', 'imconfig.h', 'imstb_rectpack.h', 'imstb_textedit.h', 'imstb_truetype.h',
    'imgui_impl_win32.h', 'imgui_impl_dx11.h', 'd3d11.h', 'd3d11_1.h', 'dxgi.h', 'dxgi1_2.h', 'd3dcompiler.h', 'dwmapi.h'
)) { [void]$rendererHeaders.Add($h) }

$nativeWindowsHeaders = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($h in @(
    'windows.h', 'windowsx.h', 'winsock2.h', 'ws2tcpip.h', 'iphlpapi.h', 'tcpestats.h', 'tlhelp32.h',
    'dbghelp.h', 'psapi.h', 'sddl.h', 'aclapi.h', 'bcrypt.h', 'objbase.h', 'shlobj.h', 'shlguid.h',
    'shobjidl.h', 'shellapi.h', 'commdlg.h', 'winioctl.h', 'evntrace.h', 'evntcons.h', 'tchar.h', 'intrin.h'
)) { [void]$nativeWindowsHeaders.Add($h) }

$includeRegex = [regex]::new('^\s*#\s*include\s*["<]([^"<>]+)[">]', [Text.RegularExpressions.RegexOptions]::Multiline)
$parsedIncludesCache = @{}

function Get-FileIncludes {
    param([string]$FilePath)
    if ($parsedIncludesCache.ContainsKey($FilePath)) {
        return $parsedIncludesCache[$FilePath]
    }
    $text = [IO.File]::ReadAllText($FilePath)
    $list = [Collections.Generic.List[string]]::new()
    foreach ($m in $includeRegex.Matches($text)) {
        $list.Add($m.Groups[1].Value.Trim())
    }
    $arr = $list.ToArray()
    $parsedIncludesCache[$FilePath] = $arr
    return $arr
}

function Resolve-LocalHeader {
    param([string]$CurrentFile, [string]$Target)
    $nativeTarget = $Target -replace '[/\\]', [IO.Path]::DirectorySeparatorChar
    $cand1 = [IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $CurrentFile) $nativeTarget))
    if (Test-Path -LiteralPath $cand1 -PathType Leaf) { return $cand1 }
    $cand2 = [IO.Path]::GetFullPath((Join-Path $srcDir $nativeTarget))
    if (Test-Path -LiteralPath $cand2 -PathType Leaf) { return $cand2 }
    return $null
}

function Test-IsUiOwnedHeader {
    param([string]$FullPath)
    if (-not $FullPath.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }
    $rel = ($FullPath.Substring($root.Length).TrimStart([char[]]'\/') -replace '/', '\')
    if ($rel -ieq 'src\App.h') { return $true }
    if ($rel -imatch '^src\\(Ui|Tabs)\\') { return $true }
    return $false
}

foreach ($comp in @('Foundation', 'WindowsServices')) {
    $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $stack = [Collections.Generic.Stack[string]]::new()
    foreach ($rec in $records) {
        if ($rec.Component -eq $comp) {
            $stack.Push($rec.FullPath)
        }
    }

    while ($stack.Count -gt 0) {
        $current = $stack.Pop()
        if (-not $visited.Add($current)) { continue }

        foreach ($inc in (Get-FileIncludes -FilePath $current)) {
            $leaf = [IO.Path]::GetFileName(($inc -replace '\\', '/'))
            $isRenderer = $rendererHeaders.Contains($leaf)
            $isNative = $nativeWindowsHeaders.Contains($leaf)

            if ($comp -eq 'Foundation') {
                if ($isRenderer) {
                    throw "Illegal include '$inc' in '$current': violates Foundation/native boundary and renderer boundary."
                }
                if ($isNative) {
                    throw "Illegal include '$inc' in '$current': violates Foundation/native boundary."
                }
            } elseif ($comp -eq 'WindowsServices') {
                if ($isRenderer) {
                    throw "Illegal include '$inc' in '$current': violates renderer boundary."
                }
            }

            $resolved = Resolve-LocalHeader -CurrentFile $current -Target $inc
            if ($resolved) {
                if (Test-IsUiOwnedHeader -FullPath $resolved) {
                    throw "Illegal include '$inc' in '$current' ($comp): cannot include UI-owned header '$resolved'."
                }
                if (-not $visited.Contains($resolved)) {
                    $stack.Push($resolved)
                }
            }
        }
    }
}

if ($PassThru) {
    foreach ($rec in $records) {
        [pscustomobject]@{
            Include   = $rec.Include
            Component = $rec.Component
        }
    }
}
