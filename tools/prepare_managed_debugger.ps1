# Prepare the pinned official NetCoreDbg 3.2.0-1092 Windows x64 package and emit
# ManagedDebuggerResource.rc (resource IDs 30200..30209, RCDATA).
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ResourceFile,
    [string]$CacheDirectory
)

$ErrorActionPreference = 'Stop'
$scriptDir = $PSScriptRoot
if (-not $scriptDir) { $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$repoRoot = Split-Path -Parent $scriptDir

if (-not $CacheDirectory) {
    $CacheDirectory = Join-Path $repoRoot 'build\int\ManagedDebuggerPackage\netcoredbg-3.2.0-1092'
}
$cacheRoot = [IO.Path]::GetFullPath($CacheDirectory)
[IO.Directory]::CreateDirectory($cacheRoot) | Out-Null

$archiveUrl = 'https://github.com/Samsung/netcoredbg/releases/download/3.2.0-1092/netcoredbg-win64.zip'
$archiveSha256 = '3c410a45fa502415203a94fcb88654af65bf8e3dac158a5527a722e7a6b9274a'

$binaryInventory = [ordered]@{
    'dbgshim.dll'                                 = '4b5d67e6325322e863e5edee33d2f94b83ef1178885824b65c57f7917d4970f3'
    'ManagedPart.dll'                             = 'bf6c824357cded65cc6dc0a2467104a835b1f79274e742c0655c263bc906efee'
    'Microsoft.CodeAnalysis.CSharp.dll'           = 'e9cc57c55a95146f98b55dd46fdd881b4be48925e3773ef4aa5ac622b76903a6'
    'Microsoft.CodeAnalysis.CSharp.Scripting.dll' = '64050c89e7bf7905f6c7ec9eb1594dcea5fbbd2868341f9ef99b58e9dea01605'
    'Microsoft.CodeAnalysis.dll'                  = '97553a05b1f8aad2f29349f0fc7893ceb6dd199bd769d3e1092839957c7c0cdb'
    'Microsoft.CodeAnalysis.Scripting.dll'        = '066f1d39b5e211e343c8c79f374438884b1684fa27dc8c29a9000f88615bf764'
    'netcoredbg.exe'                              = '23fc802866a03c5aa02484937d61ecbccf0ca731718d1840b0871f153340a823'
}

$extractDir = Join-Path $cacheRoot 'files'
[IO.Directory]::CreateDirectory($extractDir) | Out-Null

$needExtract = $false
foreach ($entry in $binaryInventory.GetEnumerator()) {
    $candidate = Join-Path $extractDir $entry.Key
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        $needExtract = $true
        break
    }
    $actual = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -cne $entry.Value) {
        $needExtract = $true
        break
    }
}

if ($needExtract) {
    $zipPath = Join-Path $cacheRoot 'netcoredbg-win64.zip'
    if (-not (Test-Path -LiteralPath $zipPath -PathType Leaf) -or
        ((Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $archiveSha256)) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $archiveUrl -OutFile $zipPath -UseBasicParsing
    }
    $downloadedHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($downloadedHash -cne $archiveSha256) {
        throw "NetCoreDbg archive SHA-256 mismatch: expected $archiveSha256, got $downloadedHash"
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        foreach ($entry in $binaryInventory.GetEnumerator()) {
            $zipEntry = $zip.GetEntry("netcoredbg/$($entry.Key)")
            if (-not $zipEntry) {
                throw "Missing expected NetCoreDbg archive entry: netcoredbg/$($entry.Key)"
            }
            $dest = Join-Path $extractDir $entry.Key
            $inStream = $zipEntry.Open()
            try {
                $outStream = [IO.File]::Open($dest, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
                try { $inStream.CopyTo($outStream) } finally { $outStream.Dispose() }
            } finally {
                $inStream.Dispose()
            }
            $actual = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actual -cne $entry.Value) {
                throw "Extracted '$($entry.Key)' SHA-256 mismatch: expected $($entry.Value), got $actual"
            }
        }
    } finally {
        $zip.Dispose()
    }
}

$utf8NoBom = [Text.UTF8Encoding]::new($false)
$licenses = [ordered]@{
    'NETCOREDBG-LICENSE.txt' = @"
NetCoreDbg (https://github.com/Samsung/netcoredbg)
Copyright (c) 2017-2025 Samsung Electronics Co., Ltd.
Licensed under the MIT License.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
"@
    'DOTNET-LICENSE.txt' = @"
.NET Runtime / dbgshim (https://github.com/dotnet/runtime)
Copyright (c) .NET Foundation and Contributors
Licensed under the MIT License.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
"@
    'ROSLYN-LICENSE.txt' = @"
.NET Compiler Platform ("Roslyn") (https://github.com/dotnet/roslyn)
Copyright (c) .NET Foundation and Contributors
Licensed under the MIT License.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
"@
}

foreach ($lic in $licenses.GetEnumerator()) {
    $licPath = Join-Path $extractDir $lic.Key
    [IO.File]::WriteAllText($licPath, $lic.Value.Replace("`r`n", "`n"), $utf8NoBom)
}

# Fixed order MUST match Names[] in src/Core/ManagedDebuggerPackage.cpp (30200..30209).
$orderedNames = @(
    'dbgshim.dll',
    'ManagedPart.dll',
    'Microsoft.CodeAnalysis.CSharp.dll',
    'Microsoft.CodeAnalysis.CSharp.Scripting.dll',
    'Microsoft.CodeAnalysis.dll',
    'Microsoft.CodeAnalysis.Scripting.dll',
    'netcoredbg.exe',
    'NETCOREDBG-LICENSE.txt',
    'DOTNET-LICENSE.txt',
    'ROSLYN-LICENSE.txt'
)

$rcLines = [Collections.Generic.List[string]]::new()
$rcLines.Add('// Auto-generated by tools/prepare_managed_debugger.ps1 (NetCoreDbg 3.2.0-1092)')
for ($i = 0; $i -lt $orderedNames.Count; $i++) {
    $itemPath = Join-Path $extractDir $orderedNames[$i]
    if (-not (Test-Path -LiteralPath $itemPath -PathType Leaf)) {
        throw "Missing managed debugger resource input: $itemPath"
    }
    $hash = (Get-FileHash -LiteralPath $itemPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $escaped = $itemPath.Replace('\', '/')
    $id = 30200 + $i
    $rcLines.Add("// $($orderedNames[$i]) SHA256 $hash")
    $rcLines.Add("$id RCDATA `"$escaped`"")
}

$rcFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ResourceFile)
[IO.Directory]::CreateDirectory((Split-Path -Parent $rcFull)) | Out-Null
$content = ($rcLines -join "`r`n") + "`r`n"
if (-not (Test-Path -LiteralPath $rcFull -PathType Leaf) -or ([IO.File]::ReadAllText($rcFull) -cne $content)) {
    [IO.File]::WriteAllText($rcFull, $content, $utf8NoBom)
}
