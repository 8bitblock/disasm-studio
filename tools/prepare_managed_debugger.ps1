# Prepare pinned NetCoreDbg 3.2.0-1092 x64 resources and emit ManagedDebuggerResource.rc.
# Must remain in step with src/Core/ManagedDebuggerPackage.cpp (resource IDs 30200..30209, RT_RCDATA=10).
[CmdletBinding()]
param(
    [string]$ResourceFile,
    [string]$CacheDir,
    [string]$ArchivePath
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($CacheDir)) {
    $CacheDir = Join-Path $repo 'build\int\managed-debugger\netcoredbg-3.2.0-1092-win64'
}
$CacheDir = [IO.Path]::GetFullPath($CacheDir)
if ([string]::IsNullOrWhiteSpace($ResourceFile)) {
    $ResourceFile = Join-Path $CacheDir 'ManagedDebuggerResource.rc'
}
$ResourceFile = [IO.Path]::GetFullPath($ResourceFile)

$pinnedVersion = '3.2.0-1092'
$pinnedUrl = 'https://github.com/Samsung/netcoredbg/releases/download/3.2.0-1092/netcoredbg-win64.zip'
$pinnedArchiveSha256 = '3C410A45FA502415203A94FCB88654AF65BF8E3DAC158A5527A722E7A6B9274A'

$fixedNames = @(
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

$licenseTexts = @{
    'NETCOREDBG-LICENSE.txt' = @'
MIT License

Copyright (c) 2017-2024 Samsung Electronics Co., Ltd.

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
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
'@
    'DOTNET-LICENSE.txt' = @'
The MIT License (MIT)

Copyright (c) .NET Foundation and Contributors

All rights reserved.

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
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
'@
    'ROSLYN-LICENSE.txt' = @'
The MIT License (MIT)

Copyright (c) .NET Foundation and Contributors

All rights reserved.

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
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
'@
}

$payloadDir = Join-Path $CacheDir 'payload'
$manifestPath = Join-Path $CacheDir 'manifest.json'
$cachedZip = Join-Path $CacheDir 'netcoredbg-win64.zip'
$utf8NoBom = New-Object Text.UTF8Encoding($false)

[IO.Directory]::CreateDirectory($payloadDir) | Out-Null

$cacheValid = $false
if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
    try {
        $existing = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
        if ($existing.archiveSha256 -ieq $pinnedArchiveSha256 -and @($existing.files).Count -eq $fixedNames.Count) {
            $allMatch = $true
            for ($i = 0; $i -lt $fixedNames.Count; $i++) {
                $rec = $existing.files[$i]
                $expectedPath = Join-Path $payloadDir $fixedNames[$i]
                if ($rec.name -cne $fixedNames[$i] -or $rec.id -ne (30200 + $i) -or
                    -not (Test-Path -LiteralPath $expectedPath -PathType Leaf) -or
                    (Get-FileHash -LiteralPath $expectedPath -Algorithm SHA256).Hash -ine $rec.sha256) {
                    $allMatch = $false
                    break
                }
            }
            $cacheValid = $allMatch
        }
    } catch {
        $cacheValid = $false
    }
}

if (-not $cacheValid) {
    $sourceZip = $ArchivePath
    if ([string]::IsNullOrWhiteSpace($sourceZip)) {
        $sourceZip = [Environment]::GetEnvironmentVariable('DS_NETCOREDBG_ZIP')
    }
    if (-not [string]::IsNullOrWhiteSpace($sourceZip)) {
        if (-not (Test-Path -LiteralPath $sourceZip -PathType Leaf)) {
            throw "Explicit NetCoreDbg archive was not found: $sourceZip"
        }
        if ([IO.Path]::GetFullPath($sourceZip) -ine [IO.Path]::GetFullPath($cachedZip)) {
            Copy-Item -LiteralPath $sourceZip -Destination $cachedZip -Force
        }
    } elseif (-not (Test-Path -LiteralPath $cachedZip -PathType Leaf) -or
              (Get-FileHash -LiteralPath $cachedZip -Algorithm SHA256).Hash -ine $pinnedArchiveSha256) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $tmpZip = Join-Path $CacheDir ('download-' + [Guid]::NewGuid().ToString('N') + '.zip')
        try {
            Write-Host "Downloading pinned NetCoreDbg $pinnedVersion archive..."
            Invoke-WebRequest -Uri $pinnedUrl -OutFile $tmpZip -UseBasicParsing
            $dlHash = (Get-FileHash -LiteralPath $tmpZip -Algorithm SHA256).Hash
            if ($dlHash -ine $pinnedArchiveSha256) {
                throw "NetCoreDbg archive SHA-256 mismatch: expected $pinnedArchiveSha256, got $dlHash."
            }
            Move-Item -LiteralPath $tmpZip -Destination $cachedZip -Force
        } finally {
            if (Test-Path -LiteralPath $tmpZip) { Remove-Item -LiteralPath $tmpZip -Force -ErrorAction SilentlyContinue }
        }
    }

    $zipHash = (Get-FileHash -LiteralPath $cachedZip -Algorithm SHA256).Hash
    if ($zipHash -ine $pinnedArchiveSha256) {
        throw "NetCoreDbg archive SHA-256 mismatch at '$cachedZip': expected $pinnedArchiveSha256, got $zipHash."
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($cachedZip)
    try {
        $entriesByLeaf = @{}
        foreach ($entry in $archive.Entries) {
            if ([string]::IsNullOrEmpty($entry.Name)) { continue }
            $fullEntryName = $entry.FullName -replace '\\', '/'
            if ($fullEntryName -match '^(?:netcoredbg/)?([^/]+)$') {
                $entriesByLeaf[$Matches[1]] = $entry
            }
        }

        for ($i = 0; $i -lt $fixedNames.Count; $i++) {
            $name = $fixedNames[$i]
            $destFile = Join-Path $payloadDir $name
            if ($entriesByLeaf.ContainsKey($name)) {
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entriesByLeaf[$name], $destFile, $true)
            } elseif ($licenseTexts.ContainsKey($name)) {
                [IO.File]::WriteAllText($destFile, ($licenseTexts[$name] -replace "`r?`n", "`r`n"), $utf8NoBom)
            } else {
                throw "Required managed debugger file '$name' was not found in NetCoreDbg $pinnedVersion archive."
            }

            $size = (Get-Item -LiteralPath $destFile).Length
            if ($size -le 0 -or $size -gt 33554432) {
                throw "Prepared managed debugger file '$name' has invalid size ($size bytes)."
            }
        }
    } finally {
        $archive.Dispose()
    }

    $manifestRecords = @()
    for ($i = 0; $i -lt $fixedNames.Count; $i++) {
        $name = $fixedNames[$i]
        $destFile = Join-Path $payloadDir $name
        $item = Get-Item -LiteralPath $destFile
        $manifestRecords += [ordered]@{
            id     = 30200 + $i
            name   = $name
            length = $item.Length
            sha256 = (Get-FileHash -LiteralPath $destFile -Algorithm SHA256).Hash
        }
    }
    $manifestObj = [ordered]@{
        version       = $pinnedVersion
        archiveUrl    = $pinnedUrl
        archiveSha256 = $pinnedArchiveSha256
        files         = $manifestRecords
    }
    [IO.File]::WriteAllText($manifestPath, ($manifestObj | ConvertTo-Json -Depth 5), $utf8NoBom)
}

$rcLines = [Collections.Generic.List[string]]::new()
$rcLines.Add("// Managed debugger resources: NetCoreDbg $pinnedVersion ($pinnedArchiveSha256)")
for ($i = 0; $i -lt $fixedNames.Count; $i++) {
    $id = 30200 + $i
    $escapedPath = (Join-Path $payloadDir $fixedNames[$i]).Replace('\', '/')
    $rcLines.Add("$id RCDATA `"$escapedPath`"")
}
$rcContent = ($rcLines -join [Environment]::NewLine) + [Environment]::NewLine

[IO.Directory]::CreateDirectory((Split-Path -Parent $ResourceFile)) | Out-Null
$writeRc = $true
if (Test-Path -LiteralPath $ResourceFile -PathType Leaf) {
    if ([IO.File]::ReadAllText($ResourceFile, $utf8NoBom) -ceq $rcContent) {
        $writeRc = $false
    }
}
if ($writeRc) {
    [IO.File]::WriteAllText($ResourceFile, $rcContent, $utf8NoBom)
}
