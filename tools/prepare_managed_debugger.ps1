<#
.SYNOPSIS
Prepare the pinned private .NET debugger resources for the single app executable.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ResourceFile,
    [string]$CacheDirectory,
    [switch]$Offline
)
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in param defaults.
if (!$CacheDirectory) { $CacheDirectory = Join-Path $PSScriptRoot '../build/managed-adapter' }
$version = '3.2.0-1092'
$digest = '3c410a45fa502415203a94fcb88654af65bf8e3dac158a5527a722e7a6b9274a'
$cache = [IO.Path]::GetFullPath($CacheDirectory)
$resource = [IO.Path]::GetFullPath($ResourceFile)
[IO.Directory]::CreateDirectory($cache) | Out-Null
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($resource)) | Out-Null
$archive = Join-Path $cache 'netcoredbg-win64.zip'
if (!(Test-Path -LiteralPath $archive -PathType Leaf)) {
    if ($Offline) { throw "Pinned netcoredbg archive is missing: $archive" }
    $temporary = Join-Path $cache ('download-' + [Guid]::NewGuid().ToString('N') + '.zip')
    try {
        Invoke-WebRequest "https://github.com/Samsung/netcoredbg/releases/download/$version/netcoredbg-win64.zip" -OutFile $temporary -UseBasicParsing
        if ((Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash -ne $digest) { throw 'Downloaded netcoredbg SHA256 does not match the pinned release.' }
        Move-Item -LiteralPath $temporary -Destination $archive -Force
    } finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
    }
}
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $digest) { throw "Cached netcoredbg SHA256 mismatch: $archive" }
# Read only explicitly named entries from the verified archive. Recheck every
# cached file so modified extraction output cannot silently enter the release.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$bundle = Join-Path $cache $version
[IO.Directory]::CreateDirectory($bundle) | Out-Null
$names = @('dbgshim.dll', 'ManagedPart.dll', 'Microsoft.CodeAnalysis.CSharp.dll',
    'Microsoft.CodeAnalysis.CSharp.Scripting.dll', 'Microsoft.CodeAnalysis.dll',
    'Microsoft.CodeAnalysis.Scripting.dll', 'netcoredbg.exe')
$zip = [IO.Compression.ZipFile]::OpenRead($archive)
try {
    foreach ($name in $names) {
        $entry = $zip.GetEntry("netcoredbg/$name")
        if (!$entry -or $entry.Length -le 0 -or $entry.Length -gt 32MB) { throw "Invalid pinned adapter entry: $name" }
        $memory = [IO.MemoryStream]::new()
        $stream = $entry.Open()
        try { $stream.CopyTo($memory) } finally { $stream.Dispose() }
        $bytes = $memory.ToArray()
        $memory.Dispose()
        $destination = Join-Path $bundle $name
        $same = $false
        if (Test-Path -LiteralPath $destination -PathType Leaf) {
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $expected = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '') } finally { $sha.Dispose() }
            $same = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -eq $expected
        }
        if (!$same) { [IO.File]::WriteAllBytes($destination, $bytes) }
    }
} finally { $zip.Dispose() }
$licenses = @('NETCOREDBG-LICENSE.txt', 'DOTNET-LICENSE.txt', 'ROSLYN-LICENSE.txt')
foreach ($name in $licenses) {
    $source = Join-Path $PSScriptRoot "licenses/$name"
    Copy-Item -LiteralPath $source -Destination (Join-Path $bundle $name) -Force
}
$lines = @("// netcoredbg $version; SHA256 $digest")
$index = 0
foreach ($name in ($names + $licenses)) {
    $file = (Join-Path $bundle $name).Replace('\', '/')
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    $lines += "// $name $hash"
    $lines += "$((30200 + $index)) RCDATA `"$file`""
    $index++
}
$text = ($lines -join "`r`n") + "`r`n"
if (!(Test-Path -LiteralPath $resource) -or [IO.File]::ReadAllText($resource) -ne $text) {
    [IO.File]::WriteAllText($resource, $text, [Text.UTF8Encoding]::new($false))
}
Write-Host "Prepared netcoredbg $version resources (pinned archive verified)."
