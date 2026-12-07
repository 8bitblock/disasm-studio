# Verify embedded NetCoreDbg RCDATA resources (30200..30209) in DisasmStudio.exe match the pinned package manifest.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Executable,
    [string]$CacheDir
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($CacheDir)) {
    $CacheDir = Join-Path $repo 'build\int\managed-debugger\netcoredbg-3.2.0-1092-win64'
}

$exePath = [IO.Path]::GetFullPath($Executable)
if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
    throw "Executable not found for managed debugger resource verification: $exePath"
}

$manifestPath = Join-Path ([IO.Path]::GetFullPath($CacheDir)) 'manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw "Managed debugger manifest not found: $manifestPath"
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json

if (-not ('DsPeResourceReader' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class DsPeResourceReader {
    private const uint LOAD_LIBRARY_AS_DATAFILE = 0x00000002;
    private const uint LOAD_LIBRARY_AS_IMAGE_RESOURCE = 0x00000020;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibraryExW(string lpLibFileName, IntPtr hFile, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeLibrary(IntPtr hLibModule);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr FindResourceW(IntPtr hModule, IntPtr lpName, IntPtr lpType);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint SizeofResource(IntPtr hModule, IntPtr hResInfo);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LoadResource(IntPtr hModule, IntPtr hResInfo);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LockResource(IntPtr hResData);

    public static byte[] ReadRcData(string imagePath, int resourceId) {
        IntPtr mod = LoadLibraryExW(imagePath, IntPtr.Zero, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        if (mod == IntPtr.Zero) {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "LoadLibraryExW failed for " + imagePath);
        }
        try {
            IntPtr res = FindResourceW(mod, (IntPtr)resourceId, (IntPtr)10);
            if (res == IntPtr.Zero) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Missing RCDATA resource ID " + resourceId);
            }
            uint size = SizeofResource(mod, res);
            IntPtr loaded = LoadResource(mod, res);
            IntPtr ptr = loaded != IntPtr.Zero ? LockResource(loaded) : IntPtr.Zero;
            if (ptr == IntPtr.Zero || size == 0 || size > 32u * 1024u * 1024u) {
                throw new InvalidOperationException("Invalid RCDATA payload for resource ID " + resourceId);
            }
            byte[] data = new byte[size];
            Marshal.Copy(ptr, data, 0, (int)size);
            return data;
        } finally {
            FreeLibrary(mod);
        }
    }
}
'@
}

$sha = [Security.Cryptography.SHA256]::Create()
try {
    foreach ($entry in $manifest.files) {
        $bytes = [DsPeResourceReader]::ReadRcData($exePath, [int]$entry.id)
        if ($bytes.LongLength -ne [int64]$entry.length) {
            throw "Embedded resource $($entry.id) ($($entry.name)) length $($bytes.LongLength) != expected $($entry.length)."
        }
        $digest = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '')
        if ($digest -ine [string]$entry.sha256) {
            throw "Embedded resource $($entry.id) ($($entry.name)) SHA-256 $digest != expected $($entry.sha256)."
        }
    }
} finally {
    $sha.Dispose()
}

Write-Host "Verified $($manifest.files.Count) embedded managed debugger resources in $exePath."
