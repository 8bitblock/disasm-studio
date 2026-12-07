# Verify embedded IDR_GML_HELPER (30101, RT_RCDATA=10) in DisasmStudio.exe matches the built GameMakerHelper.dll byte-for-byte.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Executable,
    [Parameter(Mandatory)]
    [string]$HelperDll
)

$ErrorActionPreference = 'Stop'
$exePath = [IO.Path]::GetFullPath($Executable)
$dllPath = [IO.Path]::GetFullPath($HelperDll)

if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
    throw "Executable not found for GameMaker helper resource verification: $exePath"
}
if (-not (Test-Path -LiteralPath $dllPath -PathType Leaf)) {
    throw "GameMakerHelper.dll not found for resource freshness verification: $dllPath"
}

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

$expectedLength = (Get-Item -LiteralPath $dllPath).Length
$expectedHash = (Get-FileHash -LiteralPath $dllPath -Algorithm SHA256).Hash
$embeddedBytes = [DsPeResourceReader]::ReadRcData($exePath, 30101)

if ($embeddedBytes.LongLength -ne $expectedLength) {
    throw "Embedded GameMakerHelper resource length ($($embeddedBytes.LongLength)) does not match '$dllPath' ($expectedLength)."
}

$sha = [Security.Cryptography.SHA256]::Create()
try {
    $actualHash = [BitConverter]::ToString($sha.ComputeHash($embeddedBytes)).Replace('-', '')
} finally {
    $sha.Dispose()
}

if ($actualHash -ine $expectedHash) {
    throw "Embedded GameMakerHelper SHA-256 ($actualHash) is stale compared to '$dllPath' ($expectedHash)."
}

Write-Host "Verified embedded GameMakerHelper.dll freshness ($expectedLength bytes, SHA-256 $actualHash)."
