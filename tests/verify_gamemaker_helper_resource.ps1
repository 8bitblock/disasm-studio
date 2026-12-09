# Verify that IDR_GML_HELPER (30101 RCDATA) embedded in DisasmStudio.exe matches GameMakerHelper.dll byte-for-byte.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$HelperDll
)

$ErrorActionPreference = 'Stop'
$exePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Executable)
$dllPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($HelperDll)
if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) { throw "Executable not found: $exePath" }
if (-not (Test-Path -LiteralPath $dllPath -PathType Leaf)) { throw "Helper DLL not found: $dllPath" }

if (-not ('DsResourceVerifier.NativeResources' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
namespace DsResourceVerifier {
    public static class NativeResources {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr LoadLibraryExW(string lpFileName, IntPtr hFile, uint dwFlags);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FreeLibrary(IntPtr hModule);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr FindResourceW(IntPtr hModule, IntPtr lpName, IntPtr lpType);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint SizeofResource(IntPtr hModule, IntPtr hResInfo);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LoadResource(IntPtr hModule, IntPtr hResInfo);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LockResource(IntPtr hResData);

        public static byte[] ReadRcData(string path, int resourceId) {
            const uint LOAD_LIBRARY_AS_DATAFILE = 0x00000002;
            const uint LOAD_LIBRARY_AS_IMAGE_RESOURCE = 0x00000020;
            IntPtr mod = LoadLibraryExW(path, IntPtr.Zero, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
            if (mod == IntPtr.Zero) throw new InvalidOperationException("LoadLibraryExW failed: " + Marshal.GetLastWin32Error());
            try {
                IntPtr res = FindResourceW(mod, (IntPtr)resourceId, (IntPtr)10);
                if (res == IntPtr.Zero) return null;
                uint size = SizeofResource(mod, res);
                IntPtr loaded = LoadResource(mod, res);
                IntPtr ptr = loaded != IntPtr.Zero ? LockResource(loaded) : IntPtr.Zero;
                if (ptr == IntPtr.Zero || size == 0) return Array.Empty<byte>();
                byte[] bytes = new byte[size];
                Marshal.Copy(ptr, bytes, 0, (int)size);
                return bytes;
            } finally {
                FreeLibrary(mod);
            }
        }
    }
}
"@
}

$embedded = [DsResourceVerifier.NativeResources]::ReadRcData($exePath, 30101)
if ($null -eq $embedded -or $embedded.Length -eq 0) {
    throw "IDR_GML_HELPER (30101) RCDATA resource is missing from '$exePath'."
}
$dllBytes = [IO.File]::ReadAllBytes($dllPath)
$sha = [Security.Cryptography.SHA256]::Create()
try {
    $embeddedHash = ([BitConverter]::ToString($sha.ComputeHash($embedded))).Replace('-', '').ToLowerInvariant()
    $dllHash = ([BitConverter]::ToString($sha.ComputeHash($dllBytes))).Replace('-', '').ToLowerInvariant()
} finally {
    $sha.Dispose()
}
if ($embedded.Length -ne $dllBytes.Length -or $embeddedHash -cne $dllHash) {
    throw "Embedded GameMakerHelper resource ($embeddedHash) is stale compared to '$dllPath' ($dllHash)."
}
Write-Host "Verified embedded IDR_GML_HELPER ($dllHash) in $exePath."
