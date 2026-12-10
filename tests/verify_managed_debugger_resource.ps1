# Verify that the built executable embeds all 10 pinned NetCoreDbg 3.2.0-1092 RCDATA resources (30200..30209).
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable
)

$ErrorActionPreference = 'Stop'
$exePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Executable)
if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
    throw "Executable not found for managed debugger resource verification: $exePath"
}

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

$expectedBinaryHashes = @{
    30200 = '4b5d67e6325322e863e5edee33d2f94b83ef1178885824b65c57f7917d4970f3'
    30201 = 'bf6c824357cded65cc6dc0a2467104a835b1f79274e742c0655c263bc906efee'
    30202 = 'e9cc57c55a95146f98b55dd46fdd881b4be48925e3773ef4aa5ac622b76903a6'
    30203 = '64050c89e7bf7905f6c7ec9eb1594dcea5fbbd2868341f9ef99b58e9dea01605'
    30204 = '97553a05b1f8aad2f29349f0fc7893ceb6dd199bd769d3e1092839957c7c0cdb'
    30205 = '066f1d39b5e211e343c8c79f374438884b1684fa27dc8c29a9000f88615bf764'
    30206 = '23fc802866a03c5aa02484937d61ecbccf0ca731718d1840b0871f153340a823'
}

$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    for ($id = 30200; $id -le 30209; $id++) {
        $bytes = [DsResourceVerifier.NativeResources]::ReadRcData($exePath, $id)
        if ($null -eq $bytes -or $bytes.Length -eq 0 -or $bytes.Length -gt 32 * 1024 * 1024) {
            throw "Embedded managed debugger RCDATA resource $id is missing or out of bounds in '$exePath'."
        }
        if ($expectedBinaryHashes.ContainsKey($id)) {
            $expected = $expectedBinaryHashes[$id]
            $digest = ([BitConverter]::ToString($sha256.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant()
            if ($digest -cne $expected) {
                throw "Embedded managed debugger resource $id SHA-256 mismatch: expected $expected, got $digest"
            }
        }
    }
} finally {
    $sha256.Dispose()
}
Write-Host "Verified embedded NetCoreDbg resources (30200..30209) in $exePath."
