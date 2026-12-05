[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [string]$BundleDirectory
)
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in param defaults.
if (!$BundleDirectory) { $BundleDirectory = Join-Path $PSScriptRoot '../build/managed-adapter/3.2.0-1092' }
$imagePath = (Resolve-Path -LiteralPath $Executable).Path
$names = @('dbgshim.dll', 'ManagedPart.dll', 'Microsoft.CodeAnalysis.CSharp.dll',
    'Microsoft.CodeAnalysis.CSharp.Scripting.dll', 'Microsoft.CodeAnalysis.dll',
    'Microsoft.CodeAnalysis.Scripting.dll', 'netcoredbg.exe',
    'NETCOREDBG-LICENSE.txt', 'DOTNET-LICENSE.txt', 'ROSLYN-LICENSE.txt')
if (!('DisasmStudioManagedResource.Native' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace DisasmStudioManagedResource {
    public static class Native {
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        public static extern IntPtr LoadLibraryExW(string path, IntPtr file, uint flags);
        [DllImport("kernel32.dll")] public static extern bool FreeLibrary(IntPtr module);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode)]
        public static extern IntPtr FindResourceW(IntPtr module, IntPtr name, IntPtr type);
        [DllImport("kernel32.dll")] public static extern uint SizeofResource(IntPtr module, IntPtr resource);
        [DllImport("kernel32.dll")] public static extern IntPtr LoadResource(IntPtr module, IntPtr resource);
        [DllImport("kernel32.dll")] public static extern IntPtr LockResource(IntPtr resource);
    }
}
'@
}
$module = [DisasmStudioManagedResource.Native]::LoadLibraryExW($imagePath, [IntPtr]::Zero, 0x22)
if ($module -eq [IntPtr]::Zero) { throw "Cannot inspect resources: $imagePath" }
try {
    for ($index = 0; $index -lt $names.Count; $index++) {
        $name = $names[$index]
        $file = Join-Path $BundleDirectory $name
        $expected = Get-Item -LiteralPath $file
        $resource = [DisasmStudioManagedResource.Native]::FindResourceW($module, [IntPtr](30200 + $index), [IntPtr]10)
        if ($resource -eq [IntPtr]::Zero) { throw "Missing bundled managed debugger resource: $name" }
        $length = [DisasmStudioManagedResource.Native]::SizeofResource($module, $resource)
        if ($length -lt 1 -or $length -gt 32MB -or $length -ne $expected.Length) { throw "Invalid/stale managed debugger resource size: $name" }
        $loaded = [DisasmStudioManagedResource.Native]::LoadResource($module, $resource)
        $pointer = [DisasmStudioManagedResource.Native]::LockResource($loaded)
        if ($pointer -eq [IntPtr]::Zero) { throw "Cannot read resource: $name" }
        $bytes = [byte[]]::new($length)
        [Runtime.InteropServices.Marshal]::Copy($pointer, $bytes, 0, $length)
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $actual = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '') } finally { $sha.Dispose() }
        if ($actual -ne (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash) { throw "Stale managed debugger resource: $name" }
    }
    Write-Host "Managed debugger resources verified: $($names.Count) files, netcoredbg 3.2.0-1092."
} finally { [void][DisasmStudioManagedResource.Native]::FreeLibrary($module) }
