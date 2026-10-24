# Optional installed-toolchain corpus verification. Extracts three real runtime
# objects and verifies a stripped linked PE through BinaryFile + LibraryCode.
# No fixture machine code or linked DLL is executed by this script.
[CmdletBinding()]
param(
    [string]$VisualStudioPath,
    [string]$ToolsetVersion = '14.44.35207',
    [string]$WindowsSdkVersion = '10.0.26100.0',
    [string]$OutputRoot
)
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
if (!$VisualStudioPath) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    $VisualStudioPath = & $vswhere -latest -version '[17.0,18.0)' -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
}
if (!$VisualStudioPath) { throw 'Visual Studio 2022 with the C++ workload is required.' }
$toolRoot = Join-Path $VisualStudioPath "VC/Tools/MSVC/$ToolsetVersion"
$tools = Join-Path $toolRoot 'bin/Hostx64/x64'
$vcruntime = Join-Path $toolRoot 'lib/x64/libvcruntime.lib'
$ucrt = Join-Path ${env:ProgramFiles(x86)} "Windows Kits/10/Lib/$WindowsSdkVersion/ucrt/x64/libucrt.lib"
if (!(Test-Path -LiteralPath $vcruntime) -or !(Test-Path -LiteralPath $ucrt)) {
    throw 'The requested installed static runtime libraries are unavailable; this optional test does not install toolchains.'
}
$taskOutput = if ($OutputRoot) { [IO.Path]::GetFullPath($OutputRoot) }
              else { Join-Path $taskRoot 'build/library-code-msvc/verification' }
[IO.Directory]::CreateDirectory($taskOutput) | Out-Null
$objects = @()
$sources = @()
foreach ($routine in @('memcmp', 'strlen', 'strcmp')) {
    $archive = if ($routine -eq 'memcmp') { $vcruntime } else { $ucrt }
    $member = & (Join-Path $tools 'lib.exe') /nologo /list $archive |
        Where-Object { $_ -match ('\\' + $routine + '\.obj$') } | Select-Object -First 1
    if (!$member) { throw "Missing $routine object in $archive" }
    $object = Join-Path $taskOutput "$routine.obj"
    & (Join-Path $tools 'lib.exe') /nologo "/extract:$member" "/out:$object" $archive
    if ($LASTEXITCODE) { throw "Failed to extract $routine" }
    & (Join-Path $tools 'dumpbin.exe') /nologo /headers /symbols /relocations $object |
        Set-Content -LiteralPath (Join-Path $taskOutput "$routine-info.txt")
    if ($LASTEXITCODE) { throw "Failed to inspect $routine" }
    & (Join-Path $tools 'dumpbin.exe') /nologo /disasm $object |
        Set-Content -LiteralPath (Join-Path $taskOutput "$routine-asm.txt")
    if ($LASTEXITCODE) { throw "Failed to disassemble $routine" }
    $objects += $object
    $sources += [ordered]@{ routine = $routine; archive = $archive; member = $member;
        archiveSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash;
        objectSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $object).Hash }
}
$fixture = Join-Path $taskOutput 'msvc-library-stripped.dll'
$map = Join-Path $taskOutput 'msvc-library-stripped.map'
& (Join-Path $tools 'link.exe') /nologo /dll /noentry /nodefaultlib /debug:none /brepro /opt:ref /opt:noicf /include:memcmp /include:strlen /include:strcmp "/out:$fixture" "/map:$map" @objects
if ($LASTEXITCODE) { throw 'Stripped fixture link failed.' }
$verifier = Join-Path $taskOutput 'verify.cpp'
@'
#include "Core/BinaryFile.h"
#include "Core/LibraryCode.h"
#include <cstdio>
#include <cstring>
#include <set>
#include <span>
#include <string>
#include <vector>
int main(int argc, char** argv) {
    ds::BinaryFile file;
    if (argc != 2 || !file.load(argv[1])) return 1;
    if (!file.exports().empty() || file.runtimeFunctions().size() != 3) return 2;
    const auto& bytes = file.bytes();
    uint32_t pe = 0, symbolOffset = 0, symbolCount = 0;
    if (bytes.size() < 64) return 3;
    std::memcpy(&pe, bytes.data() + 0x3c, 4);
    if (pe > bytes.size() || bytes.size() - pe < 24) return 3;
    std::memcpy(&symbolOffset, bytes.data() + pe + 12, 4);
    std::memcpy(&symbolCount, bytes.data() + pe + 16, 4);
    if (symbolOffset || symbolCount) return 4;
    const auto& catalog = ds::BuiltinLibraryCodeCatalog();
    if (!catalog.errors().empty()) return 5;
    std::set<std::string> observed;
    for (const auto& function : file.runtimeFunctions()) {
        if (!function.rangeValid || function.endVA <= function.beginVA) return 6;
        const auto length = static_cast<size_t>(function.endVA - function.beginVA);
        size_t available = 0;
        const auto* body = file.ptrFromVA(function.beginVA, available);
        if (!body || available < length) return 7;
        auto match = catalog.match(ds::Arch::X64, std::span(body, length), length, true);
        if (!match.matched() || match.sourceHash.empty()) return 8;
        observed.insert(match.functionName);
        std::printf("0x%llX %zu bytes -> %s [%s]\n",
            static_cast<unsigned long long>(function.beginVA), length,
            match.functionName.c_str(), match.variant.c_str());
        std::vector<uint8_t> patched(body, body + length);
        patched[length / 2] ^= 1;
        if (catalog.match(ds::Arch::X64, patched, length, true).matched()) return 9;
    }
    if (observed != std::set<std::string>{"memcmp", "strlen", "strcmp"}) return 10;
    std::puts("Real stripped MSVC/UCRT fixture: 3 exact identifications; patched bodies rejected.");
    return 0;
}
'@ | Set-Content -LiteralPath $verifier -Encoding UTF8
$vcvars = Join-Path $VisualStudioPath 'VC/Auxiliary/Build/vcvars64.bat'
$environmentLines = & $env:ComSpec /d /c ('call "' + $vcvars + '" -vcvars_ver=' + $ToolsetVersion + ' >nul && set')
if ($LASTEXITCODE) { throw 'Toolchain environment setup failed.' }
foreach ($line in $environmentLines) {
    if ($line -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process') }
}
$executable = Join-Path $taskOutput 'verify.exe'
$units = @('LibraryCode.cpp', 'BinaryFile.cpp', 'JvmClass.cpp', 'GameMakerArchive.cpp') |
    ForEach-Object { Join-Path $taskRoot "src/Core/$_" }
& (Join-Path $tools 'cl.exe') /nologo /std:c++20 /EHsc /MT /W4 /I (Join-Path $taskRoot 'src') $verifier @units "/Fo$taskOutput/" "/Fe$executable" *> (Join-Path $taskOutput 'verify-build.log')
if ($LASTEXITCODE) { Get-Content -LiteralPath (Join-Path $taskOutput 'verify-build.log'); throw 'Verifier compilation failed.' }
& $executable $fixture | Tee-Object -FilePath (Join-Path $taskOutput 'verify-run.log')
if ($LASTEXITCODE) { throw "Verifier failed with status $LASTEXITCODE" }
[ordered]@{ sources = $sources; fixtureSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $fixture).Hash; passed = $true } |
    ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $taskOutput 'provenance.json')
Write-Host "Corpus verification artifacts: $taskOutput"
