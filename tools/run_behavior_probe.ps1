param(
    [Parameter(Mandatory)][string]$Image,
    [Parameter(Mandatory)][string]$Entity,
    [string]$FunctionVA
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$probeRoot = Join-Path $repoRoot 'build\Tests\behavior-probe'
[IO.Directory]::CreateDirectory($probeRoot) | Out-Null
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -version '[17.0,18.0)' -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Visual Studio 2022 C++ tools were not found.' }
$version = (Get-Content -LiteralPath (Join-Path $vs 'VC\Auxiliary\Build\Microsoft.VCToolsVersion.v143.default.txt') -TotalCount 1).Trim()
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
$environmentLines = & $env:ComSpec /d /c ('call "' + $vcvars + '" -vcvars_ver=' + $version + ' >nul && set')
if ($LASTEXITCODE) { throw 'Could not initialize the C++ build environment.' }
foreach ($line in $environmentLines) {
    if ($line -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process') }
}
$dependencies = Join-Path $repoRoot 'vcpkg_installed\x64-windows-static\x64-windows-static'
$executable = Join-Path $probeRoot 'behavior_probe.exe'
$sources = @('tools\behavior_probe.cpp', 'src\Core\BehaviorEvidence.cpp',
    'src\Core\BinaryFile.cpp', 'src\Core\JvmClass.cpp', 'src\Core\GameMakerArchive.cpp',
    'src\Core\FunctionAnalyzer.cpp', 'src\Core\CFG.cpp', 'src\Core\JumpTableResolver.cpp',
    'src\Core\Demangle.cpp', 'src\Core\XrefIndex.cpp', 'src\Core\DataFlow.cpp', 'src\Core\DataFlowTyped.cpp',
    'src\Core\Decompiler.cpp', 'src\Core\DecompilePresentation.cpp', 'src\Core\DecompileOutput.cpp', 'src\Core\DecompileOutputWriter.cpp', 'src\Disasm\ZydisDisassembler.cpp')
$buildLog = Join-Path $probeRoot 'build.log'
$runLog = Join-Path $probeRoot 'run.log'
Push-Location $repoRoot
try {
    & cl.exe /nologo /std:c++20 /EHsc /O2 /MT /DNOMINMAX /I src /I (Join-Path $dependencies 'include') @sources "/Fo$probeRoot\" "/Fe$executable" (Join-Path $dependencies 'lib\Zydis.lib') (Join-Path $dependencies 'lib\Zycore.lib') *> $buildLog
    if ($LASTEXITCODE) { Get-Content -LiteralPath $buildLog; throw 'Behavior probe compilation failed.' }
    $probeArguments = @($Image, $Entity)
    if ($FunctionVA) { $probeArguments += $FunctionVA }
    & $executable @probeArguments 2>&1 | Tee-Object -FilePath $runLog
    if ($LASTEXITCODE) { throw 'Behavior probe did not produce a valid report.' }
} finally { Pop-Location }
