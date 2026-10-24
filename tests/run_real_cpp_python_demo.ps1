param([string]$DependencyRoot, [string]$OutputRoot)
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
if (!$DependencyRoot) { $DependencyRoot = Join-Path $taskRoot 'vcpkg_installed/x64-windows-static/x64-windows-static' }
if (!$OutputRoot) { $OutputRoot = Join-Path $taskRoot 'build/python-real-program' }
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)
$DependencyRoot = [IO.Path]::GetFullPath($DependencyRoot)
[IO.Directory]::CreateDirectory($OutputRoot) | Out-Null
$taskObjectDir = Join-Path $OutputRoot 'objects'
[IO.Directory]::CreateDirectory($taskObjectDir) | Out-Null
$taskVswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$taskVisualStudio = & $taskVswhere -latest -version '[17.0,18.0)' -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
if (!$taskVisualStudio) { throw 'MSVC v143 x64 is required.' }
$taskVcvars = Join-Path $taskVisualStudio 'VC/Auxiliary/Build/vcvars64.bat'
$taskEnvironment = & $env:ComSpec /d /c ('call "' + $taskVcvars + '" >nul && set')
if ($LASTEXITCODE) { throw 'Could not initialize MSVC.' }
$taskSavedEnvironment = @{}
foreach ($entry in [Environment]::GetEnvironmentVariables('Process').GetEnumerator()) { $taskSavedEnvironment[$entry.Key] = $entry.Value }
try {
    foreach ($line in $taskEnvironment) {
        if ($line -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process') }
    }
    Push-Location $taskRoot
    try {
        $taskSample = Join-Path $OutputRoot 'demo.exe'
        $taskCompiler = (Get-Command cl.exe -CommandType Application | Select-Object -First 1).Source
        $taskSampleArgs = @('/nologo','/std:c++20','/Od','/Ob0','/GS-','/EHsc','/MD','/Zi','/W4',
            'tests/fixtures/python_source_demo.cpp', "/Fo$taskObjectDir\sample.obj", "/Fd$OutputRoot\sample-compiler.pdb", "/Fe$taskSample",
            '/link','/DEBUG','/INCREMENTAL:NO','/OPT:NOICF', "/PDB:$OutputRoot\demo.pdb", "/MAP:$OutputRoot\demo.map")
        [IO.File]::WriteAllText((Join-Path $OutputRoot 'compiler.json'), (@{compiler=$taskCompiler; sampleArguments=$taskSampleArgs; decoder='Zydis'; names='PE exports; no PDB input'} | ConvertTo-Json -Depth 4))
        & $taskCompiler @taskSampleArgs *> (Join-Path $OutputRoot 'demo-build.log')
        if ($LASTEXITCODE) { Get-Content (Join-Path $OutputRoot 'demo-build.log'); throw 'Sample compilation failed.' }
        & $taskSample *> (Join-Path $OutputRoot 'demo-run.log')
        if ($LASTEXITCODE) { throw 'Native sample self-check failed.' }
        Get-Content (Join-Path $OutputRoot 'demo-run.log')

        $taskSources = @('tools/decompiler_demo/main.cpp', 'src/Core/AnalysisJobs.cpp',
            'src/Core/CodeDataClassifier.cpp', 'src/Core/JumpTableResolver.cpp', 'src/Core/Demangle.cpp',
            'src/Core/XrefIndex.cpp', 'src/Core/BinaryFile.cpp', 'src/Core/JvmClass.cpp',
            'src/Core/FunctionAnalyzer.cpp', 'src/Core/FunctionNamer.cpp', 'src/Core/AlgoScan.cpp',
            'src/Core/SigMatch.cpp', 'src/Core/CFG.cpp', 'src/Core/Decompiler.cpp', 'src/Core/DataFlow.cpp',
            'src/Disasm/JvmDisassembler.cpp', 'src/Core/GameMakerArchive.cpp',
            'src/Disasm/GmlDisassembler.cpp', 'src/Disasm/ZydisDisassembler.cpp')
        $taskHarness = Join-Path $OutputRoot 'decompiler_real_cpp_demo.exe'
        $taskHarnessArgs = @('/nologo','/std:c++20','/EHsc','/O2','/MT','/Gy','/W4','/I','src','/I',"$DependencyRoot\include") +
            $taskSources + @("/Fo$taskObjectDir\", "/Fe$taskHarness", '/link','/OPT:REF',
                "$DependencyRoot\lib\Zydis.lib", "$DependencyRoot\lib\Zycore.lib", 'dbghelp.lib')
        & $taskCompiler @taskHarnessArgs *> (Join-Path $OutputRoot 'harness-build.log')
        if ($LASTEXITCODE) { Get-Content (Join-Path $OutputRoot 'harness-build.log'); throw 'Production-pipeline harness compilation failed.' }
        & $taskHarness $taskSample (Join-Path $OutputRoot 'generated') *> (Join-Path $OutputRoot 'decompile.log')
        if ($LASTEXITCODE) { Get-Content (Join-Path $OutputRoot 'decompile.log'); throw 'Native decompilation failed.' }
        Get-Content (Join-Path $OutputRoot 'decompile.log')
        Get-FileHash -LiteralPath $taskSample -Algorithm SHA256 | Format-List | Out-String | Set-Content (Join-Path $OutputRoot 'demo-sha256.txt')
    } finally { Pop-Location }
} finally {
    foreach ($key in @([Environment]::GetEnvironmentVariables('Process').Keys)) {
        if (!$taskSavedEnvironment.ContainsKey($key)) { [Environment]::SetEnvironmentVariable($key, $null, 'Process') }
    }
    foreach ($entry in $taskSavedEnvironment.GetEnumerator()) { [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process') }
}
