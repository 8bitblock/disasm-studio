param([string]$OutputRoot)
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
if (!$OutputRoot) { $OutputRoot = Join-Path $taskRoot 'build/javascript-demo' }
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)
[IO.Directory]::CreateDirectory($OutputRoot) | Out-Null
$taskObjects = Join-Path $OutputRoot 'objects'
[IO.Directory]::CreateDirectory($taskObjects) | Out-Null
$taskVswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$taskVs = & $taskVswhere -latest -version '[17.0,18.0)' -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
if (!$taskVs) { throw 'MSVC v143 x64 is required.' }
$taskVersion = (Get-Content (Join-Path $taskVs 'VC/Auxiliary/Build/Microsoft.VCToolsVersion.v143.default.txt') -TotalCount 1).Trim()
if ($taskVersion -notmatch '^14\.[0-9]+(\.[0-9]+)?$') { throw 'Invalid v143 toolset version.' }
$taskVcvars = Join-Path $taskVs 'VC/Auxiliary/Build/vcvars64.bat'
$taskEnvironment = & $env:ComSpec /d /c ('call "' + $taskVcvars + '" -vcvars_ver=' + $taskVersion + ' >nul && set')
if ($LASTEXITCODE) { throw 'Could not initialize MSVC.' }
$taskSavedEnvironment = @{}
foreach ($entry in [Environment]::GetEnvironmentVariables('Process').GetEnumerator()) { $taskSavedEnvironment[$entry.Key] = $entry.Value }
Push-Location $taskRoot
try {
    foreach ($line in $taskEnvironment) {
        if ($line -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process') }
    }
    $taskArchive = Join-Path $OutputRoot 'app.asar'
    & py -3 tools/build_javascript_fixture.py --output $taskArchive
    if ($LASTEXITCODE) { throw 'Could not build the authored ASAR fixture.' }
    $taskCompiler = (Get-Command cl.exe -CommandType Application | Select-Object -First 1).Source
    . (Join-Path $taskRoot 'tools/build_javascript_syntax.ps1')
    $taskSyntaxObjects = Build-JavaScriptSyntaxObjects -OutputRoot $taskObjects -Compiler $taskCompiler -Runtime /MT
    $taskExecutable = Join-Path $OutputRoot 'javascript_demo.exe'
    $taskArguments = @('/nologo','/std:c++20','/EHsc','/O2','/MT','/W4','/I','src',
        'tools/javascript_demo/main.cpp','src/Core/JavaScriptPackage.cpp','src/Core/JavaScriptSource.cpp',
        'src/Core/JavaScriptAst.cpp','src/Core/JavaScriptBindings.cpp','src/Core/JavaScriptSyntax.cpp','src/Core/Json.cpp',
        'src/Core/CodeBeautifier.cpp','src/Core/JavaScriptBeautifier.cpp',
        "/Fo$taskObjects\", "/Fe$taskExecutable") + $taskSyntaxObjects
    & $taskCompiler @taskArguments *> (Join-Path $OutputRoot 'build.log')
    if ($LASTEXITCODE) { Get-Content (Join-Path $OutputRoot 'build.log'); throw 'Source demo compilation failed.' }
    & $taskExecutable $taskArchive (Join-Path $OutputRoot 'generated') *> (Join-Path $OutputRoot 'inspect.log')
    if ($LASTEXITCODE) { Get-Content (Join-Path $OutputRoot 'inspect.log'); throw 'Source demo failed.' }
    Get-Content (Join-Path $OutputRoot 'inspect.log')
    & py -3 tests/inspect_javascript_demo.py (Join-Path $OutputRoot 'generated')
    if ($LASTEXITCODE) { throw 'Generated source comparison validation failed.' }
} finally {
    Pop-Location
    foreach ($key in @([Environment]::GetEnvironmentVariables('Process').Keys)) {
        if (!$taskSavedEnvironment.ContainsKey($key)) { [Environment]::SetEnvironmentVariable($key, $null, 'Process') }
    }
    foreach ($entry in $taskSavedEnvironment.GetEnumerator()) { [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process') }
}
