param(
    # AOB Forge 1.4 source folder (the version with actions, freezes, parameters and watches).
    [string]$ForgeSource = 'C:/Users/Oliver/Documents/Codex/2026-09-06/make/outputs/AobForge',
    [string]$Profile = (Join-Path $PSScriptRoot 'peggle-trainer.json'),
    [int]$ProcessId = 0
)
$ErrorActionPreference = 'Stop'
$taskRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$vs = & $vswhere -latest -version '[17.0,18.0)' -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Visual Studio 2022 C++ tools required.' }
$vcvars = Join-Path $vs 'VC/Auxiliary/Build/vcvars64.bat'
$environmentLines = & $env:ComSpec /d /c ('call "' + $vcvars + '" >nul 2>nul && set')
if ($LASTEXITCODE) { throw 'VS environment initialization failed.' }
foreach ($line in $environmentLines) {
    if ($line -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2], 'Process') }
}
$outDir = Join-Path $taskRoot 'build/peggle_aobforge'
[IO.Directory]::CreateDirectory($outDir) | Out-Null
Push-Location $outDir
try {
    & cl.exe /nologo /std:c++17 /EHsc /MT /O2 /W4 /utf-8 /DNOMINMAX /DUNICODE /D_UNICODE `
        /I (Join-Path $ForgeSource 'src') /I (Join-Path $ForgeSource 'third_party/json') `
        (Join-Path $PSScriptRoot 'validate_profile.cpp') (Join-Path $ForgeSource 'src/trainer.cpp') (Join-Path $ForgeSource 'src/scanner.cpp') `
        /Fe:validate_profile.exe /link psapi.lib
    if ($LASTEXITCODE) { throw 'Validator build failed.' }
    $arguments = @($Profile)
    if ($ProcessId) { $arguments += @('--pid', $ProcessId) }
    & ./validate_profile.exe @arguments
    if ($LASTEXITCODE) { throw 'The profile did not validate against the running game.' }
} finally { Pop-Location }
