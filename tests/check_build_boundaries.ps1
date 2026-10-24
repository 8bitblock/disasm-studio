# Link every object in each non-UI layer to prove dependencies resolve below it.
[CmdletBinding()]
param([ValidateSet('Release')][string]$Configuration = 'Release', [string]$DependencyRoot,
      [string]$LibraryRoot, [switch]$CheckSourceOnly)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$sources = @(& (Join-Path $repo 'tools\validate_build_sources.ps1') -PassThru)
if ($CheckSourceOnly) { return }
. (Join-Path $repo 'tools\BuildToolchain.ps1')
. (Join-Path $PSScriptRoot 'TestProcess.ps1')
Import-DsBuildEnvironment (Get-DsBuildToolchain)
$dependencies = if ($DependencyRoot) { [IO.Path]::GetFullPath($DependencyRoot) } else { Join-Path $repo 'vcpkg_installed\x64-windows-static\x64-windows-static' }
$output = Join-Path $repo ('build\Tests\library-boundaries\' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($output) | Out-Null
$main = Join-Path $output 'boundary_main.cpp'
$object = Join-Path $output 'boundary_main.obj'
[IO.File]::WriteAllText($main, 'int main() { return 0; }', [Text.UTF8Encoding]::new($false))
Invoke-DsTestProcess 'cl.exe' @('/nologo','/c','/MT',$main,"/Fo$object") (Join-Path $output 'compile.log')
$libraryDirectory = if ($LibraryRoot) { [IO.Path]::GetFullPath($LibraryRoot) } else { Join-Path $repo "build\$Configuration" }
$foundation = Join-Path $libraryDirectory 'DisasmStudioFoundation.lib'
$services = Join-Path $libraryDirectory 'DisasmStudioWindowsServices.lib'
$archives = [ordered]@{
    Foundation = $foundation
    WindowsServices = $services
    Ui = Join-Path $libraryDirectory 'DisasmStudioUi.lib'
    Runtime = Join-Path $libraryDirectory 'DisasmStudioRuntime.lib'
}
foreach ($entry in $archives.GetEnumerator()) {
    if (!(Test-Path -LiteralPath $entry.Value -PathType Leaf)) { throw "Build Release libraries first: $($entry.Value)" }
    $membersLog = Join-Path $output ($entry.Key + '.members.log')
    Invoke-DsTestProcess 'lib.exe' @('/NOLOGO','/LIST',$entry.Value) $membersLog -TimeoutSeconds 600
    $actual = @(Get-Content -LiteralPath $membersLog | Where-Object { $_.Trim() } | ForEach-Object { [IO.Path]::GetFileName($_.Trim()) } | Sort-Object)
    $expected = @($sources | Where-Object { $entry.Key -eq 'Runtime' -or $_.Component -eq $entry.Key } | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_.Include) + '.obj' } | Sort-Object)
    if (($actual -join '|') -ne ($expected -join '|')) {
        $difference = Compare-Object $expected $actual | Out-String
        throw "$($entry.Key) archive membership differs from its declared objects:`n$difference"
    }
    Write-Host "$($entry.Key) archive contains exactly $($actual.Count) declared objects."
}
$decoderLibraries = @('Zydis','Zycore','capstone','keystone') | ForEach-Object { Join-Path $dependencies "lib\$_.lib" }
foreach ($library in $decoderLibraries) { if (!(Test-Path -LiteralPath $library -PathType Leaf)) { throw "Missing declared decoder dependency: $library" } }
$inputRecords = @($archives.Values | ForEach-Object {
    [ordered]@{ path = $_; sha256 = (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash }
})
[IO.File]::WriteAllText((Join-Path $output 'inputs.json'), ($inputRecords | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
$systemLibraries = @('psapi.lib','iphlpapi.lib','ws2_32.lib','advapi32.lib','shell32.lib','kernel32.lib','user32.lib','gdi32.lib','winspool.lib','comdlg32.lib','ole32.lib','oleaut32.lib','uuid.lib','odbc32.lib','odbccp32.lib')
foreach ($layer in @('Foundation','WindowsServices')) {
    # Disable dead-code removal: otherwise an empty main could hide illegal edges.
    # The Windows build of third-party Keystone uses SHGetKnownFolderPath;
    # this dependency does not admit any application WindowsServices objects.
    $arguments = @('/NOLOGO','/LTCG','/INCREMENTAL:NO','/OPT:NOREF','/OPT:NOICF','/MACHINE:X64','/SUBSYSTEM:CONSOLE',"/OUT:$(Join-Path $output ($layer + '.exe'))",$object,"/WHOLEARCHIVE:$foundation") + $decoderLibraries + @('shell32.lib')
    if ($layer -eq 'WindowsServices') { $arguments += "/WHOLEARCHIVE:$services"; $arguments += $systemLibraries }
    Invoke-DsTestProcess 'link.exe' $arguments (Join-Path $output ($layer + '.link.log')) -TimeoutSeconds 600
    Write-Host "$layer whole-archive boundary passed."
}
foreach ($inputRecord in $inputRecords) {
    if ((Get-FileHash -LiteralPath $inputRecord.path -Algorithm SHA256).Hash -cne $inputRecord.sha256) {
        throw "Archive changed during boundary verification; finish the build first: $($inputRecord.path)"
    }
}
Write-Host "Library boundary artifacts: $output"
