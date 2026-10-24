param([ValidateSet('Release')][string]$Configuration='Release', [switch]$CompileOnly,
    [string]$DependencyRoot, [string]$OutputRoot, [string]$RuntimeLibrary,
    [ValidateRange(1,86400)][int]$TimeoutSeconds=900)
$ErrorActionPreference='Stop'
Write-Host 'Native stack observation: launches only an owned contained copy of this fixture; no external target is used.'
$repo=Split-Path -Parent $PSScriptRoot
$tree=$repo
$out=if($OutputRoot){$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)}else{Join-Path $repo ('build/Tests/native-stack/'+[Guid]::NewGuid().ToString('N'))}
[IO.Directory]::CreateDirectory($out) | Out-Null
. (Join-Path $repo 'tools/BuildToolchain.ps1')
. (Join-Path $repo 'tests/TestProcess.ps1')
Import-DsBuildEnvironment (Get-DsBuildToolchain)
$dependency=if($DependencyRoot){$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DependencyRoot)}else{Join-Path $repo 'vcpkg_installed/x64-windows-static/x64-windows-static'}
$source=Join-Path $PSScriptRoot 'native_stack_observation_ui_test.cpp'
$object=Join-Path $out 'native_stack_observation_ui_test.obj'
$exe=Join-Path $out 'native_stack_observation_ui_test.exe'
$common=@('/nologo','/std:c++20','/EHsc','/MT','/DNOMINMAX','/DUNICODE','/D_UNICODE','/I',(Join-Path $tree 'src'),'/I',(Join-Path $dependency 'include'))
Invoke-DsTestProcess 'cl.exe' ($common+@('/c',$source,"/Fo$object")) (Join-Path $out 'compile.log') -TimeoutSeconds $TimeoutSeconds -EchoOutput
if($CompileOnly){return}
$runtime=if($RuntimeLibrary){$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($RuntimeLibrary)}else{Join-Path $tree 'build/Release/DisasmStudioRuntime.lib'}
if(!(Test-Path -LiteralPath $runtime)){throw 'Build the current Release runtime first.'}
$original=Get-Item -LiteralPath $runtime
$runtimeCopy=Join-Path $out 'DisasmStudioRuntime.lib'
Copy-Item -LiteralPath $runtime -Destination $runtimeCopy
$after=Get-Item -LiteralPath $runtime
if($original.Length -ne $after.Length -or $original.LastWriteTimeUtc -ne $after.LastWriteTimeUtc){throw 'Runtime changed while copying; finish its build first.'}
$runtime=$runtimeCopy
Get-FileHash -LiteralPath $runtime -Algorithm SHA256 | ConvertTo-Json | Set-Content (Join-Path $out 'runtime-hash.json')
$arguments=@('/NOLOGO','/LTCG','/OPT:REF',"/OUT:$exe",$object,$runtime)
foreach($name in @('imgui','Zydis','Zycore','capstone','keystone')){$arguments+=Join-Path $dependency ('lib/'+$name+'.lib')}
$arguments+=@('d3d11.lib','dxgi.lib','d3dcompiler.lib','dwmapi.lib','psapi.lib','iphlpapi.lib','ws2_32.lib','advapi32.lib','shell32.lib','kernel32.lib','user32.lib','gdi32.lib','winspool.lib','comdlg32.lib','ole32.lib','oleaut32.lib','uuid.lib','odbc32.lib','odbccp32.lib')
Invoke-DsTestProcess 'link.exe' $arguments (Join-Path $out 'link.log') -TimeoutSeconds $TimeoutSeconds -EchoOutput
$priorAppData=$env:APPDATA;$priorProjects=$env:DS_PROJECTS_DIR
try {
    $env:APPDATA=Join-Path $out 'profile';$env:DS_PROJECTS_DIR=Join-Path $env:APPDATA 'projects'
    [IO.Directory]::CreateDirectory($env:APPDATA)|Out-Null
    Invoke-DsTestProcess $exe @($out) (Join-Path $out 'run.log') -TimeoutSeconds $TimeoutSeconds -EchoOutput
}finally{$env:APPDATA=$priorAppData;$env:DS_PROJECTS_DIR=$priorProjects}
