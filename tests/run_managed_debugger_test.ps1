param([string]$AdapterPath, [switch]$SkipBuild, [string]$OutputRoot)
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
$output = if ($OutputRoot) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot) }
          else { Join-Path $taskRoot 'build\Tests\managed' }
[IO.Directory]::CreateDirectory($output) | Out-Null
. (Join-Path $PSScriptRoot 'TestProcess.ps1')
if (!$SkipBuild) {
    . (Join-Path $taskRoot 'tools\BuildToolchain.ps1')
    Import-DsBuildEnvironment (Get-DsBuildToolchain)
    Push-Location $taskRoot
    try {
        $resourceFile = Join-Path $output 'ManagedDebuggerResource.rc'
        $resourceObject = Join-Path $output 'ManagedDebuggerResource.res'
        & (Join-Path $taskRoot 'tools\prepare_managed_debugger.ps1') -ResourceFile $resourceFile
        & rc.exe /nologo "/fo$resourceObject" $resourceFile
        if ($LASTEXITCODE) { throw 'Managed debugger resource compilation failed' }
        foreach ($name in @('managed_debugger_test', 'managed_debugger_live_test')) {
            & cl.exe /nologo /std:c++20 /EHsc /MT /W4 /DUNICODE /D_UNICODE /I src "tests/$name.cpp" src/Core/ManagedDebugger.cpp src/Core/DapProtocol.cpp src/Core/Json.cpp src/Core/ManagedDebuggerPackage.cpp $resourceObject "/Fe:$output/$name.exe" "/Fo:$output/" /link advapi32.lib shell32.lib ole32.lib
            if ($LASTEXITCODE) { throw "$name build failed" }
        }
    } finally { Pop-Location }
}
& (Join-Path $output 'managed_debugger_test.exe')
if ($LASTEXITCODE) { throw 'Managed unit test failed' }
$fixture = Join-Path $PSScriptRoot 'fixtures\managed_debuggee'
& dotnet build (Join-Path $fixture 'managed_debuggee.csproj') --configuration Debug --output (Join-Path $output 'fixture') -p:BaseIntermediateOutputPath="$output/fixture-obj/"
if ($LASTEXITCODE) { throw 'Managed fixture build failed' }
& (Join-Path $PSScriptRoot 'verify_managed_debugger_resource.ps1') -Executable (Join-Path $output 'managed_debugger_live_test.exe')
if ($AdapterPath) { $AdapterPath = (Resolve-Path -LiteralPath $AdapterPath).Path }
$savedAdapter = $env:DS_MANAGED_ADAPTER
$savedProgram = $env:DS_MANAGED_PROGRAM
$savedSource = $env:DS_MANAGED_SOURCE
try {
    $env:DS_MANAGED_ADAPTER = $AdapterPath
    $env:DS_MANAGED_PROGRAM = Join-Path $output 'fixture\managed_debuggee.dll'
    $env:DS_MANAGED_SOURCE = Join-Path $fixture 'Program.cs'
    Invoke-DsTestProcess -Program (Join-Path $output 'managed_debugger_live_test.exe') `
        -LogPath (Join-Path $output 'live.log') -TimeoutSeconds 180 -EchoOutput
} finally {
    $env:DS_MANAGED_ADAPTER = $savedAdapter
    $env:DS_MANAGED_PROGRAM = $savedProgram
    $env:DS_MANAGED_SOURCE = $savedSource
}
