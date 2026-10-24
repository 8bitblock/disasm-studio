# Regression coverage for command quoting, owned process-tree timeout and cache invalidation.
param([switch]$SkipCompiler, [string]$OutputRoot)
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'TestProcess.ps1')
. (Join-Path $PSScriptRoot 'TestObjectCache.ps1')
. (Join-Path $taskRoot 'tools\BuildToolchain.ps1')
$fixtureParent = if ($OutputRoot) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot) }
                 else { Join-Path $taskRoot 'build\Tests\runner-contract' }
$fixture = Join-Path $fixtureParent ([Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($fixture) | Out-Null
$shell = if ($PSVersionTable.PSEdition -eq 'Core') { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'powershell.exe' }
$echoScript = Join-Path $fixture 'echo argument.ps1'
[IO.File]::WriteAllText($echoScript, 'param([string]$Value) [Console]::Write($Value)', [Text.UTF8Encoding]::new($false))
foreach ($value in @('space value', 'quote"value', 'C:\space value\', 'literal$()&value')) {
    $log = Join-Path $fixture 'quote.log'
    Invoke-DsTestProcess $shell @('-NoProfile','-ExecutionPolicy','Bypass','-File',$echoScript,'-Value',$value) $log -TimeoutSeconds 10
    if ([IO.File]::ReadAllText($log) -ne $value) { throw "Argument round-trip failed: $value" }
}
$timeoutScript = Join-Path $fixture 'timeout.ps1'
$childPidPath = Join-Path $fixture 'child.pid'
$childCode = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Start-Sleep -Seconds 30'))
$timeoutCode = @'
param([string]$ShellPath,[string]$Encoded,[string]$PidFile)
$child = Start-Process -FilePath $ShellPath -ArgumentList @('-NoProfile','-EncodedCommand',$Encoded) -PassThru -WindowStyle Hidden
[IO.File]::WriteAllText($PidFile, [string]$child.Id)
Start-Sleep -Seconds 30
'@
[IO.File]::WriteAllText($timeoutScript, $timeoutCode, [Text.UTF8Encoding]::new($false))
$timeoutSeen = $false
try { Invoke-DsTestProcess $shell @('-NoProfile','-ExecutionPolicy','Bypass','-File',$timeoutScript,'-ShellPath',$shell,'-Encoded',$childCode,'-PidFile',$childPidPath) (Join-Path $fixture 'timeout.log') -TimeoutSeconds 3 }
catch [TimeoutException] { $timeoutSeen = $true }
if (!$timeoutSeen) { throw 'Timeout was not reported.' }
if (!(Test-Path -LiteralPath $childPidPath)) { throw 'Timeout fixture did not start its child.' }
function Assert-RecordedChildExited([string]$PidFile,[string]$Message) {
    $child = Get-Process -Id ([int][IO.File]::ReadAllText($PidFile)) -ErrorAction SilentlyContinue
    if ($child) {
        try { if (!$child.HasExited) { throw $Message } }
        finally { $child.Dispose() }
    }
}
Assert-RecordedChildExited $childPidPath 'Timed-out process left an owned child running.'
$earlyExitScript = Join-Path $fixture 'early-exit.ps1'
$earlyExitCode = @'
param([string]$ShellPath,[string]$Encoded,[string]$PidFile)
$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = $ShellPath
$start.Arguments = '-NoProfile -EncodedCommand ' + $Encoded
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$child = [Diagnostics.Process]::Start($start)
[IO.File]::WriteAllText($PidFile, [string]$child.Id)
# Exit before the child closes inherited stdout/stderr.
'@
[IO.File]::WriteAllText($earlyExitScript, $earlyExitCode, [Text.UTF8Encoding]::new($false))
$earlyPidPath = Join-Path $fixture 'early-child.pid'
$earlyTimer = [Diagnostics.Stopwatch]::StartNew()
$earlyTimeout = $false
try { Invoke-DsTestProcess $shell @('-NoProfile','-ExecutionPolicy','Bypass','-File',$earlyExitScript,'-ShellPath',$shell,'-Encoded',$childCode,'-PidFile',$earlyPidPath) (Join-Path $fixture 'early-exit.log') -TimeoutSeconds 3 }
catch [TimeoutException] { $earlyTimeout = $true }
if (!$earlyTimeout -or $earlyTimer.Elapsed.TotalSeconds -gt 12) { throw 'Exited root did not retain the deadline for descendant-held output pipes.' }
if (!(Test-Path -LiteralPath $earlyPidPath)) { throw 'Early-exit fixture did not start its child.' }
Assert-RecordedChildExited $earlyPidPath 'Early-exit process left its descendant running.'

# Keep an exact child process handle across runner cleanup. Exited processes can
# remain visible by PID or in job accounting while another owner holds a handle;
# only the kernel-signaled process state establishes liveness here.
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading;
public sealed class DsRunnerChildWitness : IDisposable {
    [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint id);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle,uint timeout);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    readonly EventWaitHandle ready,captured;
    readonly Thread observer;
    IntPtr child;
    Exception failure;
    public string ReadyName {get;private set;}
    public string CapturedName {get;private set;}
    public DsRunnerChildWitness(string pidFile) {
        ReadyName="Local\\DsRunnerReady"+Guid.NewGuid().ToString("N");
        CapturedName="Local\\DsRunnerCaptured"+Guid.NewGuid().ToString("N");
        ready=new EventWaitHandle(false,EventResetMode.ManualReset,ReadyName);
        captured=new EventWaitHandle(false,EventResetMode.ManualReset,CapturedName);
        observer=new Thread(delegate() {
            try {
                if(!ready.WaitOne(15000)) throw new TimeoutException("Child did not announce readiness.");
                uint id=uint.Parse(File.ReadAllText(pidFile));
                child=OpenProcess(0x00100000,false,id);
                if(child==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                if(WaitForSingleObject(child,0)!=258) throw new Exception("Child was not alive when its exact witness was captured.");
            } catch(Exception error) {failure=error;}
            finally {captured.Set();}
        });
        observer.IsBackground=true; observer.Start();
    }
    public void AssertExited() {
        if(!captured.WaitOne(0)) throw new Exception("Root exited before its child witness was captured.");
        if(failure!=null) throw new Exception("Child witness failed.",failure);
        // No sleep or retry: the helper must have completed termination already.
        uint state=WaitForSingleObject(child,0);
        if(state!=0) throw new Exception("Owned descendant is not signaled immediately after runner cleanup: "+state);
    }
    public void Dispose() {
        ready.Set();
        if(!observer.Join(15000)) throw new Exception("Child witness observer did not finish.");
        if(child!=IntPtr.Zero) {CloseHandle(child);child=IntPtr.Zero;}
        ready.Dispose();captured.Dispose();
    }
}
'@
$leafSource=Join-Path $fixture 'owned-leaf.cs'
$leafExe=Join-Path $fixture 'owned-leaf.exe'
[IO.File]::WriteAllText($leafSource,@'
using System;
using System.IO;
using System.Diagnostics;
using System.Threading;
using System.Text;
using System.Runtime.InteropServices;
public static class DsOwnedLeaf {
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct StartupInfo {
        public int Size; public string Reserved,Desktop,Title;
        public uint X,Y,XSize,YSize,XCount,YCount,Fill,Flags;
        public ushort Show,ReservedSize; public IntPtr ReservedBytes,Input,Output,Error;
    }
    [StructLayout(LayoutKind.Sequential)] struct ProcessInfo { public IntPtr Process,Thread; public uint ProcessId,ThreadId; }
    [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int which);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcess(string app,StringBuilder command,IntPtr processAttributes,IntPtr threadAttributes,bool inherit,uint flags,IntPtr environment,string directory,ref StartupInfo startup,out ProcessInfo info);
    public static void Main(string[] args) {
        if(args[0]=="root") {
            // Explicitly suppress inheritance for the no-pipe child. Managed
            // startup can duplicate standard handles, so closing GetStdHandle
            // alone does not prove all inherited pipe copies were closed.
            string executable=System.Reflection.Assembly.GetExecutingAssembly().Location;
            var startup=new StartupInfo {Size=Marshal.SizeOf(typeof(StartupInfo)),Flags=0x100,Input=GetStdHandle(-10),Output=GetStdHandle(-11),Error=GetStdHandle(-12)};
            ProcessInfo info;
            bool inherit=args[1]!="no-inherited-pipes";
            if(!inherit) startup=new StartupInfo {Size=Marshal.SizeOf(typeof(StartupInfo))};
            if(!CreateProcess(executable,new StringBuilder("\""+executable+"\" "+args[3]),IntPtr.Zero,IntPtr.Zero,inherit,0x08000000,IntPtr.Zero,null,ref startup,out info)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            CloseHandle(info.Thread);CloseHandle(info.Process);
            using(var captured=EventWaitHandle.OpenExisting(args[2])) {
                if(!captured.WaitOne(15000)) throw new Exception("Child witness was never captured.");
            }
            if(args[1]=="root-timeout") Thread.Sleep(30000);
            return;
        }
        File.WriteAllText(args[1],Process.GetCurrentProcess().Id.ToString());
        using(var ready=EventWaitHandle.OpenExisting(args[2])) ready.Set();
        Thread.Sleep(30000);
    }
}
'@,[Text.UTF8Encoding]::new($false))
# Use the same Windows .NET Framework compiler available to PowerShell 5's
# Add-Type, independently of the optional MSVC cache-contract checks below.
$fixtureCompiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
Invoke-DsTestProcess $fixtureCompiler @('/nologo','/target:exe',"/out:$leafExe",$leafSource) (Join-Path $fixture 'owned-leaf.build.log') -TimeoutSeconds 30
foreach($mode in @('root-timeout','inherited-pipes','no-inherited-pipes')) {
    $pidPath=Join-Path $fixture ($mode+'.pid')
    $witness=[DsRunnerChildWitness]::new($pidPath)
    try {
        $childArguments=(@($mode,$pidPath,$witness.ReadyName) | ForEach-Object {ConvertTo-DsProcessArgument $_}) -join ' '
        $seenTimeout=$false
        $cleanupTimer=[Diagnostics.Stopwatch]::StartNew()
        try {
            Invoke-DsTestProcess $leafExe @('root',$mode,$witness.CapturedName,$childArguments) (Join-Path $fixture ($mode+'.log')) -TimeoutSeconds 5
        } catch [TimeoutException] {$seenTimeout=$true}
        $witness.AssertExited()
        if($seenTimeout -ne ($mode -ne 'no-inherited-pipes')) {throw "Wrong descendant cleanup outcome: $mode"}
        if($cleanupTimer.Elapsed.TotalSeconds -gt 16) {throw "Descendant cleanup exceeded its bounded deadline: $mode"}
        Write-Host "Owned descendant cleanup passed: $mode; exact retained process handle signaled."
    } finally {$witness.Dispose()}
}
if (!$SkipCompiler) {
    $toolchain = Get-DsBuildToolchain
    Import-DsBuildEnvironment $toolchain
    $header = Join-Path $fixture 'value.h'
    $source = Join-Path $fixture 'value.cpp'
    [IO.File]::WriteAllText($header, '#define VALUE 1')
    [IO.File]::WriteAllText($source, "#include `"value.h`"`nint value() { return VALUE; }")
    $cacheArguments = @{Source=$source; CompileArguments=@('/nologo','/std:c++20','/EHsc'); CacheRoot=(Join-Path $fixture 'cache'); LogPath=(Join-Path $fixture 'compile.log')}
    $first = Get-DsCachedTestObject @cacheArguments
    $firstHash = (Get-FileHash -LiteralPath $first -Algorithm SHA256).Hash
    $metadataPath = Join-Path (Split-Path -Parent $first) 'dependencies.json'
    $originalMetadata = [IO.File]::ReadAllText($metadataPath)
    $second = Get-DsCachedTestObject @cacheArguments
    if ($first -ne $second -or [IO.File]::ReadAllText($cacheArguments.LogPath) -notmatch '^CACHE HIT:') { throw 'Unchanged source did not reuse its object.' }
    [IO.File]::WriteAllText($header, '#define VALUE 2')
    $third = Get-DsCachedTestObject @cacheArguments
    if ([IO.File]::ReadAllText($cacheArguments.LogPath) -match '^CACHE HIT:') { throw 'Header change incorrectly reused its object.' }
    if ($third -eq $first -or (Get-FileHash -LiteralPath $first -Algorithm SHA256).Hash -ne $firstHash) { throw 'Cache refresh mutated an earlier object generation.' }
    # Simulate interruption before publishing refreshed metadata. Restored inputs
    # must select the original immutable object, never the unpublished generation.
    [IO.File]::WriteAllText($metadataPath, $originalMetadata)
    [IO.File]::WriteAllText($header, '#define VALUE 1')
    $restored = Get-DsCachedTestObject @cacheArguments
    if ($restored -ne $first) { throw 'Old metadata no longer owns its original object.' }
    # Deny deletion of the cache metadata while allowing its stale contents to
    # be read. Compilation must still produce an independently usable object.
    [IO.File]::WriteAllText($header, '#define VALUE 3')
    $metadataBeforeDeniedPublication = [IO.File]::ReadAllText($metadataPath)
    $metadataReader = [IO.File]::Open($metadataPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
        $uncachedObject = Get-DsCachedTestObject @cacheArguments
        if ($uncachedObject -eq $first -or !(Test-Path -LiteralPath $uncachedObject)) { throw 'Denied cache publication lost its new immutable object.' }
        if ([IO.File]::ReadAllText($metadataPath) -ne $metadataBeforeDeniedPublication) { throw 'Denied publication changed prior metadata.' }
        if ([IO.File]::ReadAllText($cacheArguments.LogPath) -notmatch 'CACHE PUBLICATION UNAVAILABLE:') { throw 'Denied cache publication was not reported.' }
    } finally { $metadataReader.Dispose() }
    $uncachedMain = Join-Path $fixture 'uncached-main.cpp'
    $uncachedExe = Join-Path $fixture 'uncached.exe'
    [IO.File]::WriteAllText($uncachedMain, 'int value(); int main() { return value() == 3 ? 0 : 1; }')
    Invoke-DsTestProcess 'cl.exe' @('/nologo','/EHsc',$uncachedMain,$uncachedObject,"/Fo$fixture\","/Fe$uncachedExe") (Join-Path $fixture 'uncached-link.log')
    Invoke-DsTestProcess $uncachedExe @() (Join-Path $fixture 'uncached-run.log') -TimeoutSeconds 10
    $publishedAfterRelease = Get-DsCachedTestObject @cacheArguments
    if ($publishedAfterRelease -eq $first -or $publishedAfterRelease -eq $uncachedObject) { throw 'Stale metadata reused a generation it did not verify.' }
    if ((Get-DsCachedTestObject @cacheArguments) -ne $publishedAfterRelease) { throw 'Released cache entry did not become reusable.' }
    if ((Get-FileHash -LiteralPath $first -Algorithm SHA256).Hash -ne $firstHash) { throw 'Denied publication changed an earlier object.' }
    # Compiler failures must not be mistaken for optional cache failures.
    [IO.File]::WriteAllText($header, '#error deliberate cache compiler refusal')
    $compilerRefused = $false
    try { $null = Get-DsCachedTestObject @cacheArguments } catch { $compilerRefused = $true }
    if (!$compilerRefused) { throw 'Cache fallback swallowed a compiler failure.' }
    [IO.File]::WriteAllText($header, '#define VALUE 3')
    if ((Get-DsCachedTestObject @cacheArguments) -ne $publishedAfterRelease) { throw 'Compiler refusal damaged verified cache metadata.' }
    $priorCl = $env:CL
    try {
        $env:CL = '/DDS_CACHE_ENVIRONMENT_PROBE=1'
        $environmentObject = Get-DsCachedTestObject @cacheArguments
        if ((Split-Path -Parent $environmentObject) -eq (Split-Path -Parent $first)) { throw 'Implicit CL options did not change cache identity.' }
    } finally { $env:CL = $priorCl }

    # PowerShell locations can differ from the native process cwd. Resolve the
    # requested source there, and never reuse an object across relative includes
    # that select a different header in another working directory.
    $locationRoot = Join-Path $fixture 'locations'
    $locationCache = Join-Path $locationRoot 'cache'
    $sharedSource = Join-Path $locationRoot 'shared.cpp'
    $mainSource = Join-Path $locationRoot 'main.cpp'
    [IO.Directory]::CreateDirectory($locationRoot) | Out-Null
    [IO.File]::WriteAllText($sharedSource, "#include <selected.h>`nint selected() { return VALUE; }")
    [IO.File]::WriteAllText($mainSource, 'int selected(); int main() { return selected() == EXPECTED ? 0 : 1; }')
    $locationObjects = @()
    foreach ($expected in @(17, 29)) {
        $location = Join-Path $locationRoot ([string]$expected)
        [IO.Directory]::CreateDirectory((Join-Path $location 'include')) | Out-Null
        [IO.File]::WriteAllText((Join-Path $location 'local.cpp'), "int local() { return $expected; }")
        [IO.File]::WriteAllText((Join-Path $location 'include\selected.h'), "#define VALUE $expected")
        Push-Location $location
        try {
            if ([IO.Path]::GetFullPath('.') -eq (Get-Location).ProviderPath) { throw 'Fixture must exercise distinct PowerShell and native locations.' }
            $relativeObject = Get-DsCachedTestObject -Source 'local.cpp' -CompileArguments @('/nologo','/std:c++20','/EHsc') -CacheRoot 'local-cache' -LogPath 'local.log'
            $relativeMetadata = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $relativeObject) 'dependencies.json') -Raw | ConvertFrom-Json
            if (@($relativeMetadata.inputs.path) -notcontains (Join-Path $location 'local.cpp')) { throw 'Relative source resolved outside the PowerShell location.' }
            $locationObject = Get-DsCachedTestObject -Source $sharedSource -CompileArguments @('/nologo','/std:c++20','/EHsc','/I','include') -CacheRoot $locationCache -LogPath 'shared.log'
            $locationObjects += $locationObject
            $probeExe = Join-Path $location 'probe.exe'
            Invoke-DsTestProcess 'cl.exe' @('/nologo','/EHsc',"/DEXPECTED=$expected",$mainSource,$locationObject,"/Fo$location\","/Fe$probeExe") (Join-Path $location 'link.log')
            Invoke-DsTestProcess $probeExe @() (Join-Path $location 'run.log') -TimeoutSeconds 10
        } finally { Pop-Location }
    }
    if ($locationObjects[0] -eq $locationObjects[1]) { throw 'Distinct relative include locations shared a cached object.' }

    # Invoke the actual runner from outside its source tree. Output/cache paths
    # are caller-relative; the manifest, source, includes and compiler cwd remain
    # bound to the copied runner repository. No application build is involved.
    $runnerRoot = Join-Path $fixture 'r'
    $callerRoot = Join-Path $fixture 'c'
    foreach ($path in @('tests\run_core_tests.ps1','tests\validate_test_manifest.ps1','tests\TestObjectCache.ps1','tests\GeneratedPrograms.ps1','tests\TestProcess.ps1','tests\TestProcessNative.cs','tools\BuildToolchain.ps1')) {
        $destination = Join-Path $runnerRoot $path
        [IO.Directory]::CreateDirectory((Split-Path -Parent $destination)) | Out-Null
        Copy-Item -LiteralPath (Join-Path $taskRoot $path) -Destination $destination
    }
    [IO.Directory]::CreateDirectory((Join-Path $runnerRoot 'src')) | Out-Null
    [IO.Directory]::CreateDirectory((Join-Path $callerRoot 'o\src')) | Out-Null
    [IO.File]::WriteAllText((Join-Path $runnerRoot 'tests\tests.manifest'), 'TEST|p|src\d.cpp|10', [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $runnerRoot 'src\d.cpp'), 'int owned() { return 37; }', [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $runnerRoot 'tests\p.cpp'), '#include <cstdio>
int owned(); int main() { std::puts("RUNNER SOURCE OWNER 37"); return owned() == 37 ? 0 : 1; }', [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $callerRoot 'o\src\d.cpp'), '#error output is not a source repository', [Text.UTF8Encoding]::new($false))
    function Invoke-OwnedRunner {
        param([string]$Case,[string[]]$Options,[string]$ExpectedResults,[string]$ExpectedCache,[switch]$Warm)
        $log = Join-Path $fixture ($Case + '.log')
        Push-Location $callerRoot
        try {
            Invoke-DsTestProcess $shell (@('-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $runnerRoot 'tests\run_core_tests.ps1'),'p') + $Options) $log -TimeoutSeconds 120
        } finally { Pop-Location }
        $match = [regex]::Match([IO.File]::ReadAllText($log), '(?m)^Test results: (.+)\r?$')
        if (!$match.Success) { throw "Runner omitted its owned results: $Case" }
        $run = $match.Groups[1].Value.TrimEnd("`r")
        if ((Split-Path -Parent $run) -ne $ExpectedResults) { throw "Runner relocated results incorrectly: $Case" }
        $summary = Get-Content -LiteralPath (Join-Path $run 'summary.json') -Raw | ConvertFrom-Json
        if (!$summary.complete -or $summary.setupFailure -or $summary.declared -ne 1 -or $summary.selected -ne 1 -or @($summary.excluded).Count -ne 0 -or @($summary.results).Count -ne 1 -or $summary.results[0].status -ne 'passed') { throw "Runner did not execute its declared source: $Case" }
        if ($summary.dependencyRoot -ne (Join-Path $runnerRoot 'vcpkg_installed\x64-windows-static\x64-windows-static')) { throw "Output changed dependency authority: $Case" }
        if (!$summary.PSObject.Properties['objectCacheRoot'] -or [string]$summary.objectCacheRoot -ne [string]$ExpectedCache) { throw "Runner reported another cache owner: $Case" }
        if ([IO.File]::ReadAllText((Join-Path $run 'p\run.log')).Trim() -ne 'RUNNER SOURCE OWNER 37') { throw "Runner source oracle failed: $Case" }
        $objectLog = Join-Path $run 'p\d.object.log'
        if ($ExpectedCache) {
            $metadataFiles = @(Get-ChildItem -LiteralPath $ExpectedCache -Recurse -File -Filter 'dependencies.json')
            if ($metadataFiles.Count -ne 1) { throw "Runner cache did not retain its one dependency: $Case" }
            $metadata = Get-Content -LiteralPath $metadataFiles[0].FullName -Raw | ConvertFrom-Json
            if (@($metadata.inputs.path) -notcontains (Join-Path $runnerRoot 'src\d.cpp')) { throw "Runner cache verified output-tree source: $Case" }
            if ($Warm -and [IO.File]::ReadAllText($objectLog) -notmatch '^CACHE HIT:') { throw "Unchanged relocated cache did not reuse its verified object: $Case" }
        } elseif (Test-Path -LiteralPath $objectLog) { throw "NoObjectCache still requested cached compilation: $Case" }
    }
    $defaultResults = Join-Path $runnerRoot 'build\Tests\results'
    $defaultCache = Join-Path $runnerRoot 'build\Tests\object-cache'
    Invoke-OwnedRunner 'derived' @('-OutputRoot','o') (Join-Path $callerRoot 'o') (Join-Path $callerRoot 'o\object-cache')
    Invoke-OwnedRunner 'derived-warm' @('-OutputRoot','o') (Join-Path $callerRoot 'o') (Join-Path $callerRoot 'o\object-cache') -Warm
    Invoke-OwnedRunner 'explicit' @('-OutputRoot','e','-ObjectCacheRoot','k') (Join-Path $callerRoot 'e') (Join-Path $callerRoot 'k')
    Invoke-OwnedRunner 'explicit-warm' @('-OutputRoot','e','-ObjectCacheRoot','k') (Join-Path $callerRoot 'e') (Join-Path $callerRoot 'k') -Warm
    Invoke-OwnedRunner 'cache-only' @('-ObjectCacheRoot','k') $defaultResults (Join-Path $callerRoot 'k') -Warm
    Invoke-OwnedRunner 'disabled' @('-OutputRoot','n','-ObjectCacheRoot','z','-NoObjectCache') (Join-Path $callerRoot 'n') $null
    foreach ($absent in @($defaultCache,(Join-Path $callerRoot 'e\object-cache'),(Join-Path $callerRoot 'n\object-cache'),(Join-Path $callerRoot 'z'))) {
        if (Test-Path -LiteralPath $absent) { throw "Relocation/NoObjectCache created an unassigned cache: $absent" }
    }
    Invoke-OwnedRunner 'default' @() $defaultResults $defaultCache
    Write-Host 'Actual runner output/cache contracts passed: 7 owned invocations (3 verified warm hits).'

}
Write-Host "Test runner contracts passed. Artifacts: $fixture"

& (Join-Path $PSScriptRoot 'generated_program_contract_test.ps1') -OutputRoot (Join-Path $fixture 'generated-contract')
