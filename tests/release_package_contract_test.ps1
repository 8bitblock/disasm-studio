[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$checks = 0
function Require { param([bool]$Condition,[string]$Message) if (!$Condition) { throw $Message }; $script:checks++ }
function Reject { param([scriptblock]$Action,[string]$Message) $refused=$false; try { & $Action | Out-Null } catch { $refused=$true }; Require $refused $Message }
$workflow = [IO.File]::ReadAllText((Join-Path $root '.github/workflows/build.yml'))
Require ($workflow -match 'name: DisasmStudio-x64-diagnostic' -and $workflow -notmatch 'name: DisasmStudio-x64-Release') 'Hosted artifacts still claim a release identity without a controlled gate.'
Require ($workflow -match "verificationKind = 'diagnostic'" -and $workflow -match 'controlledReleaseGate = \$false') 'Hosted metadata lacks explicit diagnostic verification status.'
Require ($workflow -match 'continue-on-error: true') 'The existing hosted live diagnostic outcome was removed.'
. (Join-Path $root 'tests/ReleaseGate.ps1')
. (Join-Path $root 'tools/ReleasePackage.ps1')

$parent = if ($OutputRoot) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot) } else { Join-Path $root 'build/Tests/release-package-contract' }
$output = Join-Path $parent ([Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($output) | Out-Null
function Write-Fixture {
    param([string]$Path,[string]$Text)
    [IO.Directory]::CreateDirectory((Split-Path -Parent $Path)) | Out-Null
    [IO.File]::WriteAllText($Path,$Text,[Text.UTF8Encoding]::new($false))
}
function Clone-Fixture { param($Value) $Value | ConvertTo-Json -Depth 16 | ConvertFrom-Json }
$fixture = Join-Path $output 'repository'
foreach ($name in @('src/a.cpp','tests/a_test.cpp','tools/a.ps1','triplets/x64.cmake','.github/workflows/build.yml')) { Write-Fixture (Join-Path $fixture $name) 'fixture input' }
Write-Fixture (Join-Path $fixture 'vcpkg.json') '{"name":"fixture","version":"1.0"}'
Write-Fixture (Join-Path $fixture '.gitattributes') '* text=auto'
# Versioned system bytes are copied solely as an inert packaging fixture; never run.
$versioned = @((Get-Command git.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source,(Join-Path $env:WINDIR 'System32/kernel32.dll'),(Join-Path $PSHOME 'pwsh.exe')) | Where-Object {
    if (!(Test-Path -LiteralPath $_)) { return $false }
    $info=[Diagnostics.FileVersionInfo]::GetVersionInfo($_)
    $info.FileVersion -and $info.FileVersion -ceq $info.ProductVersion
} | Select-Object -First 1
Require ([bool]$versioned) 'No inert versioned file is available for package metadata fixtures.'
$version=[Diagnostics.FileVersionInfo]::GetVersionInfo($versioned).FileVersion
Write-Fixture (Join-Path $fixture 'src/resource.h') ('#define DS_VERSION_STRING "'+$version+'"')
$git=Get-Command git.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1
function Fixture-Git { param([string[]]$Arguments) $null=Invoke-DsReleaseGit $fixture $Arguments }
Fixture-Git @('init','--quiet')
Fixture-Git @('config','core.autocrlf','false')
Fixture-Git @('config','commit.gpgSign','false')
Fixture-Git @('config','core.hooksPath',(Join-Path $output 'no-hooks'))
Fixture-Git @('remote','add','origin','https://github.com/fixture/release.git')
Fixture-Git @('add','--all')
Fixture-Git @('-c','user.name=Release contract fixture','-c','user.email=fixture@example.invalid','commit','--quiet','-m','Disposable release contract inputs')
$sourceFiles=@(Get-DsReleaseGateSources $fixture)
$identity=Get-DsReleaseSourceIdentity $fixture $sourceFiles
Require ($identity.repository -ceq 'fixture/release' -and $identity.files.Count -eq $sourceFiles.Count) 'Committed source identity was not exact.'
$priorGitIndex=$env:GIT_INDEX_FILE
try { $env:GIT_INDEX_FILE=Join-Path $output 'foreign-index'; Reject { Get-DsReleaseSourceIdentity $fixture $sourceFiles } 'Inherited Git index changed release authority.' } finally { $env:GIT_INDEX_FILE=$priorGitIndex }
$source=Join-Path $fixture 'src/a.cpp';$original=[IO.File]::ReadAllText($source)
Write-Fixture $source 'dirty input'
Reject { Get-DsReleaseSourceIdentity $fixture @(Get-DsReleaseGateSources $fixture) } 'Dirty effective source was accepted.'
Fixture-Git @('update-index','--assume-unchanged','src/a.cpp')
Reject { Get-DsReleaseSourceIdentity $fixture @(Get-DsReleaseGateSources $fixture) } 'assume-unchanged concealed changed compiler bytes.'
Fixture-Git @('update-index','--no-assume-unchanged','src/a.cpp')
Fixture-Git @('update-index','--skip-worktree','src/a.cpp')
Reject { Get-DsReleaseSourceIdentity $fixture @(Get-DsReleaseGateSources $fixture) } 'skip-worktree concealed changed compiler bytes.'
Fixture-Git @('update-index','--no-skip-worktree','src/a.cpp')
Fixture-Git @('add','src/a.cpp');Write-Fixture $source $original
Reject { Get-DsReleaseSourceIdentity $fixture @(Get-DsReleaseGateSources $fixture) } 'Staged effective change was accepted after working bytes were restored.'
Fixture-Git @('reset','--quiet','HEAD','--','src/a.cpp')
Write-Fixture (Join-Path $fixture '.git/info/exclude') "src/ignored.cpp`n"
Write-Fixture (Join-Path $fixture 'src/ignored.cpp') 'ignored compiler input'
Reject { Get-DsReleaseSourceIdentity $fixture @(Get-DsReleaseGateSources $fixture) } 'Ignored effective input was accepted.'
[IO.File]::Delete((Join-Path $fixture 'src/ignored.cpp'))
Write-Fixture (Join-Path $fixture 'src/.hidden.cpp') 'hidden input'
(Get-Item -LiteralPath (Join-Path $fixture 'src/.hidden.cpp') -Force).Attributes=[IO.FileAttributes]::Hidden
Reject { Get-DsReleaseSourceIdentity $fixture @(Get-DsReleaseGateSources $fixture) } 'Hidden untracked effective input was accepted.'
[IO.File]::Delete((Join-Path $fixture 'src/.hidden.cpp'))
[IO.File]::Move($source,(Join-Path $fixture 'src/renamed.cpp'))
Reject { Get-DsReleaseSourceIdentity $fixture @(Get-DsReleaseGateSources $fixture) } 'Renamed effective input was accepted.'
[IO.File]::Move((Join-Path $fixture 'src/renamed.cpp'),$source)
Write-Fixture (Join-Path $fixture 'docs/private-note.md') 'unrelated local note'
$sourceFiles=@(Get-DsReleaseGateSources $fixture);$identity=Get-DsReleaseSourceIdentity $fixture $sourceFiles
Require ($identity.files.Count -eq $sourceFiles.Count) 'Unrelated local documentation blocked effective-input packaging.'
$declared=@(& (Join-Path $PSScriptRoot 'validate_test_manifest.ps1') -PassThru)
Require ($declared.Count -gt 0) 'Current declared test inventory was not obtained.'
$artifacts=@()
foreach ($name in @('DisasmStudio.exe','DisasmStudio.pdb','GameMakerHelper.dll','DisasmStudioFoundation.lib','DisasmStudioWindowsServices.lib','DisasmStudioUi.lib','DisasmStudioRuntime.lib')) {
    $path=Join-Path $fixture ('build/Release/'+$name)
    Write-Fixture $path ('fixture '+$name)
    if ($name -eq 'DisasmStudio.exe') { Copy-Item -LiteralPath $versioned -Destination $path -Force }
    $artifacts+=Get-DsReleaseGateFile $path
}
$dependency=Join-Path $fixture 'vcpkg_installed/x64-windows-static/x64-windows-static'
Write-Fixture (Join-Path $dependency 'share/fixture/vcpkg.spdx.json') '{"spdxVersion":"SPDX-2.3","name":"fixture"}'
$dependencyFiles=@(Get-DsReleaseGateFile (Join-Path $dependency 'share/fixture/vcpkg.spdx.json'))
$runtime=@($artifacts | Where-Object { [IO.Path]::GetFileName($_.path) -eq 'DisasmStudioRuntime.lib' })[0]
function New-GateFixture {
    param([string]$Name)
    $owned=Join-Path $output $Name;$suite=Join-Path $owned 'suite';$boundaries=Join-Path $owned 'boundaries'
    $summary=[ordered]@{suite='All';complete=$true;setupFailure=$null;selected=$declared.Count;declared=$declared.Count;excluded=@();results=@($declared | ForEach-Object { [ordered]@{name=$_.Name;kind=$_.Kind;status='passed';phase='complete';error=$null;generatedPrograms=@($_.GeneratedPrograms | ForEach-Object { $g=New-DsGeneratedResult $_;$g.status='passed';$g.phase='complete';$g })} })}
    $logs=@{
        'x64_debug_test/run.log'="x64_debug_test: all checks passed (fixture)`n"
        'wow64_debug_test/run.log'="wow64_debug_test: all checks passed (fixture)`n"
        'authorization_watch_live_test/run.log'="authorization_watch_test: all checks passed`n"
        'static_listing_actions_test/app-objects/run.log'="static_listing_actions_test: passed (0 failure(s))`nLive patch restoration: passed (0 new failure(s))`nLive assembly scrolling: passed (0 new failure(s), 1 stable refills)`n"
        'live_text_inspection_ui_test/run.log'="live_text_inspection_ui_test: 0 failures`n"
        'native_watch_observation_ui_test/run.log'="native_watch_observation_ui_test: 0 failures`n"
        'native_stack_observation_ui_test/run.log'="native_stack_observation_ui_test: 0 failures`n"
        'decompiler_presentation_test/generated-c.run.log'="PASS typed C semantics: 1 cases`n"
        'decompiler_presentation_test/generated-python.run.log'="PASS typed Python semantics: 1 cases`n"
    }
    foreach ($entry in $logs.GetEnumerator()) { Write-Fixture (Join-Path $suite $entry.Key) $entry.Value }
    foreach ($result in $summary.results) {
        foreach ($program in $result.generatedPrograms) {
            $extension=@{C11='.c';Cpp20='.cpp';Python3='.py'}[$program.language]
            $names=@(($program.name+$extension),($program.name+'.emit.log'),($program.name+'.run.log'))
            if($program.language -eq 'Python3') {$names+=($program.name+'.runtime.log')}
            else {$names+=@(($program.name+'.build.log'),($program.name+'.exe'))}
            $program.artifacts=@($names | ForEach-Object {
                $path=Join-Path $suite ($result.name+'/'+$_)
                if(!(Test-Path -LiteralPath $path)) {Write-Fixture $path 'inert generated contract fixture'}
                [pscustomobject]@{name=$_;length=(Get-Item -LiteralPath $path).Length;sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash}
            })
        }
    }
    Write-Fixture (Join-Path $suite 'summary.json') ($summary | ConvertTo-Json -Depth 12)

    foreach ($name in @('static_listing_actions_test','release_workbench_test','feature_tabs_ui_test')) { Write-Fixture (Join-Path $suite "$name/app-objects/DisasmStudioRuntime.lib") 'fixture DisasmStudioRuntime.lib' }
    foreach ($name in @('live_text_inspection_ui_test','native_watch_observation_ui_test','native_stack_observation_ui_test')) { Write-Fixture (Join-Path $suite "$name/DisasmStudioRuntime.lib") 'fixture DisasmStudioRuntime.lib' }
    Write-Fixture (Join-Path $boundaries 'inputs.json') ($artifacts | Where-Object { $_.path -like '*.lib' } | ConvertTo-Json)
    $phases=@(Get-DsReleasePackagePhases | ForEach-Object {
        $log=Join-Path $owned ($_.ToString()+'.log');Write-Fixture $log 'synthetic contract evidence only'
        [ordered]@{name=$_;status='passed';log=$log;startedUtc='2026-01-01T00:00:00Z';finishedUtc='2026-01-01T00:00:01Z'}
    })
    $gate=[ordered]@{
        schema=1;runId=('fixture-'+$Name);status='passed';finishedUtc='2026-01-01T00:00:02Z';error=$null
        configuration='Release';platform='x64';repository=$fixture;commit=$identity.commit;releaseSource=$identity;packageRequested=$true
        features=@{engines=$false;inlineC=$false};requiredEnvironment=@{DS_REQUIRE_LIVE_DEBUG_TESTS='1';DS_PATCH_RESTORATION_LIVE_TEST='1';DS_LIVE_SCROLL_TEST='1'}
        sourceFiles=$sourceFiles;dependencyRoot=$dependency;dependencyFiles=$dependencyFiles;artifacts=$artifacts
        toolchain=@{version='fixture';msbuild=$runtime};python=@{version='fixture';executable=$runtime;optimize=0}
        declaredTests=@($declared | ForEach-Object { [ordered]@{name=$_.Name;kind=$_.Kind;generatedPrograms=$_.GeneratedPrograms} });phases=$phases;suiteDirectory=$suite;boundaryDirectory=$boundaries
    }
    $path=Join-Path $owned 'gate.json';Write-Fixture $path ($gate | ConvertTo-Json -Depth 12)
    [pscustomobject]@{gate=$gate;record=(Get-DsReleaseGateFile $path);output=$owned}
}
$fixtureGate=New-GateFixture 'good'
Assert-DsReleasePackageGate $fixtureGate.gate $declared
foreach ($status in @('running','failed','interrupted','skipped')) {
    $bad=Clone-Fixture $fixtureGate.gate;$bad.status=$status
    Reject { Assert-DsReleasePackageGate $bad $declared } "Gate status $status was accepted."
}
foreach ($field in @('schema','finishedUtc','commit','releaseSource','packageRequested','declaredTests')) {
    $bad=Clone-Fixture $fixtureGate.gate
    switch ($field) { schema {$bad.schema=99};finishedUtc {$bad.finishedUtc=$null};commit {$bad.commit='stale'};releaseSource {$bad.releaseSource=$null};packageRequested {$bad.packageRequested=$false};declaredTests {$bad.declaredTests=@()} }
    Reject { Assert-DsReleasePackageGate $bad $declared } "Invalid gate $field was accepted."
}
foreach ($field in @('status','name','finishedUtc')) {
    $bad=Clone-Fixture $fixtureGate.gate;$bad.phases[0].$field='invalid'
    if ($field -eq 'finishedUtc') { $bad.phases[0].$field=$null }
    Reject { Assert-DsReleasePackageGate $bad $declared } "Invalid phase $field was accepted."
}
$bad=Clone-Fixture $fixtureGate.gate;$bad.requiredEnvironment.DS_LIVE_SCROLL_TEST='0'
Reject { Assert-DsReleasePackageGate $bad $declared } 'Missing native mode was accepted.'
$summaryPath=Join-Path $fixtureGate.gate.suiteDirectory 'summary.json';$summaryText=[IO.File]::ReadAllText($summaryPath)
$summary=$summaryText | ConvertFrom-Json;$summary.suite='Core';Write-Fixture $summaryPath ($summary | ConvertTo-Json -Depth 8)
Reject { Assert-DsReleasePackageGate $fixtureGate.gate $declared } 'Focused Core summary was accepted.'
Write-Fixture $summaryPath $summaryText
$verify={
    Assert-DsReleaseGateFilesUnchanged $sourceFiles @(Get-DsReleaseGateSources $fixture)
    Assert-DsReleaseGateFilesUnchanged $artifacts @($artifacts | ForEach-Object { Get-DsReleaseGateFile $_.path })
    Assert-DsReleaseGateFilesUnchanged $dependencyFiles @($dependencyFiles | ForEach-Object { Get-DsReleaseGateFile $_.path })
    Assert-DsReleaseSourceIdentity $identity (Get-DsReleaseSourceIdentity $fixture $sourceFiles)
}
$package=New-DsControlledReleasePackage -Gate $fixtureGate.gate -GateRecord $fixtureGate.record -Expected $declared -OutputDirectory $fixtureGate.output -VerifyInputs $verify
$receipt=Get-Content -LiteralPath $package.receipt -Raw | ConvertFrom-Json
Require ($receipt.status -ceq 'complete' -and $receipt.gateSha256 -ceq $fixtureGate.record.sha256) 'Complete receipt omitted the exact final gate identity.'
$metadata=Get-Content -LiteralPath (Join-Path $fixtureGate.output 'package/build-metadata.json') -Raw | ConvertFrom-Json
Require ($metadata.declaredTests.Count -eq $declared.Count -and $metadata.repository -ceq 'fixture/release') 'Portable source/manifest identity differs.'
Require (@($receipt.payload | Where-Object path -eq 'DisasmStudio.pdb').Count -eq 1) 'Paired symbols were not bound to the package.'
Require (@($receipt.payload | Where-Object path -eq 'sbom/vcpkg/fixture.spdx.json').Count -eq 1 -and @($receipt.payload | Where-Object path -eq 'sbom/disasmstudio.spdx.json').Count -eq 1) 'Application/dependency SBOM layout changed.'
Assert-DsReleaseArchive $package.archive @($receipt.payload)
Assert-DsReleasePackageReceipt $package.receipt
$receiptText=[IO.File]::ReadAllText($package.receipt)
$badReceipt=Clone-Fixture $receipt;$badReceipt.archive.sha256=('0'*64)
Write-Fixture $package.receipt ($badReceipt | ConvertTo-Json -Depth 16)
Reject { Assert-DsReleasePackageReceipt $package.receipt } 'Receipt/archive digest mismatch was accepted.'
$badReceipt=Clone-Fixture $receipt;$badReceipt.gateSha256=('0'*64)
Write-Fixture $package.receipt ($badReceipt | ConvertTo-Json -Depth 16)
Reject { Assert-DsReleasePackageReceipt $package.receipt } 'Receipt/archive gate mismatch was accepted.'
Write-Fixture $package.receipt $receiptText
Reject { New-DsControlledReleasePackage -Gate $fixtureGate.gate -GateRecord $fixtureGate.record -Expected $declared -OutputDirectory $fixtureGate.output -VerifyInputs $verify } 'Existing complete package was replaced.'
foreach ($name in @('../escape','/absolute','C:/absolute','a\\b','a//b','./a','a/../b','a.','NUL.txt')) { Reject { Assert-DsReleaseEntryName $name } "Unsafe package path accepted: $name" }
$duplicates=@($receipt.payload)+@($receipt.payload[0])
Reject { Assert-DsReleaseArchive $package.archive $duplicates } 'Duplicate package inventory was accepted.'
$caseDuplicate=Clone-Fixture $receipt.payload[0];$caseDuplicate.path=$caseDuplicate.path.ToUpperInvariant()
Reject { Assert-DsReleaseArchive $package.archive (@($receipt.payload)+@($caseDuplicate)) } 'Case-colliding package inventory was accepted.'
$changed=Clone-Fixture $receipt.payload;$changed[0].sha256='BAD'
Reject { Assert-DsReleaseArchive $package.archive $changed } 'Archive payload mismatch was accepted.'
$foreign=New-GateFixture 'foreign'
Reject { New-DsControlledReleasePackage -Gate $foreign.gate -GateRecord $foreign.record -Expected $declared -OutputDirectory $fixtureGate.output -VerifyInputs $verify } 'Foreign gate output owner was accepted.'
$bad=Clone-Fixture $foreign.gate;$bad.runId='forged-prior-json'
Reject { New-DsControlledReleasePackage -Gate $bad -GateRecord $foreign.record -Expected $declared -OutputDirectory $foreign.output -VerifyInputs $verify } 'Different in-memory and final report identities were accepted.'
$failedCopy=New-GateFixture 'copy-failure'
$pdb=@($artifacts | Where-Object { [IO.Path]::GetFileName($_.path) -eq 'DisasmStudio.pdb' })[0];$pdbText=[IO.File]::ReadAllText($pdb.path)
Write-Fixture $pdb.path 'same name, wrong symbols'
Reject { New-DsControlledReleasePackage -Gate $failedCopy.gate -GateRecord $failedCopy.record -Expected $declared -OutputDirectory $failedCopy.output -VerifyInputs {} } 'Changed paired symbols were packaged.'
Require (!(Test-Path -LiteralPath (Join-Path $failedCopy.output 'package.complete.json'))) 'Failed copy published a complete receipt.'
Write-Fixture $pdb.path $pdbText;(Get-Item -LiteralPath $pdb.path).LastWriteTimeUtc=[DateTime]::new($pdb.modifiedTicks,[DateTimeKind]::Utc)
$badSbom=New-GateFixture 'sbom-failure'
$spdx=$dependencyFiles[0];$spdxText=[IO.File]::ReadAllText($spdx.path)
Write-Fixture $spdx.path '{"changed":"dependency evidence"}'
Reject { New-DsControlledReleasePackage -Gate $badSbom.gate -GateRecord $badSbom.record -Expected $declared -OutputDirectory $badSbom.output -VerifyInputs {} } 'Changed dependency SBOM was packaged.'
Require (!(Test-Path -LiteralPath (Join-Path $badSbom.output 'package.complete.json'))) 'Changed SBOM published a receipt.'
Write-Fixture $spdx.path $spdxText;(Get-Item -LiteralPath $spdx.path).LastWriteTimeUtc=[DateTime]::new($spdx.modifiedTicks,[DateTimeKind]::Utc)
# Same length and restored timestamp must not conceal content replacement.
$copyRecord=Get-DsReleaseGateFile $pdb.path
$flipped=('x' * [int]$copyRecord.length);Write-Fixture $pdb.path $flipped
(Get-Item -LiteralPath $pdb.path).LastWriteTimeUtc=[DateTime]::new($copyRecord.modifiedTicks,[DateTimeKind]::Utc)
Reject { Copy-DsReleaseVerifiedFile $copyRecord $fixture (Join-Path $output 'bad-symbols-copy') } 'Equal-length restored-time symbol substitution passed.'
Write-Fixture $pdb.path $pdbText;(Get-Item -LiteralPath $pdb.path).LastWriteTimeUtc=[DateTime]::new($pdb.modifiedTicks,[DateTimeKind]::Utc)
$writer=[IO.File]::Open($pdb.path,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
try { Reject { Copy-DsReleaseVerifiedFile $pdb $fixture (Join-Path $output 'actively-written-symbols') } 'An active incompatible writer was allowed through verified copying.' } finally { $writer.Dispose() }
$evidenceFailure=New-GateFixture 'evidence-failure';$calls=@{count=0}
Reject { New-DsControlledReleasePackage -Gate $evidenceFailure.gate -GateRecord $evidenceFailure.record -Expected $declared -OutputDirectory $evidenceFailure.output -VerifyInputs {
    $calls.count++
    if ($calls.count -eq 2) { Write-Fixture (Join-Path $evidenceFailure.gate.suiteDirectory 'x64_debug_test/run.log') 'late changed completion evidence' }
} } 'Evidence changed after copying was accepted.'
Require ($calls.count -eq 2 -and !(Test-Path -LiteralPath (Join-Path $evidenceFailure.output 'package.complete.json'))) 'Changed late evidence published completion.'
$lateFailure=New-GateFixture 'late-failure';$calls=@{count=0}
Reject { New-DsControlledReleasePackage -Gate $lateFailure.gate -GateRecord $lateFailure.record -Expected $declared -OutputDirectory $lateFailure.output -VerifyInputs { $calls.count++;if ($calls.count -eq 2) { throw 'late input retirement' } } } 'Post-copy input retirement was accepted.'
Require ($calls.count -eq 2 -and !(Test-Path -LiteralPath (Join-Path $lateFailure.output 'package.complete.json'))) 'Late failure published a complete receipt.'
Require ((Get-DsReleaseGateFile $lateFailure.record.path).sha256 -ceq $lateFailure.record.sha256) 'Packaging failure rewrote completed gate evidence.'
# Public contract: only a switch activates release packaging; no prior-report path.
$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'run_release_gate.ps1'),[ref]$tokens,[ref]$errors)
Require (@($errors).Count -eq 0) 'Gate script does not parse.'
$params=@($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
Require (($params -join ',') -ceq 'PythonExecutable,OutputRoot,CreateReleasePackage,BuildTimeoutSeconds,SuiteTimeoutSeconds') 'Public release entrypoint accepts an unexpected bypass/input.'
$dispatch=@($ast.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'New-DsControlledReleasePackage'},$true))
Require ($dispatch.Count -eq 1 -and $dispatch[0].Extent.Text -match '-Gate \$report' -and $dispatch[0].Extent.Text -match '-Expected \$expected' -and $dispatch[0].Extent.Text -match 'Assert-DsReleaseSourceIdentity') 'Gate-to-package ownership dispatch changed.'
Require ($ast.Extent.Text.IndexOf('New-DsControlledReleasePackage') -lt $ast.Extent.Text.IndexOf('$mutex.ReleaseMutex()')) 'Package handoff releases checkout ownership first.'
Require ($ast.Extent.Text -match 'if \(\$CreateReleasePackage\) \{\s*\$report.sourceFiles' -and $ast.Extent.Text -match 'if \(!\$gateFinalized\)') 'Dirty ordinary verification or finalized-report preservation regressed.'
# Execute only the real public refusal path on a disposable tree. No app build or target can run.
$public=Join-Path $output 'public'
foreach ($relative in @('tests/run_release_gate.ps1','tests/ReleaseGate.ps1','tests/GeneratedPrograms.ps1','tests/TestProcess.ps1','tests/TestProcessNative.cs','tools/BuildToolchain.ps1','tools/ReleasePackage.ps1')) {
    $destination=Join-Path $public $relative;[IO.Directory]::CreateDirectory((Split-Path -Parent $destination)) | Out-Null
    Copy-Item -LiteralPath (Join-Path $root $relative) -Destination $destination
}
Write-Fixture (Join-Path $public 'build.ps1') "throw 'Sentinel: release refusal reached a build'"
. (Join-Path $PSScriptRoot 'TestProcess.ps1')
$shell=if ($PSVersionTable.PSEdition -eq 'Core') { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'powershell.exe' }
$saved=$env:DS_X64_DEBUGGEE
try {
    $env:DS_X64_DEBUGGEE='1'
    Reject { Invoke-DsTestProcess $shell @('-NoProfile','-File',(Join-Path $public 'tests/run_release_gate.ps1'),'-CreateReleasePackage') (Join-Path $output 'public-refusal.log') -TimeoutSeconds 60 } 'Public package mode bypassed inherited-selector refusal.'
} finally { $env:DS_X64_DEBUGGEE=$saved }
$reports=@(Get-ChildItem -LiteralPath (Join-Path $public 'build/Tests/release-gate') -Recurse -Filter gate.json -File)
Require ($reports.Count -eq 1) 'Public refused package omitted gate evidence.'
$report=Get-Content -LiteralPath $reports[0].FullName -Raw | ConvertFrom-Json
Require ($report.status -ceq 'failed' -and $report.packageRequested -and @($report.phases).Count -eq 0 -and $report.error -match 'DS_X64_DEBUGGEE') 'Public package refusal did not precede all build/launch phases.'
Require (@(Get-ChildItem -LiteralPath $public -Recurse -Filter package.complete.json -File).Count -eq 0) 'Public refusal published release authority.'
Write-DsReleaseJson (Join-Path $output 'contract.json') ([ordered]@{schema=1;status='passed';checks=$checks;declaredTests=$declared.Count;syntheticFixturesOnly=$true;appNativeValidation=$false})
Write-Host "Release package contracts passed: $checks checks; $($declared.Count) current manifest declarations. Synthetic package fixtures only, no app/native validation. Artifacts: $output"
