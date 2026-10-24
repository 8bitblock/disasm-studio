# Shared, fail-closed evidence checks for the controlled local release gate.
# This file performs no builds or launches when dot-sourced.
. (Join-Path $PSScriptRoot 'GeneratedPrograms.ps1')

function Assert-DsReleaseGatePathBudget {
    param([Parameter(Mandatory)][string]$OutputDirectory)
    # The suite appends a 52-character run id. Live integration resolves this
    # executable through GetModuleFileNameA[MAX_PATH], including its terminator.
    $probe = Join-Path $OutputDirectory ('suite\' + ('r' * 52) + '\static_listing_actions_test\app-objects\static_listing_actions_test.exe')
    if ([IO.Path]::GetFullPath($probe).Length -ge 260) {
        throw 'Repository path is too long for mandatory native integration fixtures; run the release gate from a shorter checkout path.'
    }
}

function Assert-DsReleaseGateEnvironment {
    param([System.Collections.IDictionary]$Environment)
    $allowedDs = @('DS_REQUIRE_LIVE_DEBUG_TESTS','DS_PATCH_RESTORATION_LIVE_TEST','DS_LIVE_SCROLL_TEST','DS_LIVE_SCROLL_DIAGNOSTICS','DS_TEST_PYTHON')
    $buildOverrides = @('VCPKGINSTALLEDDIR','VCPKGROOT','VCPKGMANIFESTFEATURES','VCPKGMANIFESTINSTALL','VCPKGENABLED','VCPKGENABLEMANIFEST','VCPKGTARGETTRIPLET','VCPKGHOSTTRIPLET','VCPKGOVERLAYPORTS','VCPKGOVERLAYTRIPLETS','VCPKG_OVERLAY_PORTS','VCPKG_OVERLAY_TRIPLETS','VCPKG_DEFAULT_TRIPLET','VCPKG_DEFAULT_HOST_TRIPLET','OUTDIR','INTDIR','TARGETPATH','TARGETNAME','DESIGNTIMEBUILD','BUILDSOLUTION','BUILDPROJECTREFERENCES','VCTARGETSPATH','DIRECTORYBUILDPROPSPATH','DIRECTORYBUILDTARGETSPATH','FORCEIMPORTBEFORECPPPROPS','FORCEIMPORTAFTERCPPPROPS','FORCEIMPORTBEFORECPPTARGETS','FORCEIMPORTAFTERCPPTARGETS')
    $rejected = @()
    foreach ($key in $Environment.Keys) {
        $name = ([string]$key).ToUpperInvariant()
        if ([string]::IsNullOrEmpty([string]$Environment[$key])) { continue }
        if (($name.StartsWith('DS') -and $name -notin $allowedDs) -or
            $name -in @('CL','_CL_','LINK','_LINK_','PYTHONOPTIMIZE') -or $name -in $buildOverrides) { $rejected += $name }
    }
    if ($rejected.Count) {
        throw ('Release verification refuses inherited selectors, child markers, output/target overrides or compiler/assertion overrides: ' + (($rejected | Sort-Object -Unique) -join ', ') + '. Clear them before running the gate.')
    }
}

function Get-DsReleaseGateFile {
    param([Parameter(Mandatory)][string]$Path)
    $before = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($before.PSIsContainer) { throw "Expected a file: $Path" }
    $length = $before.Length; $ticks = $before.LastWriteTimeUtc.Ticks
    $digest = (Get-FileHash -LiteralPath $before.FullName -Algorithm SHA256).Hash
    $after = Get-Item -LiteralPath $before.FullName -ErrorAction Stop
    if ($after.Length -ne $length -or $after.LastWriteTimeUtc.Ticks -ne $ticks) { throw "Verification input changed while hashing: $Path" }
    [pscustomobject][ordered]@{ path = $before.FullName; length = $length; modifiedTicks = $ticks; sha256 = $digest }
}

function Get-DsReleaseGateSources {
    param([Parameter(Mandatory)][string]$Repository)
    $root = [IO.Path]::GetFullPath($Repository)
    $paths = [Collections.Generic.List[string]]::new()
    foreach ($directory in @('src','tests','tools','triplets','.github\workflows')) {
        $absolute = Join-Path $root $directory
        if (!(Test-Path -LiteralPath $absolute -PathType Container)) { throw "Missing source/configuration directory: $absolute" }
        foreach ($file in Get-ChildItem -LiteralPath $absolute -Recurse -File -Force) { $paths.Add($file.FullName) }
    }
    foreach ($file in Get-ChildItem -LiteralPath $root -File -Force) {
        if ($file.Name -match '\.(sln|vcxproj|props|targets)$' -or $file.Name -in @('build.ps1','vcpkg.json','vcpkg-configuration.json','Directory.Build.props','Directory.Build.targets','.gitattributes','.gitmodules')) { $paths.Add($file.FullName) }
    }
    @($paths | Sort-Object -Unique | ForEach-Object { Get-DsReleaseGateFile $_ })
}

function Assert-DsReleaseGateFilesUnchanged {
    param([Parameter(Mandatory)][object[]]$Before, [Parameter(Mandatory)][object[]]$After,
          [string]$Description = 'Verification inputs')
    if ($Before.Count -ne $After.Count) { throw "$Description changed: file count differs." }
    $current = @{}
    foreach ($record in $After) {
        if ($current.ContainsKey($record.path)) { throw "$Description contains a duplicate file: $($record.path)" }
        $current[$record.path] = $record
    }
    foreach ($record in $Before) {
        $other = $current[$record.path]
        if (!$other -or $record.sha256 -cne $other.sha256 -or $record.length -ne $other.length -or $record.modifiedTicks -ne $other.modifiedTicks) {
            throw "$Description changed during verification: $($record.path)"
        }
        $current.Remove($record.path)
    }
    if ($current.Count) { throw "$Description contains unmatched files." }
}

function Assert-DsReleaseGateSummary {
    param([Parameter(Mandatory)]$Summary, [Parameter(Mandatory)][object[]]$Expected)
    foreach ($field in @('complete','suite','setupFailure','selected','declared','excluded','results')) {
        if ($field -notin $Summary.PSObject.Properties.Name) { throw "Release summary is missing field $field." }
    }
    if ($Summary.complete -isnot [bool] -or !$Summary.complete -or $Summary.suite -cne 'All' -or
        $null -ne $Summary.setupFailure -or $Summary.selected -ne $Expected.Count -or $Summary.declared -ne $Expected.Count -or
        $null -eq $Summary.excluded -or @($Summary.excluded).Count -ne 0 -or @($Summary.results).Count -ne $Expected.Count) {
        throw 'Release gate requires a complete Suite All summary with every current declaration selected, no exclusions and no setup failure.'
    }
    $expectedByName = @{}
    foreach ($record in $Expected) {
        if ($expectedByName.ContainsKey($record.Name)) { throw "Duplicate expected declaration: $($record.Name)" }
        $expectedByName[$record.Name] = $record
    }
    foreach ($result in $Summary.results) {
        foreach ($field in @('name','kind','status','phase','error')) {
            if ($field -notin $result.PSObject.Properties.Name) { throw "Release test result is missing field $field." }
        }
        $expectedRecord = $expectedByName[$result.name]
        if (!$expectedRecord -or $result.name -cne $expectedRecord.Name -or $result.kind -cne $expectedRecord.Kind) { throw "Unknown, duplicate or mismatched test result: $($result.name)" }
        if ($result.status -cne 'passed' -or $result.phase -cne 'complete' -or $null -ne $result.error) { throw "Test did not complete successfully: $($result.name)" }
        Assert-DsGeneratedSummary $result @($expectedRecord.GeneratedPrograms)
        $expectedByName.Remove($result.name)
    }
    if ($expectedByName.Count) { throw 'Release summary omitted declared tests.' }
    $requiredKinds = @{
        x64_debug_test='LIVE_TEST'; wow64_debug_test='LIVE_TEST'; authorization_watch_live_test='LIVE_TEST'
        static_listing_actions_test='INTEGRATION_TEST'; release_workbench_test='INTEGRATION_TEST'; feature_tabs_ui_test='INTEGRATION_TEST'
        live_text_inspection_ui_test='INTEGRATION_TEST'; native_watch_observation_ui_test='INTEGRATION_TEST'; native_stack_observation_ui_test='INTEGRATION_TEST'; decompiler_presentation_test='TEST'
    }
    foreach ($required in $requiredKinds.Keys) {
        $declaration = @($Expected | Where-Object Name -CEQ $required)
        if ($declaration.Count -ne 1 -or $declaration[0].Kind -cne $requiredKinds[$required]) { throw "Mandatory release fixture is absent or misclassified: $required" }
    }
}

function Assert-DsReleaseGateLog {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string[]]$RequiredPatterns,
          [switch]$RejectSkips)
    $text = [IO.File]::ReadAllText($Path)
    if ($RejectSkips -and $text -match '(?im)^.*\bSKIP(?:PED)?\b.*$') { throw "Mandatory release coverage was skipped: $Path" }
    foreach ($pattern in $RequiredPatterns) {
        if ($text -notmatch $pattern) { throw "Required completion evidence is missing in $Path (pattern: $pattern)" }
    }
}

function Assert-DsReleaseGateEvidence {
    param([Parameter(Mandatory)][string]$SuiteDirectory, [Parameter(Mandatory)][string]$RuntimeHash)
    Assert-DsReleaseGateLog (Join-Path $SuiteDirectory 'x64_debug_test\run.log') @('(?m)^x64_debug_test: all checks passed \(') -RejectSkips
    Assert-DsReleaseGateLog (Join-Path $SuiteDirectory 'wow64_debug_test\run.log') @('(?m)^wow64_debug_test: all checks passed \(') -RejectSkips
    Assert-DsReleaseGateLog (Join-Path $SuiteDirectory 'authorization_watch_live_test\run.log') @('(?m)^authorization_watch_test: all checks passed\r?$') -RejectSkips
    Assert-DsReleaseGateLog (Join-Path $SuiteDirectory 'static_listing_actions_test\app-objects\run.log') @(
        '(?m)^static_listing_actions_test: passed \(0 failure\(s\)\)\r?$',
        '(?m)^Live patch restoration: passed \(0 new failure\(s\)\)\r?$',
        '(?m)^Live assembly scrolling: passed \(0 new failure\(s\), [1-9][0-9]* stable refills\)\r?$'
    ) -RejectSkips
    foreach ($name in @('static_listing_actions_test','release_workbench_test','feature_tabs_ui_test')) {
        $copy = Get-DsReleaseGateFile (Join-Path $SuiteDirectory "$name\app-objects\DisasmStudioRuntime.lib")
        if ($copy.sha256 -cne $RuntimeHash) { throw "Integration tested a different runtime archive: $name" }
    }
    foreach ($name in @('live_text_inspection_ui_test','native_watch_observation_ui_test','native_stack_observation_ui_test')) {
        Assert-DsReleaseGateLog (Join-Path $SuiteDirectory "$name\run.log") @("(?m)^${name}: 0 failures\r?`$") -RejectSkips
        $inspectionRuntime = Get-DsReleaseGateFile (Join-Path $SuiteDirectory "$name\DisasmStudioRuntime.lib")
        if ($inspectionRuntime.sha256 -cne $RuntimeHash) { throw "Integration tested a different runtime archive: $name" }
    }
    foreach ($language in @('c','python')) {
        Assert-DsReleaseGateLog (Join-Path $SuiteDirectory "decompiler_presentation_test\generated-$language.run.log") @("(?m)^PASS typed $(@{c='C';python='Python'}[$language]) semantics: [1-9][0-9]* cases\r?`$")
    }
}

function Assert-DsReleaseGateBoundaryEvidence {
    param([Parameter(Mandatory)][string]$PhaseLog, [Parameter(Mandatory)][string]$Repository,
          [Parameter(Mandatory)][object[]]$Artifacts)
    Assert-DsReleaseGateLog $PhaseLog @('(?m)^Foundation whole-archive boundary passed\.\r?$','(?m)^WindowsServices whole-archive boundary passed\.\r?$')
    $matches = [regex]::Matches([IO.File]::ReadAllText($PhaseLog),'(?m)^Library boundary artifacts: (.+?)\r?$')
    if ($matches.Count -ne 1) { throw 'Boundary verifier did not identify exactly one evidence directory.' }
    $directory = [IO.Path]::GetFullPath($matches[0].Groups[1].Value)
    $allowed = [IO.Path]::GetFullPath((Join-Path $Repository 'build\Tests\library-boundaries')).TrimEnd([char[]]'\/') + [IO.Path]::DirectorySeparatorChar
    if (!$directory.StartsWith($allowed,[StringComparison]::OrdinalIgnoreCase)) { throw 'Boundary evidence is outside this repository verification output.' }
    $decodedInputs = Get-Content -LiteralPath (Join-Path $directory 'inputs.json') -Raw | ConvertFrom-Json
    $inputs = @($decodedInputs)
    $archives = @($Artifacts | Where-Object { [IO.Path]::GetExtension($_.path) -eq '.lib' })
    if ($inputs.Count -ne $archives.Count) { throw 'Boundary input inventory differs from the built library inventory.' }
    $remaining = @{}; foreach ($archive in $archives) { $remaining[$archive.path] = $archive.sha256 }
    foreach ($inputRecord in $inputs) {
        if (!$remaining.ContainsKey($inputRecord.path) -or $remaining[$inputRecord.path] -cne $inputRecord.sha256) { throw 'Boundary verification used a different or duplicate runtime/component archive.' }
        $remaining.Remove($inputRecord.path)
    }
    if ($remaining.Count) { throw 'Boundary verification omitted a component archive.' }
    $directory
}
