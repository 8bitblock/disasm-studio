# Internal helpers for run_release_gate.ps1. Dot-sourcing performs no work.
# The supported release entrypoint always runs a fresh gate. No report-import CLI exists.

function Get-DsReleaseRelativePath {
    param([string]$Root,[string]$Path)
    $prefix = [IO.Path]::GetFullPath($Root).TrimEnd([char[]]'\/') + [IO.Path]::DirectorySeparatorChar
    $full = [IO.Path]::GetFullPath($Path)
    if (!$full.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) { throw 'Release input is outside its owned root.' }
    $relative = $full.Substring($prefix.Length).Replace('\','/')
    Assert-DsReleaseEntryName $relative
    $relative
}
function Assert-DsReleaseEntryName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name) -or $Name -match '[\\:\x00-\x1f]' -or $Name.StartsWith('/') -or
        @($Name.Split('/') | Where-Object { $_ -in @('','.','..') -or $_ -match '[. ]$' -or $_ -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)' }).Count) {
        throw 'Unsafe or ambiguous release entry name.'
    }
}
function Assert-DsReleasePlainPath {
    param([string]$Root,[string]$Path)
    $relative = Get-DsReleaseRelativePath $Root $Path
    $current = [IO.Path]::GetFullPath($Root)
    foreach ($part in @('') + $relative.Split('/')) {
        if ($part) { $current = Join-Path $current $part }
        $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Release inputs cannot traverse reparse points.' }
    }
}
function Test-DsReleaseEffectivePath {
    param([string]$Path)
    $Path -match '^(src|tests|tools|triplets|\.github/workflows)/' -or
        ($Path -notmatch '/' -and ($Path -match '\.(sln|vcxproj|props|targets)$' -or
         $Path -in @('build.ps1','vcpkg.json','vcpkg-configuration.json','.gitattributes','.gitmodules')))
}
function Invoke-DsReleaseGit {
    param([string]$Repository,[string[]]$Arguments)
    $git = Get-Command git.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $result = & $git.Source -C $Repository @Arguments 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Release source Git identity could not be verified.' }
    ($result -join "`n")
}
function Get-DsReleaseSourceIdentity {
    param([string]$Repository,[object[]]$SourceFiles)
    foreach ($name in @('GIT_DIR','GIT_COMMON_DIR','GIT_WORK_TREE','GIT_INDEX_FILE','GIT_OBJECT_DIRECTORY','GIT_ALTERNATE_OBJECT_DIRECTORIES','GIT_CONFIG_COUNT','GIT_CONFIG','GIT_CONFIG_GLOBAL','GIT_CONFIG_SYSTEM')) {
        if ([Environment]::GetEnvironmentVariable($name,'Process')) { throw 'Release source refuses inherited Git authority overrides.' }
    }
    $top = Invoke-DsReleaseGit $Repository @('rev-parse','--show-toplevel')
    if (![string]::Equals([IO.Path]::GetFullPath($top),[IO.Path]::GetFullPath($Repository),[StringComparison]::OrdinalIgnoreCase)) { throw 'Release source must be the exact Git checkout root.' }
    $commit = Invoke-DsReleaseGit $Repository @('rev-parse','--verify','HEAD^{commit}')
    $tree = Invoke-DsReleaseGit $Repository @('rev-parse','--verify','HEAD^{tree}')
    # Report a canonical public repository locator only; never copy URL credentials.
    $origin = Invoke-DsReleaseGit $Repository @('remote','get-url','origin')
    if ($origin -match '^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$' -or
        $origin -match '^git@github\.com:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$') { $repositoryId = $Matches[1] }
    else { throw 'Release packaging requires a credential-free GitHub origin identity.' }
    $entries = @{}
    $raw = Invoke-DsReleaseGit $Repository @('ls-tree','-r','-z','--full-tree',$commit)
    foreach ($line in $raw.Split([char[]]@([char]0),[StringSplitOptions]::RemoveEmptyEntries)) {
        if ($line -notmatch '^(\d+) (\w+) ([0-9a-f]+)\t(.+)$') { throw 'Malformed committed source inventory.' }
        $mode=$Matches[1];$kind=$Matches[2];$hash=$Matches[3];$path=$Matches[4]
        if (!(Test-DsReleaseEffectivePath $path)) { continue }
        Assert-DsReleaseEntryName $path
        if ($kind -ne 'blob' -or $mode -notin @('100644','100755') -or $entries.ContainsKey($path)) { throw 'Release source contains a duplicate, link or unsupported entry.' }
        $entries[$path]=$hash
    }
    if (!$SourceFiles.Count -or $entries.Count -ne $SourceFiles.Count) { throw 'Effective sources differ from the committed inventory (including ignored/untracked/missing files).' }
    $records = @()
    foreach ($file in $SourceFiles) {
        $relative = Get-DsReleaseRelativePath $Repository $file.path
        Assert-DsReleasePlainPath $Repository $file.path
        if (!$entries.ContainsKey($relative)) { throw 'An effective source is not committed.' }
        # Do not let an external clean filter hide bytes that the compiler will see.
        $attribute = Invoke-DsReleaseGit $Repository @('check-attr','filter','--',$relative)
        if ($attribute -notmatch ': filter: (unspecified|unset)$') { throw 'Release source uses an unsupported Git content filter.' }
        # Explicit hashing also catches assume-unchanged/skip-worktree files. Git's
        # built-in text conversion permits a clean Windows CRLF checkout.
        $actual = Invoke-DsReleaseGit $Repository @('hash-object',('--path='+$relative),'--',$file.path)
        if ($actual -cne $entries[$relative]) { throw "Effective source differs from HEAD: $relative" }
        $records += [pscustomobject][ordered]@{path=$relative;gitBlob=$actual;length=$file.length;sha256=$file.sha256}
        $entries.Remove($relative)
    }
    # Staged changes also refuse, even when working bytes were restored to HEAD.
    $index = Invoke-DsReleaseGit $Repository @('diff','--cached','--name-only','--no-ext-diff',$commit,'--','src','tests','tools','triplets','.github/workflows','*.sln','*.vcxproj','*.props','*.targets','build.ps1','vcpkg.json','vcpkg-configuration.json','.gitattributes','.gitmodules')
    if ($index) { throw 'Release effective inputs contain staged changes.' }
    if ((Invoke-DsReleaseGit $Repository @('rev-parse','--verify','HEAD^{commit}')) -cne $commit) { throw 'Release HEAD changed during source verification.' }
    [pscustomobject][ordered]@{repository=$repositoryId;commit=$commit;tree=$tree;files=@($records | Sort-Object path)}
}
function Assert-DsReleaseSourceIdentity {
    param($Expected,$Current)
    if (($Expected | ConvertTo-Json -Depth 8 -Compress) -cne ($Current | ConvertTo-Json -Depth 8 -Compress)) { throw 'Release committed source identity changed.' }
}
function Write-DsReleaseJson {
    param([string]$Path,$Value)
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 16))
    $stream = [IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
}
function Get-DsReleasePackagePhases {
    @('python-runtime','source-ownership','ownership-contract','runner-contract','gate-contract','package-contract','rebuild','library-boundaries','startup-smoke','all-tests')
}
function Assert-DsReleasePackageGate {
    param($Gate,[object[]]$Expected)
    if ($Gate.schema -ne 1 -or $Gate.status -cne 'passed' -or !$Gate.finishedUtc -or $Gate.error -or
        !$Gate.runId -or $Gate.configuration -cne 'Release' -or $Gate.platform -cne 'x64' -or
        !$Gate.releaseSource -or $Gate.commit -cne $Gate.releaseSource.commit -or !$Gate.packageRequested -or
        $Gate.features.engines -ne $false -or $Gate.features.inlineC -ne $false) { throw 'Only the completed fresh controlled release gate may package.' }
    $names = @(Get-DsReleasePackagePhases)
    if (@($Gate.phases).Count -ne $names.Count) { throw 'Release gate phase inventory differs.' }
    for ($i=0;$i -lt $names.Count;$i++) {
        $phase=$Gate.phases[$i]
        if ($phase.name -cne $names[$i] -or $phase.status -cne 'passed' -or !$phase.finishedUtc) { throw 'A mandatory gate phase did not complete.' }
    }
    foreach ($key in @('DS_REQUIRE_LIVE_DEBUG_TESTS','DS_PATCH_RESTORATION_LIVE_TEST','DS_LIVE_SCROLL_TEST')) {
        if ($Gate.requiredEnvironment.$key -cne '1') { throw 'Release gate omitted mandatory native coverage.' }
    }
    $expectedRows = @($Expected | ForEach-Object { [ordered]@{name=$_.Name;kind=$_.Kind;generatedPrograms=$_.GeneratedPrograms} })
    if (($Gate.declaredTests | ConvertTo-Json -Depth 8 -Compress) -cne ($expectedRows | ConvertTo-Json -Depth 8 -Compress)) { throw 'Release declared inventory differs from the current manifest.' }
    $summary = Get-Content -LiteralPath (Join-Path $Gate.suiteDirectory 'summary.json') -Raw | ConvertFrom-Json
    Assert-DsReleaseGateSummary $summary $Expected
    $runtime = @($Gate.artifacts | Where-Object { [IO.Path]::GetFileName($_.path) -ceq 'DisasmStudioRuntime.lib' })
    if ($runtime.Count -ne 1) { throw 'Missing exact tested runtime identity.' }
    Assert-DsReleaseGateEvidence $Gate.suiteDirectory $runtime[0].sha256
    foreach ($result in $summary.results) { Assert-DsGeneratedEvidence $result (Join-Path $Gate.suiteDirectory $result.name) }
}
function Copy-DsReleaseVerifiedFile {
    param($Record,[string]$SourceRoot,[string]$Destination)
    Assert-DsReleasePlainPath $SourceRoot $Record.path
    Assert-DsReleaseGateFilesUnchanged @($Record) @((Get-DsReleaseGateFile $Record.path)) 'Release copy source'
    [IO.Directory]::CreateDirectory((Split-Path -Parent $Destination)) | Out-Null
    # A held reader refuses write/delete sharing while the bytes are copied.
    $input = [IO.File]::Open($Record.path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $output = [IO.File]::Open($Destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $input.CopyTo($output);$output.Flush($true) } finally { $output.Dispose() }
    } finally { $input.Dispose() }
    $copy = Get-DsReleaseGateFile $Destination
    if ($copy.sha256 -cne $Record.sha256 -or $copy.length -ne $Record.length) { throw 'Copied release bytes differ from the verified input.' }
    Assert-DsReleaseGateFilesUnchanged @($Record) @((Get-DsReleaseGateFile $Record.path)) 'Release copy source'
}
function Assert-DsReleaseArchive {
    param([string]$Path,[object[]]$Inventory)
    Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
    $remaining = @{}
    foreach ($file in $Inventory) { Assert-DsReleaseEntryName $file.path; if ($remaining.ContainsKey($file.path)) { throw 'Duplicate release payload entry.' }; $remaining[$file.path]=$file }
    $zip = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        foreach ($entry in $zip.Entries) {
            Assert-DsReleaseEntryName $entry.FullName
            if (!$remaining.ContainsKey($entry.FullName)) { throw 'Archive has an unexpected or duplicate entry.' }
            $expected=$remaining[$entry.FullName]
            $stream=$entry.Open();$sha=[Security.Cryptography.SHA256]::Create()
            try { $hash=([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','') } finally { $sha.Dispose();$stream.Dispose() }
            if ($hash -cne $expected.sha256 -or $entry.Length -ne $expected.length) { throw 'Archive bytes differ from the verified package snapshot.' }
            $remaining.Remove($entry.FullName)
        }
    } finally { $zip.Dispose() }
    if ($remaining.Count) { throw 'Archive omitted verified package entries.' }
}
function New-DsControlledReleasePackage {
    param($Gate,$GateRecord,[object[]]$Expected,[string]$OutputDirectory,[scriptblock]$VerifyInputs)
    # Internal call only: the caller owns the checkout mutex, the live gate object,
    # final report and current manifest. Never deserialize a prior report as authority.
    Assert-DsReleasePackageGate $Gate $Expected
    & $VerifyInputs
    $output=[IO.Path]::GetFullPath($OutputDirectory)
    if (![string]::Equals((Split-Path -Parent $GateRecord.path),$output,[StringComparison]::OrdinalIgnoreCase)) { throw 'Gate report belongs to another output owner.' }
    Assert-DsReleasePlainPath $output $GateRecord.path
    $gateLease=[IO.File]::Open($GateRecord.path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
    Assert-DsReleaseGateFilesUnchanged @($GateRecord) @((Get-DsReleaseGateFile $GateRecord.path)) 'Final gate report'
    if ([IO.File]::ReadAllText($GateRecord.path) -cne ($Gate | ConvertTo-Json -Depth 12)) { throw 'On-disk gate differs from this invocation.' }
    $stage=Join-Path $output 'package';$archive=Join-Path $output 'DisasmStudio-x64-verified.zip'
    $receipt=Join-Path $output 'package.complete.json'
    if ((Test-Path -LiteralPath $stage) -or (Test-Path -LiteralPath $archive) -or (Test-Path -LiteralPath $receipt)) { throw 'Release output is already occupied.' }
    [IO.Directory]::CreateDirectory($stage) | Out-Null
    $entries=[Collections.Generic.List[object]]::new();$names=@{}
    $add = {
        param($record,[string]$sourceRoot,[string]$destination)
        Assert-DsReleaseEntryName $destination
        if ($names.ContainsKey($destination)) { throw 'Duplicate package payload name.' }
        $names[$destination]=$true
        Copy-DsReleaseVerifiedFile $record $sourceRoot (Join-Path $stage $destination)
        $entries.Add([pscustomobject][ordered]@{path=$destination;length=$record.length;sha256=$record.sha256})
    }
    $artifactNames=@('DisasmStudio.exe','DisasmStudio.pdb','GameMakerHelper.dll','DisasmStudioFoundation.lib','DisasmStudioWindowsServices.lib','DisasmStudioUi.lib','DisasmStudioRuntime.lib')
    if (@($Gate.artifacts).Count -ne $artifactNames.Count) { throw 'Built artifact inventory differs.' }
    $built=@()
    foreach ($name in $artifactNames) {
        $record=@($Gate.artifacts | Where-Object { [IO.Path]::GetFileName($_.path) -ceq $name })
        if ($record.Count -ne 1 -or (Get-DsReleaseRelativePath $Gate.repository $record[0].path) -cne ('build/Release/'+$name)) { throw 'Missing, duplicate or foreign built artifact.' }
        $built += [ordered]@{path=$name;length=$record[0].length;sha256=$record[0].sha256}
        if ($name -in @('DisasmStudio.exe','DisasmStudio.pdb')) { & $add $record[0] $Gate.repository $name }
    }
    $manifest=@($Gate.sourceFiles | Where-Object { (Get-DsReleaseRelativePath $Gate.repository $_.path) -ceq 'vcpkg.json' })
    if ($manifest.Count -ne 1) { throw 'Missing captured package manifest.' }
    & $add $manifest[0] $Gate.repository 'vcpkg.json'
    $sboms=@($Gate.dependencyFiles | Where-Object { [IO.Path]::GetFileName($_.path) -ceq 'vcpkg.spdx.json' })
    if (!$sboms.Count) { throw 'Missing captured dependency SPDX documents.' }
    foreach ($record in $sboms) {
        $relative=Get-DsReleaseRelativePath $Gate.dependencyRoot $record.path
        if ($relative -notmatch '^share/([^/]+)/vcpkg\.spdx\.json$') { throw 'Unsupported dependency SPDX location.' }
        & $add $record $Gate.dependencyRoot ('sbom/vcpkg/'+$Matches[1]+'.spdx.json')
    }
    & $add $GateRecord $output 'verification/gate.json'
    $evidence=@()
    $collect = {
        param([string]$path,[string]$owner,[string]$relative)
        $record=Get-DsReleaseGateFile $path
        & $add $record $owner ('verification/'+$relative)
        $evidence += $record
    }
    # Call in this scope so every original evidence record is retained for recheck.
    . $collect (Join-Path $Gate.suiteDirectory 'summary.json') $Gate.suiteDirectory 'suite/summary.json'
    foreach ($log in Get-ChildItem -LiteralPath $Gate.suiteDirectory -Recurse -File -Force -Filter '*.log') {
        . $collect $log.FullName $Gate.suiteDirectory ('suite/'+(Get-DsReleaseRelativePath $Gate.suiteDirectory $log.FullName))
    }
    . $collect (Join-Path $Gate.boundaryDirectory 'inputs.json') $Gate.boundaryDirectory 'boundaries/inputs.json'
    foreach ($log in Get-ChildItem -LiteralPath $Gate.boundaryDirectory -Recurse -File -Force -Filter '*.log') {
        . $collect $log.FullName $Gate.boundaryDirectory ('boundaries/'+(Get-DsReleaseRelativePath $Gate.boundaryDirectory $log.FullName))
    }
    foreach ($phase in $Gate.phases) { . $collect $phase.log $output ('phases/'+$phase.name+'.log') }
    $sources=@($Gate.sourceFiles | ForEach-Object { [ordered]@{path=(Get-DsReleaseRelativePath $Gate.repository $_.path);length=$_.length;sha256=$_.sha256} })
    $dependencies=@($Gate.dependencyFiles | ForEach-Object { [ordered]@{path=(Get-DsReleaseRelativePath $Gate.dependencyRoot $_.path);length=$_.length;sha256=$_.sha256} })
    $resource=@($Gate.sourceFiles | Where-Object { (Get-DsReleaseRelativePath $Gate.repository $_.path) -ceq 'src/resource.h' })
    if ($resource.Count -ne 1) { throw 'Missing captured application version resource.' }
    $resourceText=[IO.File]::ReadAllText($resource[0].path)
    if ($resourceText -notmatch 'DS_VERSION_STRING\s+"([^"]+)"') { throw 'Application version resource is absent.' }
    $productVersion=$Matches[1]
    $exeVersion=[Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $stage 'DisasmStudio.exe'))
    if ($exeVersion.FileVersion -cne $productVersion -or $exeVersion.ProductVersion -cne $productVersion) { throw 'Copied executable version differs from captured sources.' }
    $created=[DateTime]::UtcNow.ToString('o')
    $exeEntry=@($entries | Where-Object path -ceq 'DisasmStudio.exe')[0]
    $application=[ordered]@{
        spdxVersion='SPDX-2.3';dataLicense='CC0-1.0';SPDXID='SPDXRef-DOCUMENT';name=('DisasmStudio-'+$productVersion)
        documentNamespace=('https://github.com/'+$Gate.releaseSource.repository+'/sbom/'+$Gate.commit+'/'+$Gate.runId)
        creationInfo=[ordered]@{created=$created;creators=@('Tool: DisasmStudio controlled gate packaging')}
        documentDescribes=@('SPDXRef-Package-DisasmStudio')
        packages=@([ordered]@{name='DisasmStudio';SPDXID='SPDXRef-Package-DisasmStudio';versionInfo=$productVersion;downloadLocation='NOASSERTION';filesAnalyzed=$false;licenseConcluded='NOASSERTION';licenseDeclared='NOASSERTION';copyrightText='NOASSERTION'})
        files=@([ordered]@{fileName='./DisasmStudio.exe';SPDXID='SPDXRef-File-DisasmStudio-exe';checksums=@([ordered]@{algorithm='SHA256';checksumValue=$exeEntry.sha256.ToLowerInvariant()});licenseConcluded='NOASSERTION';copyrightText='NOASSERTION'})
        relationships=@([ordered]@{spdxElementId='SPDXRef-Package-DisasmStudio';relationshipType='CONTAINS';relatedSpdxElement='SPDXRef-File-DisasmStudio-exe'})
    }
    $sbomIndex=[ordered]@{application='disasmstudio.spdx.json';dependencies=@($entries | Where-Object path -like 'sbom/vcpkg/*' | ForEach-Object { [ordered]@{package=[IO.Path]::GetFileName($_.path).Replace('.spdx.json','');document=$_.path.Substring(5);sha256=$_.sha256} })}
    foreach ($item in @(@('sbom/disasmstudio.spdx.json',$application),@('sbom/index.json',$sbomIndex))) {
        $path=Join-Path $stage $item[0];Write-DsReleaseJson $path $item[1];$record=Get-DsReleaseGateFile $path
        $entries.Add([pscustomobject][ordered]@{path=$item[0];length=$record.length;sha256=$record.sha256})
    }
    $metadata=[ordered]@{
        schema=1;verificationKind='controlled-gate';runId=$Gate.runId;gateSha256=$GateRecord.sha256
        repository=$Gate.releaseSource.repository;commit=$Gate.commit;tree=$Gate.releaseSource.tree
        configuration='Release';platform='x64';features=$Gate.features
        manifestVersion=(Get-Content -LiteralPath (Join-Path $stage 'vcpkg.json') -Raw | ConvertFrom-Json).version
        productVersion=$productVersion;builtArtifacts=$built;sourceFiles=$sources;dependencyFiles=$dependencies
        toolchain=[ordered]@{version=$Gate.toolchain.version;msbuildSha256=$Gate.toolchain.msbuild.sha256}
        python=[ordered]@{version=$Gate.python.version;sha256=$Gate.python.executable.sha256;optimize=$Gate.python.optimize}
        declaredTests=$Gate.declaredTests;payload=@($entries | Sort-Object path)
    }
    $metadataPath=Join-Path $stage 'build-metadata.json';Write-DsReleaseJson $metadataPath $metadata
    $meta=Get-DsReleaseGateFile $metadataPath
    $entries.Add([pscustomobject][ordered]@{path='build-metadata.json';length=$meta.length;sha256=$meta.sha256})
    $sums=(@($entries | Sort-Object path | ForEach-Object { $_.sha256.ToLowerInvariant()+' *'+$_.path }) -join "`n")+"`n"
    [IO.File]::WriteAllText((Join-Path $stage 'SHA256SUMS.txt'),$sums,[Text.UTF8Encoding]::new($false))
    $sumRecord=Get-DsReleaseGateFile (Join-Path $stage 'SHA256SUMS.txt')
    $entries.Add([pscustomobject][ordered]@{path='SHA256SUMS.txt';length=$sumRecord.length;sha256=$sumRecord.sha256})
    Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
    # .NET Framework CreateFromDirectory emits backslashes on Windows. Explicit
    # entry names preserve the same portable inventory on Windows PowerShell/Core.
    $zip=[IO.Compression.ZipFile]::Open($archive,[IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($entry in $entries) {
            $null=[IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,(Join-Path $stage $entry.path),$entry.path,[IO.Compression.CompressionLevel]::Optimal)
        }
    } finally { $zip.Dispose() }
    $archiveLease=[IO.File]::Open($archive,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
    Assert-DsReleaseArchive $archive @($entries)
    & $VerifyInputs
    Assert-DsReleasePackageGate $Gate $Expected
    Assert-DsReleaseGateFilesUnchanged @($GateRecord) @((Get-DsReleaseGateFile $GateRecord.path)) 'Final gate report'
    Assert-DsReleaseGateFilesUnchanged @($evidence) @($evidence | ForEach-Object { Get-DsReleaseGateFile $_.path }) 'Packaged gate evidence'
    foreach ($entry in $entries) {
        $current=Get-DsReleaseGateFile (Join-Path $stage $entry.path)
        if ($current.sha256 -cne $entry.sha256 -or $current.length -ne $entry.length) { throw 'Package snapshot changed before completion.' }
    }
    $archiveRecord=Get-DsReleaseGateFile $archive
    $complete=[ordered]@{schema=1;status='complete';runId=$Gate.runId;commit=$Gate.commit;repository=$Gate.releaseSource.repository;gateSha256=$GateRecord.sha256;metadataSha256=$meta.sha256;archive=[ordered]@{path=[IO.Path]::GetFileName($archive);length=$archiveRecord.length;sha256=$archiveRecord.sha256};payload=@($entries | Sort-Object path)}
    $pending=Join-Path $output 'package.pending.json';Write-DsReleaseJson $pending $complete
    Assert-DsReleasePackageReceipt $pending
    $result=[pscustomobject]@{receipt=$receipt;archive=$archive;sha256=$archiveRecord.sha256}
    [IO.File]::Move($pending,$receipt)
    $result
    } finally { $archiveLease.Dispose() }
    } finally { $gateLease.Dispose() }
}

# Byte-integrity check only. Reading a receipt does not authorize a release or
# replace a fresh gate; an eventual publisher must separately trust its producer.
function Assert-DsReleasePackageReceipt {
    param([string]$Path)
    $owner=Split-Path -Parent ([IO.Path]::GetFullPath($Path))
    Assert-DsReleasePlainPath $owner $Path
    $receipt=Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if ($receipt.schema -ne 1 -or $receipt.status -cne 'complete' -or !$receipt.runId -or
        $receipt.commit -notmatch '^[0-9a-f]{40,64}$' -or !$receipt.repository -or
        $receipt.archive.path -cne 'DisasmStudio-x64-verified.zip' -or
        $receipt.archive.sha256 -notmatch '^[A-F0-9]{64}$' -or !$receipt.payload.Count) { throw 'Malformed release package receipt.' }
    $archive=Join-Path $owner $receipt.archive.path
    Assert-DsReleasePlainPath $owner $archive
    $lease=[IO.File]::Open($archive,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $record=Get-DsReleaseGateFile $archive
        if ($record.sha256 -cne $receipt.archive.sha256 -or $record.length -ne $receipt.archive.length) { throw 'Release archive differs from its complete receipt.' }
        Assert-DsReleaseArchive $archive @($receipt.payload)
        $gate=@($receipt.payload | Where-Object path -ceq 'verification/gate.json')
        $metadata=@($receipt.payload | Where-Object path -ceq 'build-metadata.json')
        if ($gate.Count -ne 1 -or $metadata.Count -ne 1 -or $gate[0].sha256 -cne $receipt.gateSha256 -or $metadata[0].sha256 -cne $receipt.metadataSha256) { throw 'Receipt gate/metadata identity differs from the archive.' }
    } finally { $lease.Dispose() }
}
