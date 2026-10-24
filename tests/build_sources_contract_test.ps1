# Exercise source ownership checks with disposable fixture trees, never app edits.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$validator = Join-Path $repo 'tools\validate_build_sources.ps1'
$output = Join-Path $repo ('build\Tests\source-boundaries\' + [Guid]::NewGuid().ToString('N'))
$utf8 = [Text.UTF8Encoding]::new($false)
function Write-Fixture {
    param([string]$Root, [hashtable]$Files)
    foreach ($entry in $Files.GetEnumerator()) {
        $path = Join-Path $Root $entry.Key
        [IO.Directory]::CreateDirectory((Split-Path -Parent $path)) | Out-Null
        [IO.File]::WriteAllText($path, $entry.Value, $utf8)
    }
}
$inventory = @'
<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"><ItemGroup>
<DsRuntimeSource Include="src\Core\Model.cpp" Component="Foundation" />
<DsRuntimeSource Include="src\Core\Service.cpp" Component="WindowsServices" />
<DsRuntimeSource Include="src\Ui\Window.cpp" Component="Ui" />
</ItemGroup></Project>
'@
$base = @{
    'DisasmStudio.sources.props' = $inventory
    'src\Core\Model.cpp' = '#include "Model.h"'
    'src\Core\Model.h' = '#include <vector>'
    'src\Core\Service.cpp' = "#include <windows.h>`n#include `"Model.h`""
    'src\Ui\Window.cpp' = "#include <imgui.h>`n#include `"../Core/Model.h`""
}
$cases = @(
    @{ Name = 'valid'; Changes = @{}; Error = $null },
    @{ Name = 'native-through-header'; Changes = @{ 'src\Core\Model.h' = '#include <Windows.h>' }; Error = 'Foundation/native boundary' },
    @{ Name = 'service-to-ui'; Changes = @{ 'src\Core\Service.cpp' = '#include "../Ui/Window.h"'; 'src\Ui\Window.h' = '#pragma once' }; Error = 'UI-owned header' },
    @{ Name = 'service-to-imgui'; Changes = @{ 'src\Core\Service.cpp' = '#include <imgui.h>' }; Error = 'renderer boundary' },
    @{ Name = 'missing-source'; Changes = @{ 'src\Core\Missing.cpp' = 'void missing() {}' }; Error = 'absent from DisasmStudio.sources.props' },
    @{ Name = 'unknown-component'; Changes = @{ 'DisasmStudio.sources.props' = $inventory.Replace('Component="Foundation"', 'Component="Unknown"') }; Error = 'Declare a library component' },
    @{ Name = 'duplicate-object'; Changes = @{
        'src\Ui\Model.cpp' = 'void duplicate() {}'
        'DisasmStudio.sources.props' = $inventory.Replace('</ItemGroup>', '<DsRuntimeSource Include="src\Ui\Model.cpp" Component="Ui" /></ItemGroup>')
    }; Error = 'object basename must be unique' }
)
foreach ($case in $cases) {
    $root = Join-Path $output $case.Name
    Write-Fixture $root $base
    Write-Fixture $root $case.Changes
    $failure = $null
    try { & $validator -SourceRoot $root } catch { $failure = $_.Exception.Message }
    if ($case.Error) {
        if (!$failure -or !$failure.Contains($case.Error)) { throw "$($case.Name): expected '$($case.Error)', got '$failure'." }
    } elseif ($failure) { throw "$($case.Name): $failure" }
    Write-Host "PASS: $($case.Name)"
}
Write-Host "Source-boundary contract artifacts: $output"
