# Shared VS/v143 selection for application and test entry points. Dot-source only.
function Get-DsBuildToolchain {
    param([string]$VisualStudioPath)
    $selected = if ($VisualStudioPath) { $VisualStudioPath } else { $env:VCPKG_VISUAL_STUDIO_PATH }
    if (!$selected) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (!(Test-Path -LiteralPath $vswhere -PathType Leaf)) { throw 'Install Visual Studio 2022 C++ tools, or pass a Visual Studio installation path.' }
        $selected = & $vswhere -latest -version '[17.0,18.0)' -products '*' -requires Microsoft.Component.MSBuild Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
        if ($LASTEXITCODE -or !$selected) { throw 'A complete Visual Studio 2022 C++ installation was not found.' }
    }
    $selected = [IO.Path]::GetFullPath($selected).TrimEnd([char[]]'\/')
    $version = $env:DS_VCPKG_PLATFORM_TOOLSET_VERSION
    if (!$version) { $version = (Get-Content -LiteralPath (Join-Path $selected 'VC\Auxiliary\Build\Microsoft.VCToolsVersion.v143.default.txt') -TotalCount 1).Trim() }
    if ($version -notmatch '^14\.[0-9]+(\.[0-9]+)?$') { throw "Invalid v143 toolset version '$version'." }
    $result = [pscustomobject]@{
        VisualStudio = $selected
        Version = $version
        MSBuild = Join-Path $selected 'MSBuild\Current\Bin\MSBuild.exe'
        Compiler = Join-Path $selected "VC\Tools\MSVC\$version\bin\Hostx64\x64\cl.exe"
        VcVars = Join-Path $selected 'VC\Auxiliary\Build\vcvars64.bat'
    }
    foreach ($path in @($result.MSBuild, $result.Compiler, $result.VcVars)) {
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "The selected VS/v143 toolchain is incomplete: $path" }
    }
    return $result
}

function Import-DsBuildEnvironment {
    param([Parameter(Mandatory)]$Toolchain)
    $lines = & $env:ComSpec /d /c ('call "' + $Toolchain.VcVars + '" -vcvars_ver=' + $Toolchain.Version + ' >nul && set')
    if ($LASTEXITCODE) { throw 'Visual Studio environment setup failed.' }
    foreach ($line in $lines) {
        if ($line -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process') }
    }
    $env:VCPKG_VISUAL_STUDIO_PATH = $Toolchain.VisualStudio
    $env:DS_VCPKG_PLATFORM_TOOLSET_VERSION = $Toolchain.Version
}
