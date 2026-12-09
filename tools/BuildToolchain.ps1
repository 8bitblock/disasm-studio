# Shared VS 2022 / MSVC v143 discovery for build.ps1 and all test runners.
Set-StrictMode -Version Latest

function Get-DsBuildToolchain {
    [CmdletBinding()]
    param(
        [string]$VisualStudioPath
    )

    $candidateRoot = $VisualStudioPath
    if (-not $candidateRoot) {
        $candidateRoot = [Environment]::GetEnvironmentVariable('VCPKG_VISUAL_STUDIO_PATH', 'Process')
    }

    if (-not $candidateRoot) {
        $programFilesX86 = ${env:ProgramFiles(x86)}
        if (-not $programFilesX86) { $programFilesX86 = 'C:\Program Files (x86)' }
        $vswhere = Join-Path $programFilesX86 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
            throw "vswhere.exe was not found at '$vswhere'. Install Visual Studio 2022 with Desktop development with C++."
        }
        $found = @(& $vswhere -version '[17.0,18.0)' `
            -products * `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
            -property installationPath `
            -latest)
        if (-not $found.Count -or -not $found[0]) {
            throw 'No complete Visual Studio 2022 (v17.x) installation with VC++ x64 tools was found.'
        }
        $candidateRoot = $found[0].Trim()
    }

    $vsRoot = [IO.Path]::GetFullPath($candidateRoot).TrimEnd([char[]]'\/')
    if (-not (Test-Path -LiteralPath $vsRoot -PathType Container)) {
        throw "Visual Studio installation directory does not exist: $vsRoot"
    }

    $msbuild = Join-Path $vsRoot 'MSBuild\Current\Bin\amd64\MSBuild.exe'
    if (-not (Test-Path -LiteralPath $msbuild -PathType Leaf)) {
        $msbuild = Join-Path $vsRoot 'MSBuild\Current\Bin\MSBuild.exe'
    }
    if (-not (Test-Path -LiteralPath $msbuild -PathType Leaf)) {
        throw "MSBuild.exe was not found under '$vsRoot'."
    }

    $defaultVersionFile = Join-Path $vsRoot 'VC\Auxiliary\Build\Microsoft.VCToolsVersion.v143.default.txt'
    if (-not (Test-Path -LiteralPath $defaultVersionFile -PathType Leaf)) {
        $defaultVersionFile = Join-Path $vsRoot 'VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt'
    }
    $toolsetVersion = $null
    if (Test-Path -LiteralPath $defaultVersionFile -PathType Leaf) {
        $toolsetVersion = ([IO.File]::ReadAllText($defaultVersionFile)).Trim()
    }
    $msvcRoot = Join-Path $vsRoot 'VC\Tools\MSVC'
    if (-not $toolsetVersion -and (Test-Path -LiteralPath $msvcRoot -PathType Container)) {
        $versions = @(Get-ChildItem -LiteralPath $msvcRoot -Directory |
            Where-Object { $_.Name -like '14.*' } |
            Sort-Object { [version]$_.Name } -Descending)
        if ($versions.Count) { $toolsetVersion = $versions[0].Name }
    }
    if (-not $toolsetVersion) {
        throw "No v143 MSVC toolset directory was found under '$msvcRoot'."
    }

    $clExe = Join-Path $msvcRoot "$toolsetVersion\bin\Hostx64\x64\cl.exe"
    if (-not (Test-Path -LiteralPath $clExe -PathType Leaf)) {
        throw "MSVC x64 compiler was not found at '$clExe'."
    }

    $vcvars64 = Join-Path $vsRoot 'VC\Auxiliary\Build\vcvars64.bat'
    if (-not (Test-Path -LiteralPath $vcvars64 -PathType Leaf)) {
        throw "vcvars64.bat was not found at '$vcvars64'."
    }

    [pscustomobject][ordered]@{
        VisualStudio = $vsRoot
        Version      = $toolsetVersion
        MSBuild      = $msbuild
        Cl           = $clExe
        VcVars64     = $vcvars64
    }
}

function Import-DsBuildEnvironment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Toolchain
    )

    $cmdLine = "`"$($Toolchain.VcVars64)`" -vcvars_ver=$($Toolchain.Version) >nul && set"
    $lines = @(& $env:ComSpec /d /s /c "`"$cmdLine`"")
    if ($LASTEXITCODE -ne 0) {
        throw "vcvars64.bat failed with exit code $LASTEXITCODE for v143 $($Toolchain.Version)."
    }
    foreach ($line in $lines) {
        $eq = $line.IndexOf('=')
        if ($eq -gt 0) {
            $name = $line.Substring(0, $eq)
            $val = $line.Substring($eq + 1)
            [Environment]::SetEnvironmentVariable($name, $val, 'Process')
        }
    }
}
