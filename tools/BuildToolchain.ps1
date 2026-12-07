# Shared Visual Studio 2022 (v143, x64) toolchain discovery and environment import.
Set-StrictMode -Version Latest

function Get-DsBuildToolchain {
    [CmdletBinding()]
    param(
        [string]$VisualStudioPath
    )

    $vsRoot = $VisualStudioPath
    if ([string]::IsNullOrWhiteSpace($vsRoot)) {
        $vsRoot = [Environment]::GetEnvironmentVariable('VCPKG_VISUAL_STUDIO_PATH')
    }

    if ([string]::IsNullOrWhiteSpace($vsRoot)) {
        $candidates = @()
        if (${env:ProgramFiles(x86)}) {
            $candidates += (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe')
        }
        if ($env:ProgramFiles) {
            $candidates += (Join-Path $env:ProgramFiles 'Microsoft Visual Studio\Installer\vswhere.exe')
        }
        $vswhere = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if (-not $vswhere) {
            $cmd = Get-Command vswhere.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($cmd) { $vswhere = $cmd.Source }
        }
        if (-not $vswhere) {
            throw 'vswhere.exe was not found. Install Visual Studio 2022 with Desktop development with C++ or pass -VisualStudioPath.'
        }

        $found = & $vswhere -version '[17.0,18.0)' -latest -products * `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
            -property installationPath
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace(($found -join ''))) {
            throw 'No complete Visual Studio 2022 C++ installation (v143 x86/x64 tools) was found.'
        }
        $vsRoot = ($found | Select-Object -First 1).Trim()
    }

    $vsRoot = [IO.Path]::GetFullPath($vsRoot).TrimEnd([char[]]'\/')
    if (-not (Test-Path -LiteralPath $vsRoot -PathType Container)) {
        throw "Visual Studio root does not exist: $vsRoot"
    }

    $toolsetVersion = [Environment]::GetEnvironmentVariable('DS_VCPKG_PLATFORM_TOOLSET_VERSION')
    if (-not [string]::IsNullOrWhiteSpace($toolsetVersion)) {
        $toolsetVersion = $toolsetVersion.Trim()
        $explicitDir = Join-Path $vsRoot "VC\Tools\MSVC\$toolsetVersion"
        if (-not (Test-Path -LiteralPath $explicitDir -PathType Container)) {
            $toolsetVersion = $null
        }
    }

    if ([string]::IsNullOrWhiteSpace($toolsetVersion)) {
        $defaultMarker = Join-Path $vsRoot 'VC\Auxiliary\Build\Microsoft.VCToolsVersion.v143.default.txt'
        if (Test-Path -LiteralPath $defaultMarker -PathType Leaf) {
            $toolsetVersion = (Get-Content -LiteralPath $defaultMarker -Raw).Trim()
        } else {
            $msvcRoot = Join-Path $vsRoot 'VC\Tools\MSVC'
            if (Test-Path -LiteralPath $msvcRoot -PathType Container) {
                $latest = Get-ChildItem -LiteralPath $msvcRoot -Directory |
                    Where-Object { $_.Name -match '^14\.\d+\.\d+$' } |
                    Sort-Object { [version]$_.Name } |
                    Select-Object -Last 1
                if ($latest) { $toolsetVersion = $latest.Name }
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($toolsetVersion)) {
        throw "Could not determine v143 MSVC toolset version under: $vsRoot"
    }

    $compiler = Join-Path $vsRoot "VC\Tools\MSVC\$toolsetVersion\bin\Hostx64\x64\cl.exe"
    if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) {
        throw "MSVC x64 compiler was not found at expected path: $compiler"
    }

    $msbuild = Join-Path $vsRoot 'MSBuild\Current\Bin\amd64\MSBuild.exe'
    if (-not (Test-Path -LiteralPath $msbuild -PathType Leaf)) {
        $msbuild = Join-Path $vsRoot 'MSBuild\Current\Bin\MSBuild.exe'
    }
    if (-not (Test-Path -LiteralPath $msbuild -PathType Leaf)) {
        throw "MSBuild.exe was not found under: $vsRoot"
    }

    $vcvars64 = Join-Path $vsRoot 'VC\Auxiliary\Build\vcvars64.bat'
    if (-not (Test-Path -LiteralPath $vcvars64 -PathType Leaf)) {
        throw "vcvars64.bat was not found at expected path: $vcvars64"
    }

    [pscustomobject]@{
        VisualStudio = $vsRoot
        Version      = $toolsetVersion
        MSBuild      = $msbuild
        VcVars64     = $vcvars64
        Compiler     = $compiler
    }
}

function Import-DsBuildEnvironment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        $Toolchain
    )

    if (-not (Test-Path -LiteralPath $Toolchain.VcVars64 -PathType Leaf)) {
        throw "vcvars64.bat not found: $($Toolchain.VcVars64)"
    }

    $cmdLine = "`"`"$($Toolchain.VcVars64)`" -vcvars_ver=$($Toolchain.Version) >nul && set`""
    $lines = & cmd.exe /d /s /c $cmdLine
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to initialize MSVC x64 Developer Environment (exit code $LASTEXITCODE)."
    }

    foreach ($line in $lines) {
        $eq = $line.IndexOf('=')
        if ($eq -gt 0) {
            $name = $line.Substring(0, $eq)
            $value = $line.Substring($eq + 1)
            [Environment]::SetEnvironmentVariable($name, $value, 'Process')
        }
    }

    [Environment]::SetEnvironmentVariable('VCPKG_VISUAL_STUDIO_PATH', $Toolchain.VisualStudio, 'Process')
    [Environment]::SetEnvironmentVariable('DS_VCPKG_PLATFORM_TOOLSET_VERSION', $Toolchain.Version, 'Process')
}
