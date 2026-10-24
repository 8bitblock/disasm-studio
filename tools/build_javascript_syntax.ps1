# Dot-source from an initialized MSVC v143 shell. These three C11 units are
# static parser code; application builds never invoke an external JS runtime.
function Build-JavaScriptSyntaxObjects {
    param([Parameter(Mandatory = $true)][string]$OutputRoot,
          [string]$Compiler = 'cl.exe',
          [ValidateSet('/MT', '/MTd', '/MD', '/MDd')][string]$Runtime = '/MT')
    $syntaxRoot = Split-Path -Parent $PSScriptRoot
    $syntaxObjects = [IO.Path]::GetFullPath($OutputRoot)
    [IO.Directory]::CreateDirectory($syntaxObjects) | Out-Null
    $syntaxNames = @('TreeSitterRuntime', 'TreeSitterJavaScript', 'TreeSitterJavaScriptScanner')
    $syntaxSources = @($syntaxNames | ForEach-Object { Join-Path $syntaxRoot ('src/Core/' + $_ + '.c') })
    $syntaxArguments = @('/nologo', '/std:c11', '/TC', '/O2', $Runtime, '/W0', '/D_CRT_SECURE_NO_WARNINGS', '/DTREE_SITTER_HIDE_SYMBOLS',
        '/I', (Join-Path $syntaxRoot 'third_party/tree-sitter/lib/include'),
        '/I', (Join-Path $syntaxRoot 'third_party/tree-sitter-javascript/src'),
        '/c', "/Fo$syntaxObjects\") + $syntaxSources
    $syntaxLog = Join-Path $syntaxObjects 'native-parser-build.log'
    & $Compiler @syntaxArguments *> $syntaxLog
    if ($LASTEXITCODE) { Get-Content -LiteralPath $syntaxLog | Write-Host; throw "Native JavaScript syntax parser build failed; see $syntaxLog" }
    return @($syntaxNames | ForEach-Object { Join-Path $syntaxObjects ($_ + '.obj') })
}
