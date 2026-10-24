# Declarative generated-program verification; dot-sourcing performs no launches.
function Get-DsGeneratedDeclarations {
    param([string[]]$Lines)
    $seen = @{}
    foreach ($line in $Lines) {
        if (!$line.StartsWith('GENERATED|', [StringComparison]::OrdinalIgnoreCase)) { continue }
        if (!$line.StartsWith('GENERATED|', [StringComparison]::Ordinal)) { throw "Generated declaration keyword is case-sensitive: $line" }
        $parts = $line.Split('|')
        if ($parts.Count -ne 5 -or $parts[1] -cnotmatch '^[A-Za-z0-9_]{1,96}$' -or
            $parts[2] -cnotmatch '^generated-[a-z0-9]+(?:-[a-z0-9]+)*$' -or $parts[2].Length -gt 64 -or
            $parts[3] -cnotin @('C11','Cpp20','Python3') -or
            $parts[4] -cnotmatch '^--emit-[a-z0-9]+(?:-[a-z0-9]+)*$' -or $parts[4].Length -gt 96) {
            throw "Malformed generated-program declaration: $line"
        }
        $key = $parts[1] + '/' + $parts[2]
        if ($seen.ContainsKey($key)) { throw "Duplicate generated-program declaration: $key" }
        $seen[$key] = $true
        [pscustomobject]@{ TestName=$parts[1]; Name=$parts[2]; Language=$parts[3]; Emitter=$parts[4] }
    }
}

function New-DsGeneratedResult {
    param($Declaration)
    [pscustomobject][ordered]@{
        name=$Declaration.Name; language=$Declaration.Language; emitter=$Declaration.Emitter
        status='running'; phase='emit'; error=$null; artifactEvidenceError=$null; artifacts=@()
    }
}

function Update-DsGeneratedArtifacts {
    param($Result, [Collections.Generic.List[string]]$Paths)
    $Result.artifacts=@($Paths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | ForEach-Object {
        $file=Get-Item -LiteralPath $_ -ErrorAction Stop
        [pscustomobject]@{name=$file.Name; length=$file.Length; sha256=(Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash}
    })
}

function Invoke-DsGeneratedProgram {
    param($Declaration, $Result, [string]$EmitterExecutable, [string]$Directory,
          [int]$TimeoutSeconds, [int]$BuildTimeoutSeconds, [string]$PythonExecutable,
          [scriptblock]$SaveProgress = {})
    # Validate even direct callers before using declaration values as path segments.
    $checked = @(Get-DsGeneratedDeclarations @("GENERATED|fixture|$($Declaration.Name)|$($Declaration.Language)|$($Declaration.Emitter)"))
    if ($checked.Count -ne 1) { throw 'Missing generated-program declaration.' }
    $extensions = @{ C11='.c'; Cpp20='.cpp'; Python3='.py' }
    $source = Join-Path $Directory ($Declaration.Name + $extensions[$Declaration.Language])
    $emitLog = Join-Path $Directory ($Declaration.Name + '.emit.log')
    $runLog = Join-Path $Directory ($Declaration.Name + '.run.log')
    $artifacts = [Collections.Generic.List[string]]::new()
    $artifacts.Add($source); $artifacts.Add($emitLog)
    try {
        $Result.phase = 'emit'; & $SaveProgress
        Invoke-DsTestProcess $EmitterExecutable @($Declaration.Emitter,$source) $emitLog -TimeoutSeconds $TimeoutSeconds
        if (!(Test-Path -LiteralPath $source -PathType Leaf) -or (Get-Item -LiteralPath $source).Length -eq 0) {
            throw 'Emitter returned success without a nonempty generated program.'
        }
        if ($Declaration.Language -ceq 'Python3') {
            $python = $PythonExecutable; $prefix = @()
            if (!$python) {
                $launcher = Get-Command 'py.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($launcher) { $python=$launcher.Source; $prefix=@('-3') }
                else {
                    $interpreter = Get-Command 'python.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
                    if ($interpreter) { $python=$interpreter.Source }
                }
            }
            if (!$python) { throw 'Generated Python verification requires Python 3; pass -PythonExecutable or set DS_TEST_PYTHON.' }
            $probeLog=Join-Path $Directory ($Declaration.Name + '.runtime.log')
            $artifacts.Add($probeLog)
            $Result.phase='python-runtime'; Update-DsGeneratedArtifacts $Result $artifacts; & $SaveProgress
            # An assert cannot verify __debug__: optimization would remove that check too.
            $probe="import sys`nif sys.version_info.major != 3 or not __debug__: raise SystemExit('Python 3 with assertions enabled is required')`nprint(sys.executable, sys.version)"
            Invoke-DsTestProcess $python ($prefix + @('-c',$probe)) $probeLog -TimeoutSeconds $TimeoutSeconds
            $artifacts.Add($runLog)
            $Result.phase='run'; Update-DsGeneratedArtifacts $Result $artifacts; & $SaveProgress
            Invoke-DsTestProcess $python ($prefix + @($source)) $runLog -TimeoutSeconds $TimeoutSeconds -EchoOutput
        } else {
            $executable=Join-Path $Directory ($Declaration.Name + '.exe')
            $object=Join-Path $Directory ($Declaration.Name + '.obj')
            $buildLog=Join-Path $Directory ($Declaration.Name + '.build.log')
            $artifacts.Add($buildLog); $artifacts.Add($executable)
            $Result.phase='build'; Update-DsGeneratedArtifacts $Result $artifacts; & $SaveProgress
            $mode=if ($Declaration.Language -ceq 'C11') { @('/std:c11','/TC') } else { @('/std:c++20','/TP','/EHsc') }
            Invoke-DsTestProcess 'cl.exe' (@('/nologo','/MT') + $mode + @($source,"/Fo$object","/Fe$executable")) $buildLog -TimeoutSeconds $BuildTimeoutSeconds
            $artifacts.Add($runLog)
            $Result.phase='run'; Update-DsGeneratedArtifacts $Result $artifacts; & $SaveProgress
            Invoke-DsTestProcess $executable @() $runLog -TimeoutSeconds $TimeoutSeconds -EchoOutput
        }
        Update-DsGeneratedArtifacts $Result $artifacts
        $Result.phase='complete'; $Result.status='passed'
    } catch {
        $Result.status=if ($_.Exception -is [TimeoutException]) { 'timed_out' } else { 'failed' }
        $Result.error=$_.Exception.Message
        throw
    } finally {
        try { Update-DsGeneratedArtifacts $Result $artifacts }
        catch {
            $Result.artifactEvidenceError=$_.Exception.Message
            if ($Result.status -notin @('failed','timed_out')) {
                $Result.status='failed'; $Result.error=$_.Exception.Message; throw
            }
        } finally { & $SaveProgress }
    }
}

function Assert-DsGeneratedSummary {
    param($Result, [object[]]$Expected)
    if ('generatedPrograms' -notin $Result.PSObject.Properties.Name -or $null -eq $Result.generatedPrograms -or
        @($Result.generatedPrograms).Count -ne $Expected.Count) { throw "Generated-program inventory differs for $($Result.name)." }
    $remaining=@{}; foreach ($item in $Expected) { $remaining[$item.Name]=$item }
    foreach ($actual in $Result.generatedPrograms) {
        foreach ($field in @('name','language','emitter','status','phase','error','artifactEvidenceError','artifacts')) {
            if ($field -notin $actual.PSObject.Properties.Name) { throw "Generated result is missing $field." }
        }
        $declared=$remaining[$actual.name]
        if (!$declared -or $actual.name -cne $declared.Name -or $actual.language -cne $declared.Language -or
            $actual.emitter -cne $declared.Emitter -or $actual.status -cne 'passed' -or
            $actual.phase -cne 'complete' -or $null -ne $actual.error -or $null -ne $actual.artifactEvidenceError) { throw "Generated program did not match and complete: $($actual.name)" }
        $remaining.Remove($actual.name)
    }
    if ($remaining.Count) { throw 'Generated programs were omitted.' }
}

function Assert-DsGeneratedEvidence {
    param($Result, [string]$Directory)
    foreach ($program in $Result.generatedPrograms) {
        $ext=@{C11='.c';Cpp20='.cpp';Python3='.py'}[$program.language]
        $names=@(($program.name+$ext), ($program.name+'.emit.log'), ($program.name+'.run.log'))
        if ($program.language -ceq 'Python3') { $names+=($program.name+'.runtime.log') }
        else { $names+=@(($program.name+'.build.log'), ($program.name+'.exe')) }
        if (@($program.artifacts).Count -ne $names.Count) { throw 'Generated artifact inventory differs.' }
        $remaining=@{}; foreach ($name in $names) { $remaining[$name]=$true }
        foreach ($artifact in $program.artifacts) {
            if (!$remaining.ContainsKey($artifact.name) -or $artifact.name -cnotin $names -or
                $artifact.sha256 -cnotmatch '^[0-9A-Fa-f]{64}$') { throw 'Unknown or duplicate generated artifact.' }
            $path=Join-Path $Directory $artifact.name
            $file=Get-Item -LiteralPath $path -ErrorAction Stop
            if ($file.PSIsContainer -or $file.Length -ne $artifact.length -or
                (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $artifact.sha256) { throw "Generated artifact changed: $path" }
            if ($artifact.name -ceq ($program.name+$ext) -and !$file.Length) { throw 'Empty generated program.' }
            $remaining.Remove($artifact.name)
        }
        if ($remaining.Count) { throw 'Missing generated artifact.' }
    }
}
