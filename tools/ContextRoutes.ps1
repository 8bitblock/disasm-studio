# Shared implementation for lookup, source-route checks and declared-route measurement.
# SOURCE_MAP.md is the only route registry. No application code is executed.
Set-StrictMode -Version 2

function Get-DsContextPolicy {
    [pscustomobject]@{ MaximumUniqueBytes = 32768; MaximumExcerptLines = 24
        MaximumSourceLines = 64; MaximumSourceBytes = 8192 }
}
function Get-DsContextText([string]$Path) {
    [IO.File]::ReadAllText($Path).Replace("`r`n", "`n").Replace("`r", "`n")
}
function Get-DsContextLines([string]$Path) {
    $text = Get-DsContextText $Path
    $lines = $text.Split([char]10)
    if ($lines.Count -gt 1 -and $lines[-1] -eq '') { $lines = $lines[0..($lines.Count - 2)] }
    return ,$lines
}
function Get-DsContextSlug([string]$Label) {
    $label = [regex]::Replace($Label, '\[(?<text>[^\]]+)\]\([^)]*\)', '${text}')
    $label = [regex]::Replace($label, '<[^>]+>', '')
    [regex]::Replace($label.ToLowerInvariant(), '[^\p{L}\p{N}\p{M}_\- ]', '').Replace(' ', '-')
}
function Resolve-DsContextPath([string]$Root, [string]$Relative, [string]$From = '') {
    if (!$Relative -or $Relative -match '[\\:?*\x00-\x1f]' -or [IO.Path]::IsPathRooted($Relative)) {
        throw "Unsafe context path: $Relative"
    }
    $rootPath = [IO.Path]::GetFullPath($Root).TrimEnd([char[]]'\/')
    $base = if ($From) { Split-Path -Parent (Join-Path $rootPath $From) } else { $rootPath }
    $resolved = [IO.Path]::GetFullPath((Join-Path $base $Relative))
    if (!$resolved.StartsWith($rootPath + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Context path escapes checkout: $Relative"
    }
    if (!(Test-Path -LiteralPath $resolved -PathType Leaf)) { throw "Missing context input: $Relative" }
    # Refuse junction/symlink escape even if the lexical path remained in the checkout.
    $part = $resolved
    while ($part.Length -gt $rootPath.Length) {
        if ((Get-Item -Force -LiteralPath $part).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Context input uses a reparse point: $Relative"
        }
        $part = Split-Path -Parent $part
    }
    $resolved
}
function Get-DsContextSection([string]$Root, [string]$Target, [string]$From = 'docs/current/SOURCE_MAP.md') {
    $parts = $Target -split '#', 2
    $relative = [Uri]::UnescapeDataString($parts[0])
    $path = Resolve-DsContextPath $Root $relative $From
    if ([IO.Path]::GetExtension($path) -cne '.md') { throw "Context dependency must be Markdown: $Target" }
    $lines = Get-DsContextLines $path
    $first = 1; $last = $lines.Count
    if ($parts.Count -eq 2) {
        if (!$parts[1]) { throw "Empty context anchor: $Target" }
        $fragment = [Uri]::UnescapeDataString($parts[1])
        $heads = [Collections.Generic.List[object]]::new()
        $anchors = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        $duplicates = @{}; $fence = ''; $fenceLength = 0
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            if ($line -match '^\s{0,3}(?<fence>`{3,}|~{3,})(?<tail>.*)$') {
                $marker = $Matches.fence.Substring(0, 1)
                if (!$fence) { $fence = $marker; $fenceLength = $Matches.fence.Length }
                elseif ($fence -eq $marker -and $Matches.fence.Length -ge $fenceLength -and !$Matches.tail.Trim()) { $fence = '' }
                continue
            }
            if ($fence) { continue }
            foreach ($id in [regex]::Matches($line, '<[^>]+\b(?:id|name)=["''](?<id>[^"'']+)["'']')) {
                $name = $id.Groups['id'].Value
                if ($anchors.ContainsKey($name)) { throw "Duplicate explicit context anchor: $Target / $name" }
                $anchors[$name] = [pscustomobject]@{ Line = $i + 1; Level = 0 }
            }
            if ($line -match '^\s{0,3}(?<marks>#{1,6})\s+(?<heading>.*?)\s*#*\s*$') {
                $level = $Matches.marks.Length; $slug = Get-DsContextSlug $Matches.heading
                if (!$slug) { continue }
                $candidate = $slug
                if ($duplicates.ContainsKey($slug)) { $duplicates[$slug]++; $candidate += '-' + $duplicates[$slug] }
                else { $duplicates[$slug] = 0 }
                if ($anchors.ContainsKey($candidate)) { throw "Ambiguous context anchor: $Target / $candidate" }
                $head = [pscustomobject]@{ Line = $i + 1; Level = $level }
                $anchors[$candidate] = $head; $heads.Add($head)
            }
        }
        if (!$anchors.ContainsKey($fragment)) { throw "Missing context anchor: $Target" }
        $selected = $anchors[$fragment]; $first = $selected.Line; $level = $selected.Level
        if (!$level) {
            $next = @($heads | Where-Object Line -gt $first | Select-Object -First 1)
            if (!$next.Count) { throw "Explicit context anchor has no following heading: $Target" }
            $gap = ''
            for ($i=$first; $i -lt $next[0].Line-1; $i++) { $gap += $lines[$i] }
            if ($gap.Trim()) {
                throw "Explicit context anchor must immediately precede a heading: $Target"
            }
            $level = $next[0].Level
            $headingLine = $next[0].Line
        } else { $headingLine = $first }
        foreach ($head in $heads) {
            if ($head.Line -gt $headingLine -and $head.Level -le $level) { $last = $head.Line - 1; break }
        }
    }
    $rootPath = [IO.Path]::GetFullPath($Root).TrimEnd([char[]]'\/')
    [pscustomobject]@{ Path = $path.Substring($rootPath.Length + 1).Replace('\','/'); AbsolutePath = $path
        Target = $Target; First = $first; Last = $last; Lines = $lines; Sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }
}
function Find-DsContextMethod([string]$Text, [string]$Qualified) {
    # Same conservative signature subset as the original source-route checker.
    $masked = [regex]::Replace($Text, '(?s)/\*.*?\*/|//[^\r\n]*|"(?:\\.|[^"\\])*"|''(?:\\.|[^''\\])*''', {
        param($match) [regex]::Replace($match.Value, '[^\r\n]', ' ')
    })
    $pattern = '(?m)^[ \t]*(?<type>[A-Za-z_][A-Za-z0-9_:<>*,& \t]*?)[ \t]+' + [regex]::Escape($Qualified) + '[ \t]*\('
    foreach ($candidate in [regex]::Matches($masked, $pattern)) {
        if ($candidate.Groups['type'].Value -match '\b(?:return|co_return|throw|delete|if|while|for|switch|case|else|co_await)\b') { continue }
        $depth = 1; $cursor = $candidate.Index + $candidate.Length
        $limit = [Math]::Min($masked.Length, $cursor + 4096); $lineCount = 0
        while ($cursor -lt $limit -and $depth -gt 0) {
            $ch = $masked[$cursor]
            if ($ch -eq "`n") { $lineCount++ }
            if ($lineCount -gt 32 -or $ch -in @(';','{','}','=')) { break }
            if ($ch -eq '(') { $depth++ } elseif ($ch -eq ')') { $depth-- }
            $cursor++
        }
        if ($depth -ne 0) { continue }
        $tail = [regex]::Match($masked.Substring($cursor, [Math]::Min(128, $masked.Length - $cursor)), '^\s*(?:const\s*)?(?:noexcept\s*)?\{')
        if (!$tail.Success) { continue }
        return [pscustomobject]@{ Index = $candidate.Index
            Evidence = $Text.Substring($candidate.Index, $cursor + $tail.Length - $candidate.Index).Trim()
            Line = [regex]::Matches($Text.Substring(0, $candidate.Index), "`n").Count + 1 }
    }
    return $null
}
function Get-DsContextRoutes([string]$Root) {
    $path = Resolve-DsContextPath $Root 'docs/current/SOURCE_MAP.md'
    $lines = Get-DsContextLines $path
    $routes = [Collections.Generic.List[object]]::new(); $ids = @{}
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -notmatch '^\|') { continue }
        $cells = @($lines[$i].Trim('|').Split('|') | ForEach-Object { $_.Trim() })
        if ($cells[0] -eq 'Task' -or $cells[0] -match '^[-:]+$') { continue }
        if ($cells.Count -ne 4 -or @($cells | Where-Object { !$_ }).Count) { throw "Malformed task route at line $($i+1)" }
        $id = Get-DsContextSlug $cells[0]
        if (!$id -or $ids.ContainsKey($id)) { throw "Duplicate/empty task ID: $id" }
        $ids[$id] = $true
        $targets = @([regex]::Matches($cells[2], '\]\((?<target>[^\s)]+)\)') | ForEach-Object { $_.Groups['target'].Value })
        if (!$targets.Count -or [regex]::Replace($cells[2], '\[[^\]]+\]\([^\s)]+\)|[,\s]', '')) {
            throw "Task route has a missing or malformed contract link: $id"
        }
        $tests = @([regex]::Matches($cells[3], '`(?<test>[a-z][a-z0-9_]*_test(?:\.ps1)?)`') | ForEach-Object { $_.Groups['test'].Value })
        if (!$tests.Count -or ([regex]::Replace($cells[3], '`[a-z][a-z0-9_]*_test(?:\.ps1)?`|[,\s]', ''))) {
            throw "Malformed task starting tests: $id"
        }
        $routes.Add([pscustomobject]@{ Id = $id; Task = $cells[0]; Source = $cells[1]; Contracts = $targets
            Tests = $tests; Line = $i+1; Row = $lines[$i] })
    }
    if (!$routes.Count) { throw 'Task routes are empty.' }
    $routes.ToArray()
}
function Select-DsContextRoute([object[]]$Routes, [string]$Task) {
    if ([string]::IsNullOrWhiteSpace($Task)) { throw 'Specify a task ID or use -List.' }
    $matches = @($Routes | Where-Object { $_.Id -ceq $Task -or $_.Task -ceq $Task })
    if (!$matches.Count) { $matches = @($Routes | Where-Object { $_.Task.IndexOf($Task, [StringComparison]::OrdinalIgnoreCase) -ge 0 }) }
    if ($matches.Count -ne 1) { throw "Task lookup needs one match, found $($matches.Count) for '$Task'. Use -List or an exact task ID." }
    $matches[0]
}
function Get-DsContextMethods([string]$SourceRoot, $Route) {
    $owners = [regex]::Matches($Route.Source, '`(?<path>src/[^`]+\.cpp)`:\s*(?<methods>`[^`]+`(?:,\s*`[^`]+`)*)')
    if ($owners.Count -ne [regex]::Matches($Route.Source, '`src/[^`]+\.cpp`:').Count) {
        throw 'Malformed explicit source/method pair.'
    }
    foreach ($owner in $owners) {
        $relative = $owner.Groups['path'].Value; $path = Resolve-DsContextPath $SourceRoot $relative
        $text = Get-DsContextText $path
        foreach ($name in [regex]::Matches($owner.Groups['methods'].Value, '`(?<name>[^`]+)`')) {
            $qualified = $name.Groups['name'].Value
            if ($qualified -notmatch '^\w+(?:::\w+)+$') { throw "Task route method must be qualified: $relative / $qualified" }
            $hit = Find-DsContextMethod $text $qualified
            if (!$hit) { throw "Task route supported method definition is absent: $relative / $qualified" }
            [pscustomobject]@{ Path = $relative; AbsolutePath = $path; Method = $qualified; Line = $hit.Line
                Evidence = $hit.Evidence; Sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }
        }
    }
}
function Assert-DsContextTests([string]$Root, $Route) {
    # Membership only: validate_test_manifest.ps1 remains the full manifest validator.
    $manifest = Get-DsContextText (Resolve-DsContextPath $Root 'tests/tests.manifest')
    $declared = @([regex]::Matches($manifest, '(?m)^(?:rem )?(?:TEST|LIVE_TEST|INTEGRATION_TEST)\|([^|]+)\|') | ForEach-Object { $_.Groups[1].Value })
    foreach ($name in $Route.Tests) {
        if ($name.EndsWith('.ps1')) { $null = Resolve-DsContextPath $Root ('tests/'+$name) }
        elseif ($declared -cnotcontains $name) { throw "Task route names an undeclared test: $name" }
    }
}
function Get-DsContextSelection([string]$Root, $Route, [switch]$Ownership) {
    Assert-DsContextTests $Root $Route
    $sections = [Collections.Generic.List[object]]::new()
    $sections.Add((Get-DsContextSection $Root 'AGENTS.md' 'AGENTS.md'))
    $sections.Add((Get-DsContextSection $Root 'VALIDATION.md#before-running-checks'))
    $map = Get-DsContextSection $Root 'SOURCE_MAP.md'
    $firstHeading = 0
    for ($i=0; $i -lt $map.Lines.Count; $i++) { if ($map.Lines[$i] -match '^## ') { $firstHeading=$i; break } }
    if (!$firstHeading) { throw 'Task routes have no section boundary.' }
    $preamble = $map.PSObject.Copy(); $preamble.Last = $firstHeading; $sections.Add($preamble)
    $row = $map.PSObject.Copy(); $row.First = $Route.Line; $row.Last = $Route.Line; $sections.Add($row)
    foreach ($target in $Route.Contracts) { $sections.Add((Get-DsContextSection $Root $target)) }
    if ($Ownership) { $sections.Add((Get-DsContextSection $Root 'OWNERSHIP.md')) }
    $byPath = @{}
    foreach ($section in $sections) {
        if (!$byPath.ContainsKey($section.Path)) {
            $byPath[$section.Path] = [pscustomobject]@{ Section = $section; Selected = [Collections.Generic.SortedSet[int]]::new() }
        }
        for ($i=$section.First; $i -le $section.Last; $i++) { [void]$byPath[$section.Path].Selected.Add($i) }
    }
    $inputs = [Collections.Generic.List[object]]::new(); $bytes = 0; $count = 0; $wholeBytes = 0
    foreach ($path in @($byPath.Keys | Sort-Object)) {
        $item = $byPath[$path]; $section = $item.Section
        $selected = @($item.Selected | ForEach-Object { $section.Lines[$_-1] })
        $body = ($selected -join "`n") + "`n"
        $size = [Text.Encoding]::UTF8.GetByteCount($body)
        $wholeSize = [Text.Encoding]::UTF8.GetByteCount(($section.Lines -join "`n")+"`n")
        $ranges = [Collections.Generic.List[object]]::new()
        foreach ($line in $item.Selected) {
            if ($ranges.Count -and $ranges[-1].Last + 1 -eq $line) { $ranges[-1].Last = $line }
            else { $ranges.Add([pscustomobject]@{ First=$line; Last=$line }) }
        }
        $inputs.Add([pscustomobject]@{ Path=$path; AbsolutePath=$section.AbsolutePath; Sha256=$section.Sha256
            Ranges=$ranges.ToArray(); Bytes=$size; Lines=$item.Selected.Count; WholeFileBytes=$wholeSize; Text=$body })
        $bytes += $size; $count += $item.Selected.Count; $wholeBytes += $wholeSize
    }
    $policy = Get-DsContextPolicy
    if ($bytes -gt $policy.MaximumUniqueBytes) { throw "Task '$($Route.Id)' unique dependency budget exceeded: $bytes > $($policy.MaximumUniqueBytes) bytes. No partial contract output was returned." }
    [pscustomobject]@{ Task=$Route.Id; Ownership=[bool]$Ownership; UniqueBytes=$bytes; UniqueLines=$count
        WholeSelectedFileBytes=$wholeBytes; MaximumUniqueBytes=$policy.MaximumUniqueBytes; Inputs=$inputs.ToArray() }
}
function Get-DsContextExcerpts([object[]]$Methods, [int]$LinesPerSnippet=12) {
    $policy = Get-DsContextPolicy
    if ($LinesPerSnippet -lt 1 -or $LinesPerSnippet -gt $policy.MaximumExcerptLines) { throw "Source excerpts require 1..$($policy.MaximumExcerptLines) lines per snippet." }
    $result = [Collections.Generic.List[object]]::new(); $totalLines=0; $totalBytes=0
    foreach ($method in $Methods) {
        $lines = Get-DsContextLines $method.AbsolutePath
        $last = [Math]::Min($lines.Count, $method.Line + $LinesPerSnippet - 1)
        $body = ($lines[($method.Line-1)..($last-1)] -join "`n")+"`n"
        $totalLines += $last-$method.Line+1; $totalBytes += [Text.Encoding]::UTF8.GetByteCount($body)
        if ($totalLines -gt $policy.MaximumSourceLines -or $totalBytes -gt $policy.MaximumSourceBytes) {
            throw 'Total source excerpt budget exceeded. Request fewer lines; no partial excerpt selection was returned.'
        }
        $result.Add([pscustomobject]@{ Path=$method.Path; Method=$method.Method; First=$method.Line; Last=$last; Text=$body
            LocationOnly=$true; Sha256=$method.Sha256 })
    }
    $result.ToArray()
}
