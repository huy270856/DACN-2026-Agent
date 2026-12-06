# Byte-pinned deployment bundle. No execution, credential input or system writes.
function Read-ControlBundle([string]$Directory,[string]$ExpectedManifestSha256) {
    if ($ExpectedManifestSha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'INDEPENDENT_BUNDLE_MANIFEST_SHA256_REQUIRED' }
    $bundleRoot=(Get-Item -LiteralPath $Directory).FullName.TrimEnd('\')
    $manifestPath=Join-Path $bundleRoot 'bundle-manifest.json'
    $manifestStream=[IO.File]::Open($manifestPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($manifestStream.Length -gt 4MB) { throw 'BUNDLE_MANIFEST_BUDGET' }
        $raw=New-Object byte[] ([int]$manifestStream.Length); $offset=0
        while ($offset -lt $raw.Length) { $n=$manifestStream.Read($raw,$offset,$raw.Length-$offset); if ($n -le 0) { throw 'BUNDLE_MANIFEST_TRUNCATED' }; $offset+=$n }
    } finally { $manifestStream.Dispose() }
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $actual=[BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
    if ($actual -cne $ExpectedManifestSha256) { throw 'BUNDLE_INDEPENDENT_PIN_MISMATCH' }
    $manifest=[Text.Encoding]::UTF8.GetString($raw) | ConvertFrom-Json
    if ($manifest.schema_version -cne 'control-bundle-v1' -or $manifest.files.PSObject.Properties.Count -gt 20000) { throw 'BUNDLE_SCHEMA_DENIED' }
    $payload=Join-Path $bundleRoot 'payload'
    $seen=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($member in $manifest.files.PSObject.Properties) {
        $relative=$member.Name
        if ([IO.Path]::IsPathRooted($relative) -or $relative.Contains('/') -or $relative.Contains(':') -or
            ($relative.Split('\') | Where-Object { $_ -in @('','.','..') -or $_.TrimEnd(' ','.') -ne $_ }) -or -not $seen.Add($relative) -or
            ($relative -cne 'dacn-control-host.exe' -and -not $relative.StartsWith('runtime\',[StringComparison]::Ordinal) -and -not $relative.StartsWith('app\',[StringComparison]::Ordinal) -and -not $relative.StartsWith('vendor\',[StringComparison]::Ordinal)) -or
            $relative -match '(^|\\)(cases|collections|staging|samples|secrets|dacn_data)(\\|$)|\.pth$|\.key$|\.pem$|\.sqlite3?(?:-|$)|(^|\\)\.env') { throw 'BUNDLE_MEMBER_DENIED' }
        if ($member.Value.sha256 -cnotmatch '^[a-f0-9]{64}$' -or [long]$member.Value.size -lt 0) { throw 'BUNDLE_MEMBER_PIN_REQUIRED' }
        $full=[IO.Path]::GetFullPath((Join-Path $payload $relative))
        if (-not $full.StartsWith($payload+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'BUNDLE_PATH_ESCAPE' }
        $item=Get-Item -LiteralPath $full -Force
        if ($item.PSIsContainer -or $item.Length -ne [long]$member.Value.size -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant() -cne $member.Value.sha256) { throw 'BUNDLE_MEMBER_CHANGED' }
    }
    function Check-BundleDirectory([string]$Path) {
        foreach ($item in Get-ChildItem -LiteralPath $Path -Force) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'BUNDLE_REPARSE_DENIED' }
            if ($item.PSIsContainer) { Check-BundleDirectory $item.FullName }
            elseif (-not $seen.Contains($item.FullName.Substring($payload.Length+1))) { throw 'BUNDLE_EXTRA_FILE_DENIED' }
        }
    }
    if ((Get-Item -LiteralPath $payload).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'BUNDLE_REPARSE_DENIED' }
    Check-BundleDirectory $payload
    foreach ($required in @('dacn-control-host.exe','runtime\python.exe','runtime\python312.dll','app\response\control\control_worker.py','vendor\jsonschema\__init__.py','vendor\referencing\__init__.py','vendor\rpds\__init__.py')) {
        if (-not $seen.Contains($required)) { throw 'BUNDLE_REQUIRED_MEMBER_MISSING' }
    }
    return $manifest
}
function Copy-ControlBundle([string]$Directory,[object]$Manifest,[string]$Destination) {
    $payload=Join-Path $Directory 'payload'
    foreach ($member in $Manifest.files.PSObject.Properties) {
        $source=Join-Path $payload $member.Name; $target=Join-Path $Destination $member.Name
        New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($target)) -Force | Out-Null
        # Hold the exact source open without write/delete sharing across hash and
        # copy. The destination is already protected; do not execute source files.
        $sourceStream=[IO.File]::Open($source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            $sha=[Security.Cryptography.SHA256]::Create()
            try { $actual=[BitConverter]::ToString($sha.ComputeHash($sourceStream)).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
            if ($actual -cne $member.Value.sha256 -or $sourceStream.Length -ne [long]$member.Value.size) { throw 'BUNDLE_CHANGED_BEFORE_COPY' }
            $sourceStream.Position=0
            $targetStream=[IO.File]::Open($target,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try { $sourceStream.CopyTo($targetStream); $targetStream.Flush($true) } finally { $targetStream.Dispose() }
        } finally { $sourceStream.Dispose() }
        if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant() -cne $member.Value.sha256) { throw 'PROTECTED_COPY_PIN_MISMATCH' }
    }
}
function Assert-InstallCaseRoot([string]$Path,[string[]]$Excluded) {
    $root=(Get-Item -LiteralPath $Path -Force)
    if (-not $root.PSIsContainer -or $root.Name -cne 'cases' -or $root.FullName.StartsWith('\\') -or
        $root.FullName -match '(^|\\)(evaluation|research|collections|staging|samples|raw)(\\|$)') { throw 'DEDICATED_CASES_DIRECTORY_REQUIRED' }
    foreach ($other in ($Excluded+@($env:SystemRoot,$env:ProgramFiles,${env:ProgramFiles(x86)}))) {
        if (-not $other) { continue }; $full=[IO.Path]::GetFullPath($other).TrimEnd('\')
        if ($root.FullName -eq $full -or $root.FullName.StartsWith($full+'\',[StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($root.FullName+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'CASE_ROOT_OVERLAP_DENIED' }
    }
    $parent=$root
    while ($null -ne $parent) { if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'CASE_ROOT_REPARSE_DENIED' }; $parent=$parent.Parent }
    function Check-CaseEntry([object]$Entry,[int]$Depth) {
        if ($Depth -gt 32 -or ($Entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'CASE_TREE_BUDGET_OR_REPARSE_DENIED' }
        if ($Entry.PSIsContainer) { foreach ($child in Get-ChildItem -LiteralPath $Entry.FullName -Force) { Check-CaseEntry $child ($Depth+1) } }
    }
    foreach ($case in Get-ChildItem -LiteralPath $root.FullName -Force) {
        if (-not $case.PSIsContainer -or $case.Name -cnotmatch '^CASE-[a-f0-9]{32}$') { throw 'CASE_ROOT_CONTENT_DENIED' }
        Check-CaseEntry $case 0
        $stream=[IO.File]::Open((Join-Path $case.FullName 'case_state.json'),[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            if ($stream.Length -gt 8MB) { throw 'CASE_SIZE_BUDGET' }
            $reader=New-Object IO.StreamReader($stream,(New-Object Text.UTF8Encoding($false,$true)),$true)
            try { $state=$reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            if ($state.schema_version -cne 'casestate-v1' -or $state.case_id -cne $case.Name) { throw 'CASE_ROOT_SCHEMA_DENIED' }
        } finally { $stream.Dispose() }
    }
}
