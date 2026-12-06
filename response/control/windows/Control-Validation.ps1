# Source-only prelaunch validation shared by maintenance actions. It executes no
# native binary, mutates no ACL and never opens the protected DATA directory.
function Assert-ControlCodeObject([string]$Path,[bool]$Ancestor=$false,[bool]$Protected=$false) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'CODE_REPARSE_DENIED' }
    $acl = Get-Acl -LiteralPath $item.FullName
    $trustedInstaller = (New-Object Security.Principal.NTAccount('NT SERVICE','TrustedInstaller')).Translate([Security.Principal.SecurityIdentifier]).Value
    $owners = @('S-1-5-18','S-1-5-32-544',$trustedInstaller)
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $owners) { throw 'UNTRUSTED_CODE_OWNER' }
    if ($Protected -and -not $acl.AreAccessRulesProtected) { throw 'PROTECTED_CODE_DACL_REQUIRED' }
    $forbidden = if ($Ancestor) { 0x10000 -bor 0x40 -bor 0x40000 -bor 0x80000 } else { 2 -bor 4 -bor 0x10 -bor 0x100 -bor 0x10000 -bor 0x40 -bor 0x40000 -bor 0x80000 }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
            ([int]$rule.FileSystemRights -band $forbidden) -and $rule.IdentityReference.Value -notin $owners) { throw 'USER_WRITABLE_CODE_DENIED' }
    }
}
function Get-VerifiedControlInstall {
    $key = Get-Item -LiteralPath 'HKLM:\SOFTWARE\DACN\Control'
    $acl = Get-Acl -LiteralPath $key.PSPath
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544') -or -not $acl.AreAccessRulesProtected) { throw 'PROTECTED_REGISTRY_REQUIRED' }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and ([int]$rule.RegistryRights -band 0xd0006) -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')) { throw 'UNTRUSTED_REGISTRY_WRITE' }
    }
    $registration = Get-ItemProperty -LiteralPath $key.PSPath
    $manifestPath = [IO.Path]::GetFullPath($registration.ManifestPath)
    $manifestStream = [IO.File]::Open($manifestPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($manifestStream.Length -gt 1MB) { throw 'MANIFEST_BUDGET' }
        $raw = New-Object byte[] ([int]$manifestStream.Length); $offset=0
        while ($offset -lt $raw.Length) { $got=$manifestStream.Read($raw,$offset,$raw.Length-$offset); if ($got -le 0) { throw 'MANIFEST_TRUNCATED' }; $offset+=$got }
    } finally { $manifestStream.Dispose() }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $actual=[BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
    if ($actual -ne $registration.ManifestSha256) { throw 'INSTALL_MANIFEST_MISMATCH' }
    $manifest = [Text.Encoding]::UTF8.GetString($raw) | ConvertFrom-Json
    if ($manifest.schema_version -ne 'control-install-v1') { throw 'INSTALL_SCHEMA_DENIED' }
    $root = [IO.Path]::GetFullPath($manifest.install_root).TrimEnd('\')
    if (-not $root.StartsWith($env:ProgramFiles.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or
        -not $manifestPath.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'PROTECTED_CODE_ROOT_REQUIRED' }
    Assert-ControlCodeObject $root $false $true
    $parent = (Get-Item -LiteralPath $root).Parent
    while ($null -ne $parent) { Assert-ControlCodeObject $parent.FullName $true; $parent=$parent.Parent }
    foreach ($selector in @('service_image','python_image','worker_script')) {
        $relative = [string]$manifest.$selector
        if ([string]::IsNullOrEmpty($relative) -or [IO.Path]::IsPathRooted($relative) -or $relative.Contains('/') -or $relative.Contains(':') -or
            ($relative.Split('\') | Where-Object { $_ -in @('','.','..') -or $_.TrimEnd(' ','.') -ne $_ }) -or
            $manifest.files.PSObject.Properties.Name -cnotcontains $relative) { throw 'CANONICAL_PINNED_SELECTOR_REQUIRED' }
    }
    foreach ($entry in Get-ControlCodeEntries $root) {
        Assert-ControlCodeObject $entry.FullName
        if (-not $entry.PSIsContainer) {
            if ($entry.FullName -eq $manifestPath) { continue }
            $relative=$entry.FullName.Substring($root.Length+1)
            if ($relative.EndsWith('.pth',[StringComparison]::OrdinalIgnoreCase) -or $manifest.files.PSObject.Properties.Name -cnotcontains $relative -or
                (Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ne $manifest.files.$relative) { throw 'UNPINNED_OR_CHANGED_CODE' }
        }
    }
    foreach ($member in $manifest.files.PSObject.Properties) {
        $full=[IO.Path]::GetFullPath((Join-Path $root $member.Name))
        if (-not $full.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $full -PathType Leaf)) { throw 'MISSING_PINNED_MEMBER' }
    }
    return $manifest
}
function Get-ControlCodeEntries([string]$Directory) {
    foreach ($entry in Get-ChildItem -LiteralPath $Directory -Force) {
        Assert-ControlCodeObject $entry.FullName
        Write-Output $entry
        if ($entry.PSIsContainer) { Get-ControlCodeEntries $entry.FullName }
    }
}
