param(
    [Parameter(Mandatory=$true)][string]$LabRoot,
    [Parameter(Mandatory=$true)][string]$OutputDirectory
)
$ErrorActionPreference='Stop'
# User-owned benign VM fixture only. No elevation, ACL/service/registry writes.
$bios=Get-ItemProperty -LiteralPath 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS'
$vmText=([string]$bios.SystemManufacturer+' '+[string]$bios.SystemProductName).ToLowerInvariant()
if ($vmText -notmatch 'virtualbox|vmware|qemu|virtual machine|kvm') { throw 'Benign Windows VM required' }
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as ordinary lab operator, not elevated' }
$lab=[IO.Path]::GetFullPath($LabRoot).TrimEnd('\')
$output=[IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
foreach ($path in @($lab,$output)) {
    if ($path -eq [IO.Path]::GetPathRoot($path).TrimEnd('\') -or $path.StartsWith('\\') -or $path.Substring(2).Contains(':')) { throw 'Dedicated local directories required' }
    foreach ($broad in @($env:USERPROFILE,$env:WINDIR,$env:ProgramFiles,${env:ProgramFiles(x86)})) {
        if ($broad -and ($path.Equals($broad,[StringComparison]::OrdinalIgnoreCase) -or $broad.StartsWith($path+'\',[StringComparison]::OrdinalIgnoreCase) -or ($broad -ne $env:USERPROFILE -and $path.StartsWith($broad+'\',[StringComparison]::OrdinalIgnoreCase)))) { throw 'Broad/protected directory denied' }
    }
    if (Test-Path -LiteralPath $path) { throw 'Fresh lab/output directories required; preserve existing files' }
}
if ($output.StartsWith($lab+'\',[StringComparison]::OrdinalIgnoreCase) -or $lab.StartsWith($output+'\',[StringComparison]::OrdinalIgnoreCase) -or $lab -eq $output) { throw 'Build/control output must stay outside lab root' }
foreach($path in @($lab,$output)) {
    $parent=New-Object IO.DirectoryInfo([IO.Path]::GetDirectoryName($path))
    while($parent) { if(($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse parent denied' };$parent=$parent.Parent }
}
New-Item -ItemType Directory -Path $lab -ErrorAction Stop | Out-Null
New-Item -ItemType Directory -Path $output -ErrorAction Stop | Out-Null
$source=Join-Path $output 'BenignHello.cs'
@'
using System;
public static class BenignHello {
    public static int Main() { Console.WriteLine("DACN_BENIGN_LAB_HELLO_V1"); return 0; }
}
'@ | Set-Content -Encoding UTF8 -LiteralPath $source
$target=Join-Path $lab 'lab-target.exe'
$compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $compiler /nologo /target:exe ("/out:"+$target) $source
if ($LASTEXITCODE -ne 0) { throw 'Benign fixture compile failed' }
$control=Join-Path $output 'control-hello.exe'
Copy-Item -LiteralPath $target -Destination $control -ErrorAction Stop
$sha=(Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest=Join-Path $output 'benign-manifest.json'
@{schema_version='dacn-benign-lab-manifest-v1';files=@(@{relative_path='lab-target.exe';sha256=$sha})} | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 -LiteralPath $manifest
$pin=(Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant()
@{track='BENIGN_VM_LAB';stage='PREPARED_NOT_EXECUTED';operator_sid=$identity.User.Value;lab_root=$lab;control=$control;target_sha256=$sha;manifest=$manifest;manifest_sha256=$pin;source_sha256=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()} |
    ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $output 'prepared.json')
Write-Output ('Manifest SHA256: '+$pin)
Write-Output ('Register with: python -m response.control.lab_cli --home <APP_HOME> register --root "'+$lab+'" --manifest "'+$manifest+'" --expected-manifest-sha256 '+$pin)
