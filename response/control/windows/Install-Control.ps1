<# VM/elevated installation only. Source review/build does not authorize invoking
this script on the host. No downloads, credential inputs or target execution. #>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$BundleDirectory,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedBundleManifestSha256,
    [Parameter(Mandatory=$true)][string]$OperatorSid,
    [Parameter(Mandatory=$true)][string]$CasesRoot,
    [Parameter(Mandatory=$true)][string]$ManagedRoot,
    [switch]$EnableNativeEffects,
    [string]$ValidationMachine,
    [string]$InstallRoot = (Join-Path $env:ProgramFiles 'DACNControl'),
    [string]$DataRoot = (Join-Path $env:ProgramFiles 'DACNControlData')
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'ELEVATED_VM_INSTALL_REQUIRED' }
$operatorIdentity = New-Object Security.Principal.SecurityIdentifier($OperatorSid)
if ($OperatorSid -in @('S-1-5-18','S-1-5-32-544') -or $OperatorSid.StartsWith('S-1-5-80-')) { throw 'INTERACTIVE_OPERATOR_SID_REQUIRED' }
$codeRoot = [IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
$privateRoot = [IO.Path]::GetFullPath($DataRoot).TrimEnd('\')
$managedRootPath = [IO.Path]::GetFullPath($ManagedRoot).TrimEnd('\')
$caseDirectory = (Get-Item -LiteralPath $CasesRoot).FullName
if ($EnableNativeEffects) {
    $bios=Get-ItemProperty -LiteralPath 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS'
    if ([string]::IsNullOrEmpty($ValidationMachine) -or $ValidationMachine -ine $env:COMPUTERNAME -or $bios.SystemProductName -notlike '*VirtualBox*') { throw 'REVIEWED_VM_VALIDATION_MACHINE_REQUIRED' }
}
$programFilesRoot = [IO.Path]::GetFullPath($env:ProgramFiles).TrimEnd('\')
foreach ($path in @($codeRoot,$privateRoot)) {
    if (-not $path.StartsWith($programFilesRoot+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'PROGRAM_FILES_INSTALL_REQUIRED' }
    if (Test-Path -LiteralPath $path) { throw 'FRESH_INSTALL_REQUIRED_PRESERVE_EXISTING_STATE' }
}
if ($codeRoot -eq $privateRoot -or $privateRoot.StartsWith($codeRoot+'\',[StringComparison]::OrdinalIgnoreCase) -or $codeRoot.StartsWith($privateRoot+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'SEPARATE_CODE_DATA_REQUIRED' }
if (Test-Path -LiteralPath $managedRootPath) { throw 'FRESH_MANAGED_ROOT_REQUIRED_NO_ARBITRARY_ADOPTION' }
foreach ($forbidden in @($env:SystemRoot,$env:ProgramFiles,${env:ProgramFiles(x86)},$env:USERPROFILE)) {
    if ($forbidden -and ($managedRootPath -eq $forbidden -or $managedRootPath.StartsWith($forbidden+'\',[StringComparison]::OrdinalIgnoreCase))) { throw 'PROTECTED_MANAGED_ROOT_DENIED' }
}
if ($managedRootPath -eq [IO.Path]::GetPathRoot($managedRootPath).TrimEnd('\') -or $managedRootPath.StartsWith('\\')) { throw 'MANAGED_LOCAL_SUBDIRECTORY_REQUIRED' }
$bundleRoot = (Get-Item -LiteralPath $BundleDirectory).FullName
. (Join-Path $PSScriptRoot 'Bundle-Validation.ps1')
. (Join-Path $PSScriptRoot 'Control-Validation.ps1')
$bundle = Read-ControlBundle $bundleRoot $ExpectedBundleManifestSha256
Assert-InstallCaseRoot $caseDirectory @($codeRoot,$privateRoot,$managedRootPath,$bundleRoot)
if (Get-Service -Name DACNControl -ErrorAction SilentlyContinue) { throw 'SERVICE_EXISTS_PRESERVE_EXISTING_STATE' }
# Manual start only. Creating the dedicated account registration precedes SID
# lookup; failure leaves a disabled-by-absence/manual entry for explicit recovery.
$hostDestination = Join-Path $codeRoot 'dacn-control-host.exe'
& sc.exe create DACNControl "binPath= `"$hostDestination`"" 'start= demand' 'obj= NT SERVICE\DACNControl'
if ($LASTEXITCODE -ne 0) { throw 'SERVICE_CREATE_FAILED' }
& sc.exe sidtype DACNControl unrestricted
if ($LASTEXITCODE -ne 0) { throw 'SERVICE_SID_CONFIGURATION_FAILED_PRESERVE_STATE' }
# Account resolution is deterministic for this exact dedicated virtual service.
$serviceAccount = New-Object Security.Principal.NTAccount('NT SERVICE','DACNControl')
$serviceSid = $serviceAccount.Translate([Security.Principal.SecurityIdentifier]).Value
function Set-ProtectedDirectory([string]$Path,[bool]$Mutable,[bool]$OperatorRead) {
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))) }
    $serviceRights = if ($Mutable) { 'Modify' } else { 'ReadAndExecute' }
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($serviceSid)),$serviceRights,'ContainerInherit,ObjectInherit','None','Allow')))
    if ($OperatorRead) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($operatorIdentity,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))) }
    Set-Acl -LiteralPath $Path -AclObject $acl
}
function Set-ProtectedCodeChildren {
    foreach ($entry in Get-ChildItem -LiteralPath $codeRoot -Recurse -Force) {
        $acl = if ($entry.PSIsContainer) { New-Object Security.AccessControl.DirectorySecurity } else { New-Object Security.AccessControl.FileSecurity }
        $acl.SetAccessRuleProtection($true,$false); $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
        foreach ($sid in @('S-1-5-18','S-1-5-32-544')) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),'FullControl','Allow'))) }
        foreach ($sid in @($serviceSid,$OperatorSid)) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),'ReadAndExecute','Allow'))) }
        Set-Acl -LiteralPath $entry.FullName -AclObject $acl
    }
}
New-Item -ItemType Directory -Path $codeRoot,$privateRoot,$managedRootPath | Out-Null
Set-ProtectedDirectory $codeRoot $false $true
Set-ProtectedDirectory $privateRoot $true $false
Set-ProtectedDirectory $managedRootPath $true $true
$managedAcl=Get-Acl -LiteralPath $managedRootPath
$managedAcl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($serviceSid)),'Modify,ChangePermissions','ContainerInherit,ObjectInherit','None','Allow')))
Set-Acl -LiteralPath $managedRootPath -AclObject $managedAcl
Copy-ControlBundle $bundleRoot $bundle $codeRoot
Set-ProtectedCodeChildren
Assert-ControlCodeObject $codeRoot $false $true
foreach ($entry in Get-ControlCodeEntries $codeRoot) { Assert-ControlCodeObject $entry.FullName }
# Compare protected destination to exactly the reviewed bundle pins, never
# generate fresh executable pins from mutable repo/runtime source at elevation.
foreach ($member in $bundle.files.PSObject.Properties) {
    $destination=Join-Path $codeRoot $member.Name
    if ((Get-Item -LiteralPath $destination).Length -ne [long]$member.Value.size -or
        (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant() -cne $member.Value.sha256) { throw 'PROTECTED_BUNDLE_PIN_MISMATCH' }
}
& $hostDestination --validate-case-root $caseDirectory $codeRoot $privateRoot $managedRootPath $bundleRoot
if ($LASTEXITCODE -ne 0) { throw 'DEDICATED_CASE_ROOT_REQUIRED' }
# Never change ownership/ACL of original targets. This new root starts empty;
# the VM harness later provisions benign fixtures explicitly with provenance.
if ((Get-FileHash -LiteralPath $hostDestination -Algorithm SHA256).Hash.ToLowerInvariant() -cne $bundle.files.'dacn-control-host.exe'.sha256) { throw 'DESTINATION_HOST_IDENTITY_MISMATCH' }
$rootObservation = & $hostDestination --root-info $managedRootPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $rootObservation.schema_version -ne 'native-control-root-v1') { throw 'MANAGED_ROOT_IDENTITY_FAILED' }
$rootId = 'ROOT-'+[Guid]::NewGuid().ToString('N')
$files = [ordered]@{}
foreach ($member in $bundle.files.PSObject.Properties) { $files[$member.Name]=$member.Value.sha256 }
$roots = @{}; $roots[$rootId] = @{path=$managedRootPath;volume_id=$rootObservation.identity.volume_id;file_id=$rootObservation.identity.file_id}
$manifest = [ordered]@{schema_version='control-install-v1';install_root=$codeRoot;data_root=$privateRoot;cases_root=$caseDirectory;operator_sid=$OperatorSid;
    pipe_name=('DACN-Control-'+[Guid]::NewGuid().ToString('N'));service_image='dacn-control-host.exe';python_image='runtime\python.exe';worker_script='app\response\control\control_worker.py';bundle_manifest_sha256=$ExpectedBundleManifestSha256;
    enable_native_effects=[bool]$EnableNativeEffects;validation_machine=$ValidationMachine;environment_gate='VM_FIRST_HOST_PENDING_REVIEWED_EVIDENCE';managed_roots=$roots;files=$files}
$manifestPath = Join-Path $codeRoot 'install-manifest.json'
[IO.File]::WriteAllText($manifestPath,($manifest | ConvertTo-Json -Depth 12),(New-Object Text.UTF8Encoding($false)))
# Copy tools may preserve an unexpected owner/explicit ACE. Rebuild the exact
# code ACL for every descendant before it is registered as executable code.
foreach ($entry in Get-ChildItem -LiteralPath $codeRoot -Recurse -Force) {
    $acl = if ($entry.PSIsContainer) { New-Object Security.AccessControl.DirectorySecurity } else { New-Object Security.AccessControl.FileSecurity }
    $acl.SetAccessRuleProtection($true,$false); $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),'FullControl','Allow'))) }
    foreach ($sid in @($serviceSid,$OperatorSid)) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),'ReadAndExecute','Allow'))) }
    Set-Acl -LiteralPath $entry.FullName -AclObject $acl
}
# Explicitly grant this service read access to the selected CaseState directory.
# The operator remains its owner; native request/approval always validates size,
# schema, current revision and target hash instead of treating it as authority.
$caseRootInfo = & $hostDestination --root-info $caseDirectory | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $caseRootInfo.schema_version -ne 'native-control-root-v1') { throw 'CASE_ROOT_IDENTITY_FAILED' }
# No service READ/WRITE/inheritance grant on operator metadata. Native storage
# callbacks use only the original, verified operator token; owner stays unchanged.
$registryPath = 'HKLM:\SOFTWARE\DACN\Control'
if (Test-Path -LiteralPath $registryPath) { throw 'REGISTRATION_EXISTS_PRESERVE_EXISTING_STATE' }
New-Item -Path $registryPath -Force | Out-Null
$registryAcl = New-Object Security.AccessControl.RegistrySecurity
$registryAcl.SetAccessRuleProtection($true,$false); $registryAcl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
foreach ($sid in @('S-1-5-18','S-1-5-32-544')) { $registryAcl.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),'FullControl','ContainerInherit','None','Allow'))) }
foreach ($sid in @($serviceSid,$OperatorSid)) { $registryAcl.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),'ReadKey','ContainerInherit','None','Allow'))) }
Set-Acl -LiteralPath $registryPath -AclObject $registryAcl
New-ItemProperty -LiteralPath $registryPath -Name ManifestPath -Value $manifestPath -PropertyType String | Out-Null
New-ItemProperty -LiteralPath $registryPath -Name ManifestSha256 -Value (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant() -PropertyType String | Out-Null
Write-Output "INSTALLED_NOT_STARTED root_id=$rootId; review manifest and use Manage-Control.ps1 Start in the authorized VM."
