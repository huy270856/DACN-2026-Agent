param(
    [Parameter(Mandatory=$true)][ValidateSet('BEFORE','BLOCKED','RESTORED')][string]$Stage,
    [Parameter(Mandatory=$true)][string]$PreparedManifest,
    [Parameter(Mandatory=$true)][string]$ExpectedPreparedSha256,
    [Parameter(Mandatory=$true)][string]$EvidenceFile
)
$ErrorActionPreference='Stop'
# The ONLY direct target launch in this kit. Input is an explicit reviewed
# benign fixture manifest; product/helper never launches a PE.
if ((Get-FileHash -LiteralPath $PreparedManifest -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ExpectedPreparedSha256) { throw 'Prepared manifest pin mismatch' }
$prepared=Get-Content -LiteralPath $PreparedManifest -Raw -Encoding UTF8 | ConvertFrom-Json
if ($prepared.track -ne 'BENIGN_VM_LAB' -or $prepared.stage -ne 'PREPARED_NOT_EXECUTED') { throw 'Benign fixture manifest required' }
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if ($prepared.operator_sid -ne $identity.User.Value) { throw 'Original operator SID required' }
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Ordinary operator required' }
$bios=Get-ItemProperty -LiteralPath 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS'
if (([string]$bios.SystemManufacturer+' '+[string]$bios.SystemProductName) -notmatch '(?i)virtualbox|vmware|qemu|virtual machine|kvm') { throw 'VM required' }
if (Test-Path -LiteralPath $EvidenceFile) { throw 'Evidence must be new; do not overwrite prior runs' }
$target=Join-Path $prepared.lab_root 'lab-target.exe'
$results=@()
foreach($file in @($target,[string]$prepared.control)) {
    if ((Get-Item -LiteralPath $file).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse fixture denied' }
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -ne $prepared.target_sha256) { throw 'Benign executable pin mismatch' }
    $allowed=$false;$errorCode=$null;$stdout=$null
    $start=New-Object Diagnostics.ProcessStartInfo
    $start.FileName=$file;$start.UseShellExecute=$false;$start.CreateNoWindow=$true;$start.RedirectStandardOutput=$true
    try {
        $process=[Diagnostics.Process]::Start($start)
        if (-not $process.WaitForExit(5000)) { $process.Kill();throw 'Known benign fixture timed out' }
        $stdout=$process.StandardOutput.ReadToEnd().Trim();$allowed=$process.ExitCode -eq 0 -and $stdout -eq 'DACN_BENIGN_LAB_HELLO_V1';$process.Dispose()
    } catch [ComponentModel.Win32Exception] { $errorCode=$_.Exception.NativeErrorCode }
    $isTarget=$file -eq $target
    $expected= -not ($Stage -eq 'BLOCKED' -and $isTarget)
    $pass=if($expected){$allowed}else{-not $allowed -and $errorCode -eq 5}
    $results+=@{file=$file;is_target=$isTarget;expected_launch=$expected;observed_launch=$allowed;win32_error=$errorCode;stdout=$stdout;pass=$pass}
}
@{track='BENIGN_VM_REAL_LAUNCH';stage=$Stage;operator_sid=$identity.User.Value;results=$results;passed=@($results | Where-Object {$_.pass}).Count;failed=@($results | Where-Object {-not $_.pass}).Count} |
    ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 -LiteralPath $EvidenceFile
if (@($results | Where-Object {-not $_.pass}).Count) { throw 'Benign launch verification failed; preserve evidence' }
