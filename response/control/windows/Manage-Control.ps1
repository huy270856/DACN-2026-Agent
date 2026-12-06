[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidateSet('Start','Stop','Preflight','Status','Recover','Uninstall')][string]$Action)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Control-Validation.ps1')
$manifest = Get-VerifiedControlInstall
$hostExe = Join-Path $manifest.install_root $manifest.service_image
# Native code performs the full HKLM/CODE/SCM verification before any request.
function Read-VerifiedStatus {
    $response = & $hostExe --client $manifest.pipe_name STATUS | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $response.status -ne 'OK' -or $response.result.schema_version -ne 'native-control-status-v1') { throw 'VERIFIED_STATUS_UNAVAILABLE_UNINSTALL_DENIED' }
    return $response.result
}
switch ($Action) {
    'Preflight' { & $hostExe --validate-installed; if ($LASTEXITCODE -ne 0) { throw 'INSTALL_PREFLIGHT_DENIED' } }
    'Start' {
        & $hostExe --validate-installed
        if ($LASTEXITCODE -ne 0) { throw 'INSTALL_PREFLIGHT_DENIED' }
        Start-Service -Name DACNControl
        & $hostExe --client $manifest.pipe_name CAPABILITIES
        if ($LASTEXITCODE -ne 0) { throw 'SERVICE_AUTHENTICATION_OR_PRIVATE_WORKER_FAILED' }
    }
    'Stop' { Stop-Service -Name DACNControl -ErrorAction Stop }
    'Status' { Read-VerifiedStatus | ConvertTo-Json -Depth 8 }
    'Recover' {
        # No automatic OS action/replay. Preserve the ledger/key and surface the
        # signed request/outbox state; 2C2 reconciliation remains a separate gate.
        Read-VerifiedStatus | ConvertTo-Json -Depth 8
        Write-Output 'READ_ONLY_RECOVERY_INSPECTION_NO_AUTOREPLAY'
    }
    'Uninstall' {
        $status = Read-VerifiedStatus
        if ($status.safe_to_uninstall -ne $true -or $status.outstanding_blocks -ne 0 -or $status.pending_audit_receipts -ne 0) { throw 'OUTSTANDING_STATE_UNINSTALL_DENIED' }
        Stop-Service -Name DACNControl
        & sc.exe delete DACNControl
        if ($LASTEXITCODE -ne 0) { throw 'SERVICE_DELETE_FAILED_PRESERVE_ALL_STATE' }
        # Intentionally retain code, protected registry, keys, immutable ledger,
        # original targets and roots. No recursive deletion or ownership reset.
        Write-Output 'SERVICE_REMOVED_DATA_CODE_REGISTRY_PRESERVED_FOR_OWNER_RECOVERY'
    }
}
