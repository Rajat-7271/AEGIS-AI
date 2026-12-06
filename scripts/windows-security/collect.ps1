# AEGIS AI Windows Security metadata collector (Windows PowerShell 5.1+).
# No event payloads or credentials are written to disk.
# Dry-run only. The former direct API upload path is retired.
param(
    [string]$ApiBaseUrl = $env:AEGIS_API_BASE_URL,
    [string]$TenantId = $env:AEGIS_TENANT_ID,
    [string]$ConnectorId = $env:AEGIS_CONNECTOR_ID,
    [string]$Token = $env:AEGIS_CONNECTOR_TOKEN,
    [string]$HmacSecret = $env:AEGIS_CONNECTOR_HMAC_SECRET,
    [string]$CheckpointPath = "$env:LOCALAPPDATA\AEGIS-AI\windows-security-checkpoint.txt",
    [int]$IntervalSeconds = 5,
    [ValidateRange(1,500)][int]$MaxEvents = 500,
    [switch]$EnableSend,
    [switch]$Once
)
$ErrorActionPreference = 'Stop'
if ($IntervalSeconds -lt 1) { throw 'IntervalSeconds must be positive' }
if ($EnableSend) { throw 'Legacy Windows direct API intake is retired. No events or checkpoints were read.' }
$checkpoint = [long]0
if (Test-Path -LiteralPath $CheckpointPath) {
    $checkpoint = [long]([IO.File]::ReadAllText($CheckpointPath).Trim())
}
# One active collector per checkpoint path; never race checkpoint updates.
$fullCheckpointPath = [IO.Path]::GetFullPath($CheckpointPath).ToLowerInvariant()
$sha = [Security.Cryptography.SHA256]::Create()
try {
    $digest = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($fullCheckpointPath))
    $mutexName = 'Local\AEGIS-WindowsSecurity-' + [BitConverter]::ToString($digest).Replace('-', '')
} finally { $sha.Dispose() }
$mutex = New-Object System.Threading.Mutex($false, $mutexName)
$ownsMutex = $false
try {
    try {
        $ownsMutex = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $ownsMutex = $true
    }
    if (-not $ownsMutex) { throw 'Another collector is using this checkpoint path' }
    # Re-read under the lock so the checkpoint is never stale.
    if (Test-Path -LiteralPath $CheckpointPath) {
        $checkpoint = [long]([IO.File]::ReadAllText($CheckpointPath).Trim())
    }
Write-Host 'AEGIS collector: DRY RUN (no network requests)'
$failureCount = 0
do {
    $cycleFailed = $false
    try {
        # Fail closed on log clear/reset: never silently restart at a reused record ID.
        $newest = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop
        if ([long]$newest.RecordId -lt $checkpoint) {
            throw 'Security log record IDs moved backwards; manual checkpoint review required'
        }
        # RecordId filtering avoids repeatedly fetching an entire Security log.
        $xpath = "*[System[(EventID=4624 or EventID=4625 or EventID=4672 or EventID=4688 or EventID=4720 or EventID=1102) and EventRecordID > $checkpoint]]"
        $entries = @(Get-WinEvent -LogName Security -FilterXPath $xpath -Oldest -MaxEvents $MaxEvents -ErrorAction Stop |
            Sort-Object RecordId)
        if ($entries.Count -gt 0) {
            Write-Host "Dry run: $($entries.Count) metadata event(s), newest record $($entries[-1].RecordId); checkpoint unchanged"
        }
        $failureCount = 0
    } catch {
        # No matching records is normal; permission and query failures are not.
        if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') {
            if ($Once) { Write-Host 'No matching Security events' }
        } else {
            $cycleFailed = $true
            $failureCount = [Math]::Min($failureCount + 1, 6)
            Write-Warning "Collector cycle failed (checkpoint unchanged): $($_.Exception.Message)"
            if ($Once) { throw }
        }
    }
    if (-not $Once) {
        # Back off on repeated log failures without busy-looping; reset after success.
        $delay = if ($cycleFailed) { [Math]::Min(60, [Math]::Max($IntervalSeconds, [Math]::Pow(2, $failureCount))) } else { $IntervalSeconds }
        Start-Sleep -Seconds ([int]$delay)
    }
} while (-not $Once)
} finally {
    if ($ownsMutex) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
