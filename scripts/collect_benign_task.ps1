#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$runId = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$runPath = Join-Path $repoRoot "data/raw/benign-task-$runId"
New-Item -ItemType Directory -Path $runPath | Out-Null
$auditGuid = '{0CCE9227-69AE-11D9-BED3-505054503030}'
$taskName = "SOC_Lab_Inventory_$runId"
$auditChanged = $false
$taskCreated = $false
$capture = [ordered]@{status='started';purpose='User-authorized local process inventory lab';synthetic=$false;task_name=$taskName;started_utc=[DateTime]::UtcNow.ToString('o');task_removed=$false;audit_restored=$false}
try {
    & auditpol /backup "/file:$runPath/audit-before.csv" | Out-File "$runPath/audit-backup-output.txt"
    if ($LASTEXITCODE -ne 0) { throw 'Cannot back up audit policy; no policy or task changed.' }
    $policyRows = Import-Csv -LiteralPath "$runPath/audit-before.csv"
    $policyRow = @($policyRows | Where-Object { ($_.PSObject.Properties.Value -join ',') -match [regex]::Escape($auditGuid) })
    if ($policyRow.Count -ne 1) { throw 'Cannot identify the audit subcategory in backup.' }
    $policyValue = 0
    $lastValue = @($policyRow[0].PSObject.Properties)[-1].Value
    if (-not [int]::TryParse($lastValue,[ref]$policyValue)) { throw 'Cannot interpret saved audit flags; no policy changed.' }
    $capture.audit_original_flags = $policyValue
    $successWasEnabled = ($policyValue -band 1) -ne 0
    if (-not $successWasEnabled) {
        & auditpol /set "/subcategory:$auditGuid" /success:enable | Out-File "$runPath/audit-enable-output.txt"
        if ($LASTEXITCODE -ne 0) { throw 'Cannot enable success audit.' }
        $auditChanged = $true
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $capture.account = $identity
    $capture.host_name = $env:COMPUTERNAME
    $csvPath = Join-Path $runPath 'process-inventory.csv'
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/c tasklist /fo csv > `"$csvPath`" 2>&1"
    $principal = New-ScheduledTaskPrincipal -UserId $identity -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 1)
    $registered = Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Description 'Authorized visible on-demand SOC lab inventory; remove after capture.'
    $taskCreated = $true
    Export-ScheduledTask -TaskName $taskName | Set-Content -LiteralPath "$runPath/task-definition.xml" -Encoding Unicode
    Start-ScheduledTask -TaskName $taskName
    $deadline = [DateTime]::UtcNow.AddSeconds(40)
    do {
        Start-Sleep -Milliseconds 500
        $taskInfo = Get-ScheduledTaskInfo -TaskName $taskName
    } while ((-not (Test-Path -LiteralPath $csvPath) -or (Get-ScheduledTask -TaskName $taskName).State -eq 'Running') -and [DateTime]::UtcNow -lt $deadline)
    $capture.last_task_result = $taskInfo.LastTaskResult
    $capture.output_exists = Test-Path -LiteralPath $csvPath
    if (-not $capture.output_exists -or $taskInfo.LastTaskResult -ne 0) { throw 'Inventory task did not finish successfully.' }
    $events = @(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4698;StartTime=(Get-Date).AddMinutes(-3)} -ErrorAction Stop | Where-Object { $_.ToXml().Contains($taskName) })
    if ($events.Count -ne 1) { throw "Expected one matching creation event, found $($events.Count)." }
    $capture.record_id = $events[0].RecordId
    $capture.event_utc = $events[0].TimeCreated.ToUniversalTime().ToString('o')
    [IO.File]::WriteAllText("$runPath/event-4698.xml",$events[0].ToXml(),[Text.UTF8Encoding]::new($false))
    $eventQuery = "*[System[(EventID=4698) and (EventRecordID=$($events[0].RecordId))]]"
    & wevtutil epl Security "$runPath/admin-visible.evtx" "/q:$eventQuery"
    if ($LASTEXITCODE -ne 0) { throw 'EVTX export failed.' }
    $capture.evtx_sha256 = (Get-FileHash -LiteralPath "$runPath/admin-visible.evtx" -Algorithm SHA256).Hash.ToLowerInvariant()
    $capture.status = 'captured'
} catch {
    $capture.status = 'failed'
    $capture.error = $_.Exception.Message
} finally {
    if ($taskCreated) {
        try {
            Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
            $capture.task_removed = -not [bool](Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)
        } catch { $capture.cleanup_error = $_.Exception.Message }
    }
    if ($auditChanged) {
        & auditpol /set "/subcategory:$auditGuid" /success:disable | Out-File "$runPath/audit-restore-output.txt"
        $capture.audit_restored = $LASTEXITCODE -eq 0
    } else { $capture.audit_restored = $true }
    & auditpol /get "/subcategory:$auditGuid" /r | Out-File "$runPath/audit-after.csv"
    $capture.completed_utc = [DateTime]::UtcNow.ToString('o')
    [IO.File]::WriteAllText("$runPath/capture.json",($capture | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
}
if ($capture.status -ne 'captured' -or -not $capture.task_removed -or -not $capture.audit_restored) { exit 1 }
exit 0
