function New-GdidReport($Mode,$Status,$Reason,$Checks=@()) {
    $code = switch ($Status) {
        'PASS' { 0 }
        'FAIL' { 1 }
        'ERROR' { 2 }
        'INCONCLUSIVE' { 3 }
        'SKIPPED' { 4 }
        'ROLLBACK_FAILED' { 5 }
        default { throw 'Unknown result' }
    }
    [pscustomobject]@{
        Version='2.1.1'; Mode=$Mode; Status=$Status; ExitCode=$code; Reason=$Reason
        Checks=@($Checks); Advice=$null
    }
}
function Get-GdidCheck($Plan,[switch]$Preview) {
    foreach ($entry in $Plan.Entries) {
        $goal = Get-GdidTarget $entry.Key $entry.Before $Plan
        if ($Preview) {
            $status = if ($goal -ceq $entry.Before) { 'UNCHANGED' } else { 'CHANGE' }
        } else {
            $value = Get-GdidResource $entry.Key $Plan
            $status = if ($value -cne $goal) { 'FAIL' }
                elseif ($value -eq 'absent' -and $entry.Key -like 'Service:*') { 'SKIPPED' }
                else { 'PASS' }
        }
        [pscustomobject]@{Resource=$entry.Key;Result=$status}
    }
}
function Get-GdidVerification($Session) {
    if (!$Session) { return New-GdidReport Verify INCONCLUSIVE 'No active v2 baseline' }
    if ($Session.Phase -ne 'Applied' -or $Session.Plan.Kind -ne 'Apply') {
        return New-GdidReport Verify INCONCLUSIVE 'Interrupted transaction. Review and use Undo.'
    }
    $checks = @(Get-GdidCheck $Session.Plan)
    # Verify both copies against the same journal. Never restore during verification.
    $backupOk = $false
    try {
        $copy = Read-GdidSession -Backup
        $backupOk = $null -ne $copy -and $copy.Digest -ceq $Session.Digest -and
            $copy.Plan.Id -ceq $Session.Plan.Id -and $copy.Phase -ceq $Session.Phase
    } catch { $backupOk = $false }
    $drift = $checks.Result -contains 'FAIL'
    $backupResult = if ($backupOk) { 'PASS' } else { 'FAIL' }
    $checks += [pscustomobject]@{Resource='RecoveryBackup';Result=$backupResult}
    if (!$backupOk) {
        $why = 'Could not verify recovery backup. Preserve the primary state before making changes.'
        if ($drift) { $why = 'Configuration drift. ' + $why }
        return New-GdidReport Verify FAIL $why $checks
    }
    if ($drift) { return New-GdidReport Verify FAIL 'Configuration drift' $checks }
    if ($checks.Result -contains 'SKIPPED') { return New-GdidReport Verify INCONCLUSIVE 'Service absent' $checks }
    New-GdidReport Verify PASS 'Settings and backup match. Runtime and identifier transmission were not measured.' $checks
}
function Undo-GdidSession($Session) {
    $ErrorActionPreference='Stop'
    $Session.Phase='Restoring'
    Write-GdidCursor $Session
    $problems=@()
    for ($i=$Session.Count-1; $i -ge 0; $i--) {
        $entry=$Session.Plan.Entries[$i]
        try {
            $target=Get-GdidTarget $entry.Key $entry.Before $Session.Plan
            if ($entry.Before -ceq $target) { continue }
            $now=Get-GdidResource $entry.Key $Session.Plan
            if ($now -ceq $entry.Before) { continue }
            if ($now -cne $target) { throw 'External change' }
            Set-GdidResource $entry.Key $entry.Before $Session.Plan
            if ((Get-GdidResource $entry.Key $Session.Plan) -cne $entry.Before) { throw 'Restore mismatch' }
        } catch {
            $problems += [pscustomobject]@{Resource=$entry.Key;Result='CONFLICT_OR_ERROR'}
        }
    }
    if (!$problems.Count) { Complete-GdidSession }
    $problems
}
function Invoke-GdidRollback($Session,$Mode) {
    try {
        $problems = @(Undo-GdidSession $Session)
        if ($problems.Count) { return New-GdidReport $Mode ROLLBACK_FAILED 'Review conflicts and retry Undo' $problems }
    } catch { return New-GdidReport $Mode ROLLBACK_FAILED 'Journal or cleanup failure. Inspect recovery files.' }
    New-GdidReport $Mode PASS 'Original settings restored. Restart Windows to refresh service state.'
}
function Invoke-GdidChange($Plan) {
    $ErrorActionPreference='Stop'
    $mode=$Plan.Kind
    if ($mode -eq 'Test') {
        $before = @(Get-GdidConnectivity)
        if ($before.Count -ne 2 -or @($before | Where-Object { $_ -ne 'Open' }).Count) {
            return New-GdidReport Test INCONCLUSIVE 'Network baseline unavailable. No modifications.'
        }
    }
    $session=Start-GdidSession $Plan
    $entry=$null
    try {
        for ($i=0; $i -lt $Plan.Entries.Count; $i++) {
            $entry=$Plan.Entries[$i]
            $target=Get-GdidTarget $entry.Key $entry.Before $Plan
            if ((Get-GdidResource $entry.Key $Plan) -cne $entry.Before) { throw 'Concurrent change' }
            # Persist the upper bound before the write. Restore also handles a write that never happened.
            $session.Count=$i+1
            Write-GdidCursor $session
            if ($target -ceq $entry.Before) { continue }
            Write-Verbose "Updating $($entry.Key)"
            Set-GdidResource $entry.Key $target $Plan
            if ((Get-GdidResource $entry.Key $Plan) -cne $target) { throw 'Write verification failed' }
        }
        $checks=@(Get-GdidCheck $Plan)
        if ($checks.Result -contains 'FAIL') { throw 'Verification failed' }
        if ($mode -eq 'Apply') {
            $session.Phase='Applied'
            Write-GdidCursor $session
            if ($checks.Result -contains 'SKIPPED') {
                return New-GdidReport Apply INCONCLUSIVE 'Available settings saved. One or more services were absent.' $checks
            }
            return New-GdidReport Apply PASS 'Configuration saved. Restart Windows for startup settings to take effect.' $checks
        }
        $after=@(Get-GdidConnectivity)
    } catch {
        $failure=$entry.Key
        $recovery=Invoke-GdidRollback $session $mode
        if ($recovery.Status -ne 'PASS') { return $recovery }
        return New-GdidReport $mode ERROR "Change failed at $failure. Rollback succeeded."
    }
    $recovery=Invoke-GdidRollback $session Test
    if ($recovery.Status -ne 'PASS') { return $recovery }
    $restored=@(Get-GdidConnectivity)
    $status=Get-GdidVerdict $before $after $restored
    New-GdidReport Test $status 'TCP reachability comparison only. Temporary changes restored.'
}
function Invoke-GdidOperation($Mode,[bool]$IncludeLoginLive,[bool]$RestorePoint) {
    $ErrorActionPreference='Stop'
    $session=Read-GdidSession -Backup:($Mode -eq 'Recover')
    if ($Mode -eq 'Verify') { return Get-GdidVerification $session }
    if ($Mode -in 'Undo','Recover') {
        if (!$session) { return New-GdidReport $Mode SKIPPED 'No active v2 transaction. Nothing changed.' }
        return Invoke-GdidRollback $session $Mode
    }
    if ($session) {
        if ($Mode -eq 'Apply' -and $session.Plan.IncludeLoginLive -eq $IncludeLoginLive -and
            $session.Plan.Kind -eq 'Apply' -and $session.Phase -eq 'Applied') {
            $result=Get-GdidVerification $session
            $result.Mode='Apply'
            return $result
        }
        return New-GdidReport $Mode SKIPPED 'Active transaction. Inspect Verify and Undo before changing profiles.'
    }
    $kind = if ($Mode -eq 'Test') { 'Test' } else { 'Apply' }
    $plan=New-GdidPlan $kind $IncludeLoginLive
    if ($Mode -eq 'Plan') { return New-GdidReport Plan PASS 'Proposed changes only' @(Get-GdidCheck $plan -Preview) }
    if ($RestorePoint) {
        Checkpoint-Computer -Description 'GDIDie v2 baseline' -RestorePointType MODIFY_SETTINGS -WarningAction Stop -ErrorAction Stop
    }
    Invoke-GdidChange $plan
}
