$LegacyState = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'SuppressGDID\state.json'

function Get-GdidLegacyReview {
    # The v1 format cannot prove resource ownership or distinguish skipped originals.
    # Emit only the known resource names and coverage, never a replayable transaction.
    if (!(Test-Path -LiteralPath $LegacyState)) {
        return New-GdidReport LegacyReview SKIPPED 'No v1 state file found. This does not rule out leftover resources.'
    }
    foreach ($item in (Split-Path -Parent $LegacyState),$LegacyState) {
        $info=Get-Item -LiteralPath $item -Force -ErrorAction Stop
        if ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe legacy path' }
    }
    if ($info.Length -gt 65536) { throw 'Oversized legacy state' }
    $v1=[IO.File]::ReadAllText($LegacyState) | ConvertFrom-Json -ErrorAction Stop
    if (!$v1 -or !$v1.services -or ($v1.version -and $v1.version -notmatch '^1\.')) { throw 'Unknown legacy schema' }
    $checks=@()
    foreach ($name in $ServiceNames) {
        $saved=if ($name -eq 'CDPUserSvc') { "$($v1.cdpUserStart)" -match '^[0-4]$' }
            else { $v1.services.$name -in 'Auto','Automatic','Manual','Boot','System','Disabled' }
        $status=if ($saved) {'RECORDED'} else {'UNKNOWN'}
        $checks+=[pscustomobject]@{Resource="Service:$name"; Result=$status}
    }
    foreach ($name in $PolicyNames) {
        $value=$v1.policyPrev.$name
        if ($name -eq 'EnableCdp' -and $null -eq $value) { $value=$v1.enableCdpPrev }
        $status=if ("$value" -match '^(absent|0|1|2)$') {'RECORDED'} else {'UNKNOWN'}
        $checks+=[pscustomobject]@{Resource="Policy:$name"; Result=$status}
    }
    foreach ($name in 'Hosts','Firewall','StartupTask') {
        $checks+=[pscustomobject]@{Resource=$name; Result='REVIEW'}
    }
    New-GdidReport LegacyReview INCONCLUSIVE 'Legacy snapshot found. Review before migration. No settings changed.' $checks
}
