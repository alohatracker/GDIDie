function Invoke-GDIDie {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [ValidateSet('Verify','Plan','Apply','Test','Undo','Recover','LegacyReview')][string]$Mode='Verify',
        [switch]$IncludeLoginLive,[switch]$RestorePoint,[switch]$UseJev,[switch]$PreviewJev,
        [string]$ExportReport
    )
    $ErrorActionPreference='Stop'
    if ($IncludeLoginLive -and $Mode -notin 'Apply','Plan') { throw 'IncludeLoginLive requires Apply or Plan' }
    if ($RestorePoint -and $Mode -ne 'Apply') { throw 'RestorePoint requires Apply' }
    $mutable=$Mode -notin 'Verify','Plan','LegacyReview'
    if ($PreviewJev -and ($UseJev -or $mutable)) { throw 'PreviewJev requires a read-only mode without UseJev' }
    $stage='platform'
    $lock=$null
    $report=$null
    try {
        if ($mutable -and !$PSCmdlet.ShouldProcess('Local Windows configuration',"$Mode GDIDie changes")) {
            return New-GdidReport $Mode SKIPPED 'No changes authorized. Use Plan to inspect the proposed configuration.'
        }
        if ($env:OS -ne 'Windows_NT' -or ![Environment]::Is64BitProcess) { throw 'Unsupported platform' }
        $admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
        if (!$admin -and $Mode -notin 'Plan','LegacyReview') { throw 'Administrator permissions required' }
        if ($Mode -in 'Apply','Plan','Test') {
            $stage='legacy'
            if ((Test-Path -LiteralPath $LegacyState) -or
                @(Get-ScheduledTask -ErrorAction Stop | Where-Object TaskName -EQ 'GDIDie-Enforce').Count) {
                throw 'Existing legacy installation'
            }
        }
        if ($Mode -eq 'LegacyReview') {
            $stage='legacyReview'
            $report=Get-GdidLegacyReview
        } else {
            $stage='storage'
            Assert-GdidStorage -Create:$mutable
            if ($mutable) {
                $stage='lock'
                $lock=Enter-GdidLock
            }
            $stage='operation'
            $report=Invoke-GdidOperation $Mode $IncludeLoginLive $RestorePoint
        }
    } catch {
        $why = switch ($stage) {
            'platform' { 'Use 64-bit Windows PowerShell 5.1 or PowerShell 7. Only Plan and LegacyReview can run without elevation.' }
            'legacy' { 'Cannot exclude a legacy installation. Run -LegacyReview and check for the v1 scheduled task.' }
            'legacyReview' { 'Cannot safely read v1 state. Preserve the file for review.' }
            'storage' { 'Cannot establish private state storage. Review ownership and permissions.' }
            'lock' { 'State busy or locked. Wait for the other session.' }
            default { 'Operation failed. Inspect the state, backup and permissions before retrying.' }
        }
        Write-Verbose ("{0} at line {1}" -f $_.Exception.GetType().Name,$_.InvocationInfo.ScriptLineNumber)
        $report=New-GdidReport $Mode ERROR $why
    } finally {
        if ($lock) {
            try { Write-GdidAudit $Mode $report.Status }
            catch { Write-Warning 'Audit write failed. Retain the local report.' }
            finally { $lock.Dispose() }
        }
    }
    if ($UseJev -or $PreviewJev) {
        $text = @($report.Status,$report.Reason)
        $text += @($report.Checks | Where-Object Result -NE 'PASS' | ForEach-Object { $_.Resource })
        $report.Advice=Get-GdidAdvice -Text ($text -join ' ') -UseJev:$UseJev -PreviewJev:$PreviewJev
    }
    if ($ExportReport -and $PSCmdlet.ShouldProcess($ExportReport,'Create new JSON report')) {
        $file=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ExportReport)
        $stream=[IO.File]::Open($file,'CreateNew','Write','None')
        try {
            $bytes=$Utf8.GetBytes(($report | ConvertTo-Json -Depth 7))
            $stream.Write($bytes,0,$bytes.Length)
        } finally { $stream.Dispose() }
    }
    $report
}
