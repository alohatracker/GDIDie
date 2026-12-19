$Sentinel0  = '# >>> GDID-SUPPRESS BEGIN (managed - edits inside are overwritten)'
$Sentinel1  = '# <<< GDID-SUPPRESS END'
$script:FwPrefix   = 'GDID-SUPPRESS'
$script:DdsHosts = @(
    'activity.windows.com'               # activity uploads that carry the GDID
    'aad.cs.dds.microsoft.com'           # AAD-authenticated DDS registration (LIVE via Front Door)
    'cs.dds.microsoft.com'
    'dds.microsoft.com'
    'fd.dds.microsoft.com'
    'cdpcs.access.microsoft.com'
    'geo.prod.do.dsp.mp.microsoft.com'   # Delivery Optimization DSP - GDID surfaces as UCDOStatus.GlobalDeviceId
)
$script:TelemetryHosts = @(
    'v10.events.data.microsoft.com'
    'v20.events.data.microsoft.com'
    'self.events.data.microsoft.com'
    'settings-win.data.microsoft.com'
    'watson.telemetry.microsoft.com'
    'vortex.data.microsoft.com'
    'vortex-win.data.microsoft.com'
    'telecommand.telemetry.microsoft.com'
)
$script:LoginHosts   = @('login.live.com')
$script:KillServices = 'CDPSvc','DoSvc','DiagTrack','dmwappushservice'
function Test-ManagedBlockCorrupt([string[]]$lines) {
    # true if the managed sentinels are malformed: begin-without-end, end-without-begin,
    # nested begin, or more than one block. A clean file has 0 or 1 balanced block. Pure.
    $depth = 0; $begins = 0
    foreach ($l in $lines) {
        if ($l -eq $Sentinel0)     { if ($depth -ne 0) { return $true }; $depth++; $begins++ }
        elseif ($l -eq $Sentinel1) { if ($depth -eq 0) { return $true }; $depth-- }
    }
    ($depth -ne 0) -or ($begins -gt 1)
}
function Remove-ManagedBlock([string[]]$lines) {
    # strip the one balanced managed block. Pure. On corruption return input UNCHANGED - never
    # silently delete the tail or rewrite an ambiguous file.
    if (Test-ManagedBlockCorrupt $lines) { return ,$lines }
    $out = New-Object System.Collections.Generic.List[string]
    $inside = $false
    foreach ($l in $lines) {
        if ($l -eq $Sentinel0) { $inside = $true; continue }
        if ($l -eq $Sentinel1) { $inside = $false; continue }
        if (-not $inside) { $out.Add($l) }
    }
    ,$out.ToArray()
}
function Add-ManagedBlock([string[]]$lines,[string[]]$names) {
    # replace the managed block with a fresh one. Pure. REFUSE to append onto a corrupt block.
    if (Test-ManagedBlockCorrupt $lines) { throw "SECURITY: hosts managed block is corrupt (unbalanced/duplicate/nested sentinels) - refusing to rewrite." }
    $out = New-Object System.Collections.Generic.List[string]
    (Remove-ManagedBlock $lines) | ForEach-Object { $out.Add($_) }
    if ($names.Count) {
        $out.Add($Sentinel0)
        foreach ($n in $names) { $out.Add("0.0.0.0 $n"); $out.Add(":: $n") }
        $out.Add($Sentinel1)
    }
    ,$out.ToArray()
}
