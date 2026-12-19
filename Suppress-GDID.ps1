#requires -version 5.1
<#
.SYNOPSIS
Review GDIDie settings or set up optional Jev diagnostics.
.EXAMPLE
.\Suppress-GDID.ps1 -SetupJev
.EXAMPLE
.\Suppress-GDID.ps1 -JevStatus
.EXAMPLE
.\Suppress-GDID.ps1 -Verify -PreviewJev
#>
[CmdletBinding(SupportsShouldProcess,DefaultParameterSetName='Verify')]
param(
    [Parameter(ParameterSetName='Verify')][switch]$Verify,
    [Parameter(ParameterSetName='Plan',Mandatory)][switch]$Plan,
    [Parameter(ParameterSetName='LegacyReview',Mandatory)][switch]$LegacyReview,
    [Parameter(ParameterSetName='Apply',Mandatory)][switch]$Apply,
    [Parameter(ParameterSetName='Undo',Mandatory)][switch]$Undo,
    [Parameter(ParameterSetName='Recover',Mandatory)][switch]$Recover,
    [Parameter(ParameterSetName='Test',Mandatory)][switch]$Test,
    [Parameter(ParameterSetName='SetupJev',Mandatory)][switch]$SetupJev,
    [Parameter(ParameterSetName='TestJev',Mandatory)][switch]$TestJev,
    [Parameter(ParameterSetName='JevStatus',Mandatory)][switch]$JevStatus,
    [Parameter(ParameterSetName='RemoveJevKey',Mandatory)][switch]$RemoveJevKey,
    [Parameter(ParameterSetName='SetupJev')][Parameter(ParameterSetName='RemoveJevKey')][switch]$Force,
    [Parameter(ParameterSetName='Verify')][Parameter(ParameterSetName='Plan')]
    [Parameter(ParameterSetName='LegacyReview')][switch]$PreviewJev,
    [Parameter(ParameterSetName='Apply')][Parameter(ParameterSetName='Plan')][switch]$IncludeLoginLive,
    [Parameter(ParameterSetName='Apply')][switch]$RestorePoint,
    [Parameter(ParameterSetName='Apply')][switch]$NoPersist,
    [switch]$UseJev,[switch]$Json,[switch]$PassThru,[string]$ExportReport
)
$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot\GDIDie.psd1" -Force -ErrorAction Stop
if ($MyInvocation.InvocationName -eq '.') { return }
$options=@{Mode=$PSCmdlet.ParameterSetName}
foreach ($key in 'IncludeLoginLive','RestorePoint','UseJev','PreviewJev','Force','ExportReport','WhatIf','Confirm','Verbose') {
    if ($PSBoundParameters.ContainsKey($key)) { $options[$key]=$PSBoundParameters[$key] }
}
try {
    if ($PreviewJev -and $UseJev) {
        Write-Error 'Choose -PreviewJev to inspect the request or -UseJev to send it.' -ErrorAction Continue
        exit 2
    }
    if ($options.Mode -in 'SetupJev','JevStatus','TestJev','RemoveJevKey') {
        if ($UseJev -or $ExportReport) {
            Write-Error 'Jev settings commands do not accept -UseJev or -ExportReport.' -ErrorAction Continue
            exit 2
        }
        $report=Invoke-GdidJevSetting @options
    } else {
        $report=Invoke-GDIDie @options
    }
    if ($Json) { $report | ConvertTo-Json -Depth 7 }
    elseif ($PassThru) { $report }
    else {
        Write-Host ("GDIDie {0} | {1} | {2}" -f $report.Version,$report.Mode,$report.Status)
        Write-Host $report.Reason
        if ($report.Checks.Count) { $report.Checks | Format-Table Resource,Result -AutoSize | Out-Host }
        if ($report.Advice) { $report.Advice | Format-List | Out-Host }
    }
    exit $report.ExitCode
} catch {
    Write-Error 'Command or report export failed. Check permissions and choose an unused report path. Run Verify before retrying.' -ErrorAction Continue
    exit 2
}
