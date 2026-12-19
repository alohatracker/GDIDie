# Manual only. No host state, real issue content or user identifiers.
[CmdletBinding()]
param([Parameter(Mandatory)][switch]$UseJev)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\Private\JevVault.ps1"
. "$PSScriptRoot\..\Private\Jev.ps1"
$advice = Get-GdidAdvice -Text 'Synthetic test. Rollback failed after corrupt state backup. Data loss.' -UseJev:$UseJev
$advice | ConvertTo-Json
if ($advice.Status -ne 'ADVISORY') { exit 1 }
