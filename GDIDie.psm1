. "$PSScriptRoot\Private\Defaults.ps1"
. "$PSScriptRoot\Private\Resources.ps1"
. "$PSScriptRoot\Private\State.ps1"
. "$PSScriptRoot\Private\Transactions.ps1"
. "$PSScriptRoot\Private\Legacy.ps1"
. "$PSScriptRoot\Private\Jev.ps1"
. "$PSScriptRoot\Public\Invoke-GDIDie.ps1"
Export-ModuleMember -Function Invoke-GDIDie,Get-GdidAdvice
