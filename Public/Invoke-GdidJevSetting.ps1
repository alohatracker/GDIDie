function Invoke-GdidJevSetting {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][ValidateSet('SetupJev','JevStatus','TestJev','RemoveJevKey')][string]$Mode,
        [switch]$Force
    )
    $ErrorActionPreference='Stop'
    $candidate=$null
    $stored=$null
    $hasEnvironment=Test-GdidEnvironmentKey
    $override=if ($hasEnvironment) { ' TYPESAFE_API_KEY takes precedence and remains unchanged.' } else { '' }
    $stage='vault'
    try {
        if ($Mode -ne 'JevStatus') {
            $action=switch ($Mode) {
                'SetupJev' { 'Validate a new key with TypeSafe and save to Windows Credential Manager' }
                'RemoveJevKey' { 'Delete the saved local credential' }
                'TestJev' { 'Check key access using the TypeSafe model list' }
            }
            if (!$PSCmdlet.ShouldProcess('GDIDie / Jev',$action)) {
                return New-GdidReport $Mode SKIPPED 'No changes or requests.'
            }
        }
        if ($Mode -eq 'TestJev') {
            $candidate=Get-GdidJevKey
            if (!$candidate) { return New-GdidReport $Mode FAIL 'No key configured. Run -SetupJev first.' }
        } else {
            $vaultOffline=$false
            try { $stored=Get-GdidVaultKey }
            catch {
                if ($Mode -ne 'JevStatus' -or !$hasEnvironment) { throw }
                $vaultOffline=$true
            }
            if ($Mode -eq 'JevStatus') {
                $source=if ($hasEnvironment) {'TYPESAFE_API_KEY'} elseif ($stored) {'Windows Credential Manager'} else {'None'}
                $saved=if ($vaultOffline) {'Vault unavailable'} elseif ($stored) {'Present'} else {'Absent'}
                $message=if ($source -eq 'None') {'No key configured. Run -SetupJev to get started.'}
                    else {'Advice is opt-in. Run -TestJev to check connectivity.'}
                return New-GdidReport $Mode PASS $message @(
                    [pscustomobject]@{Resource='Active key source';Result=$source}
                    [pscustomobject]@{Resource='Saved on this PC';Result=$saved}
                    [pscustomobject]@{Resource='Connection';Result='Not tested (offline)'}
                )
            }
            if ($Mode -eq 'RemoveJevKey') {
                if (!$stored) { return New-GdidReport $Mode SKIPPED "No saved key.$override" }
                if (!$Force -and !$PSBoundParameters.ContainsKey('Confirm') -and
                    !$PSCmdlet.ShouldContinue('Remove only the saved GDIDie key from this Windows account?','Remove Jev key')) {
                    return New-GdidReport $Mode SKIPPED 'Key retained.'
                }
                if (!(Remove-GdidVaultKey)) { return New-GdidReport $Mode SKIPPED "Key already absent.$override" }
                return New-GdidReport $Mode PASS "Saved key removed. Provider key not revoked.$override"
            }
            Write-Host 'GDIDie  |  Optional Jev setup' -ForegroundColor Cyan
            Write-Host 'Create a TypeSafe key at https://console.typesafe.ai/keys'
            Write-Host 'Your entry will be checked at api.typesafe.ai/v1/models without sending diagnostics.'
            Write-Host 'TypeSafe publishes no fixed standard retention period. Review https://help.typesafe.ai/articles/5974925716 before continuing.'
            Write-Host 'A valid key is saved for this Windows account on this PC. Advice stays opt-in.'
            if ($hasEnvironment) { Write-Host $override -ForegroundColor Yellow }
            if ($stored -and !$Force -and !$PSCmdlet.ShouldContinue('Replace the saved key after successful validation?','Replace Jev key')) {
                return New-GdidReport $Mode SKIPPED 'Existing key retained.'
            }
            $stage='input'
            $candidate=Read-Host -Prompt 'TypeSafe API key (blank cancels)' -AsSecureString
            if (!$candidate -or !$candidate.Length) { return New-GdidReport $Mode SKIPPED 'Setup canceled.' }
        }
        $stage='validation'
        $data=Send-GdidJevRequest -ListModels -Key $candidate
        if ($data.http -in 401,403) { return New-GdidReport $Mode FAIL 'TypeSafe denied access. Check the key and account permissions.' }
        if ($data.http -eq 429) { return New-GdidReport $Mode INCONCLUSIVE 'TypeSafe rate limit reached. Try again later.' }
        if ($data.http -or $data.models -isnot [array]) { return New-GdidReport $Mode INCONCLUSIVE 'Could not confirm model access. No changes.' }
        if ('jev-latest' -cnotin $data.models.name) { return New-GdidReport $Mode FAIL 'The account does not list jev-latest. No changes.' }
        if ($Mode -eq 'TestJev') {
            $used=if ($hasEnvironment) {'TYPESAFE_API_KEY'} else {'Windows Credential Manager'}
            return New-GdidReport $Mode PASS "TypeSafe confirmed access to jev-latest using $used."
        }
        $stage='save'
        Save-GdidVaultKey -Value $candidate
        New-GdidReport $Mode PASS "Key verified and saved. Use -PreviewJev before -UseJev.$override"
    } catch {
        $message=switch ($stage) {
            'input' {'Open an interactive PowerShell session and retry -SetupJev.'}
            'validation' {'Could not validate the key. Check its format and the network connection. No changes.'}
            'save' {'Credential Manager could not save the key. Check -JevStatus.'}
            default {'Windows Credential Manager is unavailable. Use an interactive Windows account or TYPESAFE_API_KEY.'}
        }
        New-GdidReport $Mode ERROR $message
    } finally {
        if ($candidate) { $candidate.Dispose() }
        if ($stored) { $stored.Dispose() }
    }
}
