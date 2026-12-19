# Use an isolated bridge type and a unique disposable vault target, even on a developer PC.
Describe 'Interactive Jev settings' {
    BeforeAll {
        $token=[guid]::NewGuid().ToString('N')
        $file=Join-Path $TestDrive 'FixtureVault.ps1'
        $source=Get-Content -Raw -LiteralPath "$PSScriptRoot\..\Private\JevVault.ps1"
        $source=$source.Replace('GDIDie/TypeSafe/Jev',"GDIDie-Test/$token").Replace('GDIDie.V21',"GDIDie.F$token")
        if ($source.Contains('GDIDie/TypeSafe/Jev') -or !$source.Contains("GDIDie-Test/$token")) { throw 'Isolation failed' }
        [IO.File]::WriteAllText($file,$source)
        . $file
        . "$PSScriptRoot\..\Private\Transactions.ps1"
        . "$PSScriptRoot\..\Private\Jev.ps1"
        . "$PSScriptRoot\..\Public\Invoke-GdidJevSetting.ps1"
        Initialize-GdidVault
        Mock Test-GdidEnvironmentKey { $false }
        Mock Read-Host { [Net.NetworkCredential]::new('', 'synthetic-test-value').SecurePassword }
        Mock Send-GdidJevRequest {
            if (!$ListModels -or $Key -isnot [Security.SecureString]) { throw 'Unexpected request' }
            @{models=@(@{name='jev-latest'})}
        }
    }
    It 'validates the masked input and round-trips it through a private test credential' {
        try {
            $setup=Invoke-GdidJevSetting -Mode SetupJev
            $setup.Status | Should -Be 'PASS'
            Should -Invoke Read-Host -Times 1 -Exactly -ParameterFilter { $AsSecureString }
            $saved=Get-GdidVaultKey
            try {
                ([Net.NetworkCredential]::new('', $saved).Password -ceq 'synthetic-test-value') | Should -BeTrue
            } finally { if ($saved) { $saved.Dispose() } }
            $status=Invoke-GdidJevSetting -Mode JevStatus
            $status.Checks[0].Result | Should -Be 'Windows Credential Manager'
            $check=Invoke-GdidJevSetting -Mode TestJev
            $check.Status | Should -Be 'PASS'
            Should -Invoke Send-GdidJevRequest -Times 2 -Exactly
            @($setup,$status,$check) | ConvertTo-Json -Depth 6 | Should -Not -Match 'synthetic-test-value'
            (Invoke-GdidJevSetting -Mode RemoveJevKey -Confirm:$false).Status | Should -Be 'PASS'
            (Invoke-GdidJevSetting -Mode RemoveJevKey -Confirm:$false).Status | Should -Be 'SKIPPED'
            Get-GdidVaultKey | Should -BeNullOrEmpty
        } finally { $null=Remove-GdidVaultKey }
    }
    It 'keeps an existing key if a replacement fails validation' {
        Mock Get-GdidVaultKey { [Net.NetworkCredential]::new('', 'previous-test-value').SecurePassword }
        Mock Send-GdidJevRequest { @{http=401} }
        Mock Save-GdidVaultKey { throw 'Unexpected write' }
        (Invoke-GdidJevSetting -Mode SetupJev -Force).Status | Should -Be 'FAIL'
        Should -Invoke Save-GdidVaultKey -Times 0 -Exactly
    }
    It 'cancels empty input before validation' {
        Mock Get-GdidVaultKey { $null }
        Mock Read-Host { [Security.SecureString]::new() }
        (Invoke-GdidJevSetting -Mode SetupJev).Status | Should -Be 'SKIPPED'
        Should -Invoke Send-GdidJevRequest -Times 0 -Exactly
    }
}
