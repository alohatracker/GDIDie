# Pester 3 (inbox) and 5. Redirect the hosts adapter to a temporary file and mock the cache call.
Describe 'Hosts adapter round trips' {
    BeforeAll {
        . "$PSScriptRoot\..\Private\Defaults.ps1"
        . "$PSScriptRoot\..\Private\Resources.ps1"
        . "$PSScriptRoot\..\Private\State.ps1"
        $HostsPath=Join-Path $TestDrive 'synthetic-hosts'
        if ((Split-Path -Parent $HostsPath) -ne $TestDrive) { throw 'Invalid temp directory' }
        function Clear-DnsClientCache { throw 'Live DNS access is forbidden in fixtures' }
        Mock Clear-DnsClientCache {}
    }
    It 'restores a missing file, an empty file, a BOM and a non-ASCII comment exactly' {
        if (![IO.Path]::GetFullPath($HostsPath).StartsWith([IO.Path]::GetFullPath($TestDrive))) { throw 'Fixture scope lost' }
        $example=[pscustomobject]@{Kind='Apply';IncludeLoginLive=$false}
        foreach ($value in 'absent','','77u/I2ENCiNi','I/8K') {
            if ($value -ne 'absent') { [IO.File]::WriteAllBytes($HostsPath,[Convert]::FromBase64String($value)) }
            $original=Get-GdidResource Hosts $example
            if ($original -cne $value) { throw 'Baseline mismatch' }
            $expected=Get-GdidTarget Hosts $original $example
            Set-GdidResource Hosts $expected $example
            if ((Get-GdidResource Hosts $example) -cne $expected) { throw 'Update mismatch' }
            Set-GdidResource Hosts $original $example
            if ((Get-GdidResource Hosts $example) -cne $value) { throw 'Restore mismatch' }
        }
    }
}
