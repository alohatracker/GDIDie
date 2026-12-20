$ErrorActionPreference = 'Stop'
$script:Pass = 0; $script:Fail = 0
function Assert([bool]$cond,[string]$name) {
    if ($cond) { $script:Pass++; Write-Host "  [PASS] $name" -ForegroundColor Green }
    else       { $script:Fail++; Write-Host "  [FAIL] $name" -ForegroundColor Red }
}


foreach ($source in 'Defaults','Resources','State','Transactions','JevVault','Jev','Legacy') { . "$PSScriptRoot\..\Private\$source.ps1" }
. "$PSScriptRoot\..\Public\Invoke-GdidJevSetting.ps1"
Write-Host "hosts block helpers" -ForegroundColor Cyan
$orig  = @('127.0.0.1 localhost','# a comment','10.0.0.1 nas')
$names = @('dds.microsoft.com','activity.windows.com')

$withBlock = Add-ManagedBlock $orig $names
Assert (($withBlock -contains $Sentinel0) -and ($withBlock -contains $Sentinel1)) 'block adds sentinels'
Assert (($withBlock -contains '0.0.0.0 dds.microsoft.com') -and ($withBlock -contains ':: dds.microsoft.com')) 'block adds dual-stack lines'
Assert (($withBlock | Where-Object { $_ -eq '0.0.0.0 activity.windows.com' }).Count -eq 1) 'one v4 line per name'

$stripped = Remove-ManagedBlock $withBlock
Assert (($stripped -join "`n") -eq ($orig -join "`n")) 'round-trip: add then strip == original'

# idempotency: applying twice then stripping once must equal original (no dupes left)
$twice = Add-ManagedBlock (Add-ManagedBlock $orig $names) $names
Assert ((($twice | Where-Object { $_ -eq $Sentinel0 }).Count) -eq 1) 're-add keeps a single block'
Assert (((Remove-ManagedBlock $twice) -join "`n") -eq ($orig -join "`n")) 'idempotent: strip after double-add == original'

Write-Host "unbalanced sentinel safety (L-1)" -ForegroundColor Cyan
$broken = @('127.0.0.1 localhost', $Sentinel0, '0.0.0.0 evil.example', 'important.tail.line')  # begin, no end
$res = Remove-ManagedBlock $broken
Assert ((($res -join "`n")) -eq ($broken -join "`n")) 'begin-without-end leaves the file unchanged (no tail drop)'
$balanced = @('127.0.0.1 localhost', $Sentinel0, '0.0.0.0 x', $Sentinel1, 'keep.me')
Assert (((Remove-ManagedBlock $balanced) -join "`n") -eq "127.0.0.1 localhost`nkeep.me") 'balanced block still strips correctly'

Write-Host "sentinel corruption detection (F4)" -ForegroundColor Cyan
$B=$Sentinel0; $E=$Sentinel1
Assert (-not (Test-ManagedBlockCorrupt @('a',$B,'0.0.0.0 x',$E,'b'))) 'clean single balanced block: not corrupt'
Assert (-not (Test-ManagedBlockCorrupt @('a','b')))                   'no block: not corrupt'
Assert (Test-ManagedBlockCorrupt @('a',$B,'x'))                       'begin-without-end: corrupt'
Assert (Test-ManagedBlockCorrupt @('a',$E,'x'))                       'end-without-begin: corrupt'
Assert (Test-ManagedBlockCorrupt @($B,'x',$E,$B,'y',$E))             'two/duplicate blocks: corrupt'
Assert (Test-ManagedBlockCorrupt @($B,$B,'x',$E))                     'nested begin: corrupt'
Assert (Test-ManagedBlockCorrupt @($B,'x',$E,$E))                     'duplicate end: corrupt'
$threw=$false; try { Add-ManagedBlock @('a',$B,'x') @('z.com') | Out-Null } catch { $threw=$true }
Assert $threw 'Add-ManagedBlock throws on a corrupt existing block (never appends onto corruption)'
Assert (((Remove-ManagedBlock @('a',$B,'x')) -join "`n") -eq (@('a',$B,'x') -join "`n")) 'Remove leaves a corrupt file unchanged'


function Assert-Exception([scriptblock]$Action,[string]$Name) {
    $failed=$false
    try { $null=& $Action } catch { $failed=$true }
    Assert $failed $Name
}

# Only the fake adapter touches settings. The real journal uses an isolated directory.
function Get-GdidResource($Key,$Plan) { $script:machine[$Key] }
function Set-GdidResource($Key,$Value,$Plan) {
    $script:writes++
    $script:machine[$Key]=$Value
    if ($script:writes -eq $script:breakAt) { throw 'Injected post-write failure' }
}
function Get-GdidConnectivity {
    if ($script:offline) { 'Closed'; 'Closed' }
    elseif ($script:machine.Hosts -eq $script:initial.Hosts) { 'Open'; 'Open' }
    else { 'Closed'; 'Closed' }
}
function Invoke-Fixture($Mode) { Invoke-GdidOperation $Mode $false $false }
function Initialize-Fixture {
    $script:machine=@{}
    foreach ($key in Get-GdidKey Apply) { $script:machine[$key]='absent' }
    foreach ($name in $ServiceNames) { $script:machine["Service:$name"]='3' }
    $script:machine['Service:DoSvc']='4'
    $script:machine['Service:CDPUserSvc']='4'
    $script:machine['Policy:EnableCdp']='1'
    $script:machine.PolicyKey='present'
    $script:machine.Hosts=[Convert]::ToBase64String([byte[]](239,187,191,35,32,192,13,10,35,65))
    $script:initial=$script:machine.Clone()
    $script:writes=0
    $script:breakAt=-1
    $script:offline=$false
}
function Test-FixtureRestored {
    foreach ($key in $script:initial.Keys) {
        if ($script:initial[$key] -cne $script:machine[$key]) { return $false }
    }
    $true
}
$Store=Join-Path ([IO.Path]::GetTempPath()) ('gdid-suite-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($Store)
try {
    $LegacyState=Join-Path $Store 'legacy.json'
    [IO.File]::WriteAllText($LegacyState,'{"version":"1.4.0","services":{"DoSvc":"Manual"},"enableCdpPrev":0}')
    $legacy=Get-GdidLegacyReview
    Assert ($legacy.Checks[0].Result -eq 'UNKNOWN' -and $legacy.Checks[1].Result -eq 'RECORDED') 'legacy omissions never guessed'
    Assert ($legacy.Checks[5].Result -eq 'RECORDED') 'legacy policy zero recognized'
    Initialize-Fixture
    Assert ((Invoke-Fixture Undo).Status -eq 'SKIPPED' -and !$writes) 'no baseline never invents defaults'
    Assert ((Invoke-Fixture Plan).Checks.Count -eq 14 -and !$writes) 'complete non-mutating plan'
    $lock=Enter-GdidLock
    try { Assert-Exception { Enter-GdidLock } 'second exclusive session rejected' } finally { $lock.Dispose() }
    Assert ((Invoke-Fixture Apply).Status -eq 'PASS') 'apply'
    $session=Read-GdidSession
    Assert ($session.Plan.Entries[1].Before -eq '4') 'originally disabled retained'
    $prior=$writes
    Assert ((Invoke-Fixture Apply).Status -eq 'PASS' -and $prior -eq $writes) 'repeat apply performs no writes'
    Assert ((Invoke-Fixture Verify).Status -eq 'PASS') 'all expected settings match'
    $copyPath=Join-Path $Store 'backup.json'
    $intact=[IO.File]::ReadAllBytes($copyPath)
    [IO.File]::WriteAllText($copyPath,'{}')
    $brokenCopy=Invoke-Fixture Verify
    Assert ($brokenCopy.Status -eq 'FAIL' -and $brokenCopy.ExitCode -eq 1 -and
        @($brokenCopy.Checks | Where-Object { $_.Resource -eq 'RecoveryBackup' -and $_.Result -eq 'FAIL' }).Count -eq 1) 'bad backup has distinct failure'
    Assert ((Invoke-Fixture Apply).Status -eq 'FAIL' -and $prior -eq $writes) 'repeat Apply warns about damaged backup without rewriting settings'
    [IO.File]::Delete($copyPath)
    Assert ((Invoke-Fixture Verify).Status -eq 'FAIL' -and ![IO.File]::Exists($copyPath)) 'missing backup fails without recreation'
    $machine['Policy:UploadUserActivities']='1'
    Assert (@((Invoke-Fixture Verify).Checks | Where-Object Result -eq 'FAIL').Count -eq 2) 'configuration and backup failures both visible'
    $machine['Policy:UploadUserActivities']='0'
    [IO.File]::WriteAllBytes($copyPath,$intact)
    Assert ((Invoke-Fixture Verify).Status -eq 'PASS') 'intact backup verifies after replacement'
    $machine['Policy:UploadUserActivities']='1'
    Assert ((Invoke-Fixture Verify).Status -eq 'FAIL') 'policy drift detected'
    Assert ((Invoke-Fixture Undo).Status -eq 'ROLLBACK_FAILED') 'conflict reported'
    Assert ($machine['Policy:UploadUserActivities'] -eq '1') 'external change preserved'
    $machine['Policy:UploadUserActivities']='0'
    Assert ((Invoke-Fixture Undo).Status -eq 'PASS' -and (Test-FixtureRestored)) 'retry restores complete baseline'
    foreach ($original in @('','absent',[Convert]::ToBase64String([byte[]](35,10,35,98)))) {
        $machine.Hosts=$original
        $initial.Hosts=$original
        $null=Invoke-Fixture Apply
        Assert ((Invoke-Fixture Undo).Status -eq 'PASS' -and (Test-FixtureRestored)) 'new cycle captures exact hosts state'
    }
    for ($index=1; $index -le 11; $index++) {
        Initialize-Fixture
        $script:breakAt=$index
        $r=Invoke-Fixture Apply
        Assert ($r.Status -eq 'ERROR' -and (Test-FixtureRestored)) "post-write fault $index restored"
    }
    Initialize-Fixture
    $s=Start-GdidSession (New-GdidPlan Apply $false)
    $s.Count=2
    Write-GdidCursor $s
    $cursorPath=Join-Path $Store 'active.json'
    $tampered=[IO.File]::ReadAllText($cursorPath).Replace('"Count":2','"Count":1')
    [IO.File]::WriteAllText($cursorPath,$tampered)
    Assert-Exception { Invoke-Fixture Recover } 'journal corruption blocks recovery'
    Write-GdidCursor $s
    $machine['Service:CDPSvc']='4'
    Assert ((Invoke-Fixture Verify).Status -eq 'INCONCLUSIVE') 'interruption recognized'
    Assert ((Invoke-Fixture Undo).Status -eq 'PASS' -and (Test-FixtureRestored)) 'interrupted journal can unwind'
    $null=Invoke-Fixture Apply
    $countBefore=$writes
    [IO.File]::WriteAllText((Join-Path $Store 'state.json'),'{')
    Assert-Exception { Invoke-Fixture Undo } 'corrupt baseline blocks undo'
    Assert-Exception { Invoke-Fixture Apply } 'corrupt baseline blocks re-apply'
    Assert ($writes -eq $countBefore) 'no write when corrupt'
    Assert ((Invoke-Fixture Recover).Status -eq 'PASS' -and (Test-FixtureRestored)) 'verified backup restores'
    $plan=New-GdidPlan Apply $false
    $plan.Entries[1].Key='Service:Unknown'
    Assert-Exception { Assert-GdidPlan $plan } 'unknown resources rejected'
    $script:offline=$true
    $prior=$writes
    Assert ((Invoke-Fixture Test).Status -eq 'INCONCLUSIVE' -and $writes -eq $prior) 'offline cannot pass'
    $script:offline=$false
    Assert ((Invoke-Fixture Test).Status -eq 'PASS' -and (Test-FixtureRestored)) 'temporary test restores baseline'
    Assert ((Get-GdidVerdict @('Open','Open') @('Closed','Closed') @('Closed','Open')) -eq 'INCONCLUSIVE') 'network lost during test'
    Assert ((Get-GdidVerdict @('Open','Open') @('Closed','Open') @('Open','Open')) -eq 'FAIL') 'partial change fails'
    for ($i=0; $i -lt 33; $i++) { Write-GdidAudit Apply PASS }
    Assert (@(Get-ChildItem -LiteralPath $Store -Filter 'audit-*.json').Count -eq 30) 'audit rotation'
    Initialize-Fixture
    $machine.PolicyKey='absent'
    $machine['Policy:EnableCdp']='absent'
    $machine['Service:DiagTrack']='absent'
    $initial=$machine.Clone()
    $null=Invoke-Fixture Apply
    Assert ((Invoke-Fixture Verify).Status -eq 'INCONCLUSIVE') 'missing service is not a pass'
    Assert ((Invoke-Fixture Undo).Status -eq 'PASS' -and (Test-FixtureRestored)) 'absent policy key and missing service preserved'
    Initialize-Fixture
    $null=Invoke-Fixture Apply
    $machine.Hosts='I2VkaXQ='
    Assert ((Invoke-Fixture Undo).Status -eq 'ROLLBACK_FAILED' -and $machine.Hosts -ceq 'I2VkaXQ=') 'external hosts edit preserved'
    $machine.Hosts=$initial.Hosts
    Assert ((Invoke-Fixture Undo).Status -eq 'PASS') 'cleanup after manual hosts review'
    $payload=New-GdidJevRequest 'state error at C:\Users\Alice\private with 192.0.2.1 and token-1234567'
    Assert (($payload | ConvertTo-Json -Depth 8) -notmatch 'Alice|192\.0|1234567|Users') 'no raw diagnostic input'
    Assert ((Get-GdidAdvice 'state error').Status -eq 'OFFLINE') 'advice local by default'
    Assert ((Get-GdidAdvice 'state error' -UseJev -WhatIf).Status -eq 'OFFLINE') 'WhatIf keeps Jev offline'
    $script:requests=0
    $script:lookups=0
    function Get-GdidVaultKey { $script:lookups++; return $null }
    function Send-GdidJevRequest($Request,$Key,[switch]$ListModels) {
        $script:requests++
        if ($Key -isnot [Security.SecureString]) { throw 'Expected a secure credential' }
        if (!$ListModels) { $script:wireBody=ConvertTo-GdidJevBody $Request }
        return $script:mock
    }
    $preview=Get-GdidAdvice 'state error' -PreviewJev
    Assert ($preview.Status -eq 'PREVIEW' -and !$script:requests -and !$script:lookups) 'offline preview avoids network and vault'
    Assert-Exception { Get-GdidAdvice 'state error' -PreviewJev -UseJev } 'preview cannot opt into sending'
    foreach ($m in 'SetupJev','TestJev','RemoveJevKey') {
        Assert ((Invoke-GdidJevSetting -Mode $m -WhatIf).Status -eq 'SKIPPED') "dry run for $m"
    }
    Assert (!$script:requests -and !$script:lookups) 'dry runs skip keys and network'
    $previousKey=$env:TYPESAFE_API_KEY
    try {
        $env:TYPESAFE_API_KEY=$null
        Assert ((Get-GdidAdvice 'state error' -UseJev).Status -eq 'KEY_MISSING') 'missing key'
        $env:TYPESAFE_API_KEY='fake-test'
        $script:mock=@{models=@(@{name='jev-latest'})}
        $script:lookups=0
        $result=Invoke-GdidJevSetting -Mode TestJev
        Assert ($result.Status -eq 'PASS' -and !$script:lookups) 'environment precedence skips vault lookup'
        Assert (($result | ConvertTo-Json) -notmatch 'fake-test') 'connection report never prints key'
        $script:mock=@{http=401}
        Assert ((Invoke-GdidJevSetting -Mode TestJev).Status -eq 'FAIL') 'account denied'
        $script:mock=@{http=429}
        Assert ((Invoke-GdidJevSetting -Mode TestJev).Status -eq 'INCONCLUSIVE') 'account rate limit'
        $script:mock=@{models=@(@{name='other'})}
        Assert ((Invoke-GdidJevSetting -Mode TestJev).Status -eq 'FAIL') 'missing model rejected'
        $script:mock=@{answers=@{category=@{type='choice';choice='recovery';confidence=0.9};severity=@{type='choice';choice='high';confidence=0.8}}}
        Assert ((Get-GdidAdvice 'state error' -UseJev).category -eq 'recovery') 'typed response accepted'
        Assert ($script:wireBody -ceq $preview.Body) 'preview matches transmitted body'
        $script:mock.answers.category.choice='untrusted'
        Assert ((Get-GdidAdvice 'state error' -UseJev).Status -eq 'UNAVAILABLE') 'unknown choices rejected'
        $script:mock=@{http=429}
        Assert ((Get-GdidAdvice 'state error' -UseJev).HttpStatus -eq 429) 'rate limit kept advisory'
    } finally { $env:TYPESAFE_API_KEY=$previousKey }
} finally {
    foreach ($item in Get-ChildItem -LiteralPath $Store -File) { [IO.File]::Delete($item.FullName) }
    [IO.Directory]::Delete($Store)
}
Write-Host ""
Write-Host ("RESULT: {0} passed, {1} failed" -f $script:Pass,$script:Fail) -ForegroundColor $(if($script:Fail){'Red'}else{'Green'})
exit ([int]($script:Fail -gt 0))
