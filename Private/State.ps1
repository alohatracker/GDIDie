$Store = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'GDIDie-v2'
$Utf8 = [Text.UTF8Encoding]::new($false,$true)
function New-GdidAcl {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
        $principal = [Security.Principal.SecurityIdentifier]::new($sid)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $principal,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    $acl
}
function Assert-GdidStorage {
    param([switch]$Create)
    $ErrorActionPreference='Stop'
    if (!(Test-Path -LiteralPath $Store)) {
        if (!$Create) { return }
        $dir = [IO.DirectoryInfo]::new($Store)
        $acl = New-GdidAcl
        if ($PSVersionTable.PSEdition -eq 'Core') {
            [IO.FileSystemAclExtensions]::Create($dir,$acl)
        } else { $dir.Create($acl) }
    }
    $root = Get-Item -LiteralPath $Store -Force
    if (!$root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe state directory' }
    $trusted = @('S-1-5-18','S-1-5-32-544')
    $owners = $trusted + @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    foreach ($entry in @($root) + @(Get-ChildItem -LiteralPath $Store -Force)) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe state entry' }
        $permissions = Get-Acl -LiteralPath $entry.FullName
        $sidType = [Security.Principal.SecurityIdentifier]
        if ($permissions.GetOwner($sidType).Value -notin $owners) { throw 'Unexpected state owner' }
        foreach ($rule in $permissions.GetAccessRules($true,$true,$sidType)) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted) {
                throw 'Excessive access to state'
            }
        }
    }
}

function Write-GdidFile([string]$Path,[byte[]]$Bytes) {
    # Same-volume replacement retains destination metadata. Flush before publishing.
    $tmp = $Path + '.' + [guid]::NewGuid().ToString('N')
    $old = $tmp + '.old'
    $stream = [IO.File]::Open($tmp,'CreateNew','Write','None')
    try {
        try {
            $stream.Write($Bytes,0,$Bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        if ([IO.File]::Exists($Path)) { [IO.File]::Replace($tmp,$Path,$old) }
        else { [IO.File]::Move($tmp,$Path) }
    } finally {
        if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
        if ([IO.File]::Exists($old) -and [IO.File]::Exists($Path)) { [IO.File]::Delete($old) }
    }
}
function Get-GdidDigest([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','') }
    finally { $sha.Dispose() }
}
function Enter-GdidLock {
    [IO.File]::Open((Join-Path $Store 'session.lock'),'OpenOrCreate','ReadWrite','None')
}
function New-GdidPlan($Kind,[bool]$IncludeLoginLive) {
    $plan = [pscustomobject]@{
        Schema = 2
        Kind = $Kind
        Id = [guid]::NewGuid().ToString('N')
        IncludeLoginLive = $IncludeLoginLive
        Entries = @()
    }
    foreach ($key in Get-GdidKey $Kind) {
        $before = Get-GdidResource $key $plan
        if ($before -isnot [string]) { throw "Missing baseline for $key" }
        $null = Get-GdidTarget $key $before $plan
        $plan.Entries += [pscustomobject]@{Key=$key; Before=$before}
    }
    $plan
}
function Assert-GdidPlan($Plan) {
    if ($Plan.Schema -isnot [int] -and $Plan.Schema -isnot [long]) { throw 'Missing schema version' }
    if ($Plan.Schema -ne 2 -or $Plan.Kind -isnot [string] -or $Plan.Kind -cnotin 'Apply','Test' -or
        $Plan.Id -isnot [string] -or $Plan.Id -cnotmatch '^[a-f0-9]{32}$' -or
        $Plan.IncludeLoginLive -isnot [bool] -or $Plan.Entries -isnot [array] -or
        ($Plan.Kind -eq 'Test' -and $Plan.IncludeLoginLive)) { throw 'Invalid state header' }
    $keys = @(Get-GdidKey $Plan.Kind)
    if ($keys.Count -ne $Plan.Entries.Count) { throw 'Incomplete state' }
    for ($i=0; $i -lt $keys.Count; $i++) {
        $e = $Plan.Entries[$i]
        if ($e.Key -isnot [string] -or $e.Key -cne $keys[$i] -or $e.Before -isnot [string]) { throw 'Invalid state entry' }
        $null = Get-GdidTarget $e.Key $e.Before $Plan
    }
}
function Get-GdidCursorDigest($Record) {
    $line = '{0}|{1}|{2}|{3}' -f $Record.Id,$Record.Digest,$Record.Count,$Record.Phase
    Get-GdidDigest $Utf8.GetBytes($line)
}
function Write-GdidCursor($Session) {
    $record = [ordered]@{Id=$Session.Plan.Id; Digest=$Session.Digest; Count=$Session.Count; Phase=$Session.Phase}
    $record.Checksum=Get-GdidCursorDigest $record
    Write-GdidFile (Join-Path $Store 'active.json') $Utf8.GetBytes(($record | ConvertTo-Json -Compress))
}
function Start-GdidSession($Plan) {
    Assert-GdidPlan $Plan
    $bytes = $Utf8.GetBytes(($Plan | ConvertTo-Json -Depth 6 -Compress))
    $session = [pscustomobject]@{Plan=$Plan; Digest=(Get-GdidDigest $bytes); Count=0; Phase='Applying'}
    foreach ($file in 'state.json','backup.json') {
        $path = Join-Path $Store $file
        Write-GdidFile $path $bytes
        if ((Get-GdidDigest ([IO.File]::ReadAllBytes($path))) -cne $session.Digest) { throw 'Backup verification failed' }
    }
    Write-GdidCursor $session
    Read-GdidSession
}
function Read-GdidSession {
    param([switch]$Backup)
    $ErrorActionPreference='Stop'
    $active = Join-Path $Store 'active.json'
    $path = Join-Path $Store 'state.json'
    $copy = Join-Path $Store 'backup.json'
    if (!(Test-Path -LiteralPath $active)) {
        if ((Test-Path -LiteralPath $path) -or (Test-Path -LiteralPath $copy)) { throw 'Missing journal. State retained for manual recovery.' }
        return
    }
    if ((Get-Item -LiteralPath $active).Length -gt 2048) { throw 'Invalid journal size' }
    $cursor = [IO.File]::ReadAllText($active,$Utf8) | ConvertFrom-Json
    if ($cursor.Checksum -isnot [string] -or $cursor.Checksum -cne (Get-GdidCursorDigest $cursor)) {
        throw 'Journal checksum mismatch'
    }
    if ($Backup) { $path=$copy }
    if ((Get-Item -LiteralPath $path).Length -gt 6400000) { throw 'State too large' }
    $bytes = [IO.File]::ReadAllBytes($path)
    $digest = Get-GdidDigest $bytes
    if ($cursor.Digest -isnot [string] -or $cursor.Digest -cne $digest) { throw 'State checksum mismatch' }
    $plan = $Utf8.GetString($bytes) | ConvertFrom-Json
    Assert-GdidPlan $plan
    if ($cursor.Id -isnot [string] -or $cursor.Id -cne $plan.Id -or
        $cursor.Phase -isnot [string] -or $cursor.Phase -cnotin 'Applying','Applied','Restoring' -or
        ($cursor.Count -isnot [int] -and $cursor.Count -isnot [long]) -or
        $cursor.Count -lt 0 -or $cursor.Count -gt $plan.Entries.Count -or
        ($cursor.Phase -eq 'Applied' -and $cursor.Count -ne $plan.Entries.Count)) { throw 'Invalid journal' }
    [pscustomobject]@{Plan=$plan; Digest=$digest; Count=[int]$cursor.Count; Phase=$cursor.Phase}
}
function Complete-GdidSession {
    # No active changes remain. Remove the baselines before releasing the journal.
    foreach ($name in 'state.json','backup.json','active.json') {
        [IO.File]::Delete((Join-Path $Store $name))
    }
}
function Write-GdidAudit($Mode,$Status) {
    $filename = 'audit-' + [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss-fffffff') + '.json'
    $entry = @{mode=$Mode; status=$Status; version='2.1.0'}
    Write-GdidFile (Join-Path $Store $filename) $Utf8.GetBytes(($entry | ConvertTo-Json -Compress))
    Get-ChildItem -LiteralPath $Store -File -Filter 'audit-*.json' |
        Where-Object Name -Match '^audit-\d{8}-\d{6}-\d{7}\.json$' |
        Sort-Object Name -Descending | Select-Object -Skip 30 |
        ForEach-Object { [IO.File]::Delete($_.FullName) }
}
