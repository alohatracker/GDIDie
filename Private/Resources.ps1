$ServiceNames = @($KillServices) + 'CDPUserSvc'
$PolicyNames = 'EnableCdp','UploadUserActivities','PublishUserActivities','EnableActivityFeed'
$RuleServices = 'CDPSvc','DoSvc','DiagTrack'
$ProofNames = 'activity.windows.com','aad.cs.dds.microsoft.com'
$HostsPath = [IO.Path]::Combine([Environment]::SystemDirectory,'drivers\etc\hosts')
$PolicyPath = 'SOFTWARE\Policies\Microsoft\Windows\System'

function Get-GdidKey($Kind) {
    if ($Kind -eq 'Test') { 'Hosts'; 'Firewall:CDPSvc'; return }
    foreach ($s in $ServiceNames) { "Service:$s" }
    'Hosts'
    foreach ($s in $RuleServices) { "Firewall:$s" }
    'PolicyKey'
    foreach ($n in $PolicyNames) { "Policy:$n" }
}

function Get-GdidHostsValue([string]$Before,$Plan) {
    # Encode the original bytes without decoding or normalizing the user's text.
    [byte[]]$bytes = @()
    if ($Before -cne 'absent') { $bytes = [Convert]::FromBase64String($Before) }
    if ($bytes.Length -gt 4194304 -or $bytes -contains 0) { throw 'Unsupported hosts size or encoding' }
    $ascii = [Text.Encoding]::ASCII.GetString($bytes)
    if ($ascii -match 'GDID-SUPPRESS (BEGIN|END)') { throw 'Existing hosts block. Review the prior installation first.' }
    $names = @($DdsHosts) + @($TelemetryHosts)
    if ($Plan.Kind -eq 'Test') { $names = $ProofNames }
    elseif ($Plan.IncludeLoginLive) { $names += $LoginHosts }
    $nl = [Environment]::NewLine
    if ($ascii.Contains([char]10) -and !$ascii.Contains([string][char]13)) { $nl = [string][char]10 }
    $separator = ''
    if ($bytes.Length -and $bytes[-1] -ne 10) { $separator = $nl }
    $block = (Add-ManagedBlock @() $names) -join $nl
    $tail = [Text.Encoding]::ASCII.GetBytes($separator + $block + $nl)
    [Convert]::ToBase64String([byte[]]($bytes + $tail))
}

function Get-GdidTarget($Key,[string]$Before,$Plan) {
    switch -Wildcard ($Key) {
        'Hosts' { return Get-GdidHostsValue $Before $Plan }
        'Service:*' {
            if ($Before -ceq 'absent') { return 'absent' }
            if ($Before -cnotmatch '^[0-4]$') { throw 'Invalid service baseline' }
            return '4'
        }
        'Policy:*' {
            if ($Before -cnotmatch '^(absent|0|1|2)$') { throw 'Unsupported policy baseline' }
            return '0'
        }
        'PolicyKey' {
            if ($Before -cnotin 'present','absent') { throw 'Invalid key baseline' }
            return 'present'
        }
        'Firewall:*' {
            if ($Before -cne 'absent') { throw 'Firewall name conflict' }
            return 'present'
        }
        default { throw 'Unknown resource' }
    }
}

function Get-GdidRegistryLocation($Key) {
    $type,$name = $Key.Split(':')
    if ($type -eq 'Service') { return @("SYSTEM\CurrentControlSet\Services\$name",'Start') }
    @($PolicyPath,$name)
}
function Get-GdidResource($Key,$Plan) {
    $ErrorActionPreference = 'Stop'
    if ($Key -eq 'Hosts') {
        if (!(Test-Path -LiteralPath $HostsPath)) { return 'absent' }
        $item = Get-Item -LiteralPath $HostsPath -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 4200000) { throw 'Unsafe hosts file' }
        return [Convert]::ToBase64String([IO.File]::ReadAllBytes($HostsPath))
    }
    if ($Key -like 'Firewall:*') {
        $service = $Key.Split(':')[1]
        $id = "GDIDie-$($Plan.Id)-$service"
        $rules = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Name -EQ $id)
        if (!$rules.Count) { return 'absent' }
        if ($rules.Count -ne 1) { return 'conflict' }
        $r = $rules[0]
        $filter = $r | Get-NetFirewallServiceFilter
        if ($r.DisplayName -cne "$FwPrefix block $service out" -or $r.Direction -ne 'Outbound' -or
            $r.Action -ne 'Block' -or "$($r.Enabled)" -ne 'True' -or "$($r.Profile)" -ne 'Any' -or
            $filter.Service -ne $service) { return 'conflict' }
        return 'present'
    }
    $path,$name = Get-GdidRegistryLocation $Key
    $reg = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path)
    if ($null -eq $reg) { return 'absent' }
    try {
        if ($Key -eq 'PolicyKey') { return 'present' }
        if ($name -notin $reg.GetValueNames()) {
            if ($Key -like 'Service:*') { throw 'Missing service start value' }
            return 'absent'
        }
        if ($reg.GetValueKind($name) -ne 'DWord') { throw 'Unexpected registry type' }
        return [string]$reg.GetValue($name)
    } finally { $reg.Dispose() }
}
function Set-GdidResource($Key,[string]$Value,$Plan) {
    $ErrorActionPreference = 'Stop'
    if ($Key -eq 'Hosts') {
        if ($Value -ceq 'absent') { [IO.File]::Delete($HostsPath) }
        else { Write-GdidFile $HostsPath ([Convert]::FromBase64String($Value)) }
        Clear-DnsClientCache
        return
    }
    if ($Key -like 'Firewall:*') {
        $service = $Key.Split(':')[1]
        $id = "GDIDie-$($Plan.Id)-$service"
        if ($Value -eq 'absent') { Remove-NetFirewallRule -Name $id -PolicyStore PersistentStore -Confirm:$false }
        else {
            $params = @{
                Name=$id; DisplayName="$FwPrefix block $service out"; PolicyStore='PersistentStore'
                Direction='Outbound'; Action='Block'; Service=$service; Profile='Any'; Enabled='True'
            }
            New-NetFirewallRule @params | Out-Null
        }
        return
    }
    $path,$name = Get-GdidRegistryLocation $Key
    $machine = [Microsoft.Win32.Registry]::LocalMachine
    if ($Key -eq 'PolicyKey') {
        if ($Value -eq 'present') { $machine.CreateSubKey($path).Dispose() }
        else {
            $reg=$machine.OpenSubKey($path)
            try {
                if ($reg.ValueCount -or $reg.SubKeyCount) { throw 'Policy key contains unrelated settings' }
            } finally { $reg.Dispose() }
            $machine.DeleteSubKey($path)
        }
        return
    }
    $reg = $machine.OpenSubKey($path,$true)
    if (!$reg) { throw 'Registry path missing' }
    try {
        if ($Value -eq 'absent') { $reg.DeleteValue($name) }
        else { $reg.SetValue($name,[int]$Value,[Microsoft.Win32.RegistryValueKind]::DWord) }
    } finally { $reg.Dispose() }
}

function Get-GdidConnectivity {
    foreach ($site in $ProofNames) {
        try {
            $open = Test-NetConnection -ComputerName $site -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue -ErrorAction Stop
            if ($open -isnot [bool]) { 'Unknown' }
            elseif ($open) { 'Open' }
            else { 'Closed' }
        } catch { 'Unknown' }
    }
}
function Get-GdidVerdict($Before,$After,$Restored) {
    if ($Before.Count -ne 2 -or $After.Count -ne 2 -or $Restored.Count -ne 2 -or
        @($Before + $Restored | Where-Object { $_ -ne 'Open' }).Count -or
        $After -contains 'Unknown') { return 'INCONCLUSIVE' }
    if (@($After | Where-Object { $_ -ne 'Closed' }).Count) { return 'FAIL' }
    'PASS'
}
