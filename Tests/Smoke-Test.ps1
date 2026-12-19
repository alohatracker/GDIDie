$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot\..\GDIDie.psd1" -Force
$r=Invoke-GDIDie -Mode Apply -WhatIf -UseJev
if ($r.Status -ne 'SKIPPED' -or $null -ne $r.Advice) { throw 'WhatIf failed' }
$preview=Get-GdidAdvice -Text 'state error' -PreviewJev
if ($preview.Status -ne 'PREVIEW') { throw 'Exported advice preview failed' }
if ((Invoke-GdidJevSetting -Mode SetupJev -WhatIf).Status -ne 'SKIPPED') { throw 'Setup dry run failed' }
. "$PSScriptRoot\..\Private\State.ps1"
$acl=New-GdidAcl
$rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
if (!$acl.AreAccessRulesProtected -or $rules.Count -ne 2) { throw 'ACL protection failed' }
foreach ($r in $rules) {
    if ($r.IdentityReference.Value -notin 'S-1-5-18','S-1-5-32-544' -or
        $r.FileSystemRights -ne 'FullControl') { throw 'Unsafe permission' }
}
$file=Join-Path ([IO.Path]::GetTempPath()) ('gdid-smoke-'+[guid]::NewGuid().ToString('N'))
try {
    foreach ($bytes in @([byte[]](239,187,191,65,10,66),[byte[]]@(),[byte[]](255,65,13,10))) {
        Write-GdidFile $file $bytes
        if ((Get-GdidDigest $bytes) -cne (Get-GdidDigest ([IO.File]::ReadAllBytes($file)))) { throw 'Byte mismatch' }
    }
} finally { [IO.File]::Delete($file) }
Write-Host 'Smoke tests passed'
