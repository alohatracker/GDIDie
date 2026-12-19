# Bundle the same sources the manifest loads. No network, signing certificate optional.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Destination,[string]$SigningThumbprint)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$parts=foreach ($line in Get-Content -LiteralPath (Join-Path $root 'GDIDie.psm1')) {
    if ($line -match '^[.] "\$PSScriptRoot\\((?:Private|Public)\\[a-zA-Z-]+\.ps1)"$') {
        Get-Content -Raw -LiteralPath (Join-Path $root $Matches[1])
    }
}
if (@($parts).Count -ne 9) { throw 'Unexpected module layout' }
$wrapper=Get-Content -LiteralPath (Join-Path $root 'Suppress-GDID.ps1')
$source=foreach ($line in $wrapper) {
    if ($line -like 'Import-Module *') { $parts } else { $line }
}
$content=$source -join [Environment]::NewLine
$errors=$null
[void][System.Management.Automation.Language.Parser]::ParseInput($content,[ref]$null,[ref]$errors)
if ($errors) { throw 'Invalid generated script' }
$path=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
$stream=[IO.File]::Open($path,'CreateNew','Write','None')
try {
    $bytes=[Text.Encoding]::UTF8.GetBytes($content)
    $stream.Write($bytes,0,$bytes.Length)
} finally { $stream.Dispose() }
if ($SigningThumbprint) {
    if ($SigningThumbprint -notmatch '^[0-9a-f]{40}$') { throw 'Invalid certificate thumbprint' }
    $cert=Get-Item -LiteralPath "Cert:\CurrentUser\My\$SigningThumbprint"
    $signature=Set-AuthenticodeSignature -LiteralPath $path -Certificate $cert -HashAlgorithm SHA256
    if ($signature.Status -ne 'Valid') { throw 'Signing failed' }
}
Get-FileHash -Algorithm SHA256 -LiteralPath $path
