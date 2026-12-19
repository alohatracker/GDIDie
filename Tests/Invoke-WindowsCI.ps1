# Run from the repository root, once per Windows shell.
param([Parameter(Mandatory)][string]$ToolsPath)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $ToolsPath 'PSScriptAnalyzer\1.25.0\PSScriptAnalyzer.psd1') -Force
$findings = Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
if ($findings) {
    $findings | Format-Table -AutoSize | Out-Host
    throw 'Static analysis failed'
}

$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path ./Suppress-GDID.ps1), [ref]$null, [ref]$errors)
if ($errors) { throw ($errors.Message -join ', ') }

./Tests/Run-Tests.ps1
if ($LASTEXITCODE -ne 0) { throw 'Unit tests failed' }
./Tests/Smoke-Test.ps1
if ($LASTEXITCODE -ne 0) { throw 'Smoke tests failed' }

# Analyzer discovery may already have loaded the runner's bundled Pester assembly.
$shell = (Get-Process -Id $PID).Path
& $shell -NoProfile -NonInteractive -File "$PSScriptRoot\Invoke-AdapterCI.ps1" -ToolsPath $ToolsPath
if ($LASTEXITCODE -ne 0) { throw 'Adapter fixtures failed' }

$file = Join-Path $ToolsPath ("GDIDie-{0}.ps1" -f [guid]::NewGuid())
./Tools/Build.ps1 -Destination $file
$report = & $file -Apply -WhatIf -PassThru
if ($LASTEXITCODE -ne 4 -or $report.Status -ne 'SKIPPED') { throw 'Dry run failed' }
# The standalone script returns 4 for a deliberately skipped dry run.
exit 0
