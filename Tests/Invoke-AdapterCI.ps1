param([Parameter(Mandatory)][string]$ToolsPath)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $ToolsPath 'Pester\5.7.1\Pester.psd1') -Force
$result = Invoke-Pester -Path "$PSScriptRoot\Adapters.Tests.ps1" -PassThru
if ($result.Result -ne 'Passed' -or !$result.PassedCount) { throw 'Adapter fixtures failed' }
