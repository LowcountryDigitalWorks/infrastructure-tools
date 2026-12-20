#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$InstallRoot,
    [string]$Version
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Commander.Windows.psm1') -Force

$InstallRoot = Resolve-CommanderInstallRoot -InstallRoot $InstallRoot
$result = Invoke-CommanderVerify -InstallRoot $InstallRoot -Version $Version
Write-Output ("VERIFIED version={0} root={1}" -f $result.Version, $InstallRoot)
Write-Output $result.Smoke
Write-CommanderMcpConfigSnippet -InstallRoot $InstallRoot
return $result
