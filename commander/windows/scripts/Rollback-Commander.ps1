#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$InstallRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Commander.Windows.psm1') -Force

$InstallRoot = Resolve-CommanderInstallRoot -InstallRoot $InstallRoot
Assert-CommanderInstallRootSafe -InstallRoot $InstallRoot
$state = Read-CommanderState -InstallRoot $InstallRoot
$previous = [string]$state.previousVersion
$active = [string]$state.activeVersion
if ([string]::IsNullOrWhiteSpace($previous)) {
    throw 'COMMANDER_ROLLBACK_PREVIOUS_MISSING'
}
$previousRoot = Join-CommanderPath @($InstallRoot, 'releases', $previous)
if (-not (Test-Path -LiteralPath $previousRoot -PathType Container)) {
    throw "COMMANDER_ROLLBACK_RELEASE_MISSING:$previous"
}
Invoke-CommanderVerify -InstallRoot $InstallRoot -Version $previous | Out-Null
Copy-CommanderLaunchers -InstallRoot $InstallRoot -ReleaseRoot $previousRoot
Set-CommanderCurrentJunction -InstallRoot $InstallRoot -Version $previous
Write-CommanderState -InstallRoot $InstallRoot -ActiveVersion $previous -PreviousVersion $active
$result = Invoke-CommanderVerify -InstallRoot $InstallRoot
Write-Output ("ROLLED_BACK from={0} to={1} root={2}" -f $active, $previous, $InstallRoot)
Write-CommanderMcpConfigSnippet -InstallRoot $InstallRoot
return $result
