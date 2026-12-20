#Requires -Version 5.1
<#
.SYNOPSIS
  Remove the DeskPilot Windows target agent, firewall rule, and scheduled task.
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "C:\LDW\Apps\DeskPilot",
    [switch]$KeepConfig
)

$ErrorActionPreference = "Stop"
$taskName = "LDW-DeskPilot-Target"
$ruleName = "LDW DeskPilot Target 8741"

Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule

if (-not $KeepConfig -and (Test-Path $InstallRoot)) {
    Remove-Item -LiteralPath $InstallRoot -Recurse -Force
}

Write-Output "DeskPilot target uninstall completed."
if ($KeepConfig) {
    Write-Output "Config retained under $InstallRoot."
}
