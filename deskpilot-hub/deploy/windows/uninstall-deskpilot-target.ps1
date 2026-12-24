#Requires -Version 5.1
<#
.SYNOPSIS
  Remove the DeskPilot Windows target agent for one install root only.

.DESCRIPTION
  Reads install-manifest.json when present so task and firewall cleanup target
  only the recorded install. Without a manifest, uses -InstallRoot defaults and
  refuses to remove a task whose action working directory does not match.
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "C:\LDW\Apps\DeskPilot",
    [switch]$KeepConfig
)

$ErrorActionPreference = "Stop"

function Assert-LastExitCode {
    param([string]$Step)
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne $null) {
        throw "$Step failed with exit code $LASTEXITCODE."
    }
}

$manifestPath = Join-Path $InstallRoot "install-manifest.json"
$taskName = "LDW-DeskPilot-Target"
$ruleDisplayName = "LDW DeskPilot Target 8741"
$ruleInternalName = "LDW-DeskPilot-Target"

if (Test-Path -LiteralPath $manifestPath) {
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($manifest.installRoot -and ($manifest.installRoot -ne $InstallRoot)) {
        throw "Manifest install root does not match -InstallRoot. Refusing cleanup."
    }
    if ($manifest.taskName) { $taskName = [string]$manifest.taskName }
    if ($manifest.firewallRuleDisplayName) { $ruleDisplayName = [string]$manifest.firewallRuleDisplayName }
    elseif ($manifest.ruleName) { $ruleDisplayName = [string]$manifest.ruleName }
    if ($manifest.firewallRuleName) { $ruleInternalName = [string]$manifest.firewallRuleName }
}

$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($task) {
    $action = $task.Actions | Select-Object -First 1
    $workingDir = if ($action) { [string]$action.WorkingDirectory } else { "" }
    $installResolved = (Resolve-Path -LiteralPath $InstallRoot -ErrorAction SilentlyContinue)
    $workResolved = if ($workingDir) { Resolve-Path -LiteralPath $workingDir -ErrorAction SilentlyContinue } else { $null }
    if ($installResolved -and $workResolved -and ($installResolved.Path -ne $workResolved.Path)) {
        throw "Scheduled task $taskName belongs to another install ($workingDir). Refusing removal."
    }
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
}

Get-NetFirewallRule -Name $ruleInternalName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Get-NetFirewallRule -DisplayName $ruleDisplayName -ErrorAction SilentlyContinue | Remove-NetFirewallRule

if (-not $KeepConfig -and (Test-Path -LiteralPath $InstallRoot)) {
    Remove-Item -LiteralPath $InstallRoot -Recurse -Force
}

Write-Output "DeskPilot target uninstall completed."
if ($KeepConfig) {
    Write-Output "Config retained under $InstallRoot."
}