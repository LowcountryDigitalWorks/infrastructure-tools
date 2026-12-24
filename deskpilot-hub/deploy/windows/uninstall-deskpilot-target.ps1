#Requires -Version 5.1
<#
.SYNOPSIS
  Remove the DeskPilot Windows target agent for one manifest-bound install root only.

.DESCRIPTION
  Requires a verifiable install-manifest.json written by install-deskpilot-target.ps1.
  Refuses missing, malformed, or ambiguous manifests. Never falls back to default task,
  firewall, or install-root names.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallRoot,
    [switch]$KeepConfig
)

$ErrorActionPreference = "Stop"

function Assert-LastExitCode {
    param([string]$Step)
    if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) {
        throw "$Step failed with exit code $LASTEXITCODE."
    }
}

function Test-IsReparsePoint {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force
  return (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Read-VerifiedInstallManifest {
    param([string]$InstallRoot)
    $manifestPath = Join-Path $InstallRoot "install-manifest.json"
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "MANIFEST_REQUIRED: install-manifest.json is missing at $manifestPath. Refusing cleanup."
    }
    try {
        $raw = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8
        $obj = $raw | ConvertFrom-Json
    } catch {
        throw "MANIFEST_MALFORMED: install-manifest.json is not valid JSON. Refusing cleanup."
    }
    if ($null -eq $obj) {
        throw "MANIFEST_MALFORMED: install-manifest.json is empty. Refusing cleanup."
    }
    $required = @("manifestVersion", "installRoot", "task")
    foreach ($key in $required) {
        if (-not ($obj.PSObject.Properties.Name -contains $key)) {
            throw "MANIFEST_MALFORMED: install-manifest.json missing required field '$key'. Refusing cleanup."
        }
    }
    if ([int]$obj.manifestVersion -lt 2) {
        throw "MANIFEST_STALE: install-manifest.json version $($obj.manifestVersion) is not supported. Refusing cleanup."
    }
    $expectedRoot = [IO.Path]::GetFullPath($InstallRoot)
    $recordedRoot = [IO.Path]::GetFullPath([string]$obj.installRoot)
    if ($recordedRoot -cne $expectedRoot) {
        throw "MANIFEST_ROOT_MISMATCH: manifest installRoot does not match -InstallRoot. Refusing cleanup."
    }
    if ($null -eq $obj.task.name -or [string]::IsNullOrWhiteSpace([string]$obj.task.name)) {
        throw "MANIFEST_MALFORMED: task.name is required. Refusing cleanup."
    }
    if ($null -eq $obj.task.action) {
        throw "MANIFEST_MALFORMED: task.action is required. Refusing cleanup."
    }
    foreach ($actionKey in @("executable", "arguments", "workingDirectory")) {
        if (-not ($obj.task.action.PSObject.Properties.Name -contains $actionKey)) {
            throw "MANIFEST_MALFORMED: task.action.$actionKey is required. Refusing cleanup."
        }
    }
    if ($null -eq $obj.task.principal) {
        throw "MANIFEST_MALFORMED: task.principal is required. Refusing cleanup."
    }
    return $obj
}

function Assert-SafeUninstallRoot {
    param([string]$InstallRoot)
    if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
        throw "INSTALL_ROOT_MISSING: $InstallRoot does not exist. Refusing destructive cleanup."
    }
    if (Test-IsReparsePoint -Path $InstallRoot) {
        throw "INSTALL_ROOT_REPARSE: install root is a reparse point. Refusing cleanup."
    }
    $resolved = (Resolve-Path -LiteralPath $InstallRoot).Path
    $full = [IO.Path]::GetFullPath($InstallRoot)
    if ($resolved -cne $full) {
        throw "INSTALL_ROOT_UNRESOLVED: install root path is ambiguous. Refusing cleanup."
    }
}

function Assert-TaskManifestOwnership {
    param($Manifest)
    $taskName = [string]$Manifest.task.name
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if (-not $task) {
        return
    }
    $action = $task.Actions | Select-Object -First 1
    if (-not $action) {
        throw "TASK_OWNERSHIP_UNKNOWN: scheduled task $taskName has no action. Refusing removal."
    }
    $expectedExe = [string]$Manifest.task.action.executable
    $expectedArgs = [string]$Manifest.task.action.arguments
    $expectedWd = [string]$Manifest.task.action.workingDirectory
    $actualExe = [string]$action.Execute
    $actualArgs = [string]$action.Arguments
    $actualWd = [string]$action.WorkingDirectory
    if ($actualExe -cne $expectedExe -or $actualArgs -cne $expectedArgs -or $actualWd -cne $expectedWd) {
        throw "TASK_OWNERSHIP_MISMATCH: scheduled task $taskName action does not match manifest. Refusing removal."
    }
    $principal = $task.Principal
    if (-not $principal) {
        throw "TASK_OWNERSHIP_UNKNOWN: scheduled task $taskName has no principal. Refusing removal."
    }
    $expUser = [string]$Manifest.task.principal.userId
    $expLogon = [string]$Manifest.task.principal.logonType
    $expRun = [string]$Manifest.task.principal.runLevel
    if ([string]$principal.UserId -cne $expUser -or
        [string]$principal.LogonType -cne $expLogon -or
        [string]$principal.RunLevel -cne $expRun) {
        throw "TASK_IDENTITY_MISMATCH: scheduled task $taskName principal does not match manifest. Refusing removal."
    }
}

function Remove-ManifestFirewallRules {
    param($Manifest)
    if (-not ($Manifest.PSObject.Properties.Name -contains "firewallRules")) {
        return
    }
    $rules = @($Manifest.firewallRules)
    if ($rules.Count -eq 0) {
        return
    }
    foreach ($entry in $rules) {
        if ($null -eq $entry) { continue }
        if (-not $entry.createdByInstall) {
            throw "FIREWALL_PROVENANCE: firewall rule entry is not marked createdByInstall. Refusing removal."
        }
        $internal = [string]$entry.name
        if ([string]::IsNullOrWhiteSpace($internal)) {
            throw "FIREWALL_PROVENANCE: firewall rule entry missing internal name. Refusing removal."
        }
        $existing = Get-NetFirewallRule -Name $internal -ErrorAction SilentlyContinue
        if ($existing) {
            Remove-NetFirewallRule -Name $internal
        }
    }
}

function Remove-ManifestScheduledTask {
    param($Manifest)
    $taskName = [string]$Manifest.task.name
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($task) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    }
}

$InstallRoot = [IO.Path]::GetFullPath($InstallRoot)
Assert-SafeUninstallRoot -InstallRoot $InstallRoot
$manifest = Read-VerifiedInstallManifest -InstallRoot $InstallRoot

Assert-TaskManifestOwnership -Manifest $manifest
Remove-ManifestScheduledTask -Manifest $manifest
Remove-ManifestFirewallRules -Manifest $manifest

if (-not $KeepConfig -and (Test-Path -LiteralPath $InstallRoot)) {
    Remove-Item -LiteralPath $InstallRoot -Recurse -Force
}

Write-Output "DeskPilot target uninstall completed."
if ($KeepConfig) {
    Write-Output "Config retained under $InstallRoot."
}