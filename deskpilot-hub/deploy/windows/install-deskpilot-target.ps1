#Requires -Version 5.1
<#
.SYNOPSIS
  Install the DeskPilot target agent into C:\LDW\Apps\DeskPilot.

.DESCRIPTION
  Creates a local venv, installs deskpilot-hub, initializes a fail-closed target
  token with owner-only NTFS ACLs, then registers firewall and scheduled task
  only after package installation and init-target succeed. Roll back task/firewall
  on partial failure without deleting an unrelated install root.
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "C:\LDW\Apps\DeskPilot",
    [string]$SourceRoot = "",
    [int]$Port = 8741,
    [string]$BindHost = "",
    [switch]$SkipFirewall,
    [switch]$SkipTaskStart
)

$ErrorActionPreference = "Stop"

function Assert-LastExitCode {
    param([string]$Step)
    if ($LASTEXITCODE -ne 0) {
        throw "$Step failed with exit code $LASTEXITCODE."
    }
}

function Invoke-Rollback {
    param(
        [string]$TaskName,
        [string]$RuleName,
        [bool]$FirewallRegistered
    )
    if ($TaskName) {
        $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($existing) {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        }
    }
    if ($FirewallRegistered -and $RuleName) {
        Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }
}

function Get-Python {
    foreach ($candidate in @("py -3.14", "py -3", "python")) {
        $exe = $candidate.Split(" ")[0]
        if (Get-Command $exe -ErrorAction SilentlyContinue) {
            return $candidate
        }
    }
    throw "Python 3.14+ was not found on PATH."
}

function Get-TailscaleIPv4 {
    $addresses = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -like "100.*" }
    foreach ($entry in $addresses) {
        $parts = $entry.IPAddress.Split(".")
        if ($parts.Count -ne 4) { continue }
        $second = [int]$parts[1]
        if ($second -ge 64 -and $second -le 127) {
            return $entry.IPAddress
        }
    }
    throw "No Tailscale 100.64.0.0/10 IPv4 address was found. Connect Tailscale and retry."
}

if (-not $SourceRoot) {
    $SourceRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
}

$python = Get-Python
$venv = Join-Path $InstallRoot ".venv"
$configDir = Join-Path $InstallRoot "target"
$sandboxDir = Join-Path $configDir "sandbox"
$tokenFile = Join-Path $configDir "token"
$hubExe = Join-Path $venv "Scripts\deskpilot-hub.exe"
$manifestPath = Join-Path $InstallRoot "install-manifest.json"
$taskName = "LDW-DeskPilot-Target"
$ruleName = "LDW DeskPilot Target 8741"
$firewallRegistered = $false
$taskRegistered = $false

New-Item -ItemType Directory -Force -Path $InstallRoot | Out-Null
New-Item -ItemType Directory -Force -Path $configDir | Out-Null
New-Item -ItemType Directory -Force -Path $sandboxDir | Out-Null

try {
    if (-not (Test-Path $venv)) {
        if ($python -eq "py -3.14") {
            & py -3.14 -m venv $venv
        } elseif ($python -eq "py -3") {
            & py -3 -m venv $venv
        } else {
            & python -m venv $venv
        }
        Assert-LastExitCode "venv creation"
    }

    $venvPython = Join-Path $venv "Scripts\python.exe"
    & $venvPython -m pip install --upgrade pip
    Assert-LastExitCode "pip upgrade"
    & $venvPython -m pip install $SourceRoot
    Assert-LastExitCode "pip install deskpilot-hub"

    if (-not (Test-Path $hubExe)) {
        throw "deskpilot-hub.exe was not installed under $venv"
    }

    if (-not (Test-Path $tokenFile)) {
        & $hubExe init-target --config-dir $configDir --sandbox-dir $sandboxDir --token-out $tokenFile
        Assert-LastExitCode "init-target"
    }

    if ($BindHost) {
        $tailscaleIp = $BindHost
    } else {
        $tailscaleIp = Get-TailscaleIPv4
    }

    if (-not $SkipFirewall) {
        Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Action Allow -Protocol TCP -LocalPort $Port -RemoteAddress "100.64.0.0/10" | Out-Null
        Assert-LastExitCode "firewall rule"
        $firewallRegistered = $true
    }

    $argList = "target-serve --host $tailscaleIp --port $Port --token-file `"$tokenFile`" --sandbox-dir `"$sandboxDir`" --allow-wildcard-bind"
    $action = New-ScheduledTaskAction -Execute $hubExe -Argument $argList -WorkingDirectory $InstallRoot
    $logon = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger @($logon) -Principal $principal -Settings $settings -Force | Out-Null
    Assert-LastExitCode "scheduled task registration"
    $taskRegistered = $true

    $manifest = @{
        installRoot = $InstallRoot
        taskName = $taskName
        ruleName = $ruleName
        bindHost = $tailscaleIp
        port = $Port
        installedAt = (Get-Date).ToUniversalTime().ToString("o")
    } | ConvertTo-Json -Depth 4
    Set-Content -LiteralPath $manifestPath -Value $manifest -Encoding UTF8

    if (-not $SkipTaskStart) {
        Start-ScheduledTask -TaskName $taskName
        Assert-LastExitCode "scheduled task start"
    }
} catch {
    if ($taskRegistered -or $firewallRegistered) {
        Invoke-Rollback -TaskName $taskName -RuleName $ruleName -FirewallRegistered $firewallRegistered
    }
    throw
}

Write-Output "DeskPilot target installed."
Write-Output "Install root: $InstallRoot"
Write-Output "Bind address: $tailscaleIp`:$Port"
Write-Output "Token file ACL: owner-only (token value is not displayed)."
Write-Output "Scheduled task: $taskName (At log on, Interactive, Limited, ExecutionTimeLimit unlimited, user $env:USERNAME)"