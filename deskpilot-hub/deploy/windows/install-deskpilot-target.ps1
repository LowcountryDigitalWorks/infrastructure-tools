#Requires -Version 5.1
<#
.SYNOPSIS
  Install the DeskPilot target agent into C:\LDW\Apps\DeskPilot.

.DESCRIPTION
  Creates a local venv, installs deskpilot-hub, initializes a fail-closed target
  token with owner-only NTFS ACLs, binds later to the machine Tailscale IPv4,
  adds a firewall rule scoped to 100.64.0.0/10 TCP 8741, and registers the
  LDW-DeskPilot-Target scheduled task. Does not print or copy the token.
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "C:\LDW\Apps\DeskPilot",
    [string]$SourceRoot = "",
    [int]$Port = 8741
)

$ErrorActionPreference = "Stop"

function Get-Python {
    foreach ($candidate in @("py -3.14", "py -3", "python")) {
        try {
            $exe = $candidate.Split(" ")[0]
            if (Get-Command $exe -ErrorAction SilentlyContinue) {
                return $candidate
            }
        } catch {
            continue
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

New-Item -ItemType Directory -Force -Path $InstallRoot | Out-Null
New-Item -ItemType Directory -Force -Path $configDir | Out-Null
New-Item -ItemType Directory -Force -Path $sandboxDir | Out-Null

if (-not (Test-Path $venv)) {
    if ($python -eq "py -3.14") {
        & py -3.14 -m venv $venv
    } elseif ($python -eq "py -3") {
        & py -3 -m venv $venv
    } else {
        & python -m venv $venv
    }
}

$pip = Join-Path $venv "Scripts\pip.exe"
& $pip install --upgrade pip
& $pip install $SourceRoot

if (-not (Test-Path $tokenFile)) {
    & $hubExe init-target --config-dir $configDir --sandbox-dir $sandboxDir --token-out $tokenFile
}

icacls $tokenFile /inheritance:r /grant:r "$($env:USERNAME):(F)" | Out-Null
icacls $configDir /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)(F)" | Out-Null

$tailscaleIp = Get-TailscaleIPv4
$ruleName = "LDW DeskPilot Target 8741"
Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Action Allow -Protocol TCP -LocalPort $Port -RemoteAddress "100.64.0.0/10" | Out-Null

$taskName = "LDW-DeskPilot-Target"
$argList = "target-serve --host $tailscaleIp --port $Port --token-file `"$tokenFile`" --sandbox-dir `"$sandboxDir`""
$action = New-ScheduledTaskAction -Execute $hubExe -Argument $argList -WorkingDirectory $InstallRoot
$startup = New-ScheduledTaskTrigger -AtStartup
$logon = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger @($startup, $logon) -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $taskName

Write-Output "DeskPilot target installed."
Write-Output "Install root: $InstallRoot"
Write-Output "Bind address: $tailscaleIp`:$Port"
Write-Output "Token file ACL: owner-only (token value is not displayed)."
Write-Output "Scheduled task: $taskName"
