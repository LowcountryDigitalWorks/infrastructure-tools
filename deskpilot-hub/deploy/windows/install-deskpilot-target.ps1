#Requires -Version 5.1
<#
.SYNOPSIS
  Install the DeskPilot target agent into a private Windows install root.

.DESCRIPTION
  Review candidate: fresh-bundle init-target only, read-before-write task/firewall
  preflight, manifest-scoped rollback. Use -FixtureInstall for isolated CI fixtures.
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "C:\LDW\Apps\DeskPilot",
    [string]$SourceRoot = "",
    [int]$Port = 8741,
    [string]$BindHost = "",
    [switch]$SkipFirewall,
    [switch]$SkipTaskStart,
    [switch]$FixtureInstall,
    [string]$TaskName = "",
    [string]$FirewallRuleName = "",
    [string]$FirewallRuleDisplayName = ""
)

$ErrorActionPreference = "Stop"

function Assert-LastExitCode {
    param([string]$Step)
    if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) {
        throw "$Step failed with exit code $LASTEXITCODE."
    }
}

function Invoke-DeskPilotNative {
    param([string]$Executable, [string[]]$Arguments, [string]$Stage)
    try {
        $null = Get-Command -Name $Executable -CommandType Application -ErrorAction Stop
        $lines = @(& $Executable @Arguments 2>$null)
        $nativeExit = $LASTEXITCODE
    } catch {
        throw "$Stage did not complete. Inspect the staged installation; do not retry automatically."
    }
    if ($null -eq $nativeExit -or $nativeExit -ne 0) {
        throw "$Stage returned a nonzero or unknown exit. Inspect the staged installation; do not retry automatically."
    }
    return $lines
}

function Initialize-DeskPilotFreshTarget {
    param([string]$HubExe, [string]$ConfigDir, [string]$SandboxDir, [string]$TokenFile)
    if (Test-Path -LiteralPath $ConfigDir) {
        throw "Existing target root refused. Use a separately reviewed migration or rollback."
    }
    $initArgs = @(
        "init-target", "--config-dir", $ConfigDir, "--sandbox-dir", $SandboxDir,
        "--token-out", $TokenFile, "--fresh-bundle"
    )
    $lines = @(Invoke-DeskPilotNative -Executable $HubExe -Arguments $initArgs -Stage "Fresh target initialization")
    if ($lines.Count -ne 1 -or $lines[0] -isnot [string]) {
        throw "Fresh target receipt missing or ambiguous. Inspect storage; do not retry."
    }
    if (-not $lines[0].Trim().StartsWith("{") -or -not $lines[0].Trim().EndsWith("}")) {
        throw "Fresh target receipt is not a JSON object. Inspect storage; do not retry."
    }
    try {
        $receipt = ConvertFrom-Json -InputObject $lines[0] -ErrorAction Stop
    } catch {
        throw "Fresh target receipt is invalid. Inspect storage; do not retry."
    }
    if ($receipt -isnot [pscustomobject] -or
        @($receipt.PSObject.Properties).Count -ne 4 -or
        $receipt.state -isnot [string] -or $receipt.state -cne "TARGET_INITIALIZED") {
        throw "Fresh target receipt did not confirm initialization. Inspect storage; do not retry."
    }
    $names = @($receipt.PSObject.Properties.Name)
    foreach ($name in @("state", "config_dir", "sandbox_dir", "token_file")) {
        if ($names -cnotcontains $name) { throw "Fresh target receipt has unexpected fields." }
    }
    $expected = @{ config_dir = $ConfigDir; sandbox_dir = $SandboxDir; token_file = $TokenFile }
    foreach ($key in $expected.Keys) {
        $value = $receipt.PSObject.Properties[$key]
        if ($null -eq $value -or $value.Value -isnot [string] -or
            -not [string]::Equals($value.Value, $expected[$key], [StringComparison]::OrdinalIgnoreCase)) {
            throw "Fresh target receipt path mismatch. Inspect storage; do not retry."
        }
    }
    $metadata = Join-Path $ConfigDir "target.json"
    foreach ($path in @($ConfigDir, $SandboxDir, $TokenFile, $metadata)) {
        $entry = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Fresh target readback refused a reparse point."
        }
        $isDirectory = ($path -eq $ConfigDir -or $path -eq $SandboxDir)
        if ($entry.PSIsContainer -ne $isDirectory) {
            throw "Fresh target readback found unexpected entry type."
        }
    }
}

function Assert-DeskPilotTaskAbsent {
    param([string]$TaskName)
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop)
    } catch {
        throw "Scheduled task inventory unavailable; installation refused."
    }
    foreach ($task in $tasks) {
        if ($null -eq $task -or $task.TaskName -isnot [string] -or
            $task.TaskPath -isnot [string]) {
            throw "Scheduled task inventory ambiguous; installation refused."
        }
        if ($task.TaskName -ieq $TaskName) {
            throw "Existing DeskPilot task name; installation refused. Preserve the existing task."
        }
    }
}

function Assert-DeskPilotFirewallAbsent {
    param([string]$RuleName, [string]$RuleDisplayName)
    foreach ($store in @("PersistentStore", "ActiveStore")) {
        try {
            $rules = @(Get-NetFirewallRule -PolicyStore $store -ErrorAction Stop)
        } catch {
            throw "Firewall inventory unavailable; installation refused."
        }
        foreach ($rule in $rules) {
            if ($null -eq $rule -or $rule.Name -isnot [string] -or
                $rule.DisplayName -isnot [string]) {
                throw "Firewall inventory ambiguous; installation refused."
            }
            if ($rule.Name -ieq $RuleName -or $rule.DisplayName -ieq $RuleDisplayName) {
                throw "Existing DeskPilot firewall rule name; installation refused. Preserve the existing rule."
            }
        }
    }
}

function Set-DeskPilotPrivateInstallRoot {
    param([string]$Root, [string]$PackageRoot, [string]$PythonLauncher)
    $env:PYTHONPATH = $PackageRoot
    $snippet = @"
from pathlib import Path
from deskpilot_hub.crypto_util import chmod_private_dir
chmod_private_dir(Path(r'$Root'))
"@
    if ($PythonLauncher -eq "py -3.14") {
        & py -3.14 -c $snippet
    } elseif ($PythonLauncher -eq "py -3") {
        & py -3 -c $snippet
    } else {
        & python -c $snippet
    }
}

function Invoke-Rollback {
    param(
        [string]$Task,
        [string]$RuleInternal,
        [string]$RuleDisplay,
        [bool]$FirewallRegistered
    )
    if ($Task) {
        $existing = Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
        if ($existing) {
            Unregister-ScheduledTask -TaskName $Task -Confirm:$false
        }
    }
    if ($FirewallRegistered) {
        if ($RuleInternal) {
            Get-NetFirewallRule -Name $RuleInternal -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        }
        if ($RuleDisplay) {
            Get-NetFirewallRule -DisplayName $RuleDisplay -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        }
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

$InstallRoot = [IO.Path]::GetFullPath($InstallRoot)
$python = Get-Python

if (-not $TaskName) {
    $TaskName = if ($FixtureInstall) {
        "LDW-DeskPilot-Target-Fixture-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    } else {
        "LDW-DeskPilot-Target"
    }
}
if (-not $FirewallRuleName) {
    $FirewallRuleName = if ($FixtureInstall) {
        "LDW-DeskPilot-Target-Fixture-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    } else {
        "LDW-DeskPilot-Target"
    }
}
if (-not $FirewallRuleDisplayName) {
    $FirewallRuleDisplayName = if ($FixtureInstall) {
        "LDW DeskPilot Target Fixture $Port"
    } else {
        "LDW DeskPilot Target 8741"
    }
}

Assert-DeskPilotTaskAbsent -TaskName $TaskName
if (-not $SkipFirewall) {
    Assert-DeskPilotFirewallAbsent -RuleName $FirewallRuleName -RuleDisplayName $FirewallRuleDisplayName
}

$venv = Join-Path $InstallRoot ".venv"
$configDir = Join-Path $InstallRoot "target"
$sandboxDir = Join-Path $configDir "sandbox"
$tokenFile = Join-Path $configDir "token"
$hubExe = Join-Path $venv "Scripts\deskpilot-hub.exe"
$manifestPath = Join-Path $InstallRoot "install-manifest.json"
$firewallRegistered = $false
$taskRegistered = $false

if ($FixtureInstall) {
    if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
        New-Item -ItemType Directory -Path $InstallRoot | Out-Null
    }
    $env:PYTHONPATH = $SourceRoot
    Set-DeskPilotPrivateInstallRoot -Root $InstallRoot -PackageRoot $SourceRoot -PythonLauncher $python
    Assert-LastExitCode "private install root (fixture)"
} else {
    if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
        throw "Fresh setup requires a pre-provisioned private install root."
    }
}

if (Test-Path -LiteralPath $configDir) {
    throw "Existing target root refused. Use a separately reviewed migration or rollback."
}

try {
    if (Test-Path -LiteralPath $venv) {
        throw "Existing virtual environment refused. Use a separately reviewed migration or rollback."
    }

    if ($python -eq "py -3.14") {
        Invoke-DeskPilotNative -Executable "py" -Arguments @("-3.14", "-m", "venv", $venv) -Stage "Create venv" | Out-Null
    } elseif ($python -eq "py -3") {
        Invoke-DeskPilotNative -Executable "py" -Arguments @("-3", "-m", "venv", $venv) -Stage "Create venv" | Out-Null
    } else {
        Invoke-DeskPilotNative -Executable "python" -Arguments @("-m", "venv", $venv) -Stage "Create venv" | Out-Null
    }

    $venvPython = Join-Path $venv "Scripts\python.exe"
    Invoke-DeskPilotNative -Executable $venvPython -Arguments @("-m", "pip", "install", "--upgrade", "pip") -Stage "Upgrade pip" | Out-Null
    Invoke-DeskPilotNative -Executable $venvPython -Arguments @("-m", "pip", "install", $SourceRoot) -Stage "Install DeskPilot package" | Out-Null

    if (-not (Test-Path -LiteralPath $hubExe)) {
        throw "deskpilot-hub.exe was not installed under $venv"
    }

    Initialize-DeskPilotFreshTarget -HubExe $hubExe -ConfigDir $configDir -SandboxDir $sandboxDir -TokenFile $tokenFile

    if ($BindHost) {
        $tailscaleIp = $BindHost
    } else {
        $tailscaleIp = Get-TailscaleIPv4
    }

    Assert-DeskPilotTaskAbsent -TaskName $TaskName
    if (-not $SkipFirewall) {
        Assert-DeskPilotFirewallAbsent -RuleName $FirewallRuleName -RuleDisplayName $FirewallRuleDisplayName
        New-NetFirewallRule -Name $FirewallRuleName -DisplayName $FirewallRuleDisplayName `
            -Direction Inbound -Action Allow -Protocol TCP -LocalPort $Port -RemoteAddress "100.64.0.0/10" | Out-Null
        Assert-LastExitCode "firewall rule"
        $firewallRegistered = $true
    }

    Assert-DeskPilotTaskAbsent -TaskName $TaskName
    $argList = "target-serve --host $tailscaleIp --port $Port --token-file `"$tokenFile`" --sandbox-dir `"$sandboxDir`" --allow-wildcard-bind"
    $action = New-ScheduledTaskAction -Execute $hubExe -Argument $argList -WorkingDirectory $InstallRoot
    $logon = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($logon) -Principal $principal -Settings $settings | Out-Null
    Assert-LastExitCode "scheduled task registration"
    $taskRegistered = $true

    $manifest = @{
        installRoot = $InstallRoot
        taskName = $TaskName
        firewallRuleName = $FirewallRuleName
        firewallRuleDisplayName = $FirewallRuleDisplayName
        ruleName = $FirewallRuleDisplayName
        bindHost = $tailscaleIp
        port = $Port
        installedAt = (Get-Date).ToUniversalTime().ToString("o")
        fixtureInstall = [bool]$FixtureInstall
    } | ConvertTo-Json -Depth 4
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($manifestPath, $manifest, $utf8NoBom)

    if (-not $SkipTaskStart) {
        Start-ScheduledTask -TaskName $TaskName
        Assert-LastExitCode "scheduled task start"
    }
} catch {
    if ($taskRegistered -or $firewallRegistered) {
        Invoke-Rollback -Task $TaskName -RuleInternal $FirewallRuleName -RuleDisplay $FirewallRuleDisplayName -FirewallRegistered $firewallRegistered
    }
    throw
}

Write-Output "DeskPilot target installed."
Write-Output "Install root: $InstallRoot"
Write-Output "Bind address: $tailscaleIp`:$Port"
Write-Output "Token file ACL: owner-only (token value is not displayed)."
Write-Output "Scheduled task: $TaskName (At log on, Interactive, Limited, ExecutionTimeLimit unlimited, user $env:USERNAME)"