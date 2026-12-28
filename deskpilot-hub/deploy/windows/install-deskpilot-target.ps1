#Requires -Version 5.1
<#
.SYNOPSIS
  Install the DeskPilot target agent into a private Windows install root (offline wheelhouse).

.DESCRIPTION
  Hash-pinned offline pip install only. Scoped ownership tracking and fail-closed rollback.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$WheelhouseDir,
    [string]$RequirementsPath = "",
    [string]$InstallRoot = "C:\LDW\Apps\DeskPilot",
    [string]$SourceRoot = "",
    [int]$Port = 8741,
    [string]$BindHost = "",
    [switch]$SkipFirewall,
    [switch]$SkipTaskStart,
    [switch]$FixtureInstall,
    [string]$TaskName = "",
    [string]$FirewallRuleName = "",
    [string]$FirewallRuleDisplayName = "",
    [ValidateSet("", "DuringVenv", "AfterVenv", "AfterWheelhouseInstall", "DuringTokenBundle", "AfterInitTarget", "AfterFirewall", "AfterTask", "BeforeManifest")]
    [string]$SimulateFailureStage = "",
    [switch]$FixtureSimulateRollbackQuarantine,
    [switch]$FixtureColdTaskReadbackThrow,
    [string]$FixtureColdTaskReadbackState = ""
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

function Get-Sha256HexOfFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        try {
            $bytes = $sha.ComputeHash($stream)
        } finally {
            $stream.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
    return ([BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

function Get-WheelPrefixFromDist {
    param([string]$Distribution)
    return ($Distribution -replace '-', '_')
}

function Find-WheelForRequirement {
    param([string]$WheelhouseDir, [string]$Distribution, [string]$Version)
    $prefix = Get-WheelPrefixFromDist -Distribution $Distribution
    $pattern = "$prefix-$Version-*.whl"
    $matches = @(Get-ChildItem -LiteralPath $WheelhouseDir -Filter $pattern -File -ErrorAction SilentlyContinue)
    if ($matches.Count -ne 1) {
        throw "Wheelhouse missing or ambiguous wheel for ${Distribution}==${Version} (expected $pattern)."
    }
    return $matches[0].FullName
}

function Test-OfflineWheelhouseManifest {
    param([string]$WheelhouseDir, [string]$RequirementsPath)
    if (-not (Test-Path -LiteralPath $WheelhouseDir -PathType Container)) {
        throw "Wheelhouse directory missing: $WheelhouseDir"
    }
    if (-not (Test-Path -LiteralPath $RequirementsPath -PathType Leaf)) {
        throw "Requirements manifest missing: $RequirementsPath"
    }
    $raw = Get-Content -LiteralPath $RequirementsPath -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($raw)) {
        throw "Requirements manifest is empty."
    }
    $requirements = @()
    $currentName = $null
    $currentVersion = $null
    $currentHashes = [System.Collections.Generic.List[string]]::new()
    $continued = $false
    foreach ($line in ($raw -split "`r?`n")) {
        $trim = $line.TrimEnd()
        if (-not $trim -or $trim.StartsWith("#")) { continue }
        if ($trim -match '^\s+--hash=sha256:([a-f0-9]{64})$') {
            if (-not $continued -and $null -eq $currentName) {
                throw "Malformed manifest: orphaned --hash line."
            }
            $currentHashes.Add($matches[1].ToLowerInvariant())
            $continued = $false
            continue
        }
        if ($trim -match '(?i)^[a-z0-9][a-z0-9._-]*==[0-9][a-z0-9._+-]*\s+--hash=') {
            throw "Malformed manifest: inline --hash without line continuation."
        }
        if ($trim -match '(?i)^(http|https|git\+|file:|ftp:)') {
            throw "Malformed manifest: URL requirement refused."
        }
        if ($trim.StartsWith("-e ") -or $trim.StartsWith("--editable")) {
            throw "Malformed manifest: editable install refused."
        }
        if ($trim.EndsWith("\")) {
            $body = $trim.Substring(0, $trim.Length - 1).TrimEnd()
            if ($body -notmatch '^([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9._+-]*)$') {
                throw "Malformed manifest: unpinned requirement line."
            }
            if ($null -ne $currentName) {
                $requirements += [pscustomobject]@{ Name = $currentName; Version = $currentVersion; Hashes = @($currentHashes.ToArray()) }
                $currentHashes.Clear()
            }
            $currentName = $matches[1]
            $currentVersion = $matches[2]
            $continued = $true
            continue
        }
        if ($trim -notmatch '^([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9._+-]*)$') {
            throw "Malformed manifest: unpinned or invalid requirement."
        }
        if ($null -ne $currentName) {
            $requirements += [pscustomobject]@{ Name = $currentName; Version = $currentVersion; Hashes = @($currentHashes.ToArray()) }
            $currentHashes.Clear()
        }
        $currentName = $matches[1]
        $currentVersion = $matches[2]
        $continued = $false
    }
    if ($null -ne $currentName) {
        if ($currentHashes.Count -eq 0) {
            throw "Malformed manifest: requirement $($currentName)==$currentVersion missing --hash entries."
        }
        $requirements += [pscustomobject]@{ Name = $currentName; Version = $currentVersion; Hashes = @($currentHashes.ToArray()) }
    }
    if ($requirements.Count -eq 0) {
        throw "Requirements manifest contains no pinned packages."
    }
    foreach ($req in $requirements) {
        if ($req.Hashes.Count -eq 0) {
            throw "Requirement $($req.Name)==$($req.Version) has no hashes."
        }
        $wheelPath = Find-WheelForRequirement -WheelhouseDir $WheelhouseDir -Distribution $req.Name -Version $req.Version
        $digest = Get-Sha256HexOfFile -Path $wheelPath
        if ($req.Hashes -notcontains $digest) {
            throw "Wheel hash mismatch for $($req.Name)==$($req.Version) in $wheelPath"
        }
    }
    $manifestWheels = @($requirements | ForEach-Object { $_.Name.ToLowerInvariant() + "==" + $_.Version })
    $onDisk = @(Get-ChildItem -LiteralPath $WheelhouseDir -Filter "*.whl" -File | ForEach-Object { $_.Name })
    foreach ($file in $onDisk) {
        if ($file -notmatch '^(.+?)-([0-9][^-]*)-') { continue }
        $dist = ($matches[1] -replace '_', '-').ToLowerInvariant()
        $ver = $matches[2].ToLowerInvariant()
        if ($manifestWheels -notcontains "$dist==$ver") {
            throw "Wheelhouse contains unlisted wheel: $file"
        }
    }
}

function New-InstallOwnership {
    return [ordered]@{
        CreatedPaths      = New-Object System.Collections.Generic.List[string]
        CreatedFiles      = New-Object System.Collections.Generic.List[string]
        CreatedResources  = New-Object System.Collections.Generic.List[object]
        PreExistingPaths  = New-Object System.Collections.Generic.List[string]
        IntendedPaths     = New-Object System.Collections.Generic.List[string]
        IntendedFiles     = New-Object System.Collections.Generic.List[string]
    }
}

function Register-CreatedPath {
    param($Ownership, [string]$Path, [switch]$WasPreExisting)
    if ($WasPreExisting) {
        $Ownership.PreExistingPaths.Add($Path) | Out-Null
        return
    }
    $Ownership.CreatedPaths.Add($Path) | Out-Null
}

function Register-CreatedFile {
    param($Ownership, [string]$Path, [switch]$WasPreExisting)
    if ($WasPreExisting) {
        $Ownership.PreExistingPaths.Add($Path) | Out-Null
        return
    }
    $Ownership.CreatedFiles.Add($Path) | Out-Null
}

function Register-IntendedPath {
    param($Ownership, [string]$Path)
    if (-not $Ownership.IntendedPaths.Contains($Path)) {
        $Ownership.IntendedPaths.Add($Path) | Out-Null
    }
}

function Register-IntendedFile {
    param($Ownership, [string]$Path)
    if (-not $Ownership.IntendedFiles.Contains($Path)) {
        $Ownership.IntendedFiles.Add($Path) | Out-Null
    }
}

function Mark-ProvenCreatedPath {
    param($Ownership, [string]$Path)
    if ($Ownership.PreExistingPaths.Contains($Path)) {
        throw "Cannot mark pre-existing path as installer-created: $Path"
    }
    if (-not $Ownership.CreatedPaths.Contains($Path)) {
        $Ownership.CreatedPaths.Add($Path) | Out-Null
    }
}

function Mark-ProvenCreatedFile {
    param($Ownership, [string]$Path)
    if ($Ownership.PreExistingPaths.Contains($Path)) {
        throw "Cannot mark pre-existing file as installer-created: $Path"
    }
    if (-not $Ownership.CreatedFiles.Contains($Path)) {
        $Ownership.CreatedFiles.Add($Path) | Out-Null
    }
}

function Remove-UnprovenIntendedArtifacts {
    param($Ownership, [ref]$Report)
    foreach ($path in @($Ownership.IntendedPaths)) {
        if ($Ownership.PreExistingPaths.Contains($path)) { continue }
        if ($Ownership.CreatedPaths.Contains($path)) { continue }
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $ok = Remove-InstallPathSafely -Path $path -Report $Report
        if ($ok) {
            $Report.Value.removed += "unproven-intended-path:$path"
        } else {
            $Report.Value.remaining += @([ordered]@{
                path = $path
                state = "unproven-partial"
                note = "Intended by this run but not proven-created before failure"
            })
        }
    }
    foreach ($file in @($Ownership.IntendedFiles)) {
        if ($Ownership.PreExistingPaths.Contains($file)) { continue }
        if ($Ownership.CreatedFiles.Contains($file)) { continue }
        if (-not (Test-Path -LiteralPath $file)) { continue }
        $ok = Remove-InstallPathSafely -Path $file -Report $Report
        if ($ok) {
            $Report.Value.removed += "unproven-intended-file:$file"
        } else {
            $Report.Value.remaining += @([ordered]@{
                path = $file
                state = "unproven-partial"
                note = "Intended by this run but not proven-created before failure"
            })
        }
    }
}

function Assert-InstallManifestWritable {
    param($Ownership, [string]$ManifestPath)
    if ($Ownership.PreExistingPaths.Contains($ManifestPath)) {
        throw "EXISTING_INSTALL_MANIFEST: Pre-existing install-manifest.json at $ManifestPath will not be overwritten. Remove or migrate explicitly."
    }
    if (Test-Path -LiteralPath $ManifestPath) {
        throw "AMBIGUOUS_INSTALL_MANIFEST: install-manifest.json appeared at $ManifestPath during installation without installer ownership. Refusing overwrite."
    }
}

function Remove-InstallPathSafely {
    param([string]$Path, [ref]$Report)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) {
        return $true
    }
    try {
        if (Test-Path -LiteralPath $Path -PathType Container) {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
        } else {
            Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
        }
        return $true
    } catch {
        $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
        $quarantine = "$Path.rollback-quarantine-$stamp"
        try {
            Rename-Item -LiteralPath $Path -NewName (Split-Path -Leaf $quarantine) -ErrorAction Stop
            $Report.Value.remaining += @([ordered]@{ path = $Path; quarantinedTo = $quarantine; error = $_.Exception.Message })
            return $false
        } catch {
            $Report.Value.remaining += @([ordered]@{ path = $Path; quarantinedTo = $null; error = $_.Exception.Message })
            return $false
        }
    }
}

function Write-RollbackReport {
    param([string]$ReportPath, [hashtable]$Report)
    $parent = Split-Path -Parent $ReportPath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    $json = ($Report | ConvertTo-Json -Depth 6)
    [System.IO.File]::WriteAllText($ReportPath, $json, $utf8NoBom)
}

function Invoke-Rollback {
    param(
        $Ownership,
        [string]$InstallRoot,
        [string]$TaskName,
        [string]$RuleInternal,
        [string]$RuleDisplay,
        [string]$Reason
    )
    $reportPath = Join-Path $InstallRoot "install-rollback-report.json"
    $report = [ordered]@{
        reason = $Reason
        atUtc = (Get-Date).ToUniversalTime().ToString("o")
        ambiguous = $false
        removed = @()
        remaining = @()
    }
    $reportRef = [ref]$report

    foreach ($res in $Ownership.CreatedResources) {
        if ($res.type -eq "scheduled_task" -and $res.name) {
            try {
                $existing = Get-ScheduledTask -TaskName $res.name -ErrorAction SilentlyContinue
                if ($existing) {
                    Unregister-ScheduledTask -TaskName $res.name -Confirm:$false
                    $report.removed += "task:$($res.name)"
                }
            } catch {
                $report.remaining += @([ordered]@{ resource = "task"; name = $res.name; error = $_.Exception.Message })
                $report.ambiguous = $true
            }
        }
        if ($res.type -eq "firewall" -and $res.name) {
            try {
                Get-NetFirewallRule -Name $res.name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
                $report.removed += "firewall:$($res.name)"
            } catch {
                $report.remaining += @([ordered]@{ resource = "firewall"; name = $res.name; error = $_.Exception.Message })
            }
        }
        if ($res.type -eq "firewall_display" -and $res.name) {
            try {
                Get-NetFirewallRule -DisplayName $res.name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
                $report.removed += "firewall_display:$($res.name)"
            } catch {
                $report.remaining += @([ordered]@{ resource = "firewall_display"; name = $res.name; error = $_.Exception.Message })
            }
        }
    }

    Remove-UnprovenIntendedArtifacts -Ownership $Ownership -Report $reportRef

    $paths = @($Ownership.CreatedFiles) + @($Ownership.CreatedPaths) | Sort-Object -Descending -Unique
    foreach ($path in $paths) {
        if ($Ownership.PreExistingPaths.Contains($path)) { continue }
        $ok = Remove-InstallPathSafely -Path $path -Report $reportRef
        if ($ok) { $report.removed += "path:$path" }
    }

    if (@($report.remaining).Count -gt 0) { $report.ambiguous = $true }
    if ($Reason) {
        Write-RollbackReport -ReportPath $reportPath -Report $report
    }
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

function Invoke-SimulatedFailure {
    param([string]$Stage)
    if ($SimulateFailureStage -and $SimulateFailureStage -ceq $Stage) {
        throw "Simulated failure at stage $Stage."
    }
}

function Assert-ColdStageTaskReadback {
    param([string]$TaskName)
    if ($FixtureInstall -and $FixtureColdTaskReadbackThrow) {
        throw "FIXTURE_COLD_READBACK: simulated Get-ScheduledTask failure."
    }
    if ($FixtureInstall -and -not [string]::IsNullOrWhiteSpace($FixtureColdTaskReadbackState)) {
        $registeredState = $FixtureColdTaskReadbackState
    } else {
        $registeredState = (Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop).State
    }
    if ($registeredState -ne "Disabled") {
        throw "COLD_STAGE_STATE: scheduled task must be Disabled immediately after registration, got $registeredState."
    }
}

if (-not $SourceRoot) {
    $SourceRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
}

$WheelhouseDir = [IO.Path]::GetFullPath($WheelhouseDir)
if (-not $RequirementsPath) {
    $RequirementsPath = Join-Path $WheelhouseDir "requirements-offline.txt"
} else {
    $RequirementsPath = [IO.Path]::GetFullPath($RequirementsPath)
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

Test-OfflineWheelhouseManifest -WheelhouseDir $WheelhouseDir -RequirementsPath $RequirementsPath

$venv = Join-Path $InstallRoot ".venv"
$configDir = Join-Path $InstallRoot "target"
$sandboxDir = Join-Path $configDir "sandbox"
$tokenFile = Join-Path $configDir "token"
$hubExe = Join-Path $venv "Scripts\deskpilot-hub.exe"
$manifestPath = Join-Path $InstallRoot "install-manifest.json"
$ownership = New-InstallOwnership

foreach ($probe in @($InstallRoot, $venv, $configDir, $manifestPath)) {
    if (Test-Path -LiteralPath $probe) {
        Register-CreatedPath -Ownership $ownership -Path $probe -WasPreExisting
    }
}

if ($FixtureInstall) {
    if ($FixtureColdTaskReadbackThrow -and -not [string]::IsNullOrWhiteSpace($FixtureColdTaskReadbackState)) {
        throw "FixtureColdTaskReadbackThrow and FixtureColdTaskReadbackState are mutually exclusive."
    }
    if ($FixtureColdTaskReadbackThrow -and -not $SkipTaskStart) {
        throw "FixtureColdTaskReadbackThrow requires cold stage (-SkipTaskStart)."
    }
    if (-not [string]::IsNullOrWhiteSpace($FixtureColdTaskReadbackState) -and -not $SkipTaskStart) {
        throw "FixtureColdTaskReadbackState requires cold stage (-SkipTaskStart)."
    }
    if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
        New-Item -ItemType Directory -Path $InstallRoot | Out-Null
        Register-CreatedPath -Ownership $ownership -Path $InstallRoot
    }
    $savedPythonPath = $env:PYTHONPATH
    try {
        $env:PYTHONPATH = $SourceRoot
        Set-DeskPilotPrivateInstallRoot -Root $InstallRoot -PackageRoot $SourceRoot -PythonLauncher $python
        Assert-LastExitCode "private install root (fixture)"
    } finally {
        if ([string]::IsNullOrEmpty($savedPythonPath)) {
            Remove-Item -Path Env:PYTHONPATH -ErrorAction SilentlyContinue
        } else {
            $env:PYTHONPATH = $savedPythonPath
        }
    }
} else {
    if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
        throw "Fresh setup requires a pre-provisioned private install root."
    }
}

if (Test-Path -LiteralPath $configDir) {
    throw "Existing target root refused. Use a separately reviewed migration or rollback."
}
if (Test-Path -LiteralPath $venv) {
    throw "Existing virtual environment refused. Use a separately reviewed migration or rollback."
}
if ($ownership.PreExistingPaths.Contains($manifestPath)) {
    throw "EXISTING_INSTALL_MANIFEST: Pre-existing install-manifest.json at $manifestPath will not be overwritten. Remove or migrate explicitly."
}

$installFailed = $false
$failureReason = ""
try {
    Register-IntendedPath -Ownership $ownership -Path $venv
    if ($python -eq "py -3.14") {
        Invoke-DeskPilotNative -Executable "py" -Arguments @("-3.14", "-m", "venv", $venv) -Stage "Create venv" | Out-Null
    } elseif ($python -eq "py -3") {
        Invoke-DeskPilotNative -Executable "py" -Arguments @("-3", "-m", "venv", $venv) -Stage "Create venv" | Out-Null
    } else {
        Invoke-DeskPilotNative -Executable "python" -Arguments @("-m", "venv", $venv) -Stage "Create venv" | Out-Null
    }
    Invoke-SimulatedFailure -Stage "DuringVenv"
    Mark-ProvenCreatedPath -Ownership $ownership -Path $venv

    Invoke-SimulatedFailure -Stage "AfterVenv"

    $venvPython = Join-Path $venv "Scripts\python.exe"
    $pipArgs = @(
        "-m", "pip", "install",
        "--no-index",
        "--find-links", $WheelhouseDir,
        "--only-binary=:all:",
        "--require-hashes",
        "-r", $RequirementsPath
    )
    Invoke-DeskPilotNative -Executable $venvPython -Arguments $pipArgs -Stage "Offline wheelhouse install" | Out-Null

    Invoke-SimulatedFailure -Stage "AfterWheelhouseInstall"

    if (-not (Test-Path -LiteralPath $hubExe)) {
        throw "deskpilot-hub.exe was not installed under $venv"
    }

    $targetJson = Join-Path $configDir "target.json"
    Register-IntendedPath -Ownership $ownership -Path $configDir
    Register-IntendedPath -Ownership $ownership -Path $sandboxDir
    Register-IntendedFile -Ownership $ownership -Path $tokenFile
    Register-IntendedFile -Ownership $ownership -Path $targetJson
    Initialize-DeskPilotFreshTarget -HubExe $hubExe -ConfigDir $configDir -SandboxDir $sandboxDir -TokenFile $tokenFile
    Invoke-SimulatedFailure -Stage "DuringTokenBundle"
    Mark-ProvenCreatedPath -Ownership $ownership -Path $configDir
    Mark-ProvenCreatedPath -Ownership $ownership -Path $sandboxDir
    Mark-ProvenCreatedFile -Ownership $ownership -Path $tokenFile
    Mark-ProvenCreatedFile -Ownership $ownership -Path $targetJson

    Invoke-SimulatedFailure -Stage "AfterInitTarget"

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
        $ownership.CreatedResources.Add([ordered]@{ type = "firewall"; name = $FirewallRuleName }) | Out-Null
        $ownership.CreatedResources.Add([ordered]@{ type = "firewall_display"; name = $FirewallRuleDisplayName }) | Out-Null
        Invoke-SimulatedFailure -Stage "AfterFirewall"
    }

    Assert-DeskPilotTaskAbsent -TaskName $TaskName
    $argList = "target-serve --host $tailscaleIp --port $Port --token-file `"$tokenFile`" --sandbox-dir `"$sandboxDir`""
    # Only permit a wildcard bind when the configured bind host is actually a wildcard.
    if (@("0.0.0.0", "::", "*") -contains $tailscaleIp) {
        $argList += " --allow-wildcard-bind"
    }
    $action = New-ScheduledTaskAction -Execute $hubExe -Argument $argList -WorkingDirectory $InstallRoot
    $logon = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
    $coldStage = [bool]$SkipTaskStart
    $settingsParams = @{
        AllowStartIfOnBatteries  = $true
        DontStopIfGoingOnBatteries = $true
        StartWhenAvailable       = $true
        ExecutionTimeLimit       = (New-TimeSpan -Seconds 0)
    }
    if ($coldStage) {
        $settingsParams.Disable = $true
    }
    $settings = New-ScheduledTaskSettingsSet @settingsParams
    if ($coldStage) {
        if ($settings.Enabled -ne $false) {
            throw "COLD_STAGE_SETTINGS: scheduled task settings.Enabled must be false before registration."
        }
    } elseif ($settings.Enabled -ne $true) {
        throw "WARM_PATH_SETTINGS: scheduled task settings.Enabled must be true when immediate start is requested."
    }
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($logon) -Principal $principal -Settings $settings | Out-Null
    $ownership.CreatedResources.Add([ordered]@{ type = "scheduled_task"; name = $TaskName }) | Out-Null
    Assert-LastExitCode "scheduled task registration"
    if ($coldStage) {
        Assert-ColdStageTaskReadback -TaskName $TaskName
    }

    Invoke-SimulatedFailure -Stage "AfterTask"

    Invoke-SimulatedFailure -Stage "BeforeManifest"
    Assert-InstallManifestWritable -Ownership $ownership -ManifestPath $manifestPath
    Register-IntendedFile -Ownership $ownership -Path $manifestPath

    $firewallRules = @()
    if (-not $SkipFirewall) {
        $firewallRules = @(
            [ordered]@{
                name = $FirewallRuleName
                displayName = $FirewallRuleDisplayName
                createdByInstall = $true
            }
        )
    }
    $manifestObject = [ordered]@{
        manifestVersion = 2
        installRoot = $InstallRoot
        task = [ordered]@{
            name = $TaskName
            coldStage = $coldStage
            enabled = (-not $coldStage)
            action = [ordered]@{
                executable = $hubExe
                arguments = $argList
                workingDirectory = $InstallRoot
            }
            principal = [ordered]@{
                userId = $env:USERNAME
                logonType = "Interactive"
                runLevel = "Limited"
            }
        }
        firewallRules = $firewallRules
        bindHost = $tailscaleIp
        port = $Port
        installedAt = (Get-Date).ToUniversalTime().ToString("o")
        fixtureInstall = [bool]$FixtureInstall
        wheelhouseDir = $WheelhouseDir
        requirementsPath = $RequirementsPath
    }
    $manifest = ($manifestObject | ConvertTo-Json -Depth 6)
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($manifestPath, $manifest, $utf8NoBom)
    Mark-ProvenCreatedFile -Ownership $ownership -Path $manifestPath

    if (-not $SkipTaskStart) {
        Start-ScheduledTask -TaskName $TaskName
        Assert-LastExitCode "scheduled task start"
    }
} catch {
    $installFailed = $true
    $failureReason = $_.Exception.Message
    $fixtureRollbackLock = $null
    if ($FixtureSimulateRollbackQuarantine -and $FixtureInstall) {
        if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
            New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null
        }
        $probe = Join-Path $InstallRoot ".rollback-quarantine-probe"
        $fixtureRollbackLock = [System.IO.File]::Open($probe, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        Register-CreatedFile -Ownership $ownership -Path $probe
    }
    Invoke-Rollback -Ownership $ownership -InstallRoot $InstallRoot -TaskName $TaskName `
        -RuleInternal $FirewallRuleName -RuleDisplay $FirewallRuleDisplayName -Reason $failureReason
    if ($fixtureRollbackLock) {
        $fixtureRollbackLock.Dispose()
        $fixtureRollbackLock = $null
    }
    throw
}

Write-Output "DeskPilot target installed."
Write-Output "Install root: $InstallRoot"
Write-Output "Bind address: $tailscaleIp`:$Port"
Write-Output "Token file ACL: owner-only (token value is not displayed)."
Write-Output "Scheduled task: $TaskName (At log on, Interactive, Limited, ExecutionTimeLimit unlimited, user $env:USERNAME)"