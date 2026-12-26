#Requires -Version 5.1
param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [Parameter(Mandatory = $true)][string]$Uninstaller,
    [Parameter(Mandatory = $true)][string]$WheelhouseDir,
    [Parameter(Mandatory = $true)][string]$RequirementsPath,
    [Parameter(Mandatory = $true)][string]$ScratchRoot,
    [string]$SourceRoot = "",
    [string]$FixtureBindHost = "100.64.0.42"
)

$ErrorActionPreference = "Stop"
$completed = 0

function Expect {
    param([string]$Label, [scriptblock]$Body)
    try { & $Body } catch {
        throw "$Label failed: $($_.Exception.Message)"
    }
    $script:completed++
    Write-Output "PASS $Label"
}

function New-FixtureRoot {
    param([string]$Name)
    $root = Join-Path $ScratchRoot $Name
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    return $root
}

function Invoke-Install {
    param(
        [string]$InstallRoot,
        [hashtable]$Extra = @{}
    )
    $params = @{
        WheelhouseDir    = $WheelhouseDir
        RequirementsPath = $RequirementsPath
        InstallRoot      = $InstallRoot
        FixtureInstall   = $true
        BindHost         = $FixtureBindHost
    }
    if ($SourceRoot) { $params.SourceRoot = $SourceRoot }
    foreach ($key in $Extra.Keys) { $params[$key] = $Extra[$key] }
    & $Installer @params 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "installer exited $LASTEXITCODE" }
}

function Invoke-InstallExpectFailure {
    param([string]$InstallRoot, [hashtable]$Extra = @{})
    $failed = $false
    try {
        Invoke-Install -InstallRoot $InstallRoot -Extra $Extra
    } catch { $failed = $true }
    if (-not $failed) { throw "expected install failure" }
}

function Invoke-Uninstall {
    param([string]$InstallRoot, [switch]$KeepConfig)
    $params = @{ InstallRoot = $InstallRoot }
    if ($KeepConfig) { $params.KeepConfig = $true }
    try {
        & $Uninstaller @params 2>&1 | Out-Null
        if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) {
            return $false
        }
        return $true
    } catch {
        return $false
    }
}

function Invoke-UninstallExpectRefusal {
    param([string]$InstallRoot)
    $ok = Invoke-Uninstall -InstallRoot $InstallRoot
    if ($ok) { throw "expected uninstall refusal" }
}

Expect "no-firewall install uninstall preserves unrelated firewall rule" {
    $root = New-FixtureRoot "fic-firewall-decoy"
    $decoyName = "LDW-DeskPilot-Fictional-Decoy-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
    New-NetFirewallRule -Name $decoyName -DisplayName "Fictional decoy" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 47999 | Out-Null
    try {
        Invoke-Install -InstallRoot $root -Extra @{ SkipFirewall = $true; SkipTaskStart = $true }
        $manifest = Get-Content (Join-Path $root "install-manifest.json") -Raw | ConvertFrom-Json
        if (@($manifest.firewallRules).Count -gt 0) { throw "firewall rules recorded when skipped" }
        if (Get-NetFirewallRule -Name $decoyName -ErrorAction SilentlyContinue | Select-Object -First 1) {
            # decoy present mid-test
        } else { throw "decoy missing before uninstall" }
        if (-not (Invoke-Uninstall -InstallRoot $root)) { throw "uninstall failed" }
        if (-not (Get-NetFirewallRule -Name $decoyName -ErrorAction SilentlyContinue)) { throw "decoy removed" }
    } finally {
        Get-NetFirewallRule -Name $decoyName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }
}

Expect "missing manifest uninstall makes zero changes and refuses" {
    $root = New-FixtureRoot "fic-no-manifest"
    $marker = Join-Path $root "keep.txt"
    Set-Content -LiteralPath $marker -Value "stay" -Encoding UTF8
    Invoke-UninstallExpectRefusal -InstallRoot $root
    if (-not (Test-Path -LiteralPath $marker)) { throw "marker removed" }
}

Expect "malformed manifest uninstall refuses cleanly" {
    $root = New-FixtureRoot "fic-bad-manifest"
    Set-Content -LiteralPath (Join-Path $root "install-manifest.json") -Value "{not-json" -Encoding UTF8
    Invoke-UninstallExpectRefusal -InstallRoot $root
    if (-not (Test-Path (Join-Path $root "install-manifest.json"))) { throw "manifest removed" }
}

Expect "stale manifest version refuses cleanly" {
    $root = New-FixtureRoot "fic-stale-manifest"
    $stale = @{ manifestVersion = 1; installRoot = $root; taskName = "x" } | ConvertTo-Json
    Set-Content -LiteralPath (Join-Path $root "install-manifest.json") -Value $stale -Encoding UTF8
    Invoke-UninstallExpectRefusal -InstallRoot $root
}

Expect "task ownership mismatch refuses without removing task" {
    $root = New-FixtureRoot "fic-task-mismatch"
    Invoke-Install -InstallRoot $root -Extra @{ SkipFirewall = $true; SkipTaskStart = $true }
    $manifestPath = Join-Path $root "install-manifest.json"
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $taskName = [string]$manifest.task.name
    $manifest.task.action.executable = "C:\fictional\wrong.exe"
    ($manifest | ConvertTo-Json -Depth 8) | Set-Content -LiteralPath $manifestPath -Encoding UTF8
    Invoke-UninstallExpectRefusal -InstallRoot $root
    if (-not (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)) { throw "task removed on refusal" }
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    Remove-Item -LiteralPath $root -Recurse -Force
}

Expect "manifest install root mismatch refuses" {
    $root = New-FixtureRoot "fic-root-mismatch"
    Invoke-Install -InstallRoot $root -Extra @{ SkipFirewall = $true; SkipTaskStart = $true }
    $other = Join-Path $ScratchRoot "fic-root-mismatch-other"
    Invoke-UninstallExpectRefusal -InstallRoot $other
    Invoke-Uninstall -InstallRoot $root | Out-Null
}

Expect "reparse-point install root refuses uninstall" {
    $base = New-FixtureRoot "fic-reparse-base"
    $target = Join-Path $base "real"
    New-Item -ItemType Directory -Path $target -Force | Out-Null
    $junction = Join-Path $base "current"
    cmd /c mklink /J "$junction" "$target" | Out-Null
    Invoke-Install -InstallRoot $target -Extra @{ SkipFirewall = $true; SkipTaskStart = $true }
    Invoke-UninstallExpectRefusal -InstallRoot $junction
    Invoke-Uninstall -InstallRoot $target | Out-Null
}

Expect "unrelated sibling directory preserved on uninstall" {
    $root = New-FixtureRoot "fic-sibling"
    $sibling = Join-Path (Split-Path $root -Parent) "fic-sibling-neighbor"
    New-Item -ItemType Directory -Path $sibling -Force | Out-Null
  Set-Content -LiteralPath (Join-Path $sibling "neighbor.txt") -Value "n" -Encoding UTF8
    try {
        Invoke-Install -InstallRoot $root -Extra @{ SkipFirewall = $true; SkipTaskStart = $true }
        if (-not (Invoke-Uninstall -InstallRoot $root)) { throw "uninstall failed" }
        if (-not (Test-Path -LiteralPath $sibling)) { throw "sibling removed" }
    } finally {
        Remove-Item -LiteralPath $sibling -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Expect "incumbent scheduled task preserved across install and uninstall" {
    $root = New-FixtureRoot "fic-incumbent-task"
    $incumbent = "LDW-DeskPilot-Fictional-Incumbent-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
    $action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c exit 0"
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddDays(1)
    Register-ScheduledTask -TaskName $incumbent -Action $action -Trigger $trigger -Force | Out-Null
    try {
        Invoke-Install -InstallRoot $root -Extra @{ SkipFirewall = $true; SkipTaskStart = $true }
        if (-not (Get-ScheduledTask -TaskName $incumbent -ErrorAction SilentlyContinue)) { throw "incumbent missing after install" }
        if (-not (Invoke-Uninstall -InstallRoot $root)) { throw "uninstall failed" }
        if (-not (Get-ScheduledTask -TaskName $incumbent -ErrorAction SilentlyContinue)) { throw "incumbent removed" }
    } finally {
        Unregister-ScheduledTask -TaskName $incumbent -Confirm:$false -ErrorAction SilentlyContinue
    }
}

Expect "cold-staged install registers disabled task across logon trigger" {
    $root = New-FixtureRoot "fic-cold-stage"
    Invoke-Install -InstallRoot $root -Extra @{ SkipFirewall = $true; SkipTaskStart = $true }
    $manifest = Get-Content (Join-Path $root "install-manifest.json") -Raw | ConvertFrom-Json
    if (-not $manifest.task.coldStage) { throw "coldStage not recorded" }
    if ($manifest.task.enabled) { throw "task marked enabled during cold stage" }
    $taskName = [string]$manifest.task.name
    $state = (Get-ScheduledTask -TaskName $taskName).State
    if ($state -ne "Disabled") { throw "expected Disabled task state, got $state" }
    Invoke-Uninstall -InstallRoot $root | Out-Null
}

Expect "approved cold activation enables and starts fixture task" {
    $root = New-FixtureRoot "fic-cold-activate"
    Invoke-Install -InstallRoot $root -Extra @{ SkipFirewall = $true; SkipTaskStart = $true }
    $manifest = Get-Content (Join-Path $root "install-manifest.json") -Raw | ConvertFrom-Json
    $taskName = [string]$manifest.task.name
    Enable-ScheduledTask -TaskName $taskName | Out-Null
    Start-ScheduledTask -TaskName $taskName
    Start-Sleep -Seconds 2
    $state = (Get-ScheduledTask -TaskName $taskName).State
    if ($state -eq "Disabled") { throw "task still disabled after activation" }
    Invoke-Uninstall -InstallRoot $root | Out-Null
}

function Assert-OwnedTaskRolledBack {
    param(
        [string]$InstallRoot,
        [string]$OwnedTaskName,
        [string]$IncumbentTaskName
    )
    if (Get-ScheduledTask -TaskName $OwnedTaskName -ErrorAction SilentlyContinue) {
        throw "owned scheduled task still registered after rollback"
    }
    if (-not (Get-ScheduledTask -TaskName $IncumbentTaskName -ErrorAction SilentlyContinue)) {
        throw "incumbent scheduled task removed during owned-task rollback"
    }
    $reportPath = Join-Path $InstallRoot "install-rollback-report.json"
    if (-not (Test-Path -LiteralPath $reportPath)) { throw "install-rollback-report.json missing" }
    $report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
  $removed = (@($report.removed) | ForEach-Object { "$_" }) -join "`n"
    if ($removed -notmatch [regex]::Escape("task:$OwnedTaskName")) {
        throw "rollback report did not record owned task removal"
    }
    if (@($report.remaining).Count -gt 0) {
        if (-not $report.ambiguous) { throw "remaining resources require ambiguous=true on rollback report" }
    }
}

Expect "cold readback throw rolls back owned task and preserves incumbent" {
    $root = New-FixtureRoot "fic-cold-readback-throw"
    $incumbent = "LDW-DeskPilot-Fictional-ReadbackInc-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
    $owned = "LDW-DeskPilot-Fictional-Owned-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
    $action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c exit 0"
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddDays(1)
    Register-ScheduledTask -TaskName $incumbent -Action $action -Trigger $trigger -Force | Out-Null
    try {
        $failed = $false
        try {
            $params = @{
                WheelhouseDir                 = $WheelhouseDir
                RequirementsPath              = $RequirementsPath
                InstallRoot                   = $root
                FixtureInstall                = $true
                SkipFirewall                  = $true
                SkipTaskStart                 = $true
                BindHost                      = $FixtureBindHost
                TaskName                      = $owned
                FixtureColdTaskReadbackThrow  = $true
            }
            if ($SourceRoot) { $params.SourceRoot = $SourceRoot }
            & $Installer @params 2>&1 | Out-Null
        } catch {
            $failed = $true
        }
        if (-not $failed -and $LASTEXITCODE -eq 0) { throw "expected installer failure on readback throw" }
        Assert-OwnedTaskRolledBack -InstallRoot $root -OwnedTaskName $owned -IncumbentTaskName $incumbent
    } finally {
        Unregister-ScheduledTask -TaskName $incumbent -Confirm:$false -ErrorAction SilentlyContinue
    }
}

Expect "cold non-Disabled readback rolls back owned task and preserves incumbent" {
    $root = New-FixtureRoot "fic-cold-readback-state"
    $incumbent = "LDW-DeskPilot-Fictional-ReadbackInc2-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
    $owned = "LDW-DeskPilot-Fictional-Owned2-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
    $action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c exit 0"
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddDays(1)
    Register-ScheduledTask -TaskName $incumbent -Action $action -Trigger $trigger -Force | Out-Null
    try {
        $failed = $false
        try {
            $params = @{
                WheelhouseDir                  = $WheelhouseDir
                RequirementsPath               = $RequirementsPath
                InstallRoot                    = $root
                FixtureInstall                 = $true
                SkipFirewall                   = $true
                SkipTaskStart                  = $true
                BindHost                       = $FixtureBindHost
                TaskName                       = $owned
                FixtureColdTaskReadbackState   = "Ready"
            }
            if ($SourceRoot) { $params.SourceRoot = $SourceRoot }
            & $Installer @params 2>&1 | Out-Null
        } catch {
            $failed = $true
        }
        if (-not $failed -and $LASTEXITCODE -eq 0) { throw "expected installer failure on non-Disabled readback" }
        Assert-OwnedTaskRolledBack -InstallRoot $root -OwnedTaskName $owned -IncumbentTaskName $incumbent
    } finally {
        Unregister-ScheduledTask -TaskName $incumbent -Confirm:$false -ErrorAction SilentlyContinue
    }
}

Expect "induced install failure preserves sibling and decoy resources" {
    $root = New-FixtureRoot "fic-induced-fail"
    $sibling = Join-Path $root "pilot-keep.dat"
    Set-Content -LiteralPath $sibling -Value "keep" -Encoding UTF8
    $decoyName = "LDW-DeskPilot-Fictional-Fail-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
    New-NetFirewallRule -Name $decoyName -DisplayName "Fictional fail decoy" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 47998 | Out-Null
    try {
        Invoke-InstallExpectFailure -InstallRoot $root -Extra @{
            SkipFirewall          = $true
            SkipTaskStart         = $true
            SimulateFailureStage  = "AfterInitTarget"
        }
        if (-not (Test-Path -LiteralPath $sibling)) { throw "sibling removed on failure" }
        if (-not (Get-NetFirewallRule -Name $decoyName -ErrorAction SilentlyContinue)) { throw "decoy removed" }
    } finally {
        Get-NetFirewallRule -Name $decoyName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }
}

Write-Output "TOTAL $completed/14"