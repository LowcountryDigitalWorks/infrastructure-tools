#Requires -Version 5.1
param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [Parameter(Mandatory = $true)][string]$WheelhouseDir,
    [Parameter(Mandatory = $true)][string]$RequirementsPath,
    [Parameter(Mandatory = $true)][string]$ScratchRoot,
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

function Invoke-InstallerExpectingFailure {
    param([scriptblock]$Invoke)
    $failed = $false
    try {
        & $Invoke
    } catch {
        $failed = $true
    }
    if (-not $failed -and $LASTEXITCODE -eq 0) {
        throw "expected installer failure"
    }
}

Expect "missing wheelhouse fails before venv" {
    $root = New-FixtureRoot "bad-missing-wh"
    $bad = Join-Path $root "nope"
    Invoke-InstallerExpectingFailure {
        & $Installer -WheelhouseDir $bad -RequirementsPath $RequirementsPath `
            -InstallRoot $root -FixtureInstall -SkipFirewall -SkipTaskStart 2>&1 | Out-Null
    }
    if (Test-Path (Join-Path $root ".venv")) { throw "venv created despite bad wheelhouse" }
}

Expect "tampered wheel hash fails closed" {
    $root = New-FixtureRoot "bad-hash"
    $localWheels = Join-Path $root "wheels"
    Copy-Item -LiteralPath $WheelhouseDir -Destination $localWheels -Recurse
    $localReq = Join-Path $root "requirements-offline.txt"
    Copy-Item -LiteralPath $RequirementsPath -Destination $localReq
    $wheel = Get-ChildItem -LiteralPath $localWheels -Filter "*.whl" -File | Select-Object -First 1
    Add-Content -LiteralPath $wheel.FullName -Value " " -NoNewline -Encoding Ascii
    Invoke-InstallerExpectingFailure {
        & $Installer -WheelhouseDir $localWheels -RequirementsPath $localReq `
            -InstallRoot $root -FixtureInstall -SkipFirewall -SkipTaskStart 2>&1 | Out-Null
    }
    if (Test-Path (Join-Path $root ".venv")) { throw "venv left after tampered manifest" }
}

Expect "rollback after mid-install removes artifacts" {
    $root = New-FixtureRoot "rollback-mid"
    $sibling = Join-Path $root "pilot-keep.txt"
    Set-Content -LiteralPath $sibling -Value "keep" -Encoding UTF8
    Invoke-InstallerExpectingFailure {
        & $Installer -WheelhouseDir $WheelhouseDir -RequirementsPath $RequirementsPath `
            -InstallRoot $root -FixtureInstall -SkipFirewall -SkipTaskStart `
            -SimulateFailureStage AfterInitTarget 2>&1 | Out-Null
    }
    if (-not (Test-Path -LiteralPath $sibling)) { throw "pre-existing sibling removed" }
    if (Test-Path (Join-Path $root ".venv")) { throw "venv not rolled back" }
    if (Test-Path (Join-Path $root "target")) { throw "target dir not rolled back" }
    $report = Join-Path $root "install-rollback-report.json"
    if (-not (Test-Path -LiteralPath $report)) { throw "rollback report missing" }
}

Expect "locked path rollback records ambiguous quarantine state" {
    $root = New-FixtureRoot "rollback-locked"
    Invoke-InstallerExpectingFailure {
        & $Installer -WheelhouseDir $WheelhouseDir -RequirementsPath $RequirementsPath `
            -InstallRoot $root -FixtureInstall -SkipFirewall -SkipTaskStart `
            -SimulateFailureStage AfterInitTarget -FixtureSimulateRollbackQuarantine 2>&1 | Out-Null
    }
    $reportPath = Join-Path $root "install-rollback-report.json"
    if (-not (Test-Path -LiteralPath $reportPath)) { throw "rollback report missing" }
    $report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
    $remaining = @($report.remaining)
    if (-not $report.ambiguous) { throw "expected ambiguous rollback state" }
    if ($remaining.Count -lt 1) { throw "expected remaining entries" }
}

Expect "immediate re-run after rollback succeeds" {
    $root = New-FixtureRoot "rerun-clean"
    Invoke-InstallerExpectingFailure {
        & $Installer -WheelhouseDir $WheelhouseDir -RequirementsPath $RequirementsPath `
            -InstallRoot $root -FixtureInstall -SkipFirewall -SkipTaskStart `
            -SimulateFailureStage AfterInitTarget 2>&1 | Out-Null
    }
    & $Installer -WheelhouseDir $WheelhouseDir -RequirementsPath $RequirementsPath `
        -InstallRoot $root -FixtureInstall -SkipFirewall -SkipTaskStart -BindHost $FixtureBindHost 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "second run failed" }
    if (-not (Test-Path (Join-Path $root ".venv\Scripts\deskpilot-hub.exe"))) { throw "hub exe missing" }
}

Write-Output "TOTAL $completed/5"