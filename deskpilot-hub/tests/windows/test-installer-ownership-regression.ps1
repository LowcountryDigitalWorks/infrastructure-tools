#Requires -Version 5.1
param(
    [Parameter(Mandatory = $true)][string]$Installer,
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

function Invoke-InstallerExpectingFailure {
    param([scriptblock]$Invoke)
    $failed = $false
    $msg = ""
    try {
        & $Invoke
    } catch {
        $failed = $true
        $msg = $_.Exception.Message
    }
    if (-not $failed -and $LASTEXITCODE -eq 0) {
        throw "expected installer failure"
    }
    return $msg
}

function Invoke-FixtureInstall {
    param(
        [string]$InstallRoot,
        [string]$Stage = "",
        [switch]$ExpectFailure
    )
    $failed = $false
    try {
        $params = @{
            WheelhouseDir    = $WheelhouseDir
            RequirementsPath = $RequirementsPath
            InstallRoot      = $InstallRoot
            FixtureInstall   = $true
            SkipFirewall     = $true
            SkipTaskStart    = $true
            BindHost         = $FixtureBindHost
        }
        if ($SourceRoot) { $params.SourceRoot = $SourceRoot }
        if ($Stage) { $params.SimulateFailureStage = $Stage }
        & $Installer @params 2>&1 | Out-Null
    } catch {
        $failed = $true
    }
    if ($ExpectFailure) {
        if (-not $failed -and $LASTEXITCODE -eq 0) {
            throw "expected installer failure"
        }
        return
    }
    if ($failed) { throw "installer failed" }
    if ($LASTEXITCODE -ne 0) { throw "installer exited $LASTEXITCODE" }
}

Expect "DuringVenv failure rolls back unproven venv and retry succeeds" {
    $root = New-FixtureRoot "own-during-venv"
    $sibling = Join-Path $root "keep-me.txt"
    Set-Content -LiteralPath $sibling -Value "keep" -Encoding UTF8
    Invoke-FixtureInstall -InstallRoot $root -Stage "DuringVenv" -ExpectFailure
    if (-not (Test-Path -LiteralPath $sibling)) { throw "pre-existing sibling removed" }
    if (Test-Path (Join-Path $root ".venv")) { throw "partial venv not rolled back" }
    $report = Join-Path $root "install-rollback-report.json"
    if (-not (Test-Path -LiteralPath $report)) { throw "rollback report missing" }
    $raw = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
    $removed = @($raw.removed)
    $removedText = ($removed | ForEach-Object { "$_" }) -join "`n"
    if ($removedText -notmatch "unproven-intended-path") { throw "expected unproven venv cleanup in report" }
    Invoke-FixtureInstall -InstallRoot $root
    if (-not (Test-Path (Join-Path $root ".venv\Scripts\deskpilot-hub.exe"))) { throw "retry missing hub exe" }
}

Expect "DuringTokenBundle failure rolls back token bundle without touching siblings" {
    $root = New-FixtureRoot "own-during-token"
    $sibling = Join-Path $root "pilot-preexist.dat"
    Set-Content -LiteralPath $sibling -Value "pre" -Encoding UTF8
    Invoke-FixtureInstall -InstallRoot $root -Stage "DuringTokenBundle" -ExpectFailure
    if (-not (Test-Path -LiteralPath $sibling)) { throw "pre-existing sibling removed" }
    if (Test-Path (Join-Path $root "target")) { throw "target dir not rolled back" }
    if (Test-Path (Join-Path $root ".venv")) { throw "venv not rolled back after token-bundle failure" }
    $report = Join-Path $root "install-rollback-report.json"
    if (-not (Test-Path -LiteralPath $report)) { throw "rollback report missing" }
    Invoke-FixtureInstall -InstallRoot $root
    if (-not (Test-Path (Join-Path $root "target\token"))) { throw "retry missing token bundle" }
}

Expect "pre-existing install-manifest refused verbatim" {
    $root = New-FixtureRoot "own-manifest"
    $manifest = Join-Path $root "install-manifest.json"
    $payload = '{"version":1,"marker":"preserve-me"}'
    Set-Content -LiteralPath $manifest -Value $payload -Encoding UTF8 -NoNewline
    $msg = Invoke-InstallerExpectingFailure {
        $invokeArgs = @{
            WheelhouseDir    = $WheelhouseDir
            RequirementsPath = $RequirementsPath
            InstallRoot      = $root
            FixtureInstall   = $true
            SkipFirewall     = $true
            SkipTaskStart    = $true
        }
        if ($SourceRoot) { $invokeArgs.SourceRoot = $SourceRoot }
        & $Installer @invokeArgs 2>&1 | Out-Null
    }
    if ($msg -notmatch "EXISTING_INSTALL_MANIFEST") { throw "expected EXISTING_INSTALL_MANIFEST, got: $msg" }
    $after = Get-Content -LiteralPath $manifest -Raw
    if ($after -ne $payload) { throw "manifest content changed" }
    if (Test-Path (Join-Path $root ".venv")) { throw "install mutated tree despite manifest refusal" }
}

Write-Output "TOTAL $completed/3"