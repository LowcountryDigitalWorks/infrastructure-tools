#Requires -Version 5.1
# Read only the two functions from the candidate's AST. Never invoke the installer.
# -FixtureExe is a fictional native executable that implements the test contract.
param([Parameter(Mandatory=$true)][string]$FixtureExe,
      [Parameter(Mandatory=$true)][string]$Scratch)
$ErrorActionPreference = "Stop"
$source = Join-Path $PSScriptRoot "../../deploy/windows/install-deskpilot-target.ps1"
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw "Installer syntax parse failed." }
foreach ($name in @("Invoke-DeskPilotNative", "Initialize-DeskPilotFreshTarget")) {
    $found = @($ast.FindAll({ param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $false))
    if ($found.Count -ne 1) { throw "Expected one function definition." }
    . ([scriptblock]::Create($found[0].Extent.Text))
}
$passed = 0
$env:DESKPILOT_SYNTHETIC_FIXTURE = "1"
foreach ($variant in @("success", "nonzero", "empty", "multiline", "malformed", "wrongstate", "wrongpath", "extra", "missing", "wrongtype", "array", "wrongcase", "occupied")) {
    $parent = Join-Path $Scratch $variant
    New-Item -ItemType Directory -Path $parent | Out-Null
    $root = Join-Path $parent "target"
    $sand = Join-Path $root "sandbox"
    $token = Join-Path $root "token"
    $marker = Join-Path $parent "fixture-called"
    $env:DESKPILOT_SYNTHETIC_VARIANT = $variant
    $env:DESKPILOT_SYNTHETIC_MARKER = $marker
    if ($variant -eq "occupied") { New-Item -ItemType Directory -Path $root | Out-Null }
    $accepted = $false
    try {
        Initialize-DeskPilotFreshTarget -HubExe $FixtureExe -ConfigDir $root -SandboxDir $sand -TokenFile $token
        $accepted = $true
    } catch {
        if ($variant -eq "success") { throw }
    }
    if ($accepted -ne ($variant -eq "success")) { throw "Unexpected outcome: $variant" }
    if ((Test-Path -LiteralPath $marker) -ne ($variant -ne "occupied")) { throw "Unexpected fixture call: $variant" }
    if ($variant -eq "occupied" -and @(Get-ChildItem -LiteralPath $root -Force).Count -ne 0) {
        throw "Occupied target was mutated."
    }
    $passed += 1
    Write-Output "PASS $variant"
}
Write-Output "$passed/13 fixture cases passed; no installer, task, firewall or network operation."