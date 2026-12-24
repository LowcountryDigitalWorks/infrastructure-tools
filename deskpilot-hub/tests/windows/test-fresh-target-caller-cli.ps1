#Requires -Version 5.1
# Cross-language integration test for the actual reviewed CLI executable.
# Only the local fresh-storage caller functions are evaluated; no installer,
# target server, Windows task, firewall, network, or existing host config.
param([Parameter(Mandatory=$true)][string]$HubExe,
      [Parameter(Mandatory=$true)][string]$Scratch)
$ErrorActionPreference = "Stop"
$source = Join-Path $PSScriptRoot "../../deploy/windows/install-deskpilot-target.ps1"
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) { throw "Installer syntax parse failed" }
foreach ($name in @("Invoke-DeskPilotNative","Initialize-DeskPilotFreshTarget")) {
    $found = @($ast.FindAll({param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    },$false))
    if ($found.Count -ne 1) { throw "Expected a single caller function" }
    . ([scriptblock]::Create($found[0].Extent.Text))
}
if (@(Get-ChildItem -LiteralPath $Scratch -Force).Count -ne 0) { throw "Scratch root must be empty" }
$count = 0
foreach ($case in @("fresh","occupied","missing-parent","split")) {
    $parent = Join-Path $Scratch $case
    if ($case -ne "missing-parent") { New-Item -ItemType Directory -Path $parent | Out-Null }
    if ($case -ne "missing-parent") {
        if ($IsLinux -or $IsMacOS) {
            & chmod 700 $parent
            if ($LASTEXITCODE -ne 0) { throw "Private fixture setup failed" }
        } else {
            $env:PYTHONPATH = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
            $code = "from pathlib import Path; from deskpilot_hub.crypto_util import chmod_private_dir; chmod_private_dir(Path(r'$parent'))"
            python -c $code
            if ($LASTEXITCODE -ne 0) { throw "Private fixture setup failed" }
        }
    }
    $config = Join-Path $parent "target"
    $sandbox = Join-Path $config "sandbox"
    $token = Join-Path $config "token"
    if ($case -eq "split") { $token = Join-Path $parent "outside-token" }
    if ($case -eq "occupied") {
        New-Item -ItemType Directory -Path $config | Out-Null
        Set-Content -LiteralPath (Join-Path $config "sentinel") -Value "synthetic-preserve"
    }
    $accepted = $false
    try {
        Initialize-DeskPilotFreshTarget -HubExe $HubExe -ConfigDir $config -SandboxDir $sandbox -TokenFile $token
        $accepted = $true
    } catch {
        if ($case -eq "fresh") { throw }
    }
    if ($accepted -ne ($case -eq "fresh")) { throw "Unexpected result: $case" }
    if ($case -eq "fresh") {
        if (-not (Test-Path -LiteralPath $token -PathType Leaf)) { throw "Missing token fixture" }
        if (-not (Test-Path -LiteralPath $sandbox -PathType Container)) { throw "Missing sandbox fixture" }
        if (-not (Test-Path -LiteralPath (Join-Path $config "target.json") -PathType Leaf)) { throw "Missing target metadata fixture" }
    } elseif ($case -eq "occupied") {
        if ((Get-Content -LiteralPath (Join-Path $config "sentinel")) -ne "synthetic-preserve" -or
            @(Get-ChildItem -LiteralPath $config -Force).Count -ne 1) { throw "Occupied fixture changed" }
    } elseif ($case -eq "missing-parent") {
        if (Test-Path -LiteralPath $parent) { throw "Missing parent was created" }
    } else {
        if ((Test-Path -LiteralPath $config) -or (Test-Path -LiteralPath $token)) { throw "Split layout mutated" }
    }
    $count++
    Write-Output "PASS real CLI $case"
}
Write-Output "$count/4 real CLI integration cases passed; no token bytes displayed"