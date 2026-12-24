#Requires -Version 5.1
param(
    [string]$WheelhouseRoot = ""
)

$ErrorActionPreference = "Stop"
if (-not $WheelhouseRoot) {
    $plat = & python -c "import sys; print(sys.platform)"
    $WheelhouseRoot = Join-Path $PSScriptRoot "wheelhouse-output\$plat"
}
$req = Join-Path $WheelhouseRoot "requirements-offline.txt"
$wheels = Join-Path $WheelhouseRoot "wheels"
if (-not (Test-Path -LiteralPath $req)) {
    throw "Missing requirements-offline.txt under $WheelhouseRoot. Run packaging/build_wheelhouse.py first."
}
$installer = (Resolve-Path (Join-Path $PSScriptRoot "..\deploy\windows\install-deskpilot-target.ps1")).Path
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($installer, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { throw "Installer parse failed" }
foreach ($name in @(
        'Get-Sha256HexOfFile', 'Get-WheelPrefixFromDist', 'Find-WheelForRequirement', 'Test-OfflineWheelhouseManifest')) {
    $found = @($ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
        }, $true))
    if ($found.Count -ne 1) { throw "Missing installer function $name" }
    . ([scriptblock]::Create($found[0].Extent.Text))
}
Test-OfflineWheelhouseManifest -WheelhouseDir $wheels -RequirementsPath $req

$venv = Join-Path $env:TEMP ("deskpilot-wheel-verify-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $venv -Force | Out-Null
try {
    $py = (Get-Command python -ErrorAction Stop).Source
    & $py -m venv $venv
    if ($LASTEXITCODE -ne 0) { throw "venv creation failed" }
    $venvPython = Join-Path $venv "Scripts\python.exe"
    $pipArgs = @(
        "-m", "pip", "install", "--no-index", "--find-links", $wheels,
        "--only-binary=:all:", "--require-hashes", "-r", $req
    )
    & $venvPython @pipArgs
    if ($LASTEXITCODE -ne 0) { throw "offline pip install failed" }
    Write-Output "Offline hash-pinned wheelhouse verified for $WheelhouseRoot"
} finally {
    if (Test-Path -LiteralPath $venv) {
        Remove-Item -LiteralPath $venv -Recurse -Force -ErrorAction SilentlyContinue
    }
}