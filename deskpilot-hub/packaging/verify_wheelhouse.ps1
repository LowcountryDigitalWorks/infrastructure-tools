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

& python - $wheels $PSScriptRoot @'
import importlib.util
import sys
from pathlib import Path

wheels_dir = Path(sys.argv[1])
build_script = Path(sys.argv[2]) / "build_wheelhouse.py"
spec = importlib.util.spec_from_file_location("deskpilot_build_wheelhouse", build_script)
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
whl = module.find_deskpilot_hub_wheel(wheels_dir)
module.assert_deskpilot_hub_wheel_includes_static(whl)
'@
if ($LASTEXITCODE -ne 0) { throw "wheel static asset check failed" }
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
    & $venvPython -c @"
import importlib.resources as resources
for name in ('hub.css', 'hub.js', 'webauthn.js'):
    path = resources.files('deskpilot_hub').joinpath('static', name)
    if not path.is_file():
        raise SystemExit(f'installed package missing static/{name}')
"@
    if ($LASTEXITCODE -ne 0) { throw "installed static asset check failed" }
    Write-Output "Offline hash-pinned wheelhouse verified for $WheelhouseRoot"
} finally {
    if (Test-Path -LiteralPath $venv) {
        Remove-Item -LiteralPath $venv -Recurse -Force -ErrorAction SilentlyContinue
    }
}