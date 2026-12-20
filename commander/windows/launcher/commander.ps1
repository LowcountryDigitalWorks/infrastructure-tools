#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$env:PYTHONDONTWRITEBYTECODE = '1'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = Join-Path $root 'current\venv\Scripts\python.exe'
$entry = Join-Path $root 'current\runtime\commander_stdio_mcp.py'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw 'COMMANDER_PYTHON_MISSING'
}
if (-not (Test-Path -LiteralPath $entry -PathType Leaf)) {
    throw 'COMMANDER_ENTRYPOINT_MISSING'
}
& $python $entry @args
exit $LASTEXITCODE
