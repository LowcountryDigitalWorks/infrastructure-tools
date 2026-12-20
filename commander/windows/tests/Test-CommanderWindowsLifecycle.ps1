#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BundleV1,
    [Parameter(Mandatory)][string]$BundleV2,
    [string]$WorkRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($WorkRoot)) {
    $WorkRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('ldw-commander-lifecycle-' + [guid]::NewGuid().ToString('N'))
}
$WorkRoot = [System.IO.Path]::GetFullPath($WorkRoot)
$installRoot = Join-Path $WorkRoot 'install'
$sentinelDir = Join-Path $WorkRoot 'unrelated'
$sentinel = Join-Path $sentinelDir 'keep.txt'
New-Item -ItemType Directory -Path $WorkRoot -Force | Out-Null
New-Item -ItemType Directory -Path $sentinelDir -Force | Out-Null
Set-Content -LiteralPath $sentinel -Value 'do-not-delete' -Encoding ASCII

$scripts = Join-Path $PSScriptRoot '..\scripts'
$scripts = [System.IO.Path]::GetFullPath($scripts)

function Invoke-CommanderScript {
    param(
        [Parameter(Mandatory)][string]$Name,
        [hashtable]$Arguments
    )
    $path = Join-Path $scripts $Name
    & $path @Arguments
    if (-not $?) {
        throw "COMMANDER_SCRIPT_FAILED:$Name"
    }
}

try {
    Invoke-CommanderScript -Name 'Install-Commander.ps1' -Arguments @{
        BundleZip   = $BundleV1
        InstallRoot = $installRoot
    }
    if (-not (Test-Path -LiteralPath (Join-Path $installRoot 'commander.cmd') -PathType Leaf)) {
        throw 'LIFECYCLE_LAUNCHER_MISSING'
    }
    Invoke-CommanderScript -Name 'Verify-Commander.ps1' -Arguments @{ InstallRoot = $installRoot }

    Invoke-CommanderScript -Name 'Update-Commander.ps1' -Arguments @{
        BundleZip   = $BundleV2
        InstallRoot = $installRoot
    }
    $state = Get-Content -LiteralPath (Join-Path $installRoot 'state.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    if ([string]::IsNullOrWhiteSpace([string]$state.previousVersion)) {
        throw 'LIFECYCLE_PREVIOUS_VERSION_MISSING'
    }
    Invoke-CommanderScript -Name 'Verify-Commander.ps1' -Arguments @{ InstallRoot = $installRoot }

    Invoke-CommanderScript -Name 'Rollback-Commander.ps1' -Arguments @{ InstallRoot = $installRoot }
    Invoke-CommanderScript -Name 'Verify-Commander.ps1' -Arguments @{ InstallRoot = $installRoot }

    Invoke-CommanderScript -Name 'Uninstall-Commander.ps1' -Arguments @{ InstallRoot = $installRoot }
    if (Test-Path -LiteralPath $installRoot) {
        throw 'LIFECYCLE_UNINSTALL_LEFT_INSTALL_ROOT'
    }
    Invoke-CommanderScript -Name 'Uninstall-Commander.ps1' -Arguments @{ InstallRoot = $installRoot }
    if (-not (Test-Path -LiteralPath $sentinel -PathType Leaf)) {
        throw 'LIFECYCLE_UNINSTALL_TOUCHED_UNRELATED_FILE'
    }
    Write-Output 'LIFECYCLE_OK'
}
finally {
    if (Test-Path -LiteralPath $WorkRoot) {
        Remove-Item -LiteralPath $WorkRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
