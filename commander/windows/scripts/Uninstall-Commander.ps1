#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$InstallRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Commander.Windows.psm1') -Force

$InstallRoot = Resolve-CommanderInstallRoot -InstallRoot $InstallRoot
Assert-CommanderInstallRootSafe -InstallRoot $InstallRoot

if (-not (Test-Path -LiteralPath $InstallRoot)) {
    Write-Output ("UNINSTALLED already-absent root={0}" -f $InstallRoot)
    return
}

$statePath = Join-Path $InstallRoot 'state.json'
$looksLikeCommander = (Test-Path -LiteralPath $statePath -PathType Leaf) -or
    (Test-Path -LiteralPath (Join-Path $InstallRoot 'commander.cmd') -PathType Leaf) -or
    (Test-Path -LiteralPath (Join-Path $InstallRoot 'releases') -PathType Container)
if (-not $looksLikeCommander) {
    throw "COMMANDER_UNINSTALL_REFUSED_UNRELATED_DIRECTORY:$InstallRoot"
}

if (Test-Path -LiteralPath $statePath -PathType Leaf) {
    $null = Read-CommanderState -InstallRoot $InstallRoot
}

$current = Join-Path $InstallRoot 'current'
if (Test-Path -LiteralPath $current) {
    $item = Get-Item -LiteralPath $current -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        [System.IO.Directory]::Delete($current, $false)
    }
}

Get-ChildItem -LiteralPath $InstallRoot -Force -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        if ($_.PSIsContainer) {
            [System.IO.Directory]::Delete($_.FullName, $false)
        }
        else {
            Remove-Item -LiteralPath $_.FullName -Force
        }
    }
}

Remove-Item -LiteralPath $InstallRoot -Recurse -Force
if (Test-Path -LiteralPath $InstallRoot) {
    throw "COMMANDER_UNINSTALL_INCOMPLETE:$InstallRoot"
}
Write-Output ("UNINSTALLED root={0}" -f $InstallRoot)
