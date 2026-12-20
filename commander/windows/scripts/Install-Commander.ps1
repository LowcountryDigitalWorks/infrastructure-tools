#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BundleZip,
    [string]$InstallRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Commander.Windows.psm1') -Force

$InstallRoot = Resolve-CommanderInstallRoot -InstallRoot $InstallRoot
Assert-CommanderInstallRootSafe -InstallRoot $InstallRoot
$BundleZip = [System.IO.Path]::GetFullPath($BundleZip)
Assert-CommanderBundleSidecar -BundleZip $BundleZip

if (Test-Path -LiteralPath (Join-Path $InstallRoot 'state.json') -PathType Leaf) {
    throw 'COMMANDER_ALREADY_INSTALLED_USE_UPDATE'
}

$python = Find-CommanderPython
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('ldw-commander-install-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $extracted = Expand-CommanderBundle -BundleZip $BundleZip -Destination (Join-Path $work 'extract')
    $bundle = Read-CommanderJsonFile -Path (Join-Path $extracted 'bundle.json')
    $version = [string]$bundle.version
    New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null
    $releases = Join-Path $InstallRoot 'releases'
    New-Item -ItemType Directory -Path $releases -Force | Out-Null
    $releaseRoot = Join-Path $releases $version
    Install-CommanderReleaseTree -ExtractedRoot $extracted -ReleaseRoot $releaseRoot -PythonExe $python | Out-Null
    Copy-CommanderLaunchers -InstallRoot $InstallRoot -ReleaseRoot $releaseRoot
    Set-CommanderCurrentJunction -InstallRoot $InstallRoot -Version $version
    Write-CommanderState -InstallRoot $InstallRoot -ActiveVersion $version -PreviousVersion $null
    $result = Invoke-CommanderVerify -InstallRoot $InstallRoot
    Write-Output ("INSTALLED version={0} root={1}" -f $version, $InstallRoot)
    Write-CommanderMcpConfigSnippet -InstallRoot $InstallRoot
    return $result
}
finally {
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
