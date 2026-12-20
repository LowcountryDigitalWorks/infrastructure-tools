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

$state = Read-CommanderState -InstallRoot $InstallRoot
$python = Find-CommanderPython
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('ldw-commander-update-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $extracted = Expand-CommanderBundle -BundleZip $BundleZip -Destination (Join-Path $work 'extract')
    $bundle = Read-CommanderJsonFile -Path (Join-Path $extracted 'bundle.json')
    $version = [string]$bundle.version
    if ($version -eq [string]$state.activeVersion) {
        throw 'COMMANDER_UPDATE_VERSION_UNCHANGED'
    }
    $releaseRoot = Join-CommanderPath @($InstallRoot, 'releases', $version)
    Install-CommanderReleaseTree -ExtractedRoot $extracted -ReleaseRoot $releaseRoot -PythonExe $python | Out-Null
    Invoke-CommanderVerify -InstallRoot $InstallRoot -Version $version | Out-Null
    $previous = [string]$state.activeVersion
    Copy-CommanderLaunchers -InstallRoot $InstallRoot -ReleaseRoot $releaseRoot
    Set-CommanderCurrentJunction -InstallRoot $InstallRoot -Version $version
    Write-CommanderState -InstallRoot $InstallRoot -ActiveVersion $version -PreviousVersion $previous
    $result = Invoke-CommanderVerify -InstallRoot $InstallRoot
    Write-Output ("UPDATED from={0} to={1} root={2}" -f $previous, $version, $InstallRoot)
    Write-CommanderMcpConfigSnippet -InstallRoot $InstallRoot
    return $result
}
finally {
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
