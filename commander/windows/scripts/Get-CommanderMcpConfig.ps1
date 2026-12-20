#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$InstallRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Commander.Windows.psm1') -Force

$InstallRoot = Resolve-CommanderInstallRoot -InstallRoot $InstallRoot
Write-CommanderMcpConfigSnippet -InstallRoot $InstallRoot
