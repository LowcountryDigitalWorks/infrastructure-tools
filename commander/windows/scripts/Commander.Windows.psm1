#requires -Version 5.1
Set-StrictMode -Version Latest

$script:CommanderProduct = 'LDW Commander'
$script:CommanderSchema = 'ldw.commander.windows.bundle.v1'
$script:CommanderMarker = 'state.json'

function Join-CommanderPath {
    param([Parameter(Mandatory)][string[]]$Parts)
    if ($Parts.Count -lt 1) {
        throw 'COMMANDER_PATH_EMPTY'
    }
    $acc = $Parts[0]
    for ($i = 1; $i -lt $Parts.Count; $i++) {
        $acc = Join-Path $acc $Parts[$i]
    }
    return $acc
}

function Get-CommanderDefaultInstallRoot {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw 'COMMANDER_LOCALAPPDATA_MISSING'
    }
    return (Join-CommanderPath @($env:LOCALAPPDATA, 'LDW', 'Commander'))
}

function Resolve-CommanderInstallRoot {
    param([string]$InstallRoot)
    if ([string]::IsNullOrWhiteSpace($InstallRoot)) {
        $InstallRoot = Get-CommanderDefaultInstallRoot
    }
    $full = [System.IO.Path]::GetFullPath($InstallRoot)
    return $full.TrimEnd('\', '/')
}

function Test-CommanderDangerousPath {
    param([Parameter(Mandatory)][string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $dangerous = New-Object System.Collections.Generic.List[string]
    foreach ($candidate in @(
            $env:SystemDrive,
            $env:SystemRoot,
            $env:ProgramFiles,
            ${env:ProgramFiles(x86)},
            $env:USERPROFILE,
            $env:LOCALAPPDATA,
            $env:APPDATA,
            $env:TEMP,
            $env:TMP
        )) {
        if (-not [string]::IsNullOrWhiteSpace($candidate)) {
            $dangerous.Add(([System.IO.Path]::GetFullPath($candidate).TrimEnd('\', '/')))
        }
    }
    if ($full.Length -le 3) {
        return $true
    }
    foreach ($item in $dangerous) {
        if ([string]::Equals($full, $item, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Assert-CommanderInstallRootSafe {
    param([Parameter(Mandatory)][string]$InstallRoot)
    if (Test-CommanderDangerousPath -Path $InstallRoot) {
        throw "COMMANDER_INSTALL_ROOT_UNSAFE:$InstallRoot"
    }
}

function Get-CommanderStatePath {
    param([Parameter(Mandatory)][string]$InstallRoot)
    return (Join-Path $InstallRoot $script:CommanderMarker)
}

function Read-CommanderState {
    param([Parameter(Mandatory)][string]$InstallRoot)
    $path = Get-CommanderStatePath -InstallRoot $InstallRoot
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "COMMANDER_STATE_MISSING:$path"
    }
    $raw = Get-Content -LiteralPath $path -Raw -Encoding UTF8
    $state = $raw | ConvertFrom-Json
    if ($state.product -ne $script:CommanderProduct) {
        throw 'COMMANDER_STATE_PRODUCT_MISMATCH'
    }
    return $state
}

function Write-CommanderState {
    param(
        [Parameter(Mandatory)][string]$InstallRoot,
        [Parameter(Mandatory)][string]$ActiveVersion,
        [string]$PreviousVersion
    )
    $payload = [ordered]@{
        product          = $script:CommanderProduct
        schema           = $script:CommanderSchema
        installRoot      = $InstallRoot
        activeVersion    = $ActiveVersion
        previousVersion  = $(if ([string]::IsNullOrWhiteSpace($PreviousVersion)) { $null } else { $PreviousVersion })
        launcher         = (Join-Path $InstallRoot 'commander.cmd')
        updatedAtUtc     = [DateTime]::UtcNow.ToString('o')
    }
    $json = ($payload | ConvertTo-Json -Depth 5)
    $path = Get-CommanderStatePath -InstallRoot $InstallRoot
    $tmp = $path + '.tmp'
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($tmp, $json + [Environment]::NewLine, $utf8)
    if (Test-Path -LiteralPath $path) {
        Remove-Item -LiteralPath $path -Force
    }
    Move-Item -LiteralPath $tmp -Destination $path
}

function Get-CommanderFileSha256 {
    param([Parameter(Mandatory)][string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Test-CommanderIsJunction {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }
    $item = Get-Item -LiteralPath $Path -Force
    return [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
}

function Remove-CommanderJunction {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }
    if (Test-CommanderIsJunction -Path $Path) {
        [System.IO.Directory]::Delete($Path, $false)
        return
    }
    throw "COMMANDER_CURRENT_NOT_JUNCTION:$Path"
}

function Set-CommanderCurrentJunction {
    param(
        [Parameter(Mandatory)][string]$InstallRoot,
        [Parameter(Mandatory)][string]$Version
    )
    $target = Join-CommanderPath @($InstallRoot, 'releases', $Version)
    if (-not (Test-Path -LiteralPath $target -PathType Container)) {
        throw "COMMANDER_RELEASE_MISSING:$Version"
    }
    $current = Join-Path $InstallRoot 'current'
    $staging = Join-Path $InstallRoot ('current-next-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Junction -Path $staging -Target $target | Out-Null
    try {
        if (Test-Path -LiteralPath $current) {
            Remove-CommanderJunction -Path $current
        }
        Rename-Item -LiteralPath $staging -NewName 'current'
    }
    catch {
        if (Test-Path -LiteralPath $staging) {
            Remove-CommanderJunction -Path $staging
        }
        throw
    }
}

function Find-CommanderPython {
    $candidates = New-Object System.Collections.Generic.List[string]
    $py = Get-Command py -ErrorAction SilentlyContinue
    if ($null -ne $py) {
        foreach ($ver in @('-3.13', '-3.12', '-3.11')) {
            try {
                $resolved = & py $ver -c "import sys; print(sys.executable)" 2>$null
                if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($resolved)) {
                    $candidates.Add($resolved.Trim())
                }
            }
            catch {
            }
        }
    }
    foreach ($name in @('python', 'python3')) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source)) {
            $candidates.Add($cmd.Source)
        }
    }
    foreach ($exe in $candidates) {
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
            continue
        }
        $probe = & $exe -c "import sys; print('%d.%d' % sys.version_info[:2]); print(sys.executable)" 2>$null
        if ($LASTEXITCODE -ne 0 -or $null -eq $probe) {
            continue
        }
        $lines = @($probe)
        if ($lines.Count -lt 2) {
            continue
        }
        $parts = $lines[0].Split('.')
        $major = [int]$parts[0]
        $minor = [int]$parts[1]
        if ($major -gt 3 -or ($major -eq 3 -and $minor -ge 11)) {
            return $lines[1].Trim()
        }
    }
    throw 'COMMANDER_PYTHON_311_REQUIRED'
}

function Read-CommanderJsonFile {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "COMMANDER_JSON_MISSING:$Path"
    }
    return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json)
}

function Assert-CommanderManifest {
    param([Parameter(Mandatory)][string]$Root)
    $manifestPath = Join-Path $Root 'manifest.json'
    $manifest = Read-CommanderJsonFile -Path $manifestPath
    if ($manifest.schema -ne $script:CommanderSchema) {
        throw 'COMMANDER_MANIFEST_SCHEMA_MISMATCH'
    }
    $expected = @{}
    foreach ($item in @($manifest.files)) {
        $rel = [string]$item.path
        if ([string]::IsNullOrWhiteSpace($rel) -or $rel.Contains('..') -or $rel.StartsWith('/') -or $rel.Contains(':')) {
            throw "COMMANDER_MANIFEST_PATH_INVALID:$rel"
        }
        $expected[$rel] = $item
        $full = Join-Path $Root ($rel -replace '/', '\')
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
            throw "COMMANDER_MANIFEST_MISSING_FILE:$rel"
        }
        $info = Get-Item -LiteralPath $full
        if ([int64]$info.Length -ne [int64]$item.bytes) {
            throw "COMMANDER_MANIFEST_SIZE_MISMATCH:$rel"
        }
        $digest = Get-CommanderFileSha256 -Path $full
        if ($digest -ne ([string]$item.sha256).ToLowerInvariant()) {
            throw "COMMANDER_MANIFEST_HASH_MISMATCH:$rel"
        }
    }
    $actual = @()
    Get-ChildItem -LiteralPath $Root -Recurse -File -Force | ForEach-Object {
        $rel = $_.FullName.Substring($Root.Length).TrimStart('\', '/') -replace '\\', '/'
        $leaf = [System.IO.Path]::GetFileName($rel)
        if ($rel -ne 'manifest.json' -and
            -not $rel.StartsWith('venv/') -and
            -not $rel.Contains('/__pycache__/') -and
            -not $rel.StartsWith('__pycache__/') -and
            $leaf -notlike '*.pyc') {
            $actual += $rel
        }
    }
    foreach ($rel in $expected.Keys) {
        if ($actual -notcontains $rel) {
            throw "COMMANDER_MANIFEST_MISSING_FILE:$rel"
        }
    }
    foreach ($rel in $actual) {
        if (-not $expected.ContainsKey($rel)) {
            throw "COMMANDER_MANIFEST_UNEXPECTED_FILE:$rel"
        }
    }
    return $manifest
}

function Assert-CommanderBundleSidecar {
    param([Parameter(Mandatory)][string]$BundleZip)
    $sidecar = $BundleZip + '.sha256'
    if (-not (Test-Path -LiteralPath $BundleZip -PathType Leaf)) {
        throw "COMMANDER_BUNDLE_MISSING:$BundleZip"
    }
    if (Test-Path -LiteralPath $sidecar -PathType Leaf) {
        $expected = ((Get-Content -LiteralPath $sidecar -Raw -Encoding UTF8).Trim() -split '\s+')[0].ToLowerInvariant()
        $actual = Get-CommanderFileSha256 -Path $BundleZip
        if ($actual -ne $expected) {
            throw 'COMMANDER_BUNDLE_SHA256_MISMATCH'
        }
    }
}

function Expand-CommanderBundle {
    param(
        [Parameter(Mandatory)][string]$BundleZip,
        [Parameter(Mandatory)][string]$Destination
    )
    if (Test-Path -LiteralPath $Destination) {
        Remove-Item -LiteralPath $Destination -Recurse -Force
    }
    New-Item -ItemType Directory -Path $Destination | Out-Null
    Expand-Archive -LiteralPath $BundleZip -DestinationPath $Destination -Force
    $children = @(Get-ChildItem -LiteralPath $Destination -Force)
    if ($children.Count -eq 1 -and $children[0].PSIsContainer) {
        return $children[0].FullName
    }
    return $Destination
}

function Install-CommanderReleaseTree {
    param(
        [Parameter(Mandatory)][string]$ExtractedRoot,
        [Parameter(Mandatory)][string]$ReleaseRoot,
        [Parameter(Mandatory)][string]$PythonExe
    )
    Assert-CommanderManifest -Root $ExtractedRoot | Out-Null
    $bundle = Read-CommanderJsonFile -Path (Join-Path $ExtractedRoot 'bundle.json')
    $version = [string]$bundle.version
    if ([string]::IsNullOrWhiteSpace($version)) {
        throw 'COMMANDER_BUNDLE_VERSION_MISSING'
    }
    if (Test-Path -LiteralPath $ReleaseRoot) {
        Remove-Item -LiteralPath $ReleaseRoot -Recurse -Force
    }
    New-Item -ItemType Directory -Path $ReleaseRoot | Out-Null
    Copy-Item -Path (Join-Path $ExtractedRoot '*') -Destination $ReleaseRoot -Recurse -Force
    Assert-CommanderManifest -Root $ReleaseRoot | Out-Null

    $wheels = Join-Path $ReleaseRoot 'wheels'
    $wheelFiles = @(Get-ChildItem -LiteralPath $wheels -Filter '*.whl' -File -ErrorAction SilentlyContinue)
    if ($wheelFiles.Count -lt 1) {
        throw 'COMMANDER_WHEELS_MISSING'
    }
    $venv = Join-Path $ReleaseRoot 'venv'
    & $PythonExe -m venv $venv
    if ($LASTEXITCODE -ne 0) {
        throw 'COMMANDER_VENV_CREATE_FAILED'
    }
    $venvPython = Join-Path $venv 'Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
        throw 'COMMANDER_VENV_PYTHON_MISSING'
    }
    $requirements = Join-Path $ReleaseRoot 'runtime\requirements.txt'
    & $venvPython -m pip install --disable-pip-version-check --no-warn-script-location --no-index --find-links $wheels -r $requirements
    if ($LASTEXITCODE -ne 0) {
        throw 'COMMANDER_OFFLINE_PIP_FAILED'
    }
    & $venvPython -c "import cryptography, sys; assert sys.version_info >= (3, 11); print(cryptography.__version__)"
    if ($LASTEXITCODE -ne 0) {
        throw 'COMMANDER_DEPENDENCY_IMPORT_FAILED'
    }
    return $version
}

function Copy-CommanderLaunchers {
    param(
        [Parameter(Mandatory)][string]$InstallRoot,
        [Parameter(Mandatory)][string]$ReleaseRoot
    )
    $launcherDir = Join-CommanderPath @($ReleaseRoot, 'windows', 'launcher')
    Copy-Item -LiteralPath (Join-Path $launcherDir 'commander.cmd') -Destination (Join-Path $InstallRoot 'commander.cmd') -Force
    Copy-Item -LiteralPath (Join-Path $launcherDir 'commander.ps1') -Destination (Join-Path $InstallRoot 'commander.ps1') -Force
    $tools = Join-Path $InstallRoot 'tools'
    if (Test-Path -LiteralPath $tools) {
        Remove-Item -LiteralPath $tools -Recurse -Force
    }
    New-Item -ItemType Directory -Path $tools | Out-Null
    Copy-Item -Path (Join-CommanderPath @($ReleaseRoot, 'windows', 'scripts', '*')) -Destination $tools -Recurse -Force
    Copy-Item -LiteralPath (Join-CommanderPath @($ReleaseRoot, 'windows', 'smoke_stdio_mcp.py')) -Destination (Join-Path $tools 'smoke_stdio_mcp.py') -Force
    Copy-Item -LiteralPath (Join-CommanderPath @($ReleaseRoot, 'windows', 'manifest.py')) -Destination (Join-Path $tools 'manifest.py') -Force
}

function Get-CommanderMcpConfigObject {
    param([Parameter(Mandatory)][string]$InstallRoot)
    $launcher = Join-Path $InstallRoot 'commander.cmd'
    return [ordered]@{
        mcpServers = [ordered]@{
            commander = [ordered]@{
                command = $launcher
                args    = @()
            }
        }
    }
}

function Write-CommanderMcpConfigSnippet {
    param([Parameter(Mandatory)][string]$InstallRoot)
    $config = Get-CommanderMcpConfigObject -InstallRoot $InstallRoot
    $json = $config | ConvertTo-Json -Depth 6
    Write-Output 'MCP client configuration snippet (not applied automatically):'
    Write-Output $json
}

function Invoke-CommanderStdioSmoke {
    param(
        [Parameter(Mandatory)][string]$InstallRoot,
        [string]$Version
    )
    if ([string]::IsNullOrWhiteSpace($Version)) {
        $python = Join-CommanderPath @($InstallRoot, 'current', 'venv', 'Scripts', 'python.exe')
        $entry = Join-CommanderPath @($InstallRoot, 'current', 'runtime', 'commander_stdio_mcp.py')
        $smoke = Join-Path $InstallRoot 'tools\smoke_stdio_mcp.py'
    }
    else {
        $release = Join-CommanderPath @($InstallRoot, 'releases', $Version)
        $python = Join-CommanderPath @($release, 'venv', 'Scripts', 'python.exe')
        $entry = Join-CommanderPath @($release, 'runtime', 'commander_stdio_mcp.py')
        $smoke = Join-CommanderPath @($release, 'windows', 'smoke_stdio_mcp.py')
    }
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
        throw 'COMMANDER_SMOKE_PYTHON_MISSING'
    }
    if (-not (Test-Path -LiteralPath $entry -PathType Leaf)) {
        throw 'COMMANDER_SMOKE_ENTRYPOINT_MISSING'
    }
    if (-not (Test-Path -LiteralPath $smoke -PathType Leaf)) {
        throw 'COMMANDER_SMOKE_SCRIPT_MISSING'
    }
    $output = & $python $smoke --python $python --entrypoint $entry
    if ($LASTEXITCODE -ne 0) {
        throw "COMMANDER_SMOKE_FAILED:$output"
    }
    return $output
}

function Assert-CommanderLauncher {
    param([Parameter(Mandatory)][string]$InstallRoot)
    $launcher = Join-Path $InstallRoot 'commander.cmd'
    $current = Join-Path $InstallRoot 'current'
    if (-not (Test-Path -LiteralPath $launcher -PathType Leaf)) {
        throw 'COMMANDER_LAUNCHER_MISSING'
    }
    if (-not (Test-CommanderIsJunction -Path $current)) {
        throw 'COMMANDER_CURRENT_JUNCTION_MISSING'
    }
    $python = Join-CommanderPath @($current, 'venv', 'Scripts', 'python.exe')
    $entry = Join-CommanderPath @($current, 'runtime', 'commander_stdio_mcp.py')
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
        throw 'COMMANDER_CURRENT_PYTHON_MISSING'
    }
    if (-not (Test-Path -LiteralPath $entry -PathType Leaf)) {
        throw 'COMMANDER_CURRENT_ENTRYPOINT_MISSING'
    }
}

function Invoke-CommanderVerify {
    param(
        [Parameter(Mandatory)][string]$InstallRoot,
        [string]$Version
    )
    Assert-CommanderInstallRootSafe -InstallRoot $InstallRoot
    if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
        throw "COMMANDER_NOT_INSTALLED:$InstallRoot"
    }
    $state = Read-CommanderState -InstallRoot $InstallRoot
    $targetVersion = $Version
    if ([string]::IsNullOrWhiteSpace($targetVersion)) {
        $targetVersion = [string]$state.activeVersion
        Assert-CommanderLauncher -InstallRoot $InstallRoot
        $releaseRoot = Join-Path $InstallRoot 'current'
    }
    else {
        $releaseRoot = Join-CommanderPath @($InstallRoot, 'releases', $targetVersion)
    }
    if (-not (Test-Path -LiteralPath $releaseRoot -PathType Container)) {
        throw "COMMANDER_RELEASE_MISSING:$targetVersion"
    }
    $manifestRoot = $releaseRoot
    if ($releaseRoot.EndsWith('\current') -or $releaseRoot.EndsWith('/current')) {
        $manifestRoot = Join-CommanderPath @($InstallRoot, 'releases', $targetVersion)
    }
    $manifest = Assert-CommanderManifest -Root $manifestRoot
    if ([string]$manifest.version -ne $targetVersion) {
        throw 'COMMANDER_MANIFEST_VERSION_MISMATCH'
    }
    $smoke = Invoke-CommanderStdioSmoke -InstallRoot $InstallRoot -Version $(if ([string]::IsNullOrWhiteSpace($Version)) { $null } else { $targetVersion })
    return [pscustomobject]@{
        InstallRoot = $InstallRoot
        Version     = $targetVersion
        ManifestOk  = $true
        Smoke       = $smoke
        State       = $state
    }
}

Export-ModuleMember -Function @(
    'Join-CommanderPath',
    'Get-CommanderDefaultInstallRoot',
    'Resolve-CommanderInstallRoot',
    'Assert-CommanderInstallRootSafe',
    'Read-CommanderState',
    'Write-CommanderState',
    'Find-CommanderPython',
    'Assert-CommanderManifest',
    'Assert-CommanderBundleSidecar',
    'Expand-CommanderBundle',
    'Install-CommanderReleaseTree',
    'Copy-CommanderLaunchers',
    'Set-CommanderCurrentJunction',
    'Write-CommanderMcpConfigSnippet',
    'Invoke-CommanderVerify',
    'Read-CommanderJsonFile',
    'Get-CommanderFileSha256'
)
