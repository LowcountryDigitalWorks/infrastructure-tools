# Commander Windows multi-PC install

Source-controlled, repeatable, **normal-user** (non-admin) packaging for the local Commander stdio MCP fixture. Internal identifiers stay `commander` and `LDW\Commander`.

This runtime is the bounded local fixture in `commander/prototype/commander_stdio_mcp.py`. Default launch is status-only: no remote listener, no Administrator rights, no automatic mutation of Claude Desktop, Cursor, or other MCP client config files.

Commander is **not** stdlib-only. Session signatures use the pinned `cryptography==50.0.2` dependency. Release bundles therefore include Windows wheels so install, update, and verify do not need internet access. The target PC still needs a normal-user CPython **3.11+** on `PATH` (`py` or `python`).

## Layout after install

Default root: `%LOCALAPPDATA%\LDW\Commander\`

```
%LOCALAPPDATA%\LDW\Commander\
  commander.cmd          stable MCP launcher
  commander.ps1
  current\               directory junction to the active release
  releases\<version>\    versioned runtime, wheels, offline venv, manifest
  tools\                 lifecycle scripts copied from the bundle
  state.json             active version and previous version for rollback
```

Override the root with `-InstallRoot` for isolated testing or CI.

## Build a release bundle

From the repository root, with Python 3.11+ and network access **on the build machine only**:

```
python commander/windows/bundle_builder.py --output-dir commander/windows/dist --version 0.1.0
```

Outputs:

- `commander/windows/dist/commander-windows-0.1.0.zip`
- `commander/windows/dist/commander-windows-0.1.0.zip.sha256` (top-level bundle SHA-256)
- `commander/windows/dist/commander-windows-0.1.0.manifest.json` (SHA-256 of every payload file)

The zip is written with a fixed timestamp so the same source and version rebuild to the same digest.

Copy the `.zip` and `.zip.sha256` to the target PC. Example host name used in owner notes: `PC-Office-2023`.

## Install, verify, update, rollback, uninstall

Open **Windows PowerShell 5.1** or **PowerShell 7** as the signed-in user. Do not elevate.

Replace `C:\Users\<you>\Downloads` with the folder that holds the bundle.

```
powershell -NoProfile -ExecutionPolicy Bypass -File commander\windows\scripts\Install-Commander.ps1 -BundleZip C:\Users\<you>\Downloads\commander-windows-0.1.0.zip
```

Isolated test root:

```
powershell -NoProfile -ExecutionPolicy Bypass -File commander\windows\scripts\Install-Commander.ps1 -BundleZip .\commander-windows-0.1.0.zip -InstallRoot $env:TEMP\ldw-commander-test
```

Verify the active install (manifest hashes, `current` launcher, stdio MCP status smoke check):

```
powershell -NoProfile -ExecutionPolicy Bypass -File commander\windows\scripts\Verify-Commander.ps1
```

After the first install, the same scripts are also copied to `%LOCALAPPDATA%\LDW\Commander\tools\`.

Update installs the new version beside the current one, verifies it, then switches `current` and records the previous version:

```
powershell -NoProfile -ExecutionPolicy Bypass -File %LOCALAPPDATA%\LDW\Commander\tools\Update-Commander.ps1 -BundleZip C:\Users\<you>\Downloads\commander-windows-0.1.1.zip
```

Rollback switches `current` back to the previous verified release and re-verifies:

```
powershell -NoProfile -ExecutionPolicy Bypass -File %LOCALAPPDATA%\LDW\Commander\tools\Rollback-Commander.ps1
```

Uninstall removes only the Commander install root. It succeeds if that root is already absent and does not delete unrelated user files:

```
powershell -NoProfile -ExecutionPolicy Bypass -File %LOCALAPPDATA%\LDW\Commander\tools\Uninstall-Commander.ps1
```

Each install, verify, update, and rollback prints a ready-to-use MCP JSON snippet that points at the stable `commander.cmd` launcher. Paste it yourself; these scripts never edit existing client config files.

Reprint the snippet:

```
powershell -NoProfile -ExecutionPolicy Bypass -File %LOCALAPPDATA%\LDW\Commander\tools\Get-CommanderMcpConfig.ps1
```

## Local tests

```
python -m pip install -r commander/prototype/requirements.txt
python -m unittest discover -s commander/prototype -p 'test_*.py' -v
python -m unittest discover -s commander/windows/tests -p 'test_*.py' -v
```

Windows CI builds two bundle versions and runs `install -> verify -> update -> rollback -> uninstall` under a temp `-InstallRoot`.
