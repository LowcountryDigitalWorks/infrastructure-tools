# DeskPilot Windows target agent

Use this installer on `PC-Office-2023` and `Plex-HTPC`. It installs into
`C:\LDW\Apps\DeskPilot`, binds the target agent to the machine Tailscale
`100.x.y.z` address on TCP `8741`, and never writes tokens into Git.

## Three-step setup

1. Copy or checkout this repository onto the Windows PC, then open an elevated
   PowerShell prompt in `deskpilot-hub\deploy\windows`.
2. Run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\install-deskpilot-target.ps1
```

3. On the hub host (`ldw-beats-01`), copy the generated token from
   `C:\LDW\Apps\DeskPilot\target\token` into a local `0600` token file and enable
   the matching entry in `targets.json`. Do not paste the token into chat, Git,
   or tickets.

The scheduled task `LDW-DeskPilot-Target` starts the agent at boot and logon.
The Windows Firewall rule allows TCP `8741` only from `100.64.0.0/10`.

## Optional allowlists

Elevated operations stay fail-closed until you pass explicit allowlists:

```powershell
deskpilot-hub target-serve `
  --host 100.x.y.z `
  --port 8741 `
  --token-file C:\LDW\Apps\DeskPilot\target\token `
  --sandbox-dir C:\LDW\Apps\DeskPilot\target\sandbox `
  --allowed-services "ServiceName" `
  --allowed-read-roots "C:\LDW\Apps\DeskPilot\target\sandbox"
```

Empty `--allowed-services` or `--allowed-read-roots` refuses those elevated
operations.

## Uninstall

```powershell
.\uninstall-deskpilot-target.ps1
```
