# DeskPilot Windows target agent

Use this installer on `PC-Office-2023` and `Plex-HTPC`. It installs into
`C:\LDW\Apps\DeskPilot`, binds the target agent to the machine Tailscale
`100.x.y.z` address on TCP `8741`, and never writes tokens into Git.

## Three-step setup

1. Copy or checkout this repository onto the Windows PC, then open a
   **signed-in** PowerShell prompt (normal user) in `deskpilot-hub\deploy\windows`.
   Elevation is only needed if Windows blocks firewall or scheduled-task registration.
2. Run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\install-deskpilot-target.ps1
```

3. On the hub host (`ldw-beats-01`), copy the generated token from
   `C:\LDW\Apps\DeskPilot\target\token` into a local `0600` token file and enable
   the matching entry in `targets.json`. Do not paste the token into chat, Git,
   or tickets.

The scheduled task `LDW-DeskPilot-Target` starts the agent **when you sign in**
(`At log on` trigger, `LogonType Interactive`, `RunLevel Limited`, your Windows
user). Task `ExecutionTimeLimit` is **unlimited** (`PT0S`), not the default
72-hour cap. Firewall and task registration run **only after** `pip install` and
`init-target` succeed; partial failures roll back the task/rule without deleting
unrelated install roots. `install-manifest.json` records the install for safe
uninstall. It does not run at startup before anyone is signed in. The Windows
Firewall rule allows TCP `8741` only from `100.64.0.0/10`.

Internal-pilot Authenticode ($0): see [PRIVATE-AUTHENTICODE-PILOT.md](./PRIVATE-AUTHENTICODE-PILOT.md).
Offline wheel verification: see [../../packaging/README.md](../../packaging/README.md).

Token and config ACLs are applied by `deskpilot-hub init-target` / private file
writes (owner-only NTFS), not by separate `icacls` username grants.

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
