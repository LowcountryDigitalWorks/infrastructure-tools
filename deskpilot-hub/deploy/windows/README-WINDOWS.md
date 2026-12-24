# DeskPilot Windows target agent

**Release status: development candidate, not an approved installer or updater.**
Do not run these draft scripts against an existing production installation without
an approved release record.

## Release prerequisites

Before a fresh install on an LDW-managed Windows device, the owning release
record must identify:

- The reviewed exact source revision, supported Python/runtime version, locked
  package and dependency artifacts, and separately verified signed installer.
- A previously provisioned owner-private NTFS install root, verified before
  creating any virtual environment or writing target files.
- A resource inventory without task-name or firewall-rule collisions. If the
  inventory is unavailable, ambiguous, or occupied, stop and retain the
  existing resources; the installer refuses colliding names and does not delete
  them to force setup.
- Native Windows 5.1/NTFS acceptance, create-only registration and verified
  ownership-specific cleanup and rollback, including partial-registration
  failures.
- The device-specific approved standard-user/network scope and an owner-approved
  release window.

The approved install must run only under normal enterprise execution policy.
If the signed artifact cannot be verified or the policy refuses execution,
stop. Do not change trust or execution policy or elevate to work around refusals.

## Target setup contract (review candidate)

The installer uses the **fresh-bundle** storage contract: configuration,
sandbox, and token are created together below a private parent via
`init-target --fresh-bundle`. Pre-existing or split layouts are refused.
Neither token bytes nor credentials should be displayed or pasted into chat,
Git, or tickets. Ambiguous receipts are a hold for inspection, not a retry.
`install-manifest.json` records task and firewall names for scoped uninstall only.

The intended signed-in Windows scheduled task uses `AtLogOn`, `Interactive`, and
`Limited`, with unlimited `ExecutionTimeLimit` (`PT0S`). Firewall allows TCP
`8741` only from `100.64.0.0/10`. Task and firewall registration run only after
`pip install` and fresh `init-target` succeed; partial failures roll back
manifest-scoped resources without deleting unrelated install roots.

Internal-pilot Authenticode ($0): see [PRIVATE-AUTHENTICODE-PILOT.md](./PRIVATE-AUTHENTICODE-PILOT.md).
Offline wheel verification: see [../../packaging/README.md](../../packaging/README.md).

## Lab / pilot three-step setup

Use this flow only on approved pilot hosts (`PC-Office-2023`, `Plex-HTPC`, or
isolated CI fixtures with `-FixtureInstall`).

1. Provision an owner-private install root (for example `C:\LDW\Apps\DeskPilot`)
   before running the installer. The script does not create the target bundle
   paths ahead of `init-target --fresh-bundle`.
2. Copy or checkout this repository onto the Windows PC, then open a **signed-in**
   PowerShell prompt in `deskpilot-hub\deploy\windows`.
3. Run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\install-deskpilot-target.ps1
```

4. On the hub host (`ldw-beats-01`), copy the generated token from
   `C:\LDW\Apps\DeskPilot\target\token` into a local `0600` token file and enable
   the matching entry in `targets.json`. Do not paste the token into chat, Git,
   or tickets.

Token and config ACLs are applied by private file writes (owner-only NTFS), not
by separate `icacls` username grants.

## Review-only fixture tests

The target-storage Python tests use disposable paths. Scripts under
`tests/windows/` extract only reviewed caller and read-only preflight functions;
they do not invoke the full installer against production resource names unless
`-FixtureInstall` isolates task/firewall names. The cross-language fixture
exercises actual local CLI storage on fresh scratch roots.

The native full install/uninstall fixture uses `-FixtureInstall` with isolated
resource names and fresh private roots before it can serve as release evidence.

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

## Rollback and uninstall

Scoped uninstall reads `install-manifest.json` and removes only the recorded
task and firewall rule names:

```powershell
.\uninstall-deskpilot-target.ps1
```

Do not run uninstall against an unrelated pilot installation. Rollback to a prior
signed artifact requires recorded resources attributable to the exact
installation and a healthy restore before cleanup. If attribution or restore is
uncertain, stop; do not delete a shared path or resource by its display name alone.