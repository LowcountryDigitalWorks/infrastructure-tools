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

On **Windows PowerShell 5.1**, the default execution policy for many profiles is
`Restricted` (scripts do not run until trust is explicit). On **PowerShell 7**,
`RemoteSigned` is typical for local scripts. Neither environment should rely on a
per-process `Bypass`; use an approved signed script and the publisher trust your
release record documents. If verification fails or execution is refused, stop
cleanly and escalate—do not bypass policy in the installer path.

## Target setup contract (review candidate)

The installer uses the **fresh-bundle** storage contract: configuration,
sandbox, and token are created together below a private parent via
`init-target --fresh-bundle`. Pre-existing or split layouts are refused.
Neither token bytes nor credentials should be displayed or pasted into chat,
Git, or tickets. Ambiguous receipts are a hold for inspection, not a retry.
`install-manifest.json` (version 2) binds exact task action, principal,
install root, and only firewall rules this run actually created.

The intended signed-in Windows scheduled task uses `AtLogOn`, `Interactive`, and
`Limited`, with unlimited `ExecutionTimeLimit` (`PT0S`). Firewall allows TCP
`8741` only from `100.64.0.0/10`. Task and firewall registration run only after
`pip install` and fresh `init-target` succeed; partial failures roll back
manifest-scoped resources without deleting unrelated install roots.

**Cold staging:** when immediate listener start is skipped (`-SkipTaskStart`),
the registered task is created **disabled** so a logon trigger does not start a
new listener until an approved activation (`Enable-ScheduledTask` / operator
start) after cutover admission.

Internal-pilot Authenticode ($0): see [PRIVATE-AUTHENTICODE-PILOT.md](./PRIVATE-AUTHENTICODE-PILOT.md).
Offline wheel verification: see [../../packaging/README.md](../../packaging/README.md).

## Lab / pilot setup (approved hosts only)

Use this flow only on approved pilot hosts (`PC-Office-2023`, `Plex-HTPC`, or
isolated CI fixtures with `-FixtureInstall`).

1. Provision a **private versioned** install root (for example
   `C:\LDW\Apps\DeskPilot-Pilot-20251224-v1`) before running the installer.
   Do not use the legacy shared `C:\LDW\Apps\DeskPilot` path when that directory
   already holds unrelated content. The script does not create the target bundle
   paths ahead of `init-target --fresh-bundle`.
2. Build or copy the **hash-pinned offline wheelhouse** and
   `requirements-offline.txt` per [packaging/README.md](../../packaging/README.md).
3. Verify the signed `install-deskpilot-target.ps1` (see Authenticode pilot
   doc), then from `deskpilot-hub\deploy\windows` run with **mandatory**
   `-WheelhouseDir`, explicit `-InstallRoot`, and scoped `-TaskName` / firewall
   names when not using `-FixtureInstall`:

```powershell
.\install-deskpilot-target.ps1 `
  -WheelhouseDir 'C:\LDW\Artifacts\deskpilot-wheelhouse\wheels' `
  -RequirementsPath 'C:\LDW\Artifacts\deskpilot-wheelhouse\requirements-offline.txt' `
  -InstallRoot 'C:\LDW\Apps\DeskPilot-Pilot-20251224-v1' `
  -TaskName 'LDW-DeskPilot-Pilot-PC-Office-2023' `
  -FirewallRuleName 'LDW-DeskPilot-Pilot-PC-Office-2023' `
  -FirewallRuleDisplayName 'LDW DeskPilot Pilot PC-Office-2023 8741'
```

4. On the hub host (`ldw-beats-01`), copy the generated token from the install
   root `target\token` into a local `0600` token file and enable the matching
   entry in `targets.json`. Do not paste the token into chat, Git, or tickets.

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
  --token-file C:\LDW\Apps\DeskPilot-Pilot-20251224-v1\target\token `
  --sandbox-dir C:\LDW\Apps\DeskPilot-Pilot-20251224-v1\target\sandbox `
  --allowed-services "ServiceName" `
  --allowed-read-roots "C:\LDW\Apps\DeskPilot-Pilot-20251224-v1\target\sandbox"
```

Empty `--allowed-services` or `--allowed-read-roots` refuses those elevated
operations.

## Rollback and uninstall

Scoped uninstall **requires** `install-manifest.json` version 2 at the install
root. It refuses missing or malformed manifests and never falls back to default
task, firewall, or root cleanup. Pass the exact install root:

```powershell
.\uninstall-deskpilot-target.ps1 -InstallRoot 'C:\LDW\Apps\DeskPilot-Pilot-20251224-v1'
```

Do not run uninstall against an unrelated pilot installation. Rollback to a prior
signed artifact requires recorded resources attributable to the exact
installation and a healthy restore before cleanup. If attribution or restore is
uncertain, stop; do not delete a shared path or resource by its display name alone.