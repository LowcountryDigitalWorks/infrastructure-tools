# Private Authenticode internal-pilot signing, trust & recovery ($0)

**Scope:** Eddie's DeskPilot **internal pilot** Windows PCs at LDW only. This is **not** public EV/OV code signing, costs **$0**, and must **never** bypass signature verification in production scripts.

## 1. Create internal pilot code-signing cert (once per operator machine)

Use a **non-exportable** code-signing key in the operator's `CurrentUser\My` store:

```powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert `
  -Subject "CN=LDW DeskPilot Internal Pilot" `
  -CertStoreLocation Cert:\CurrentUser\My `
  -KeyExportPolicy NonExportable `
  -KeyUsage DigitalSignature `
  -NotAfter (Get-Date).AddYears(3)
$cert.Thumbprint
```

Do **not** create or distribute a PFX for day-to-day signing. Recovery is cert
re-issue and re-sign, not portable key export.

## 2. Verify public material and bounded trust (pilot PCs only)

Before trusting, inspect the certificate **public** material (subject, thumbprint,
notAfter):

```powershell
Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
  Where-Object { $_.Subject -like '*LDW DeskPilot Internal Pilot*' } |
  Format-List Subject, Thumbprint, NotAfter
```

Trust is a **separate, bounded decision** documented in the pilot release record.
One acceptable pilot pattern is importing the signer into **`CurrentUser\TrustedPublisher`** on an approved pilot PC after thumbprint verification:

```powershell
# Example only — run only after release-record approval for this thumbprint:
# Export-Certificate -Cert $cert | Import-Certificate -CertStoreLocation Cert:\CurrentUser\TrustedPublisher
```

Never prescribe **`LocalMachine\Root`** or other machine-wide root mutation as part
of this pilot runbook. Remove pilot `TrustedPublisher` entries when retiring a wave.

## 3. Sign candidate scripts (fail closed)

Sign **copied candidate** scripts (not editable working copies in the repo) before
building any install manifest or shipping bytes. Retain the previous signed payload
for rollback until the new payload is verified on a pilot host.

```powershell
Set-AuthenticodeSignature -FilePath "C:\path\to\candidate\install-deskpilot-target.ps1" `
  -Certificate $cert -HashAlgorithm SHA256
$result = Get-AuthenticodeSignature -FilePath "C:\path\to\candidate\install-deskpilot-target.ps1"
if ($result.Status -ne "Valid") { throw "Signature verification failed: $($result.Status)" }
```

Build `install-manifest.json` only from **post-signing** script bytes and verified
wheelhouse artifacts. **Do not** deploy if status is not `Valid`.

Timestamping: even when signatures are timestamped, operators should plan for
**expiry and renewal**. Detached verification and some enterprise policies reject
**expired** signing certificates; schedule re-signing before `NotAfter`.

## 4. Recovery (no exported PFX)

If the operator certificate is lost or expired:

1. Issue a **new** non-exportable code-signing cert in `CurrentUser\My`.
2. Re-run thumbprint verification and update pilot release records.
3. Apply bounded `TrustedPublisher` trust on affected pilot PCs only if approved.
4. Re-sign all pilot scripts from candidate copies; verify `Valid` before redistribution.
5. Retain the last known-good signed script set for rollback until cutover completes.

Record thumbprint, `NotAfter`, and signing date in the pilot release record—not in git.

## 5. Separation from public signing

| Internal pilot ($0) | Public release |
| ------------------- | -------------- |
| Self-signed cert, non-exportable key | EV/OV cert from public CA |
| Bounded CurrentUser trust on pilot PCs | Windows SmartScreen / default chain |
| Operator store + release record | HSM / vendor signing service |
| This runbook | Separate release pipeline |

Never ship internal pilot trust instructions to customers or disable
`Get-AuthenticodeSignature` checks in installers.