# Private Authenticode internal-pilot signing, trust & recovery ($0)

**Scope:** Eddie's DeskPilot **internal pilot** Windows PCs at LDW only. This is **not** public EV/OV code signing, costs **$0**, and must **never** bypass signature verification in production scripts.

## 1. Create internal pilot code-signing cert (once per machine or exported PFX)

On a pilot admin machine (PowerShell, current user):

```powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert `
  -Subject "CN=LDW DeskPilot Internal Pilot" `
  -CertStoreLocation Cert:\CurrentUser\My `
  -KeyExportPolicy Exportable `
  -KeyUsage DigitalSignature `
  -NotAfter (Get-Date).AddYears(3)
$cert.Thumbprint
```

Export a **password-protected PFX** to encrypted storage (not git). Label it **recovery artifact** — separate from day-to-day signing.

## 2. Trust on pilot PCs only

On each **pilot** PC (not general staff machines):

```powershell
# Trusted publisher for signature validation (CurrentUser)
Export-Certificate -Cert $cert | Import-Certificate -CertStoreLocation Cert:\CurrentUser\TrustedPublisher

# Optional root for self-signed chain (LocalMachine — pilot IT only)
Export-Certificate -Cert $cert | Import-Certificate -CertStoreLocation Cert:\LocalMachine\Root
```

Remove these trust entries when retiring a pilot wave.

## 3. Sign artifacts (fail closed)

```powershell
Set-AuthenticodeSignature -FilePath "C:\path\to\install-deskpilot-target.ps1" -Certificate $cert -HashAlgorithm SHA256
$result = Get-AuthenticodeSignature -FilePath "C:\path\to\install-deskpilot-target.ps1"
if ($result.Status -ne "Valid") { throw "Signature verification failed: $($result.Status)" }
```

Repeat for packaged `.ps1` / `.exe` you ship to pilots. **Do not** deploy if status is not `Valid`.

## 4. Recovery artifact

Keep the exported PFX + thumbprint in LDW's encrypted operator vault. To recover after cert loss:

1. Import PFX to `Cert:\CurrentUser\My` on a replacement pilot admin machine.
2. Re-publish TrustedPublisher/Root on affected pilot PCs (step 2).
3. Re-sign and re-verify all pilot scripts before redistribution.

## 5. Separation from public signing

| Internal pilot ($0) | Public release |
| ------------------- | -------------- |
| Self-signed cert | EV/OV cert from public CA |
| Manual trust on pilot PCs | Windows SmartScreen / default chain |
| LDW operator vault PFX | HSM / vendor signing service |
| This runbook | Separate release pipeline |

Never ship internal pilot trust instructions to customers or disable `Get-AuthenticodeSignature` checks in installers.