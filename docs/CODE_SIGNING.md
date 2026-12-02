# Sopdu Code Signing & Integrity Guide

## 1. Windows Binary Authenticode Signing (`signtool.exe`)

Before distributing `sopdu-service.exe`, `sopdu-ui.exe`, `sopdu-cli.exe`, and `SopduSetup-*.exe`, sign all PE binaries and the installer with a SHA-256 Authenticode certificate (OV or EV) and an RFC 3161 timestamp server:

```powershell
signtool.exe sign `
  /fd SHA256 `
  /tr http://timestamp.digicert.com `
  /td SHA256 `
  /a `
  target\release\sopdu-service.exe `
  target\release\sopdu-ui.exe `
  target\release\sopdu-cli.exe
```

Verify signatures:

```powershell
signtool.exe verify /pa /v target\release\sopdu-service.exe
```

### SmartScreen & ELAM / Minifilter Notes
- **User-mode binaries (`sopdu-ui.exe`, `sopdu-service.exe`):** An EV code-signing certificate establishes immediate Microsoft SmartScreen reputation.
- **Future Kernel Minifilter Driver (`.sys`):** Windows 10/11 x64 requires **EV Code Signing** + **Microsoft Hardware Dev Center (WHQL) attestation signing** before a kernel-mode minifilter driver can load with Secure Boot enabled.

---

## 2. Signature Update Verification (Ed25519)

`sopdu-engine::updater` verifies every remote signature update manifest (`SignedUpdateManifest`) using:
1. Payload SHA-256 digest check (`payload_sha256`).
2. Strict Ed25519 signature verification (`ed25519_dalek::VerifyingKey::verify`) over the canonical string:
   `sopdu-sig-update:v1:<version>:<published_at_rfc3339>:<payload_sha256>`

### Key Management Best Practices
- Keep the Ed25519 **signing key** offline / in a Hardware Security Module (HSM) or CI secret vault.
- Embed only the 32-byte **public verifying key** in `sopdu-service`.
- Never apply an update manifest if `verify_and_apply_update` returns `EngineError::Crypto`.

---

## 3. Service & Data Self-Protection

- `SopduService` SCM ACL (`SERVICE_PROTECTION_SDDL`): allows `SYSTEM` and `Administrators` full control while restricting `Authenticated Users` to status queries only.
- `ProgramData\Sopdu`: restricted via `icacls` (`apply_data_dir_acl`) to `SYSTEM` and `Administrators` `(OI)(CI)F`.
- Runtime tamper checks (`compute_integrity_manifest` / `verify_integrity`): detects unauthorized modification or deletion of Sopdu's binaries, `rules/*.yar`, and `signatures.db`.
