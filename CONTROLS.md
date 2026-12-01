# Client Security Controls

This checklist tracks which security controls are implemented in the Vaultee client codebase.

- `[x]` indicates the control is implemented in the referenced source code (assumed to work as intended).
- `[ ]` indicates the control is not implemented in the client codebase.

Test execution, code verification, compliance certification, and security auditing are outside the scope of this file. See [SECURITY.md](SECURITY.md) for the security architecture and [CLIENT/tests/README.md](CLIENT/tests/README.md) for test execution.

---

## 1. Stored-data confidentiality and cryptography

- [x] Protect the complete local vault snapshot and nested vault master with current-user Windows DPAPI.
  Source: [LocalVaultStore.cs:156](CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:156), [LocalVaultStore.cs:186](CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:186), [DataProtector.cs:18](CLIENT/src/Vaultee.Core/Crypto/DataProtector.cs:18).

- [x] Encrypt each password or secure note independently with AES-256-GCM, 96-bit nonces, 128-bit tags, and record-context AAD.
  Source: [RecordCrypto.cs:43](CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:43), [RecordCrypto.cs:193](CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:193).

- [x] Prevent GCM nonce reuse with fresh per-seal random keys/nonces and sequential 64-bit export frame counters.
  Source: [RecordCrypto.cs:43](CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:43), [VaultTransfer.cs:200](CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:200).

- [x] Derive record data keys with PBKDF2-HMAC-SHA256 (120,000 iterations) combining the unwrapped card key, record PIN, and vault master.
  Source: [RecordPin.cs:75](CLIENT/src/Vaultee.Core/Crypto/RecordPin.cs:75).

- [x] Generate cryptographic keys, nonces, recovery phrases, and user passwords using the OS CSPRNG (`RandomNumberGenerator`).
  Source: [RecordCrypto.cs:43](CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:43), [VaultMnemonic.cs:30](CLIENT/src/Vaultee.Core/Crypto/VaultMnemonic.cs:30), [PasswordGenerator.cs:23](CLIENT/src/Vaultee.Core/Crypto/PasswordGenerator.cs:23).

## 2. Record PIN handling and caching

- [x] Enforce six-digit record PIN validation and bind each record's seal to its PIN.
  Source: [RecordPin.cs:38](CLIENT/src/Vaultee.Core/Crypto/RecordPin.cs:38), [RecordCrypto.cs:43](CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:43).

- [x] Cache record PINs only in page-locked memory for the configured 0–120 minute TTL and clear on lock, import, revocation, renewal, TTL change, or disposal.
  Source: [PinCache.cs:10](CLIENT/src/Vaultee.Core/Crypto/PinCache.cs:10), [AppController.cs:460](CLIENT/src/Vaultee/Services/AppController.cs:460).

- [x] Reuse in-memory PINs (MRU-ordered, bounded locked-memory pool) during recovery-phrase rotation and encryption renewal, clearing all buffers on exit.
  Source: [AppController.cs:344](CLIENT/src/Vaultee/Services/AppController.cs:344).

- [ ] Enforce a persistent per-record PIN retry limit or lockout counter.
  Source: [RecordPin.cs:38](CLIENT/src/Vaultee.Core/Crypto/RecordPin.cs:38).

## 3. Certificates, signing trust, and key lifecycle

- [x] Select encryption, signing, and optional recovery certificate roles explicitly and resolve record keys by recorded DER fingerprint.
  Source: [CertificateSelector.cs:63](CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:63), [CertificateSelector.cs:136](CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:136), [AppController.cs:94](CLIENT/src/Vaultee/Services/AppController.cs:94).

- [x] Sign and verify canonical record contents with RSA-PSS-SHA256 using enrolled and retired public keys.
  Source: [CredentialSigner.cs:25](CLIENT/src/Vaultee.Core/Storage/CredentialSigner.cs:25), [CredentialSigner.cs:64](CLIENT/src/Vaultee.Core/Storage/CredentialSigner.cs:64).

- [x] Enroll replacement signing certificates after verifying private-key possession and enforce a bounded signing-key history.
  Source: [AppController.cs:321](CLIENT/src/Vaultee/Services/AppController.cs:321).

- [x] Block writes, exports, and re-enrollment for locally revoked signing keys while pinning exact existing verified copies.
  Source: [AppController.cs:307](CLIENT/src/Vaultee/Services/AppController.cs:307).

- [x] Renew encryption certificates and rotate the recovery phrase as complete atomic transactions.
  Source: [AppController.cs:344](CLIENT/src/Vaultee/Services/AppController.cs:344).

- [x] Support optional recovery-key RSA-OAEP wrapping for record recovery when the primary key is unavailable.
  Source: [AppController.cs:191](CLIENT/src/Vaultee/Services/AppController.cs:191), [RecordCrypto.cs:193](CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:193).

- [ ] Enforce hardware-backed or non-exportable private keys during certificate selection.
  Source: [CertificateSelector.cs:63](CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:63).

- [ ] Check issuing-CA certificate revocation status (CRL or OCSP) before accepting certificates.
  Source: [CertificateSelector.cs:63](CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:63).

## 4. Import, export, storage integrity, and disposal

- [x] Encrypt and sign portable `.vaultee` archives with ordered GCM frames and a terminal frame, excluding device master, PINs, and private keys.
  Source: [VaultTransfer.cs:12](CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:12), [VaultTransfer.cs:88](CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:88).

- [x] Verify the recovery phrase and require explicit confirmation before replacing a vault on import, creating a protected pre-import backup first.
  Source: [MainForm.cs:614](CLIENT/src/Vaultee/Forms/MainForm.cs:614), [LocalVaultStore.cs:300](CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:300).

- [x] Validate bounded vault schemas, sizes, duplicates, and signatures, and publish updates via flushed same-volume temporary files and atomic replacement.
  Source: [LocalVaultStore.cs:120](CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:120), [LocalVaultStore.cs:241](CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:241).

- [x] Retain locally known signer revocations when importing snapshots of the same vault.
  Source: [LocalVaultStore.cs:300](CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:300).

- [ ] Prevent general vault snapshot rollback or stale-file restoration beyond same-vault revocation retention.
  Source: [LocalVaultStore.cs:300](CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:300).

- [ ] Perform physical media sanitization or cryptographic erasure beyond logical record deletion.
  Source: [AppController.cs:260](CLIENT/src/Vaultee/Services/AppController.cs:260).

## 5. Session locking, login, and secret exposure

- [x] Start existing vaults locked and require certificate confirmation on the login form (with embedded logo and copyright/GPLv3 notice) before displaying the vault listview.
  Source: [Program.cs:72](CLIENT/src/Vaultee/Program.cs:72), [UnlockForm.cs:9](CLIENT/src/Vaultee/Forms/UnlockForm.cs:9), [MainForm.cs:487](CLIENT/src/Vaultee/Forms/MainForm.cs:487), [MainForm.cs:509](CLIENT/src/Vaultee/Forms/MainForm.cs:509).

- [x] Invalidate active operations, close secret and owned dialogs, clear cached PINs and clipboard, and hide windows to the tray on Windows session lock, disconnect, logoff, or suspend.
  Source: [SessionSecurity.cs:16](CLIENT/src/Vaultee/Services/SessionSecurity.cs:16), [SessionSecurity.cs:51](CLIENT/src/Vaultee/Services/SessionSecurity.cs:51), [MainForm.cs:449](CLIENT/src/Vaultee/Forms/MainForm.cs:449).

- [x] Lock automatically after configurable application inactivity (default 5 minutes, clamped 1–120 minutes) via an independent background timer.
  Source: [InactivityLock.cs:28](CLIENT/src/Vaultee/Services/InactivityLock.cs:28), [AppSettings.cs:16](CLIENT/src/Vaultee.Core/Storage/AppSettings.cs:16).

- [x] Hide to the system tray on window close or minimize without stopping the app, and toggle tray Hide/Show dynamically.
  Source: [MainForm.cs:384](CLIENT/src/Vaultee/Forms/MainForm.cs:384), [MainForm.cs:487](CLIENT/src/Vaultee/Forms/MainForm.cs:487).

- [ ] Lock the vault automatically when the smart card is removed from the reader.
  Source: [SessionSecurity.cs:16](CLIENT/src/Vaultee/Services/SessionSecurity.cs:16).

- [x] Store owned secrets in page-locked native buffers (`VirtualLock`), zeroing on release, and zero native DPAPI and archive buffers before release.
  Source: [SecretBuffer.cs:16](CLIENT/src/Vaultee.Core/Crypto/SecretBuffer.cs:16), [DataProtector.cs:143](CLIENT/src/Vaultee.Core/Crypto/DataProtector.cs:143), [VaultTransfer.cs:12](CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:12).

- [x] Exclude secret dialogs from supported screen-capture APIs (`SetWindowDisplayAffinity`), fail closed if exclusion fails, and clear secret controls on close or lock.
  Source: [SecretForm.cs:5](CLIENT/src/Vaultee/Services/SecretForm.cs:5), [RecordDialog.cs:284](CLIENT/src/Vaultee/Forms/RecordDialog.cs:284).

- [x] Auto-hide revealed passwords after a configurable timeout (default 15 seconds, clamped 1–300 seconds) and on hide, close, or session lock.
  Source: [RecordDialog.cs:55](CLIENT/src/Vaultee/Forms/RecordDialog.cs:55), [RecordDialog.cs:275](CLIENT/src/Vaultee/Forms/RecordDialog.cs:275), [AppSettings.cs:20](CLIENT/src/Vaultee.Core/Storage/AppSettings.cs:20).

- [x] Exclude copied secrets from Windows clipboard history/cloud sync, auto-clear after 30 seconds or on lock, and clear only while Vaultee still owns the clipboard.
  Source: [ClipboardService.cs:25](CLIENT/src/Vaultee/Services/ClipboardService.cs:25), [ClipboardService.cs:63](CLIENT/src/Vaultee/Services/ClipboardService.cs:63).

- [x] Relaunch Release builds with `DOTNET_EnableDiagnostics=0` and `DOTNET_DiagnosticPorts` removed before opening secrets.
  Source: [ProductionBootstrap.cs:6](CLIENT/src/Vaultee/Services/ProductionBootstrap.cs:6).

## 6. UI security flows, reporting, and deployment

- [x] Open only the selected record for viewing, editing, copying, or item-level PIN unlock, disabling selection-dependent actions when unselected and suppressing the context menu when locked.
  Source: [MainForm.cs:200](CLIENT/src/Vaultee/Forms/MainForm.cs:200), [MainForm.cs:288](CLIENT/src/Vaultee/Forms/MainForm.cs:288), [AppController.cs:105](CLIENT/src/Vaultee/Services/AppController.cs:105).

- [x] Report overdue and due-soon passwords from vault metadata only using a configurable password change limit (default 30 days, clamped 1–3650 days), and warn via a bottom-right tray popup showing aggregate counts only and closing on lock.
  Source: [AppSettings.cs:19](CLIENT/src/Vaultee.Core/Storage/AppSettings.cs:19), [PasswordAgeReport.cs:34](CLIENT/src/Vaultee.Core/Storage/PasswordAgeReport.cs:34), [PasswordAgeReportForm.cs:7](CLIENT/src/Vaultee/Forms/PasswordAgeReportForm.cs:7), [PasswordAgeAlertForm.cs:7](CLIENT/src/Vaultee/Forms/PasswordAgeAlertForm.cs:7), [MainForm.cs:135](CLIENT/src/Vaultee/Forms/MainForm.cs:135), [MainForm.cs:420](CLIENT/src/Vaultee/Forms/MainForm.cs:420).

- [x] Export a secret-free deployment inventory report with binary SHA-256 hashes, certificate metadata, FIPS/diagnostics observations, and synthetic DPAPI/locked-memory probes retaining native error codes.
  Source: [DeploymentReport.cs:24](CLIENT/src/Vaultee/Services/DeploymentReport.cs:24), [DataProtector.cs:68](CLIENT/src/Vaultee.Core/Crypto/DataProtector.cs:68).

- [x] Apply standard WinForms dark presentation and DWM frame styling while retaining High Contrast system colors and capture exclusion.
  Source: [FormAppearance.cs:20](CLIENT/src/Vaultee/Forms/FormAppearance.cs:20), [FormAppearance.cs:196](CLIENT/src/Vaultee/Forms/FormAppearance.cs:196), [RecordDialog.cs:90](CLIENT/src/Vaultee/Forms/RecordDialog.cs:90).

- [x] Publish a framework-dependent single-file `Vaultee.exe` with embedded logo, zero loose `.dll`/symbol files, and per-user startup registration using the executable path.
  Source: [Vaultee.csproj:13](CLIENT/src/Vaultee/Vaultee.csproj:13), [Vaultee.csproj:20](CLIENT/src/Vaultee/Vaultee.csproj:20), [build.bat:29](build.bat:29), [Publish-Signed.ps1:22](CLIENT/deployment/Publish-Signed.ps1:22), [LoginHelper.cs:12](CLIENT/src/Vaultee/Services/LoginHelper.cs:12).

- [x] Support per-user `/install` and `/uninstall` into `%LOCALAPPDATA%\Programs\Vaultee` without elevation, prompting for launch-at-Windows-login, registering Start Menu and per-user Uninstall entries, and preserving `%LOCALAPPDATA%\Vaultee` data files.
  Source: [UserInstaller.cs:49](CLIENT/src/Vaultee/Services/UserInstaller.cs:49), [UserInstaller.cs:101](CLIENT/src/Vaultee/Services/UserInstaller.cs:101), [InstallForm.cs:6](CLIENT/src/Vaultee/Forms/InstallForm.cs:6), [Program.cs:80](CLIENT/src/Vaultee/Program.cs:80).

---

## 7. Reference standards

Primary security publications referenced by Vaultee's design:

- [NIST FIPS 197 — AES](https://csrc.nist.gov/pubs/fips/197/final)
- [NIST FIPS 180-4 — SHA-256](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
- [NIST FIPS 186-5 — Digital Signature Standard](https://csrc.nist.gov/pubs/fips/186-5/final)
- [NIST FIPS 140-3 — Cryptographic Modules](https://csrc.nist.gov/pubs/fips/140-3/final)
- [NIST SP 800-38D — GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [NIST SP 800-56B Rev. 2 — RSA Key Establishment](https://csrc.nist.gov/pubs/sp/800/56/b/r2/final)
- [NIST SP 800-57 Part 1 Rev. 5 — Key Management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [NIST SP 800-132 — Storage PBKDF](https://csrc.nist.gov/pubs/sp/800/132/final)
- [NIST SP 800-53 Rev. 5 — Security Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
- [NIST SP 800-63B-4 — Authentication](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [NIST SP 800-88 Rev. 2 — Media Sanitization](https://csrc.nist.gov/pubs/sp/800/88/r2/final)
- [CCCS ITSP.40.111 v3 — Cryptographic Algorithms](https://www.cyber.gc.ca/sites/default/files/itsp.40.111_1-e.pdf)
- [CCCS ITSP.30.031 v3 — User Authentication](https://www.cyber.gc.ca/en/guidance/user-authentication-guidance-information-technology-systems-itsp30031-v3)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [OWASP Key Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html)
- [Microsoft DPAPI (`CryptProtectData`)](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
