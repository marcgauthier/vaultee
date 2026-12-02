# Client Security Controls

This checklist tracks which security controls are implemented in the Vaultee client codebase.

- `[x]` indicates the control is implemented in the referenced source code (assumed to work as intended).
- `[ ]` indicates the control is not implemented in the client codebase.

Test execution, code verification, compliance certification, and security auditing are outside the scope of this file. See [SECURITY.md](SECURITY.md) for the security architecture and [CLIENT/tests/README.md](../CLIENT/tests/README.md) for test execution.

---

## 1. Stored-data confidentiality and cryptography

- [x] Seal account MFA status, methods and hints inside password records, validate the optional payload, preserve it on reseal, and clear hint buffers and form controls on disposal or lock.
  Source: [RecordCrypto.cs:535](../CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:535), [AccountMfaFields.cs:101](../CLIENT/src/Vaultee/Forms/AccountMfaFields.cs:101), [MainForm.cs:330](../CLIENT/src/Vaultee/Forms/MainForm.cs:330), [AppController.cs:1955](../CLIENT/src/Vaultee/Services/AppController.cs:1955).

- [x] Protect the complete local vault snapshot and nested vault master with current-user Windows DPAPI.
  Source: [LocalVaultStore.cs:156](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:156), [LocalVaultStore.cs:186](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:186), [DataProtector.cs:18](../CLIENT/src/Vaultee.Core/Crypto/DataProtector.cs:18).

- [x] Encrypt each password or secure note independently with AES-256-GCM, 96-bit nonces, 128-bit tags, and record-context AAD.
  Source: [RecordCrypto.cs:43](../CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:43), [RecordCrypto.cs:193](../CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:193).

- [x] Prevent GCM nonce reuse with fresh per-seal random keys/nonces and sequential 64-bit export frame counters.
  Source: [RecordCrypto.cs:43](../CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:43), [VaultTransfer.cs:357](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:357).

- [x] Derive record data keys with PBKDF2-HMAC-SHA256 (120,000 iterations) combining the unwrapped card key, record PIN, and vault master.
  Source: [RecordPin.cs:75](../CLIENT/src/Vaultee.Core/Crypto/RecordPin.cs:75).

- [x] Generate cryptographic keys, nonces, recovery phrases, and user passwords using the OS CSPRNG (`RandomNumberGenerator`).
  Source: [RecordCrypto.cs:43](../CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:43), [VaultMnemonic.cs:30](../CLIENT/src/Vaultee.Core/Crypto/VaultMnemonic.cs:30), [PasswordGenerator.cs:23](../CLIENT/src/Vaultee.Core/Crypto/PasswordGenerator.cs:23).

## 2. Record PIN handling and caching

- [x] Enforce six-digit record PIN validation and bind each record's seal to its PIN.
  Source: [RecordPin.cs:38](../CLIENT/src/Vaultee.Core/Crypto/RecordPin.cs:38), [RecordCrypto.cs:43](../CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:43).

- [x] Encrypt cached record PINs in page-locked memory and erase expired entries on a background timer.
  Source: [PinCache.cs:62](../CLIENT/src/Vaultee.Core/Crypto/PinCache.cs:62), [PinCache.cs:198](../CLIENT/src/Vaultee.Core/Crypto/PinCache.cs:198), [PinCache.cs:234](../CLIENT/src/Vaultee.Core/Crypto/PinCache.cs:234).

- [x] Clear cached PINs on session lock, import, revocation, renewal, duration change or disposal. Reject insertions from a former session.
  Source: [PinCache.cs:31](../CLIENT/src/Vaultee.Core/Crypto/PinCache.cs:31), [AppController.cs:77](../CLIENT/src/Vaultee/Services/AppController.cs:77), [SessionSecurity.cs:57](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:57).

- [x] Accept typed record PIN digits into masked, page-locked fields. Block clipboard operations and erase input on exit or lock.
  Source: [SecurePinField.cs:104](../CLIENT/src/Vaultee/Forms/SecurePinField.cs:104), [SecurePinField.cs:190](../CLIENT/src/Vaultee/Forms/SecurePinField.cs:190), [SecurePinField.cs:208](../CLIENT/src/Vaultee/Forms/SecurePinField.cs:208), [PinDialog.cs:141](../CLIENT/src/Vaultee/Forms/PinDialog.cs:141).

- [x] Scope cached PINs to their vault, record and encrypted seal during normal opens, renewal and rotation.
  Source: [AppController.cs:397](../CLIENT/src/Vaultee/Services/AppController.cs:397), [AppController.cs:810](../CLIENT/src/Vaultee/Services/AppController.cs:810), [AppController.cs:843](../CLIENT/src/Vaultee/Services/AppController.cs:843).

- [x] Enforce a persistent DPAPI-protected per-record PIN retry limit and escalating cooldown lockout (5 failures -> 1m/5m/15m/1h/24h), failing closed on state corruption or clock rollback.
  Source: [PinLockoutStore.cs:101](../CLIENT/src/Vaultee.Core/Storage/PinLockoutStore.cs:101), [PinLockoutStore.cs:139](../CLIENT/src/Vaultee.Core/Storage/PinLockoutStore.cs:139), [AppController.cs:809](../CLIENT/src/Vaultee/Services/AppController.cs:809), [MainForm.cs:964](../CLIENT/src/Vaultee/Forms/MainForm.cs:964).

- [x] Block PIN verification when initialized retry state is missing.
  Source: [PinLockoutStore.cs:207](../CLIENT/src/Vaultee.Core/Storage/PinLockoutStore.cs:207).

## 3. Certificates, signing trust, and key lifecycle

- [x] Select encryption, signing, and optional recovery certificate roles explicitly and resolve record keys by recorded DER fingerprint.
  Source: [CertificateSelector.cs:298](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:298), [CertificateSelector.cs:371](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:371), [AppController.cs:356](../CLIENT/src/Vaultee/Services/AppController.cs:356).

- [x] Sign and verify canonical record contents with RSA-PSS-SHA256 using enrolled and retired public keys.
  Source: [CredentialSigner.cs:30](../CLIENT/src/Vaultee.Core/Storage/CredentialSigner.cs:30), [CredentialSigner.cs:100](../CLIENT/src/Vaultee.Core/Storage/CredentialSigner.cs:100).

- [x] Require proof from the current vault authority and the proposed signing key before signer replacement.
  Source: [AppController.cs:1878](../CLIENT/src/Vaultee/Services/AppController.cs:1878).

- [x] Block writes, exports, and re-enrollment for locally revoked signing keys while pinning exact existing verified copies.
  Source: [AppController.cs:1906](../CLIENT/src/Vaultee/Services/AppController.cs:1906).

- [x] Re-sign records over changed group tags without touching their seals, refusing records from revoked signers and applying tag batches atomically.
  Source: [AppController.cs:1043](../CLIENT/src/Vaultee/Services/AppController.cs:1043), [AppController.cs:1164](../CLIENT/src/Vaultee/Services/AppController.cs:1164), [TagNames.cs:22](../CLIENT/src/Vaultee.Core/Storage/TagNames.cs:22).

- [x] Flag passwords and notes signed by locally revoked keys in the vault list and record details.
  Source: [AppController.cs:686](../CLIENT/src/Vaultee/Services/AppController.cs:686), [AppController.cs:385](../CLIENT/src/Vaultee/Services/AppController.cs:385), [MainForm.cs:1030](../CLIENT/src/Vaultee/Forms/MainForm.cs:1030), [RecordDialog.cs:117](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:117).

- [x] Renew encryption certificates and rotate the recovery phrase as complete atomic transactions.
  Source: [AppController.cs:843](../CLIENT/src/Vaultee/Services/AppController.cs:843).

- [x] Support optional recovery-key RSA-OAEP wrapping for record recovery when the primary key is unavailable.
  Source: [AppController.cs:227](../CLIENT/src/Vaultee/Services/AppController.cs:227), [RecordCrypto.cs:193](../CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:193).

- [x] Accept only hardware-backed certificates (smart card or TPM) for encryption, signing, and recovery; ignore all other system certificates (hard block, no software fallback).
  Source: [CertificateSelector.cs](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs).
  Source: [CertificateSelector.cs:91](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:91), [AppController.cs:246](../CLIENT/src/Vaultee/Services/AppController.cs:246), [MainForm.cs:820](../CLIENT/src/Vaultee/Forms/MainForm.cs:820).

- [x] Check issuing-CA revocation in the background and recheck pending or confirmed results at publication.
  Source: [CertificateSelector.cs:206](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:206), [AppController.cs:153](../CLIENT/src/Vaultee/Services/AppController.cs:153), [AppController.cs:288](../CLIENT/src/Vaultee/Services/AppController.cs:288), [MainForm.cs:757](../CLIENT/src/Vaultee/Forms/MainForm.cs:757), [MainForm.cs:764](../CLIENT/src/Vaultee/Forms/MainForm.cs:764).

- [x] Dual-sign records with RSA-PSS-SHA256 plus ML-DSA-65 and require both signatures on PQ-enrolled vaults, rejecting enrollment and slot mismatches.
  Source: [CredentialSigner.cs:69](../CLIENT/src/Vaultee.Core/Storage/CredentialSigner.cs:69), [CredentialSigner.cs:100](../CLIENT/src/Vaultee.Core/Storage/CredentialSigner.cs:100), [LocalVaultStore.cs:179](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:179), [PqSignatures.cs:19](../CLIENT/src/Vaultee.Core/Crypto/PqSignatures.cs:19).
- [x] Enroll one ML-DSA-65 key per vault with a DPAPI-protected, vault-bound seed; fail closed when the platform lacks ML-DSA or the seed is missing.
  Source: [AppController.cs:403](../CLIENT/src/Vaultee/Services/AppController.cs:403), [AppController.cs:615](../CLIENT/src/Vaultee/Services/AppController.cs:615), [AppController.cs:639](../CLIENT/src/Vaultee/Services/AppController.cs:639), [PqSeedStore.cs:32](../CLIENT/src/Vaultee.Core/Storage/PqSeedStore.cs:32), [PqSeedStore.cs:67](../CLIENT/src/Vaultee.Core/Storage/PqSeedStore.cs:67).

## 4. Import, export, storage integrity, and disposal

- [x] Verify all records of a selected backup individually with freshly entered PINs, enforce retry and session limits, and associate the result with the exact published archive.
  Source: [MainForm.cs:932](../CLIENT/src/Vaultee/Forms/MainForm.cs:932), [AppController.cs:1208](../CLIENT/src/Vaultee/Services/AppController.cs:1208), [BackupStatusStore.cs:39](../CLIENT/src/Vaultee/Services/BackupStatusStore.cs:39).

- [x] Verify portable archives with an independently selected public signing certificate and reject private-key bundles.
  Source: [CertificateSelector.cs:21](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:21), [VaultImportDialogs.cs:31](../CLIENT/src/Vaultee/Forms/VaultImportDialogs.cs:31), [AppController.cs:734](../CLIENT/src/Vaultee/Services/AppController.cs:734).

- [x] Serialize file replacement with session locking and dispose decrypted records when bookkeeping fails.
  Source: [LocalVaultStore.cs:357](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:357), [SessionSecurity.cs:39](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:39), [AppController.cs:454](../CLIENT/src/Vaultee/Services/AppController.cs:454).

- [x] Preserve the configured recovery recipient and stop writes when its certificate is unavailable.
  Source: [SettingsForm.cs:52](../CLIENT/src/Vaultee/Forms/SettingsForm.cs:52), [AppController.cs:171](../CLIENT/src/Vaultee/Services/AppController.cs:171).

- [x] Enforce supported RSA wrap sizes for both archive recipients before publication and during import.
  Source: [CertificateSelector.cs:306](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:306), [VaultTransfer.cs:25](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:25), [VaultTransfer.cs:333](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:333), [VaultTransfer.cs:342](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:342).

- [x] Authorize the destination vault's trust change before importing a different identity or active signer.
  Source: [LocalVaultStore.cs:407](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:407), [AppController.cs:1885](../CLIENT/src/Vaultee/Services/AppController.cs:1885).

- [x] Encrypt and sign portable `.vaultee` archives with ordered GCM frames and a terminal frame, excluding device master, PINs, and private keys.
  Source: [VaultTransfer.cs:14](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:14), [VaultTransfer.cs:113](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:113).

- [x] Authenticate portable (version 2) archives end to end: signature verification before any password KDF, bounded KDF cost, per-record wrap AAD bound to record id/version/key, exact wrap/record agreement, and mutual version rejection with version 1.
  Source: [VaultTransferPortable.cs:41](../CLIENT/src/Vaultee.Core/Storage/VaultTransferPortable.cs:41), [VaultTransferPortable.cs:133](../CLIENT/src/Vaultee.Core/Storage/VaultTransferPortable.cs:133), [VaultTransferPortable.cs:389](../CLIENT/src/Vaultee.Core/Storage/VaultTransferPortable.cs:389), [VaultTransferPortable.cs:719](../CLIENT/src/Vaultee.Core/Storage/VaultTransferPortable.cs:719).

- [x] Restrict portable export to TPM-backed vaults and mandatorily reseal every imported record to the destination hardware, so no password-derived material survives an import.
  Source: [AppController.cs:1365](../CLIENT/src/Vaultee/Services/AppController.cs:1365), [AppController.cs:1382](../CLIENT/src/Vaultee/Services/AppController.cs:1382), [AppController.cs:1406](../CLIENT/src/Vaultee/Services/AppController.cs:1406), [AppController.cs:1692](../CLIENT/src/Vaultee/Services/AppController.cs:1692), [RecordCrypto.cs:242](../CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:242).

- [x] Collect portable-export consent and secrets through capture-excluded dialogs with minimum-length and confirmation checks, clearing buffers on close and cancellation.
  Source: [PortableExportChoiceForm.cs](../CLIENT/src/Vaultee/Forms/PortableExportChoiceForm.cs), [ExportPasswordForm.cs](../CLIENT/src/Vaultee/Forms/ExportPasswordForm.cs), [MainForm.cs:151](../CLIENT/src/Vaultee/Forms/MainForm.cs:151), [VaultImportDialogs.cs](../CLIENT/src/Vaultee/Forms/VaultImportDialogs.cs).

- [x] Verify the recovery phrase and require explicit confirmation before replacing a vault on import, creating a protected pre-import backup first when a vault exists.
  Source: [MainForm.cs:1348](../CLIENT/src/Vaultee/Forms/MainForm.cs:1348), [LocalVaultStore.cs:407](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:407).

- [x] Validate bounded vault schemas, sizes, duplicates, and signatures, and publish updates via flushed same-volume temporary files and atomic replacement.
  Source: [LocalVaultStore.cs:127](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:127), [LocalVaultStore.cs:258](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:258).

- [x] Retain locally known signer revocations when importing snapshots of the same vault.
  Source: [LocalVaultStore.cs:407](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:407).

- [ ] Prevent general vault snapshot rollback or stale-file restoration beyond same-vault revocation retention.
  Source: [LocalVaultStore.cs:407](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:407).
  Explanation: Local storage alone cannot prevent whole-file rollback if the system is already compromised—without an external server or privileged hardware monotonic counter, an attacker with write access to the user profile can replace both the vault file and any local counter with an earlier valid copy, so this item is left `[ ]`.

- [ ] Perform physical media sanitization or cryptographic erasure beyond logical record deletion.
  Source: [AppController.cs:700](../CLIENT/src/Vaultee/Services/AppController.cs:700).
  Explanation: User-mode file overwriting cannot reliably sanitize physical blocks on modern SSDs (wear-leveling, NTFS journaling, Volume Shadow Copies). Full-disk encryption (BitLocker) + rotating the recovery phrase is the practical mitigation, so this item is best left `[ ]`.

- [x] Authenticate version 3 and 4 archives with dual RSA plus ML-DSA signatures over the same bytes and a user-confirmed PQ fingerprint.
  Source: [VaultTransfer.cs:205](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:205), [VaultTransferPortable.cs:495](../CLIENT/src/Vaultee.Core/Storage/VaultTransferPortable.cs:495), [VaultTransferPortable.cs:755](../CLIENT/src/Vaultee.Core/Storage/VaultTransferPortable.cs:755), [VaultImportDialogs.cs:91](../CLIENT/src/Vaultee/Forms/VaultImportDialogs.cs:91), [MainForm.cs:1254](../CLIENT/src/Vaultee/Forms/MainForm.cs:1254).

## 5. Session locking, login, and secret exposure

- [x] Require PKI card or TPM enrollment for vault creation or first-run import and persist the binding in the protected local snapshot.
  Source: [FirstRunForm.cs:83](../CLIENT/src/Vaultee/Forms/FirstRunForm.cs:83), [LocalVaultStore.cs:212](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:212), [AppController.cs:445](../CLIENT/src/Vaultee/Services/AppController.cs:445), [AppController.cs:459](../CLIENT/src/Vaultee/Services/AppController.cs:459), [AppController.cs:1695](../CLIENT/src/Vaultee/Services/AppController.cs:1695).

- [x] Require fresh hardware proof and TPM PIN authorization for each unlock.
  Source: [AppController.cs:564](../CLIENT/src/Vaultee/Services/AppController.cs:564), [AppController.cs:504](../CLIENT/src/Vaultee/Services/AppController.cs:504), [TpmVaultKey.cs:44](../CLIENT/src/Vaultee/Services/TpmVaultKey.cs:44), [MainForm.cs:825](../CLIENT/src/Vaultee/Forms/MainForm.cs:825).

- [x] Keep existing vaults locked until the active signer proves possession or the user completes vault recovery.
  Source: [Program.cs:79](../CLIENT/src/Vaultee/Program.cs:79), [MainForm.cs:817](../CLIENT/src/Vaultee/Forms/MainForm.cs:817), [AppController.cs:252](../CLIENT/src/Vaultee/Services/AppController.cs:252), [AppController.cs:291](../CLIENT/src/Vaultee/Services/AppController.cs:291).

- [x] Invalidate active operations, close secret and owned dialogs, clear cached PINs and clipboard, and hide windows to the tray on Windows session lock, disconnect, logoff, or suspend.
  Source: [SessionSecurity.cs:24](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:24), [SessionSecurity.cs:127](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:127), [MainForm.cs:694](../CLIENT/src/Vaultee/Forms/MainForm.cs:694).

- [x] Lock automatically after configurable application inactivity (default 5 minutes, clamped 1–120 minutes) via an independent background timer.
  Source: [InactivityLock.cs:28](../CLIENT/src/Vaultee/Services/InactivityLock.cs:28), [AppSettings.cs:16](../CLIENT/src/Vaultee.Core/Storage/AppSettings.cs:16).

- [x] Hide to the system tray on window close or minimize without stopping the app, and toggle tray Hide/Show dynamically.
  Source: [MainForm.cs:552](../CLIENT/src/Vaultee/Forms/MainForm.cs:552), [MainForm.cs:546](../CLIENT/src/Vaultee/Forms/MainForm.cs:546).

- [x] Lock on card removal, occupied reader disconnect, or loss of required monitoring. Retry monitoring in the background.
  Source: [SmartCardMonitor.cs:123](../CLIENT/src/Vaultee/Services/SmartCardMonitor.cs:123), [SmartCardMonitor.cs:212](../CLIENT/src/Vaultee/Services/SmartCardMonitor.cs:212), [SessionSecurity.cs:127](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:127).

- [x] Require a healthy monitor and a present card before using card-backed or unidentified keys. Reject unlock if monitoring changes during verification.
  Source: [CertificateSelector.cs:50](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:50), [AppController.cs:249](../CLIENT/src/Vaultee/Services/AppController.cs:249), [AppController.cs:240](../CLIENT/src/Vaultee/Services/AppController.cs:240), [SessionSecurity.cs:91](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:91), [SessionSecurity.cs:152](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:152).

- [x] Store owned secrets in page-locked native buffers (`VirtualLock`), zeroing on release, and zero native DPAPI and archive buffers before release.
  Source: [SecretBuffer.cs:16](../CLIENT/src/Vaultee.Core/Crypto/SecretBuffer.cs:16), [DataProtector.cs:143](../CLIENT/src/Vaultee.Core/Crypto/DataProtector.cs:143), [VaultTransfer.cs:12](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:12).

- [x] Exclude secret dialogs from supported screen-capture APIs (`SetWindowDisplayAffinity`), fail closed if exclusion fails, and clear secret controls on close or lock.
  Source: [SecretForm.cs:5](../CLIENT/src/Vaultee/Services/SecretForm.cs:5), [RecordDialog.cs:414](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:414).

- [x] Bind recovery-sheet printing to the original unlocked session. Reject stale confirmations and cancel stale print callbacks.
  Source: [RecoverySheetForm.cs:134](../CLIENT/src/Vaultee/Forms/RecoverySheetForm.cs:134), [RecoverySheetForm.cs:136](../CLIENT/src/Vaultee/Forms/RecoverySheetForm.cs:136), [RecoverySheetForm.cs:180](../CLIENT/src/Vaultee/Forms/RecoverySheetForm.cs:180).

- [x] Auto-hide revealed passwords after a configurable timeout (default 15 seconds, clamped 1–300 seconds) and on hide, close, or session lock.
  Source: [RecordDialog.cs:72](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:72), [RecordDialog.cs:405](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:405), [AppSettings.cs:20](../CLIENT/src/Vaultee.Core/Storage/AppSettings.cs:20).

- [x] Block native cut and copy in secret fields. Publish explicit copies to the history-excluded, timed clipboard only in the current session.
  Source: [SecretTextBox.cs:7](../CLIENT/src/Vaultee/Forms/SecretTextBox.cs:7), [ClipboardService.cs:25](../CLIENT/src/Vaultee/Services/ClipboardService.cs:25), [ClipboardService.cs:69](../CLIENT/src/Vaultee/Services/ClipboardService.cs:69).

- [x] Relaunch Release builds with `DOTNET_EnableDiagnostics=0` and `DOTNET_DiagnosticPorts` removed before opening secrets.
  Source: [ProductionBootstrap.cs:6](../CLIENT/src/Vaultee/Services/ProductionBootstrap.cs:6).

## 6. UI security flows, reporting, and deployment

- [x] Open only the selected record for viewing, editing, copying, or item-level PIN unlock, disabling selection-dependent actions when unselected and suppressing the context menu when locked.
  Source: [MainForm.cs:362](../CLIENT/src/Vaultee/Forms/MainForm.cs:362), [MainForm.cs:407](../CLIENT/src/Vaultee/Forms/MainForm.cs:407), [AppController.cs:809](../CLIENT/src/Vaultee/Services/AppController.cs:809).

- [x] Report overdue and due-soon passwords from vault metadata only using a configurable password change limit (default 30 days, clamped 1–3650 days), and warn via a bottom-right tray popup showing aggregate counts only and closing on lock.
  Source: [AppSettings.cs:19](../CLIENT/src/Vaultee.Core/Storage/AppSettings.cs:19), [PasswordAgeReport.cs:35](../CLIENT/src/Vaultee.Core/Storage/PasswordAgeReport.cs:35), [PasswordAgeReportForm.cs:7](../CLIENT/src/Vaultee/Forms/PasswordAgeReportForm.cs:7), [PasswordAgeAlertForm.cs:7](../CLIENT/src/Vaultee/Forms/PasswordAgeAlertForm.cs:7), [MainForm.cs:511](../CLIENT/src/Vaultee/Forms/MainForm.cs:511), [MainForm.cs:569](../CLIENT/src/Vaultee/Forms/MainForm.cs:569).

- [x] Support a per-credential age-reminder override (inherit, 1–3650 days, or exempt) as validated signed metadata preserved across reseals, honored by the age report and tray alert.
  Source: [CredentialStore.cs:331](../CLIENT/src/Vaultee.Core/Storage/CredentialStore.cs:331), [PasswordAgeReport.cs:35](../CLIENT/src/Vaultee.Core/Storage/PasswordAgeReport.cs:35), [AppController.cs:992](../CLIENT/src/Vaultee/Services/AppController.cs:992), [RecordDialog.cs:322](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:322).

- [x] Warn about weak or common new or changed passwords at save time without blocking the save, showing reasons only and never logging password values.
  Source: [PasswordHealth.cs:38](../CLIENT/src/Vaultee.Core/Crypto/PasswordHealth.cs:38), [PasswordHealthDialog.cs:13](../CLIENT/src/Vaultee/Forms/PasswordHealthDialog.cs:13), [RecordDialog.cs:345](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:345).

- [x] Recover selected archive entries through a reviewed merge plan that reseals only applied records to the destination vault with their own PINs, keeps the destination identity, rejects revoked signers, and backs up atomically.
  Source: [VaultMerge.cs:43](../CLIENT/src/Vaultee.Core/Storage/VaultMerge.cs:43), [AppController.cs:1468](../CLIENT/src/Vaultee/Services/AppController.cs:1468), [MergePreviewForm.cs:39](../CLIENT/src/Vaultee/Forms/MergePreviewForm.cs:39), [MainForm.cs:1362](../CLIENT/src/Vaultee/Forms/MainForm.cs:1362).

- [x] Import local CSV files through header mapping and a duplicate/skipped preview, saving validated rows atomically as new entries under one consented batch PIN without logging values.
  Source: [CsvImport.cs:28](../CLIENT/src/Vaultee.Core/Storage/CsvImport.cs:28), [AppController.cs:1600](../CLIENT/src/Vaultee/Services/AppController.cs:1600), [CsvMappingForm.cs:19](../CLIENT/src/Vaultee/Forms/CsvMappingForm.cs:19), [CsvPreviewForm.cs:32](../CLIENT/src/Vaultee/Forms/CsvPreviewForm.cs:32), [MainForm.cs:578](../CLIENT/src/Vaultee/Forms/MainForm.cs:578).

- [x] Check password reuse on demand by opening each password record once through the normal PIN flow, comparing SHA-256 hashes, and clearing secrets and hashes without persisting them; PIN cancel or lock aborts, wrong PINs and lockouts skip that record.
  Source: [AppController.cs:762](../CLIENT/src/Vaultee/Services/AppController.cs:762), [PasswordReuseReport.cs:28](../CLIENT/src/Vaultee.Core/Storage/PasswordReuseReport.cs:28), [PasswordReuseReportForm.cs:29](../CLIENT/src/Vaultee/Forms/PasswordReuseReportForm.cs:29), [MainForm.cs:634](../CLIENT/src/Vaultee/Forms/MainForm.cs:634).

- [x] Export a secret-free deployment inventory report with binary SHA-256 hashes, certificate metadata, FIPS/diagnostics observations, and synthetic DPAPI/locked-memory probes retaining native error codes.
  Source: [DeploymentReport.cs:24](../CLIENT/src/Vaultee/Services/DeploymentReport.cs:24), [DataProtector.cs:68](../CLIENT/src/Vaultee.Core/Crypto/DataProtector.cs:68).

- [x] Apply standard WinForms dark presentation and DWM frame styling while retaining High Contrast system colors and capture exclusion.
  Source: [FormAppearance.cs:20](../CLIENT/src/Vaultee/Forms/FormAppearance.cs:20), [FormAppearance.cs:204](../CLIENT/src/Vaultee/Forms/FormAppearance.cs:204), [RecordDialog.cs:70](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:70).

- [x] Publish framework-dependent single-file `Vaultee` executables (`.NET 8` and `.NET 10`, `win-x64` and `win-arm64`) with embedded logo and Windows icon, zero loose `.dll`/symbol files, and per-user startup registration using the executable path.
  Source: [Vaultee.csproj:13](../CLIENT/src/Vaultee/Vaultee.csproj:13), [Vaultee.csproj:14](../CLIENT/src/Vaultee/Vaultee.csproj:14), [Vaultee.csproj:21](../CLIENT/src/Vaultee/Vaultee.csproj:21), [build.bat:116](../build.bat:116), [Publish-Signed.ps1:161](../CLIENT/deployment/Publish-Signed.ps1:161), [LoginHelper.cs:12](../CLIENT/src/Vaultee/Services/LoginHelper.cs:12).

- [x] Sign release executables with Microsoft Azure Artifact Signing and verify product version, Authenticode signature, and timestamp before publishing.
  Source: [Publish-Signed.ps1:99](../CLIENT/deployment/Publish-Signed.ps1:99), [Publish-Signed.ps1:117](../CLIENT/deployment/Publish-Signed.ps1:117), [Publish-Signed.ps1:171](../CLIENT/deployment/Publish-Signed.ps1:171).

- [x] Support per-user `/install` and `/uninstall` into `%LOCALAPPDATA%\Programs\Vaultee` without elevation, prompting for launch-at-Windows-login, registering Start Menu and per-user Uninstall entries, and preserving `%LOCALAPPDATA%\Vaultee` data files.
  Source: [UserInstaller.cs:49](../CLIENT/src/Vaultee/Services/UserInstaller.cs:49), [UserInstaller.cs:101](../CLIENT/src/Vaultee/Services/UserInstaller.cs:101), [InstallForm.cs:6](../CLIENT/src/Vaultee/Forms/InstallForm.cs:6), [Program.cs:88](../CLIENT/src/Vaultee/Program.cs:88).

---

## 7. Reference standards

Primary security publications referenced by Vaultee's design:

- [NIST FIPS 197 — AES](https://csrc.nist.gov/pubs/fips/197/final)
- [NIST FIPS 180-4 — SHA-256](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
- [NIST FIPS 186-5 — Digital Signature Standard](https://csrc.nist.gov/pubs/fips/186-5/final)
- [NIST FIPS 140-3 — Cryptographic Modules](https://csrc.nist.gov/pubs/fips/140-3/final)
- [NIST SP 800-38D — GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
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
