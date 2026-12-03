# Client Security Controls

This checklist tracks which security controls are implemented in the Vaultee client codebase.

- `[x]` indicates the control is implemented in the referenced source code (assumed to work as intended).
- `[ ]` indicates the control is not implemented in the client codebase.

Test execution, code verification, compliance certification, and security auditing are outside the scope of this file. See [SECURITY.md](SECURITY.md) for the security architecture and [CLIENT/tests/README.md](../CLIENT/tests/README.md) for test execution.

---

## 1. Stored-data confidentiality and cryptography

- [x] Seal account MFA status, methods and hints inside password records, validate the optional payload, preserve it on reseal, and clear hint buffers and form controls on disposal or lock.
  Source: [RecordCrypto.cs:535](../CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:535), [AccountMfaFields.cs:101](../CLIENT/src/Vaultee/Forms/AccountMfaFields.cs:101), [MainForm.cs:340](../CLIENT/src/Vaultee/Forms/MainForm.cs:340), [AppController.cs:2063](../CLIENT/src/Vaultee/Services/AppController.cs:2063).

- [x] Protect the complete local vault snapshot and nested vault master with current-user Windows DPAPI.
  Source: [LocalVaultStore.cs:162](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:162), [LocalVaultStore.cs:192](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:192), [DataProtector.cs:18](../CLIENT/src/Vaultee.Core/Crypto/DataProtector.cs:18).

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
  Source: [PinCache.cs:31](../CLIENT/src/Vaultee.Core/Crypto/PinCache.cs:31), [AppController.cs:94](../CLIENT/src/Vaultee/Services/AppController.cs:94), [SessionSecurity.cs:57](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:57).

- [x] Accept typed record PIN digits into masked, page-locked fields. Block clipboard operations and erase input on exit or lock.
  Source: [SecurePinField.cs:104](../CLIENT/src/Vaultee/Forms/SecurePinField.cs:104), [SecurePinField.cs:190](../CLIENT/src/Vaultee/Forms/SecurePinField.cs:190), [SecurePinField.cs:208](../CLIENT/src/Vaultee/Forms/SecurePinField.cs:208), [PinDialog.cs:141](../CLIENT/src/Vaultee/Forms/PinDialog.cs:141).

- [x] Scope cached PINs to their vault, record and encrypted seal during normal opens, renewal and rotation.
  Source: [AppController.cs:435](../CLIENT/src/Vaultee/Services/AppController.cs:435), [AppController.cs:893](../CLIENT/src/Vaultee/Services/AppController.cs:893), [AppController.cs:927](../CLIENT/src/Vaultee/Services/AppController.cs:927).

- [x] Enforce a persistent DPAPI-protected per-record PIN retry limit and escalating cooldown lockout (default 5 failures -> 1m/5m/15m/1h/24h; administrative MaxFailedUnlockAttempts 3–10), failing closed on state corruption or clock rollback.
  Source: [PinLockoutStore.cs:129](../CLIENT/src/Vaultee.Core/Storage/PinLockoutStore.cs:129), [PinLockoutStore.cs:167](../CLIENT/src/Vaultee.Core/Storage/PinLockoutStore.cs:167), [AppController.cs:892](../CLIENT/src/Vaultee/Services/AppController.cs:892), [MainForm.cs:996](../CLIENT/src/Vaultee/Forms/MainForm.cs:996).

- [x] Block PIN verification when initialized retry state is missing.
  Source: [PinLockoutStore.cs:235](../CLIENT/src/Vaultee.Core/Storage/PinLockoutStore.cs:235).

## 3. Certificates, signing trust, and key lifecycle

- [x] Select encryption, signing, and optional recovery certificate roles explicitly and resolve record keys by recorded DER fingerprint.
  Source: [CertificateSelector.cs:298](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:298), [CertificateSelector.cs:371](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:371), [AppController.cs:394](../CLIENT/src/Vaultee/Services/AppController.cs:394).

- [x] Sign and verify canonical record contents with RSA-PSS-SHA256 using enrolled and retired public keys.
  Source: [CredentialSigner.cs:30](../CLIENT/src/Vaultee.Core/Storage/CredentialSigner.cs:30), [CredentialSigner.cs:100](../CLIENT/src/Vaultee.Core/Storage/CredentialSigner.cs:100).

- [x] Require proof from the current vault authority and the proposed signing key before signer replacement.
  Source: [AppController.cs:1986](../CLIENT/src/Vaultee/Services/AppController.cs:1986).

- [x] Block writes, exports, and re-enrollment for locally revoked signing keys while pinning exact existing verified copies.
  Source: [AppController.cs:2014](../CLIENT/src/Vaultee/Services/AppController.cs:2014).

- [x] Re-sign records over changed group tags without touching their seals, refusing records from revoked signers and applying tag batches atomically.
  Source: [AppController.cs:1127](../CLIENT/src/Vaultee/Services/AppController.cs:1127), [AppController.cs:1248](../CLIENT/src/Vaultee/Services/AppController.cs:1248), [TagNames.cs:22](../CLIENT/src/Vaultee.Core/Storage/TagNames.cs:22).

- [x] Flag passwords and notes signed by locally revoked keys in the vault list and record details.
  Source: [AppController.cs:769](../CLIENT/src/Vaultee/Services/AppController.cs:769), [AppController.cs:423](../CLIENT/src/Vaultee/Services/AppController.cs:423), [MainForm.cs:1062](../CLIENT/src/Vaultee/Forms/MainForm.cs:1062), [RecordDialog.cs:117](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:117).

- [x] Renew encryption certificates and rotate the recovery phrase as complete atomic transactions.
  Source: [AppController.cs:927](../CLIENT/src/Vaultee/Services/AppController.cs:927).

- [x] Support optional recovery-key RSA-OAEP wrapping for record recovery when the primary key is unavailable.
  Source: [AppController.cs:265](../CLIENT/src/Vaultee/Services/AppController.cs:265), [RecordCrypto.cs:193](../CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:193).

- [x] Accept only hardware-backed certificates (smart card or TPM) for encryption, signing, and recovery; ignore all other system certificates (hard block, no software fallback).
  Source: [CertificateSelector.cs](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs).
  Source: [CertificateSelector.cs:91](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:91), [AppController.cs:284](../CLIENT/src/Vaultee/Services/AppController.cs:284), [MainForm.cs:843](../CLIENT/src/Vaultee/Forms/MainForm.cs:843).

- [x] Check issuing-CA revocation in the background and recheck pending or confirmed results at publication.
  Source: [CertificateSelector.cs:206](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:206), [AppController.cs:191](../CLIENT/src/Vaultee/Services/AppController.cs:191), [AppController.cs:326](../CLIENT/src/Vaultee/Services/AppController.cs:326), [MainForm.cs:779](../CLIENT/src/Vaultee/Forms/MainForm.cs:779), [MainForm.cs:786](../CLIENT/src/Vaultee/Forms/MainForm.cs:786).

- [x] Dual-sign records with RSA-PSS-SHA256 plus ML-DSA-65 and require both signatures on PQ-enrolled vaults, rejecting enrollment and slot mismatches.
  Source: [CredentialSigner.cs:69](../CLIENT/src/Vaultee.Core/Storage/CredentialSigner.cs:69), [CredentialSigner.cs:100](../CLIENT/src/Vaultee.Core/Storage/CredentialSigner.cs:100), [LocalVaultStore.cs:185](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:185), [PqSignatures.cs:19](../CLIENT/src/Vaultee.Core/Crypto/PqSignatures.cs:19).
- [x] Enroll one ML-DSA-65 key per vault with a DPAPI-protected, vault-bound seed; fail closed when the platform lacks ML-DSA or the seed is missing.
  Source: [AppController.cs:441](../CLIENT/src/Vaultee/Services/AppController.cs:441), [AppController.cs:698](../CLIENT/src/Vaultee/Services/AppController.cs:698), [AppController.cs:722](../CLIENT/src/Vaultee/Services/AppController.cs:722), [PqSeedStore.cs:32](../CLIENT/src/Vaultee.Core/Storage/PqSeedStore.cs:32), [PqSeedStore.cs:67](../CLIENT/src/Vaultee.Core/Storage/PqSeedStore.cs:67).

## 4. Import, export, storage integrity, and disposal

- [x] Verify all records of a selected backup individually with freshly entered PINs, enforce retry and session limits, and associate the result with the exact published archive.
  Source: [MainForm.cs:964](../CLIENT/src/Vaultee/Forms/MainForm.cs:964), [AppController.cs:1296](../CLIENT/src/Vaultee/Services/AppController.cs:1296), [BackupStatusStore.cs:39](../CLIENT/src/Vaultee/Services/BackupStatusStore.cs:39).

- [x] Verify portable archives with an independently selected public signing certificate and reject private-key bundles.
  Source: [CertificateSelector.cs:21](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:21), [VaultImportDialogs.cs:31](../CLIENT/src/Vaultee/Forms/VaultImportDialogs.cs:31), [AppController.cs:817](../CLIENT/src/Vaultee/Services/AppController.cs:817).

- [x] Serialize file replacement with session locking and dispose decrypted records when bookkeeping fails.
  Source: [LocalVaultStore.cs:366](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:366), [SessionSecurity.cs:39](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:39), [AppController.cs:492](../CLIENT/src/Vaultee/Services/AppController.cs:492).

- [x] Preserve the configured recovery recipient and stop writes when its certificate is unavailable.
  Source: [SettingsForm.cs:52](../CLIENT/src/Vaultee/Forms/SettingsForm.cs:52), [AppController.cs:209](../CLIENT/src/Vaultee/Services/AppController.cs:209).

- [x] Enforce supported RSA wrap sizes for both archive recipients before publication and during import.
  Source: [CertificateSelector.cs:306](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:306), [VaultTransfer.cs:25](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:25), [VaultTransfer.cs:333](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:333), [VaultTransfer.cs:342](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:342).

- [x] Authorize the destination vault's trust change before importing a different identity or active signer.
  Source: [LocalVaultStore.cs:416](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:416), [AppController.cs:1993](../CLIENT/src/Vaultee/Services/AppController.cs:1993).

- [x] Encrypt and sign portable `.vaultee` archives with ordered GCM frames and a terminal frame, excluding device master, PINs, and private keys.
  Source: [VaultTransfer.cs:14](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:14), [VaultTransfer.cs:113](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:113).

- [x] Authenticate portable (version 2) archives end to end: signature verification before any password KDF, bounded KDF cost, per-record wrap AAD bound to record id/version/key, exact wrap/record agreement, and mutual version rejection with version 1.
  Source: [VaultTransferPortable.cs:41](../CLIENT/src/Vaultee.Core/Storage/VaultTransferPortable.cs:41), [VaultTransferPortable.cs:133](../CLIENT/src/Vaultee.Core/Storage/VaultTransferPortable.cs:133), [VaultTransferPortable.cs:389](../CLIENT/src/Vaultee.Core/Storage/VaultTransferPortable.cs:389), [VaultTransferPortable.cs:719](../CLIENT/src/Vaultee.Core/Storage/VaultTransferPortable.cs:719).

- [x] Restrict portable export to TPM-backed vaults and mandatorily reseal every imported record to the destination hardware, so no password-derived material survives an import.
  Source: [AppController.cs:1455](../CLIENT/src/Vaultee/Services/AppController.cs:1455), [AppController.cs:1478](../CLIENT/src/Vaultee/Services/AppController.cs:1478), [AppController.cs:1502](../CLIENT/src/Vaultee/Services/AppController.cs:1502), [AppController.cs:1800](../CLIENT/src/Vaultee/Services/AppController.cs:1800), [RecordCrypto.cs:242](../CLIENT/src/Vaultee.Core/Crypto/RecordCrypto.cs:242).

- [x] Collect portable-export consent and secrets through capture-excluded dialogs with minimum-length and confirmation checks, clearing buffers on close and cancellation.
  Source: [PortableExportChoiceForm.cs](../CLIENT/src/Vaultee/Forms/PortableExportChoiceForm.cs), [ExportPasswordForm.cs](../CLIENT/src/Vaultee/Forms/ExportPasswordForm.cs), [MainForm.cs:154](../CLIENT/src/Vaultee/Forms/MainForm.cs:154), [VaultImportDialogs.cs](../CLIENT/src/Vaultee/Forms/VaultImportDialogs.cs).

- [x] Verify the recovery phrase and require explicit confirmation before replacing a vault on import, creating a protected pre-import backup first when a vault exists.
  Source: [MainForm.cs:1380](../CLIENT/src/Vaultee/Forms/MainForm.cs:1380), [LocalVaultStore.cs:416](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:416).

- [x] Validate bounded vault schemas, sizes, duplicates, and signatures, and publish updates via flushed same-volume temporary files and atomic replacement.
  Source: [LocalVaultStore.cs:133](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:133), [LocalVaultStore.cs:264](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:264).

- [x] Retain locally known signer revocations when importing snapshots of the same vault.
  Source: [LocalVaultStore.cs:416](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:416).

- [ ] Prevent general vault snapshot rollback or stale-file restoration beyond same-vault revocation retention.
  Source: [LocalVaultStore.cs:416](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:416).
  Explanation: Local storage alone cannot prevent whole-file rollback if the system is already compromised—without an external server or privileged hardware monotonic counter, an attacker with write access to the user profile can replace both the vault file and any local counter with an earlier valid copy, so this item is left `[ ]`.

- [ ] Perform physical media sanitization or cryptographic erasure beyond logical record deletion.
  Source: [AppController.cs:1100](../CLIENT/src/Vaultee/Services/AppController.cs:1100).
  Explanation: User-mode file overwriting cannot reliably sanitize physical blocks on modern SSDs (wear-leveling, NTFS journaling, Volume Shadow Copies). Full-disk encryption (BitLocker) + rotating the recovery phrase is the practical mitigation, so this item is best left `[ ]`.

- [x] Authenticate version 3 and 4 archives with dual RSA plus ML-DSA signatures over the same bytes and a user-confirmed PQ fingerprint.
  Source: [VaultTransfer.cs:205](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:205), [VaultTransferPortable.cs:495](../CLIENT/src/Vaultee.Core/Storage/VaultTransferPortable.cs:495), [VaultTransferPortable.cs:755](../CLIENT/src/Vaultee.Core/Storage/VaultTransferPortable.cs:755), [VaultImportDialogs.cs:91](../CLIENT/src/Vaultee/Forms/VaultImportDialogs.cs:91), [MainForm.cs:1286](../CLIENT/src/Vaultee/Forms/MainForm.cs:1286).

## 5. Session locking, login, and secret exposure

- [x] Require PKI card or TPM enrollment for vault creation or first-run import and persist the binding in the protected local snapshot.
  Source: [FirstRunForm.cs:83](../CLIENT/src/Vaultee/Forms/FirstRunForm.cs:83), [LocalVaultStore.cs:218](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:218), [AppController.cs:483](../CLIENT/src/Vaultee/Services/AppController.cs:483), [AppController.cs:497](../CLIENT/src/Vaultee/Services/AppController.cs:497), [AppController.cs:1803](../CLIENT/src/Vaultee/Services/AppController.cs:1803).

- [x] Require fresh hardware proof and TPM PIN authorization for each unlock.
  Source: [AppController.cs:602](../CLIENT/src/Vaultee/Services/AppController.cs:602), [AppController.cs:542](../CLIENT/src/Vaultee/Services/AppController.cs:542), [TpmVaultKey.cs:44](../CLIENT/src/Vaultee/Services/TpmVaultKey.cs:44), [MainForm.cs:848](../CLIENT/src/Vaultee/Forms/MainForm.cs:848).

- [x] Keep existing vaults locked until the active signer proves possession or the user completes vault recovery.
  Source: [Program.cs:85](../CLIENT/src/Vaultee/Program.cs:85), [MainForm.cs:840](../CLIENT/src/Vaultee/Forms/MainForm.cs:840), [AppController.cs:290](../CLIENT/src/Vaultee/Services/AppController.cs:290), [AppController.cs:329](../CLIENT/src/Vaultee/Services/AppController.cs:329).

- [x] Invalidate active operations, close secret and owned dialogs, clear cached PINs and clipboard, and hide windows to the tray on Windows session lock, disconnect, logoff, or suspend.
  Source: [SessionSecurity.cs:24](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:24), [SessionSecurity.cs:127](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:127), [MainForm.cs:705](../CLIENT/src/Vaultee/Forms/MainForm.cs:705).

- [x] Lock automatically after configurable application inactivity (default 5 minutes, clamped 1–120 minutes) via an independent background timer.
  Source: [InactivityLock.cs:28](../CLIENT/src/Vaultee/Services/InactivityLock.cs:28), [AppSettings.cs:16](../CLIENT/src/Vaultee.Core/Storage/AppSettings.cs:16).

- [x] Hide to the system tray on window close or minimize without stopping the app, and toggle tray Hide/Show dynamically.
  Source: [MainForm.cs:563](../CLIENT/src/Vaultee/Forms/MainForm.cs:563), [MainForm.cs:557](../CLIENT/src/Vaultee/Forms/MainForm.cs:557).

- [x] Lock on card removal, occupied reader disconnect, or loss of required monitoring. Retry monitoring in the background.
  Source: [SmartCardMonitor.cs:123](../CLIENT/src/Vaultee/Services/SmartCardMonitor.cs:123), [SmartCardMonitor.cs:212](../CLIENT/src/Vaultee/Services/SmartCardMonitor.cs:212), [SessionSecurity.cs:127](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:127).

- [x] Require a healthy monitor and a present card before using card-backed or unidentified keys. Reject unlock if monitoring changes during verification.
  Source: [CertificateSelector.cs:50](../CLIENT/src/Vaultee.Core/Certificates/CertificateSelector.cs:50), [AppController.cs:287](../CLIENT/src/Vaultee/Services/AppController.cs:287), [AppController.cs:278](../CLIENT/src/Vaultee/Services/AppController.cs:278), [SessionSecurity.cs:91](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:91), [SessionSecurity.cs:152](../CLIENT/src/Vaultee/Services/SessionSecurity.cs:152).

- [x] Store owned secrets in page-locked native buffers (`VirtualLock`), zeroing on release, and zero native DPAPI and archive buffers before release.
  Source: [SecretBuffer.cs:16](../CLIENT/src/Vaultee.Core/Crypto/SecretBuffer.cs:16), [DataProtector.cs:143](../CLIENT/src/Vaultee.Core/Crypto/DataProtector.cs:143), [VaultTransfer.cs:12](../CLIENT/src/Vaultee.Core/Storage/VaultTransfer.cs:12).

- [x] Exclude secret dialogs from supported screen-capture APIs (`SetWindowDisplayAffinity`), fail closed if exclusion fails, and clear secret controls on close or lock.
  Source: [SecretForm.cs:5](../CLIENT/src/Vaultee/Services/SecretForm.cs:5), [RecordDialog.cs:414](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:414).

- [x] Bind recovery-sheet printing to the original unlocked session. Reject stale confirmations and cancel stale print callbacks.
  Source: [RecoverySheetForm.cs:148](../CLIENT/src/Vaultee/Forms/RecoverySheetForm.cs:148), [RecoverySheetForm.cs:182](../CLIENT/src/Vaultee/Forms/RecoverySheetForm.cs:182), [RecoverySheetForm.cs:211](../CLIENT/src/Vaultee/Forms/RecoverySheetForm.cs:211).

- [x] Auto-hide revealed passwords after a configurable timeout (default 15 seconds, clamped 1–300 seconds) and on hide, close, or session lock.
  Source: [RecordDialog.cs:72](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:72), [RecordDialog.cs:405](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:405), [AppSettings.cs:20](../CLIENT/src/Vaultee.Core/Storage/AppSettings.cs:20).

- [x] Block native cut and copy in secret fields. Publish explicit copies to the history-excluded, timed clipboard only in the current session.
  Source: [SecretTextBox.cs:7](../CLIENT/src/Vaultee/Forms/SecretTextBox.cs:7), [ClipboardService.cs:25](../CLIENT/src/Vaultee/Services/ClipboardService.cs:25), [ClipboardService.cs:69](../CLIENT/src/Vaultee/Services/ClipboardService.cs:69).

- [x] Relaunch Release builds with `DOTNET_EnableDiagnostics=0` and `DOTNET_DiagnosticPorts` removed before opening secrets.
  Source: [ProductionBootstrap.cs:6](../CLIENT/src/Vaultee/Services/ProductionBootstrap.cs:6).

## 6. UI security flows, reporting, and deployment

- [x] Open only the selected record for viewing, editing, copying, or item-level PIN unlock, disabling selection-dependent actions when unselected and suppressing the context menu when locked.
  Source: [MainForm.cs:372](../CLIENT/src/Vaultee/Forms/MainForm.cs:372), [MainForm.cs:417](../CLIENT/src/Vaultee/Forms/MainForm.cs:417), [AppController.cs:892](../CLIENT/src/Vaultee/Services/AppController.cs:892).

- [x] Report overdue and due-soon passwords from vault metadata only using a configurable password change limit (default 30 days, clamped 1–3650 days), and warn via a bottom-right tray popup showing aggregate counts only and closing on lock.
  Source: [AppSettings.cs:19](../CLIENT/src/Vaultee.Core/Storage/AppSettings.cs:19), [PasswordAgeReport.cs:35](../CLIENT/src/Vaultee.Core/Storage/PasswordAgeReport.cs:35), [PasswordAgeReportForm.cs:7](../CLIENT/src/Vaultee/Forms/PasswordAgeReportForm.cs:7), [PasswordAgeAlertForm.cs:7](../CLIENT/src/Vaultee/Forms/PasswordAgeAlertForm.cs:7), [MainForm.cs:521](../CLIENT/src/Vaultee/Forms/MainForm.cs:521), [MainForm.cs:580](../CLIENT/src/Vaultee/Forms/MainForm.cs:580).

- [x] Support a per-credential age-reminder override (inherit, 1–3650 days, or exempt) as validated signed metadata preserved across reseals, honored by the age report and tray alert.
  Source: [CredentialStore.cs:331](../CLIENT/src/Vaultee.Core/Storage/CredentialStore.cs:331), [PasswordAgeReport.cs:35](../CLIENT/src/Vaultee.Core/Storage/PasswordAgeReport.cs:35), [AppController.cs:1076](../CLIENT/src/Vaultee/Services/AppController.cs:1076), [RecordDialog.cs:322](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:322).

- [x] Warn about weak or common new or changed passwords at save time without blocking the save, showing reasons only and never logging password values.
  Source: [PasswordHealth.cs:38](../CLIENT/src/Vaultee.Core/Crypto/PasswordHealth.cs:38), [PasswordHealthDialog.cs:13](../CLIENT/src/Vaultee/Forms/PasswordHealthDialog.cs:13), [RecordDialog.cs:345](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:345).

- [x] Recover selected archive entries through a reviewed merge plan that reseals only applied records to the destination vault with their own PINs, keeps the destination identity, rejects revoked signers, and backs up atomically.
  Source: [VaultMerge.cs:43](../CLIENT/src/Vaultee.Core/Storage/VaultMerge.cs:43), [AppController.cs:1566](../CLIENT/src/Vaultee/Services/AppController.cs:1566), [MergePreviewForm.cs:39](../CLIENT/src/Vaultee/Forms/MergePreviewForm.cs:39), [MainForm.cs:1394](../CLIENT/src/Vaultee/Forms/MainForm.cs:1394).

- [x] Import local CSV files through header mapping and a duplicate/skipped preview, saving validated rows atomically as new entries under one consented batch PIN without logging values.
  Source: [CsvImport.cs:28](../CLIENT/src/Vaultee.Core/Storage/CsvImport.cs:28), [AppController.cs:1706](../CLIENT/src/Vaultee/Services/AppController.cs:1706), [CsvMappingForm.cs:19](../CLIENT/src/Vaultee/Forms/CsvMappingForm.cs:19), [CsvPreviewForm.cs:32](../CLIENT/src/Vaultee/Forms/CsvPreviewForm.cs:32), [MainForm.cs:589](../CLIENT/src/Vaultee/Forms/MainForm.cs:589).

- [x] Check password reuse on demand by opening each password record once through the normal PIN flow, comparing SHA-256 hashes, and clearing secrets and hashes without persisting them; PIN cancel or lock aborts, wrong PINs and lockouts skip that record.
  Source: [AppController.cs:845](../CLIENT/src/Vaultee/Services/AppController.cs:845), [PasswordReuseReport.cs:28](../CLIENT/src/Vaultee.Core/Storage/PasswordReuseReport.cs:28), [PasswordReuseReportForm.cs:29](../CLIENT/src/Vaultee/Forms/PasswordReuseReportForm.cs:29), [MainForm.cs:645](../CLIENT/src/Vaultee/Forms/MainForm.cs:645).

- [x] Export a secret-free deployment inventory report with binary SHA-256 hashes, certificate metadata, FIPS/diagnostics observations, and synthetic DPAPI/locked-memory probes retaining native error codes.
  Source: [DeploymentReport.cs:24](../CLIENT/src/Vaultee/Services/DeploymentReport.cs:24), [DataProtector.cs:68](../CLIENT/src/Vaultee.Core/Crypto/DataProtector.cs:68).

- [x] Apply standard WinForms dark presentation and DWM frame styling while retaining High Contrast system colors and capture exclusion.
  Source: [FormAppearance.cs:20](../CLIENT/src/Vaultee/Forms/FormAppearance.cs:20), [FormAppearance.cs:204](../CLIENT/src/Vaultee/Forms/FormAppearance.cs:204), [RecordDialog.cs:70](../CLIENT/src/Vaultee/Forms/RecordDialog.cs:70).

- [x] Publish framework-dependent single-file `Vaultee` executables (`.NET 8` and `.NET 10`, `win-x64` and `win-arm64`) with embedded logo and Windows icon, zero loose `.dll`/symbol files, and per-user startup registration using the executable path.
  Source: [Vaultee.csproj:13](../CLIENT/src/Vaultee/Vaultee.csproj:13), [Vaultee.csproj:14](../CLIENT/src/Vaultee/Vaultee.csproj:14), [Vaultee.csproj:21](../CLIENT/src/Vaultee/Vaultee.csproj:21), [build.bat:116](../build.bat:116), [Publish-Signed.ps1:161](../CLIENT/deployment/Publish-Signed.ps1:161), [LoginHelper.cs:12](../CLIENT/src/Vaultee/Services/LoginHelper.cs:12).

- [x] Sign release executables with Microsoft Azure Artifact Signing and verify product version, Authenticode signature, and timestamp before publishing.
  Source: [Publish-Signed.ps1:99](../CLIENT/deployment/Publish-Signed.ps1:99), [Publish-Signed.ps1:117](../CLIENT/deployment/Publish-Signed.ps1:117), [Publish-Signed.ps1:171](../CLIENT/deployment/Publish-Signed.ps1:171).

- [x] Require elevation for `/install` and `/uninstall`, refusing standard users before any change.
  Source: [Elevation.cs:8](../CLIENT/src/Vaultee/Services/Elevation.cs:8), [MachineInstaller.cs:55](../CLIENT/src/Vaultee/Services/MachineInstaller.cs:55), [Program.cs:105](../CLIENT/src/Vaultee/Program.cs:105), [Program.cs:154](../CLIENT/src/Vaultee/Program.cs:154).

- [x] Install the single-file executable machine-wide into `C:\Program Files\Vaultee` with machine Start Menu, Uninstall, and Run entries, preserving per-user vault data and never writing user settings or profile files as admin.
  Source: [MachineInstaller.cs:55](../CLIENT/src/Vaultee/Services/MachineInstaller.cs:55), [MachineInstaller.cs:94](../CLIENT/src/Vaultee/Services/MachineInstaller.cs:94), [InstallForm.cs:6](../CLIENT/src/Vaultee/Forms/InstallForm.cs:6), [Program.cs:105](../CLIENT/src/Vaultee/Program.cs:105).

- [x] Migrate legacy per-user installs by removing their program files while preserving vault data, resolving the interactive user's profile under over-shoulder elevation.
  Source: [MachineInstaller.cs:52](../CLIENT/src/Vaultee/Services/MachineInstaller.cs:52), [InteractiveUser.cs:14](../CLIENT/src/Vaultee/Services/InteractiveUser.cs:14), [UserInstaller.cs:30](../CLIENT/src/Vaultee/Services/UserInstaller.cs:30).

- [x] Optionally protect the installing user's vault folder with Controlled Folder Access (folder plus exe allowlist, enforcement only when currently off) and remove only Vaultee's entries on uninstall.
  Source: [DefenderCfa.cs:12](../CLIENT/src/Vaultee/Services/DefenderCfa.cs:12), [DefenderCfa.cs:24](../CLIENT/src/Vaultee/Services/DefenderCfa.cs:24), [DefenderCfa.cs:30](../CLIENT/src/Vaultee/Services/DefenderCfa.cs:30).

### Browser integration development controls

- [x] Reject unconfigured Chromium callers, elevated host processes, and host processes in Windows session zero.
  Source: [BrowserHost/Program.cs:11](../CLIENT/src/Vaultee.BrowserHost/Program.cs:11), [WindowsStatusPipe.cs:99](../CLIENT/src/Vaultee.BrowserProtocol/WindowsStatusPipe.cs:99).

- [x] Bound and validate relay frame lengths, JSON fields and encodings before forwarding.
  Source: [BrowserFrame.cs:14](../CLIENT/src/Vaultee.BrowserProtocol/BrowserFrame.cs:14), [BrowserFrame.cs:42](../CLIENT/src/Vaultee.BrowserProtocol/BrowserFrame.cs:42), [BrowserHost/Program.cs:54](../CLIENT/src/Vaultee.BrowserHost/Program.cs:54).

- [x] Restrict the browser listener to a local first-instance pipe and verify the client Windows session.
  Source: [WindowsStatusPipe.cs:22](../CLIENT/src/Vaultee.BrowserProtocol/WindowsStatusPipe.cs:22), [WindowsStatusPipe.cs:54](../CLIENT/src/Vaultee.BrowserProtocol/WindowsStatusPipe.cs:54).

- [x] Require mutual proofs and key confirmation before a synthetic encrypted status response.
  Source: [StatusChannel.cs:29](../CLIENT/src/Vaultee.BrowserProtocol/StatusChannel.cs:29), [status-client.js:49](../BROWSER-EXTENSION/prototype/status-client.js:49).

- [x] Protect pairing trust with current-user DPAPI, a private Windows directory, and exclusive store ownership.
  Source: [BrowserPairingStore.cs:45](../CLIENT/src/Vaultee.Core/Storage/BrowserPairingStore.cs:45), [BrowserPairingStore.cs:320](../CLIENT/src/Vaultee.Core/Storage/BrowserPairingStore.cs:320).

- [x] Require the original guarded session to publish pending approval and persist a revocation intent before replacing trust.
  Source: [BrowserPairingStore.cs:136](../CLIENT/src/Vaultee.Core/Storage/BrowserPairingStore.cs:136), [BrowserPairingStore.cs:192](../CLIENT/src/Vaultee.Core/Storage/BrowserPairingStore.cs:192), [BrowserPairingSessionTests.cs:201](../CLIENT/tests/Vaultee.Windows.Tests/BrowserPairingSessionTests.cs:201).

- [x] Block previous browser authorizations after a failed revocation or unclean close and clear peer trust only through a guarded reset.
  Source: [BrowserPairingStore.cs:208](../CLIENT/src/Vaultee.Core/Storage/BrowserPairingStore.cs:208), [BrowserPairingStore.cs:52](../CLIENT/src/Vaultee.Core/Storage/BrowserPairingStore.cs:52).

- [x] Verify the separate desktop signing identity and bind its use to the originating unlocked session.
  Source: [BrowserDesktopIdentity.cs:50](../CLIENT/src/Vaultee.Core/Storage/BrowserDesktopIdentity.cs:50), [BrowserDesktopIdentity.cs:91](../CLIENT/src/Vaultee.Core/Storage/BrowserDesktopIdentity.cs:91), [BrowserDesktopIdentity.cs:121](../CLIENT/src/Vaultee.Core/Storage/BrowserDesktopIdentity.cs:121).

- [x] Commit the extension pin through strict IndexedDB durability before acknowledging storage in the pairing protocol component.
  Source: [pairing-store.js:17](../BROWSER-EXTENSION/prototype/pairing-store.js:17), [status-client.js:116](../BROWSER-EXTENSION/prototype/status-client.js:116).

- [x] Require explicit trusted desktop approval and an authenticated browser commit acknowledgment before authorizing a paired peer.
  Source: [BrowserPairingForm.cs:162](../CLIENT/src/Vaultee/Forms/BrowserPairingForm.cs:162), [BrowserPairingSession.cs:13](../CLIENT/src/Vaultee/Services/BrowserPairingSession.cs:13), [StatusChannel.cs:302](../CLIENT/src/Vaultee.BrowserProtocol/StatusChannel.cs:302).

- [x] Match eligible password-record metadata to exact canonical HTTPS origins and bind one-use selections to the connection, desktop session and record seal.
  Source: [BrowserOrigin.cs:14](../CLIENT/src/Vaultee.BrowserProtocol/BrowserOrigin.cs:14), [AppController.Browser.cs:11](../CLIENT/src/Vaultee/Services/AppController.Browser.cs:11), [BrowserLoginSelection.cs:41](../CLIENT/src/Vaultee/Services/BrowserLoginSelection.cs:41).

- [x] Revalidate a visible top-level document and the exact eligible form before the one-shot field writer can apply values.
  Source: [login-target.js:7](../BROWSER-EXTENSION/prototype/login-target.js:7), [login-target.js:70](../BROWSER-EXTENSION/prototype/login-target.js:70).

- [x] Bind toolbar-initiated fixture fill to the active tab and Chrome document ID, and inject only into the isolated world.
  Source: [background.js:24](../BROWSER-EXTENSION/prototype/background.js:24), [tab-fill.js:44](../BROWSER-EXTENSION/prototype/tab-fill.js:44), [tab-fill.js:201](../BROWSER-EXTENSION/prototype/tab-fill.js:201).

- [x] Dispatch bounded lookup metadata only after authenticated key confirmation and explicit responder opt-in.
  Source: [StatusChannel.cs:172](../CLIENT/src/Vaultee.BrowserProtocol/StatusChannel.cs:172), [LoginLookupWire.cs:15](../CLIENT/src/Vaultee.BrowserProtocol/LoginLookupWire.cs:15), [status-client.js:64](../BROWSER-EXTENSION/prototype/status-client.js:64).

- [x] Recheck paired peer trust and policy before querying the verified paired vault for browser metadata.
  Source: [BrowserPairingSession.cs:99](../CLIENT/src/Vaultee/Services/BrowserPairingSession.cs:99), [AppController.Browser.cs:11](../CLIENT/src/Vaultee/Services/AppController.Browser.cs:11).

- [x] Validate a selected handle on the original encrypted connection, recheck its record seal, and keep credential release disabled pending review.
  Source: [StatusChannel.cs:212](../CLIENT/src/Vaultee.BrowserProtocol/StatusChannel.cs:212), [AppController.Browser.cs:22](../CLIENT/src/Vaultee/Services/AppController.Browser.cs:22), [BrowserPairingSession.cs:143](../CLIENT/src/Vaultee/Services/BrowserPairingSession.cs:143).

- [x] Render account choices as text in extension-owned UI, cancel selection when its popup closes before a choice, and preserve the operation after a valid choice for desktop approval.
  Source: [background.js:40](../BROWSER-EXTENSION/prototype/background.js:40), [background.js:188](../BROWSER-EXTENSION/prototype/background.js:188), [accounts.js:8](../BROWSER-EXTENSION/prototype/accounts.js:8).

- [ ] Complete independent secure-channel review and verify authenticated pairing before enabling browser credential operations.
  Source: [BROWSER-PROTOCOL.md](BROWSER-PROTOCOL.md).

- [x] Require confirmation and existing record authorization in the inactive selected-login authorizer.
  Source: [AppController.Browser.cs:38](../CLIENT/src/Vaultee/Services/AppController.Browser.cs:38), [BrowserLoginAuthorizationTests.cs:14](../CLIENT/tests/Vaultee.Windows.Tests/BrowserLoginAuthorizationTests.cs:14).

- [x] Prepare capture-protected fill approval with a foreground owner, default cancellation and bounded session/operation lifetime.
  Source: [BrowserFillApprovalForm.cs:20](../CLIENT/src/Vaultee/Forms/BrowserFillApprovalForm.cs:20), [BrowserFillApprovalForm.cs:74](../CLIENT/src/Vaultee/Forms/BrowserFillApprovalForm.cs:74), [BrowserFillApprovalForm.cs:119](../CLIENT/src/Vaultee/Forms/BrowserFillApprovalForm.cs:119).

- [x] Consume an encrypted frame once and clear its owned buffer after write, cancellation or rejection.
  Source: [BrowserEncryptedFrame.cs:21](../CLIENT/src/Vaultee.BrowserProtocol/BrowserEncryptedFrame.cs:21), [BrowserEncryptedFrame.cs:35](../CLIENT/src/Vaultee.BrowserProtocol/BrowserEncryptedFrame.cs:35), [BrowserResponseProtector.cs:19](../CLIENT/src/Vaultee.BrowserProtocol/BrowserResponseProtector.cs:19).

- [x] Prepare single-frame delivery under the session gate and perform bounded cancelable I/O outside it.
  Source: [BrowserSecretDelivery.cs:44](../CLIENT/src/Vaultee/Services/BrowserSecretDelivery.cs:44), [BrowserSecretDelivery.cs:79](../CLIENT/src/Vaultee/Services/BrowserSecretDelivery.cs:79), [LocalVaultStore.cs:452](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:452).

- [x] Verify standard-user pairing, popup selection and cancellation through the actual desktop coordinator with a disposable signed vault.
  Source: [BrowserDesktopFixture.cs:13](../CLIENT/tests/Vaultee.Windows.Tests/BrowserDesktopFixture.cs:13), [Test-StatusNativeMessaging.ps1:99](../BROWSER-EXTENSION/tests/Test-StatusNativeMessaging.ps1:99).

- [x] Keep browser integration disabled by default, let restrictive machine policy win, and fail closed with no authorized store extension.
  Source: [AppSettings.cs:18](../CLIENT/src/Vaultee.Core/Storage/AppSettings.cs:18), [BrowserIntegrationPolicy.cs:33](../CLIENT/src/Vaultee/Services/BrowserIntegrationPolicy.cs:33), [BrowserIntegrationService.cs:47](../CLIENT/src/Vaultee/Services/BrowserIntegrationService.cs:47).

- [x] Serve sequential bounded browser connections with per-peer and global rate limits and suspend on lock, disable, or vault change.
  Source: [BrowserIntegrationService.cs:152](../CLIENT/src/Vaultee/Services/BrowserIntegrationService.cs:152), [BrowserRateLimiter.cs:13](../CLIENT/src/Vaultee/Services/BrowserRateLimiter.cs:13), [BrowserPairingSession.cs:123](../CLIENT/src/Vaultee/Services/BrowserPairingSession.cs:123).

- [x] Close each selection with an authenticated applied/not-applied acknowledgment at the next counter and a bounded wait.
  Source: [LoginCompletionWire.cs:11](../CLIENT/src/Vaultee.BrowserProtocol/LoginCompletionWire.cs:11), [StatusChannel.cs:267](../CLIENT/src/Vaultee.BrowserProtocol/StatusChannel.cs:267), [login-lookup-wire.js:82](../BROWSER-EXTENSION/prototype/login-lookup-wire.js:82), [status-client.js:117](../BROWSER-EXTENSION/prototype/status-client.js:117).

- [x] Arm the login target before desktop approval and complete only on an explicit return to the same focused top-level document.
  Source: [tab-fill.js:102](../BROWSER-EXTENSION/prototype/tab-fill.js:102), [tab-fill.js:162](../BROWSER-EXTENSION/prototype/tab-fill.js:162), [background.js:142](../BROWSER-EXTENSION/prototype/background.js:142).

- [x] Validate review-gate selections without consuming so the future dispatcher consumes each handle exactly once.
  Source: [BrowserLoginSelection.cs:92](../CLIENT/src/Vaultee/Services/BrowserLoginSelection.cs:92), [AppController.Browser.cs:22](../CLIENT/src/Vaultee/Services/AppController.Browser.cs:22).

- [x] Offer the toolbar fill through an equivalent keyboard shortcut with identical sender and context checks.
  Source: [manifest.json:9](../BROWSER-EXTENSION/prototype/manifest.json:9), [background.js:24](../BROWSER-EXTENSION/prototype/background.js:24).

- [x] Encode versioned generate/save/update commands with bounded UTF-8-byte fields and reject unknown ops, truncations, and trailing bytes.
  Source: [BrowserCommandWire.cs:45](../CLIENT/src/Vaultee.BrowserProtocol/BrowserCommandWire.cs:45), [BrowserCommandWire.cs:58](../CLIENT/src/Vaultee.BrowserProtocol/BrowserCommandWire.cs:58), [BrowserCommandWire.cs:77](../CLIENT/src/Vaultee.BrowserProtocol/BrowserCommandWire.cs:77), [phase3-wire.js:8](../BROWSER-EXTENSION/prototype/phase3-wire.js:8).

- [x] Dispatch Phase 3 commands only on explicit responder opt-in with per-command counter schedules and deferred completion acknowledgments.
  Source: [StatusChannel.cs:186](../CLIENT/src/Vaultee.BrowserProtocol/StatusChannel.cs:186), [status-client.js:129](../BROWSER-EXTENSION/prototype/status-client.js:129), [BROWSER-PROTOCOL.md](BROWSER-PROTOCOL.md).

- [x] Keep Phase 3 desktop authorizers unreachable from any browser route until independent review, reusing confirmation, PIN/hardware, and atomic publication.
  Source: [AppController.BrowserPhase3.cs:19](../CLIENT/src/Vaultee/Services/AppController.BrowserPhase3.cs:19), [AppController.BrowserPhase3.cs:70](../CLIENT/src/Vaultee/Services/AppController.BrowserPhase3.cs:70), [AppController.BrowserPhase3.cs:117](../CLIENT/src/Vaultee/Services/AppController.BrowserPhase3.cs:117).

- [x] Stage one generated candidate for 120 seconds bound to vault/origin/context/session, and complete each update request ID at most once per session.
  Source: [BrowserPhase3Support.cs:25](../CLIENT/src/Vaultee/Services/BrowserPhase3Support.cs:25), [BrowserPhase3Support.cs:51](../CLIENT/src/Vaultee/Services/BrowserPhase3Support.cs:51), [BrowserPhase3Support.cs:115](../CLIENT/src/Vaultee/Services/BrowserPhase3Support.cs:115).

- [x] Compare-and-swap browser updates against the consumed handle seal and reselect instead of overwriting on any mismatch.
  Source: [AppController.cs:1040](../CLIENT/src/Vaultee/Services/AppController.cs:1040), [AppController.BrowserPhase3.cs:117](../CLIENT/src/Vaultee/Services/AppController.BrowserPhase3.cs:117).

- [x] Recognize only unambiguous new-password forms, fill new fields without touching current-password, and read save candidates one-shot from explicit gestures.
  Source: [login-target.js:170](../BROWSER-EXTENSION/prototype/login-target.js:170), [login-target.js:185](../BROWSER-EXTENSION/prototype/login-target.js:185), [login-target.js:196](../BROWSER-EXTENSION/prototype/login-target.js:196).

- [x] Run generate/save/update from explicit menu or keyboard gestures with consent UI, two-phase return checks, and no background observation.
  Source: [background.js:285](../BROWSER-EXTENSION/prototype/background.js:285), [background.js:333](../BROWSER-EXTENSION/prototype/background.js:333), [background.js:373](../BROWSER-EXTENSION/prototype/background.js:373), [save-confirm.js:8](../BROWSER-EXTENSION/prototype/save-confirm.js:8).

- [x] Install the per-user browser relay without elevation only from a matching-signed local executable with canonical manifests and conflict-safe registration.
  Source: [BrowserHostInstaller.cs:51](../CLIENT/src/Vaultee/Services/BrowserHostInstaller.cs:51), [BrowserHostInstaller.cs:64](../CLIENT/src/Vaultee/Services/BrowserHostInstaller.cs:64), [BrowserHostInstaller.cs:102](../CLIENT/src/Vaultee/Services/BrowserHostInstaller.cs:102).

- [x] Remove only owned registrations and host files on uninstall, keep vault and pairings, and fail Firefox closed pending reviewed ID encoding.
  Source: [BrowserHostInstaller.cs:124](../CLIENT/src/Vaultee/Services/BrowserHostInstaller.cs:124), [BrowserHostInstaller.cs:162](../CLIENT/src/Vaultee/Services/BrowserHostInstaller.cs:162).

- [x] Package extensions reproducibly from local sources with strict permission/CSP/remote-code gates and per-browser hashes.
  Source: [Build-ExtensionPackage.ps1](../BROWSER-EXTENSION/packaging/Build-ExtensionPackage.ps1).

- [ ] Complete independent protocol/implementation review, resolve findings, and record hardware/platform acceptance before any release.
  Source: [BROWSER-REVIEW-PACKAGE.md](BROWSER-REVIEW-PACKAGE.md).

---

## 7. Enterprise administrative policies (Phase 1)

- [x] Resolve each administrative setting per-setting from machine policy, user policy, user preference, then built-in default, recording the controlling source; absent, mistyped, out-of-range, or unreadable values mean Not Configured.
  Source: [EnterprisePolicy.cs:138](../CLIENT/src/Vaultee.Core/Storage/EnterprisePolicy.cs:138), [EnterprisePolicy.cs:215](../CLIENT/src/Vaultee.Core/Storage/EnterprisePolicy.cs:215), [EnterprisePolicy.cs:225](../CLIENT/src/Vaultee.Core/Storage/EnterprisePolicy.cs:225).

- [x] Read the 64-bit machine and user policy keys without elevation at startup before any vault opens, reload on registry change without restart, and re-read before sensitive operations.
  Source: [WindowsPolicySource.cs:12](../CLIENT/src/Vaultee/Services/WindowsPolicySource.cs:12), [WindowsPolicySource.cs:110](../CLIENT/src/Vaultee/Services/WindowsPolicySource.cs:110), [Program.cs:96](../CLIENT/src/Vaultee/Program.cs:96).

- [x] Clamp idle-lock and PIN-cache durations to their administrative maxima while preserving shorter user choices, and disable PIN caching when disallowed.
  Source: [EnterprisePolicy.cs:320](../CLIENT/src/Vaultee.Core/Storage/EnterprisePolicy.cs:320), [EnterprisePolicy.cs:330](../CLIENT/src/Vaultee.Core/Storage/EnterprisePolicy.cs:330), [AppController.cs:115](../CLIENT/src/Vaultee/Services/AppController.cs:115).

- [x] Lock the vault at an absolute administrative session deadline regardless of activity, via an independent background timer that tightens without restart.
  Source: [SessionDeadline.cs:30](../CLIENT/src/Vaultee/Services/SessionDeadline.cs:30), [AppController.cs:117](../CLIENT/src/Vaultee/Services/AppController.cs:117).

- [x] Lock instead of hiding to the tray on minimize when the minimize-lock policy is set.
  Source: [MainForm.cs:91](../CLIENT/src/Vaultee/Forms/MainForm.cs:91).

- [x] Enforce the administrative PIN retry threshold (3–10, default 5) with threshold-relative escalating cooldowns.
  Source: [PinLockoutStore.cs:52](../CLIENT/src/Vaultee.Core/Storage/PinLockoutStore.cs:52), [PinLockoutStore.cs:92](../CLIENT/src/Vaultee.Core/Storage/PinLockoutStore.cs:92).

- [x] Block encrypted/portable export and vault/portable/CSV import plus selective recovery inside backend operations when disallowed, and disable the corresponding menus.
  Source: [AppController.cs:1264](../CLIENT/src/Vaultee/Services/AppController.cs:1264), [AppController.cs:1395](../CLIENT/src/Vaultee/Services/AppController.cs:1395), [MainForm.cs:246](../CLIENT/src/Vaultee/Forms/MainForm.cs:246).

- [x] Re-prove hardware possession before exports when required: fresh card private-key operations, or a newly entered TPM vault PIN; fail closed without a PIN reader.
  Source: [AppController.cs:641](../CLIENT/src/Vaultee/Services/AppController.cs:641), [AppController.cs:623](../CLIENT/src/Vaultee/Services/AppController.cs:623), [MainForm.cs:894](../CLIENT/src/Vaultee/Forms/MainForm.cs:894).

- [x] Enforce the administrative portable-export password floor (never below the built-in 12) at the creation dialog and in the controller; opening pre-policy archives is unaffected.
  Source: [ExportPasswordForm.cs:101](../CLIENT/src/Vaultee/Forms/ExportPasswordForm.cs:101), [AppController.cs:1461](../CLIENT/src/Vaultee/Services/AppController.cs:1461).

- [x] Restrict export destinations to the administrator-configured directory when user-chosen backup locations are forbidden.
  Source: [EnterprisePolicy.cs:384](../CLIENT/src/Vaultee.Core/Storage/EnterprisePolicy.cs:384).

- [x] Skip vault `.previous` and `.before-import` safety copies when local backups are disallowed, while settings and PIN retry state keep their crash copies.
  Source: [LocalVaultStore.cs:43](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:43), [LocalVaultStore.cs:335](../CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs:335).

- [x] Disable recovery-sheet and export-code printing when disallowed.
  Source: [RecoverySheetForm.cs:187](../CLIENT/src/Vaultee/Forms/RecoverySheetForm.cs:187), [MainForm.cs:184](../CLIENT/src/Vaultee/Forms/MainForm.cs:184).

- [ ] Enforce server, synchronization, TLS, offline-access, secure-desktop, plaintext/bulk-export, and attachment policies.
  Source: [EnterprisePolicy.cs:303](../CLIENT/src/Vaultee.Core/Storage/EnterprisePolicy.cs:303).
  Explanation: Phase 1 parses and reports these values but Vaultee has no server, updater, secure desktop, plaintext/bulk export, or attachment surface to enforce them against, so this item is left `[ ]` until those surfaces exist.

---

## 8. Reference standards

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
