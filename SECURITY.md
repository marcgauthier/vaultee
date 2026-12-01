# Vaultee security and recovery

Vaultee stores passwords and secure notes locally on Windows. There is no server, automatic synchronization, or server administrator who can reset access. Manual encrypted exports provide transfer and backup.

## How a password or note is protected

The protections combine Windows protection, record encryption, a smart-card private key, a vault master secret, and a record PIN. They are not three successive encryption passes with a password, certificate, and PIN.

### 1. Windows protects the local vault file

The active file is `%LOCALAPPDATA%\Vaultee\vault.vlt`. Windows Data Protection API (DPAPI), using the current Windows user scope, protects the complete snapshot, including record metadata and encrypted record payloads.

This protection is tied to the Windows user profile. It is not simply encryption with the text of the user's login password. Copying the file to another Windows account or computer is not a supported transfer method; use encrypted export and import instead.

The vault master is also DPAPI-protected inside the snapshot. During normal use, the application loads it automatically. Listing and searching records can read metadata without opening passwords or note contents or requesting a record PIN.

### 2. Each record has its own encryption

Each password or secure note is encrypted independently with AES-256-GCM. A fresh random 256-bit key is generated for each new seal. That random key is wrapped using the encryption certificate's public key with RSA-OAEP-SHA256.

The actual AES data key is derived from three inputs:

- The random per-record key recovered using the matching private key.
- The vault's random 128-bit master secret.
- That record's six-digit PIN.

The current derivation uses PBKDF2-HMAC-SHA256 with 120,000 iterations and a domain separator. Authenticated encryption binds the record to its account/vault identity, record ID, version, and cryptographic context; modified ciphertext or an incorrect key does not produce a usable plaintext record.

### 3. The certificate protects a key; the private key unlocks it

The certificate contains a public key and identifies its matching private key. The public certificate alone cannot decrypt records. Access requires the matching private key, normally held by the smart card and used through the Windows certificate provider.

A newly issued certificate does not automatically unlock records protected by an older certificate. Vaultee also identifies wrapping certificates by their certificate fingerprint; retaining only an unrelated replacement certificate is insufficient.

### 4. The 12-word phrase represents the vault master

The recovery phrase encodes the randomly generated 128-bit vault master secret. It is not a user-chosen password and is not an additional independent copy of the encryption key.

The master participates in encryption and decryption during normal use, even though Windows loads it without asking for the phrase. You enter the phrase when importing a vault onto a destination device. Export does not require typing it because the source device already has the protected master.

**The recovery phrase alone cannot decrypt records.** A matching primary or configured recovery private key and the record PIN are still required.

## Record PINs and the smart-card PIN

Every password or note can have a different six-digit record PIN. The application asks for a PIN when creating a record. PINs are not saved in the vault or included in exports; they may be cached in memory for the configured lifetime. Disabling caching forces a prompt, and session locking clears cached PINs.

The record PIN is separate from the smart card's own PIN. Windows or the card provider manages the card PIN prompt; Vaultee manages the record PIN.

A six-digit PIN has only one million possible values. It is not equivalent to a strong standalone password. If an attacker obtains both the unwrapped record key and the vault master, PIN guesses can be checked offline against the encrypted record. PBKDF2 adds work per guess, but the record PIN has no guaranteed smart-card-style retry lockout.

## Signatures protect integrity

Records carry RSA-PSS-SHA256 signatures verified against the vault's enrolled signing public keys. Signing detects unauthorized changes and establishes record authorship; it is not another encryption layer.

Encryption and signing certificates have separate roles. Losing only the signing private key does not itself remove the ability to decrypt existing records when their decryption requirements remain available. A usable enrolled signing key is required for new writes and exports. Vaultee provides explicit signing-key enrollment and local revocation controls; see [signing trust and revocation](docs/MANUAL.md#mark-signing-key-compromised).

## Lost cards, replacement certificates, and recovery

| Situation | Result or required action |
| --- | --- |
| Original private key remains usable | Existing records can be opened with the vault master and their PINs. |
| Moving to a new encryption card or certificate | Select the new certificate and use **Renew record encryption…** while the old private key or an existing recovery key is still usable. Verify access before retiring the old card. |
| Original private key is lost, but a recovery key was added to those records beforehand | The matching recovery private key can unwrap their record keys. The vault master and each record PIN remain necessary. |
| All applicable primary and recovery private keys are lost | The encrypted records cannot be recovered through Vaultee. Neither the phrase nor an exported backup replaces these keys. |
| Record PIN is forgotten and is no longer cached | Vaultee has no PIN reset that bypasses record encryption. The card and recovery phrase do not substitute for the PIN. |
| All device copies of the vault master and its recovery phrase are lost | Vault-bound records cannot be decrypted even if their card and PIN remain available. |

Recovery protection must be established before the loss. **Selecting a recovery certificate in Settings does not update existing records.** Use **Renew record encryption…** to add that recovery wrapping to existing records, and verify the result. New records saved with a configured recovery certificate receive its recovery wrapping.

Renewal and recovery-phrase rotation build a complete replacement snapshot before publication. Failure or cancellation must preserve the prior complete vault rather than publish a partially renewed dataset.

## Export, import, and backups

An encrypted `.vaultee` export contains sealed records, encrypted metadata, and public signing trust information. A fresh archive key encrypts the payload with AES-256-GCM; the selected encryption certificate and optional recovery certificate wrap that archive key. A signature authenticates the complete archive.

Exports exclude private keys, the vault master and its phrase, record PINs, and PIN-cache contents. Import verifies independent signing trust, the archive and record signatures, and the entered recovery phrase. The destination protects its local snapshot and master under its own Windows user profile. Replacing an existing vault requires confirmation and an encrypted local backup.

Opening an archive and opening its records are separate operations. Adding a new archive recipient does not automatically give that recipient access to the enclosed record keys. Renew the records when changing their encryption recipients.

Backups are snapshots. **Older exports retain their original certificate, recovery-key, phrase, and record-PIN requirements.** Renewing the active vault does not update files already exported. Create and verify a new export after renewal or phrase rotation, and retain the requirements of any older backups you keep.

The local `.previous` and `.before-import-*` backup files remain DPAPI-bound to the Windows profile; they are not portable exports. No backup can recreate a lost private key or forgotten record PIN.

## Limits and validation

These protections do not make a compromised Windows session or computer safe. Other applications can read a password while it is on the live clipboard. Clipboard clearing, history/cloud exclusion flags, capture exclusion, session cancellation, and locked secret buffers reduce exposure but do not defeat every privileged inspection or capture path. Not every copy made by UI controls or cryptographic providers can be erased by the application.

Protect the Windows account, cards, recovery private keys, recovery phrase, and backups. Keep recovery material separately from the computer and verify recovery with a disposable test vault before relying on it.

Implementation and format details are in [docs/MANUAL.md](docs/MANUAL.md#9-local-vault--encrypted-transfer-formats-technical-reference); source references are in [CONTROLS.md](CONTROLS.md). See the [test coverage guide](CLIENT/tests/README.md) for automated checks, actual test results, and remaining real-card, Windows-profile, and physical-storage validation. A documented security mechanism is not a claim that every deployment or recovery scenario has been certified.

## Native and archive buffer cleanup

DPAPI unprotection clears its native plaintext output before releasing it, including when copying fails. Returned managed plaintext remains caller-owned and must be cleared after use. Archive export payload cleanup begins before locked key allocation and random generation; import uses one bounded decrypted payload buffer that clears on success and failure, avoiding abandoned buffers from stream growth. Frame plaintext and unwrapped key copies also clear. This does not guarantee protection against process dumps, compromised endpoints or copies inside the runtime, UI or cryptographic providers.

Archive formats and cryptographic parameters are unchanged. The 256 MiB file limit keeps frame sequences far below the 64-bit nonce-counter limit. RNG failures abort export before publication.

Publication uses an exclusively created temporary file, flushes and closes it before replacement, and cleans up only files the operation owns. Failed writes, flushes, closes and replacements preserve the prior complete destination. If cleanup also fails, both errors are reported and the owned temporary file may remain. Simulated failures do not establish physical power-loss durability or media sanitization.

## Automatic inactivity locking and deployment reports

Once the main vault window opens, Vaultee locks after five minutes without keyboard, mouse or pointer input within the application. Settings allows 1–120 minutes; inactivity locking cannot be disabled. Activity in another application does not extend the deadline. The background checker runs every 500 ms independently of the UI message loop. Provider calls may finish before cancellation is observed, but canceled operations cannot publish through the existing operation checks. A late input does not unlock an expired session.

Idle locking uses the existing session invalidation: cancellation, cooperative disposal of owned secrets, clearing the PIN cache and owned clipboard, closing secret windows, and clearing the main list. UI cleanup waits for the UI thread to respond. Unlock requires the Windows desktop and selected certificates to be available; it does not guarantee a new card PIN prompt because providers may cache authorization. Card-removal detection and enforced fresh user verification remain unimplemented.

File > Save deployment security report writes JSON with the application/runtime/Windows versions, architecture, selected binary versions and SHA-256 hashes, diagnostics environment observation, Windows FIPS policy observation, selected certificate algorithm/validity/key-size metadata, and synthetic DPAPI/locked-memory probe results. No vault is read and no card private-key operation is requested. It excludes account names, vault paths, certificate subjects/thumbprints, PINs, passwords and private keys. Treat deployment inventory as operational information when sharing it.

A passing probe is functional evidence only. The report does not establish CMVP/FIPS validation, code-signing trust, CA revocation, hardware key storage, provider activation policy, cross-profile DPAPI isolation, or power-loss durability. Failed/unavailable checks remain explicit.

## DPAPI failure diagnosis

Current-user DPAPI requires usable Windows profile resources for the process identity. Error 2 is now preserved as an inner Win32Exception and accompanied by a safe profile/context hint; deployment probes record the numeric native error when available. The application continues to fail closed.

The [independent diagnostic](CLIENT/deployment/Test-CurrentUserDpapi.ps1) compares a minimal native call with Microsoft's ProtectedData implementation using synthetic data. Both fail in the current tool execution context, alongside Vaultee. No application-specific interop discrepancy was found; the profile/context diagnosis remains an inference until acceptance passes under the intended interactive account. See [DPAPI troubleshooting](CLIENT/deployment/DPAPI-TROUBLESHOOTING.md). The application does not load profiles, switch accounts or fall back to machine-wide protection.

## Locking to the system tray

A lock notification clears the main list/search and hides the main window from the desktop/taskbar while retaining its tray icon. Owned managed dialogs are canceled, and secret dialogs continue to use session cancellation and clearing. UI visibility changes occur when the UI thread processes the notification; background invalidation still cancels operation tokens independently.

Tray Open and double-click restore a locked view without changing the session token or loading item metadata. The explicit Unlock vault/File > Unlock action retains the existing desktop/certificate checks. Failed verification leaves the session locked. Queued notifications from an earlier, already-unlocked session cannot hide the newly unlocked window. Restoring from the tray does not establish fresh card-PIN verification.
