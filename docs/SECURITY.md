# Vaultee security and recovery

Vaultee stores passwords and secure notes locally on Windows. There is no server, automatic synchronization, or server administrator who can reset access. Manual encrypted exports provide transfer and backup.

New vaults require a PKI card in a monitored USB reader or a TPM 2.0 key. The DPAPI-protected vault snapshot records the enrolled mode and certificates. The TPM's Platform Crypto Provider protects the non-exportable private key and enforces its usage PIN. Vaultee enters that PIN into Windows using a temporary cleared buffer, challenges the enrolled key on each unlock, and releases its authorized key handle when the session locks. A wrong or missing PIN and unavailable hardware leave the vault locked. The public certificate in the Windows Personal store can be exported independently of the private key.

Portable archives omit the hardware binding. Restore verifies the source signature, recovery phrase, and each record PIN, then re-encrypts and signs records for the already enrolled destination. If the TPM key or vault PIN is lost, an export wrapped to an independent recovery card remains recoverable with that card, the phrase, and the record PINs.

## How a password or note is protected

The protections combine Windows protection, record encryption, a smart-card private key, a vault master secret, and a record PIN. They are not three successive encryption passes with a password, certificate, and PIN.

### 1. Windows protects the local vault file

The active file is `%LOCALAPPDATA%\Vaultee\vault.vlt`. Windows Data Protection API (DPAPI), using the current Windows user scope, protects the complete snapshot, including record metadata and encrypted record payloads.

This protection is tied to the Windows user profile. It is not simply encryption with the text of the user's login password. Copying the file to another Windows account or computer is not a supported transfer method; use encrypted export and import instead.

The vault master is also DPAPI-protected inside the snapshot. During normal use, the application loads it automatically. Listing and searching records can read metadata without opening passwords or note contents or requesting a record PIN.

### 2. Each record has its own encryption

Each password or secure note is encrypted independently with AES-256-GCM. A fresh random 256-bit key is generated for each new seal. That random key is wrapped using the encryption certificate's public key with RSA-OAEP-SHA256.

Account MFA status, methods, and optional identifying hints are encrypted inside the password record. Opening them uses the existing record unlock, and resealing or restoring the record carries those details forward. Vault metadata and reports exclude them. The setting documents MFA on the associated account.

The actual AES data key is derived from three inputs:

- The random per-record key recovered using the matching private key.
- The vault's random 128-bit master secret.
- That record's six-digit PIN.

The current derivation uses PBKDF2-HMAC-SHA256 with 120,000 iterations and a domain separator. Authenticated encryption binds the record to its account/vault identity, record ID, version, and cryptographic context; modified ciphertext or an incorrect key does not produce a usable plaintext record.

### 3. The certificate protects a key; the private key unlocks it

The certificate contains a public key and identifies its matching private key. The public certificate alone cannot decrypt records. Access requires the matching private key, normally held by the smart card and used through the Windows certificate provider.

A newly issued certificate does not automatically unlock records protected by an older certificate. Vaultee also identifies wrapping certificates by their certificate fingerprint; retaining only an unrelated replacement certificate is insufficient.

Session unlock challenges the enrolled private key with fresh RSA-PSS and RSA-OAEP operations. TPM unlock requires the vault PIN on each attempt. The destination hardware enrollment remains in force on restore.

Vaultee only uses hardware-backed certificates: smart-card (PKI) certificates and TPM certificates. Every other certificate on the system is ignored — it is not listed for selection and cannot enroll a vault, unlock, encrypt, or sign. TPM keys are verified through the Platform Crypto Provider; smart-card keys additionally require healthy reader monitoring with a card present. There is no software-certificate fallback.

When the vault unlocks or reloads certificates, Windows checks the selected certificates' CRL or OCSP endpoints in the background. Certificate-dependent saves, export, renewal, and signer enrollment wait for the relevant checks to finish. Vaultee checks again at file replacement and retains confirmed revocations across certificate refresh and session lock for the running process. A completed unavailable check permits offline work unless Vaultee already confirmed revocation. Existing records can still be read and migrated to usable replacement certificates.

### 4. The 12-word phrase represents the vault master

The recovery phrase encodes the randomly generated 128-bit vault master secret. It is not a user-chosen password and is not an additional independent copy of the encryption key.

The master participates in encryption and decryption during normal use, even though Windows loads it without asking for the phrase. You enter the phrase when importing a vault onto a destination device. Export does not require typing it because the source device already has the protected master.

**The recovery phrase alone cannot decrypt records.** A matching primary or configured recovery private key and the record PIN are still required.

Recovery-sheet printing uses the session that opened the sheet. Vaultee rechecks it after printer confirmation and at the print callbacks. Locking before confirmation prevents job submission, even if the user unlocks again before the dialog returns. Windows and the selected printer control jobs that have already completed submission.

## Record PINs and the smart-card PIN

Every password or note can have its own six-digit record PIN. Creation, confirmation and access prompts accept typed ASCII digits into masked, page-locked buffers. Clipboard, window-text and accessibility value interfaces cannot read or write the digits. Vaultee clears its input buffers on acceptance, cancellation, session lock and disposal. Input and capture protections remain subject to the security of the running Windows session.

A cached PIN authorizes only the vault, record and encrypted seal that supplied it. Renewal and phrase rotation use that same scope. The cache uses Windows same-process memory encryption in page-locked buffers and decrypts only temporary, page-locked copies for verification. A background timer erases expired entries independently of the UI. Session locking clears the cache synchronously and rejects insertions from the former session. If cache protection or unprotection fails, Vaultee requires normal PIN verification on the next attempt that needs the entry. Set the cache duration to zero to prompt for each record.

The record PIN is separate from the smart card's own PIN. Windows or the card provider manages the card PIN prompt; Vaultee manages the record PIN.

A six-digit PIN has only one million possible values. It is not equivalent to a strong standalone password. Vaultee enforces a persistent, DPAPI-protected per-record PIN retry limit (`%LOCALAPPDATA%\Vaultee\pin-lockout.dat`, storing hashed record keys only): 5 consecutive wrong user-entered PINs lock that record for 1 minute, escalating to 5 minutes, 15 minutes, 1 hour, and 24 hours, failing closed on corrupt lockout state or backwards clock rollback. This throttles interactive guessing inside the application; however, if an attacker obtains an offline copy of both the unwrapped record key and the vault master, PIN guesses can still be checked offline against the encrypted record outside the app's local counter (mitigated by 120,000-iteration PBKDF2 per record).

Vaultee records retry-state initialization before accepting a PIN. A missing initialized retry file blocks PIN verification. Restore the current protected retry-state file under the same Windows profile, or transfer a verified portable backup to a clean Windows profile with all recovery materials. Restoring earlier valid profile files can roll back local counters.

## Signatures protect integrity

Records carry RSA-PSS-SHA256 signatures verified against the vault's enrolled signing public keys. Signing detects unauthorized changes and establishes record authorship; it is not another encryption layer. Group tags are signed metadata: changing them re-signs the record without touching its seal, and tampered tags fail verification on load. Per-credential age-reminder limits are signed metadata in the same way. The weak-password warning and reuse check are advisory: the warning never blocks saving, and the reuse scan compares hashes that are cleared immediately and never stored. Groups only organize entries; they never gate access, so credentials needing independent access controls belong in a separate vault with its own unlock and recovery setup.

Encryption and signing certificates have separate roles. Losing only the signing private key does not itself remove the ability to decrypt existing records when their decryption requirements remain available. A usable enrolled signing key is required for new writes and exports. Vaultee provides explicit signing-key enrollment and local revocation controls; see [signing trust and revocation](MANUAL.md#mark-signing-key-compromised).

The record list and details show a warning when the record's signer appears in the local vault's revoked-key list. Vaultee derives the warning from the verified snapshot. It still requires the record to match the exact copy retained at revocation and enforces the usual decryption and PIN checks.

## Post-quantum signatures and their limits

Records, vault identities, and transfer archives (envelope versions 3 and 4) additionally carry ML-DSA-65 (FIPS 204) signatures, and verifiers require both the RSA and the PQ signature on PQ-enrolled vaults. The PQ signature covers the same bytes as the RSA one; stripping it fails verification, and a vault whose records disagree with its PQ enrollment is rejected on load.

Each vault generates its own ML-DSA key locally at enrollment. The 32-byte seed lives DPAPI-protected in `pq-seed.dat`, bound to the vault id; unlike RSA keys it is software-held, because enrolled smart cards and TPM keys are RSA by construction. RSA therefore keeps the hardware while PQ adds a second, quantum-resistant authorship factor. The seed never enters exports: imports reseal records to the destination's key, and a transfer keeps working when the destination adopts a fresh local key (retiring the source public key for verification).

PQ trust on transfer is explicit: importing a version 3 or 4 archive shows the archive's 64-character PQ fingerprint, which must be confirmed against the source computer's **Settings** fingerprint through a trusted source, exactly like the signing-certificate fingerprint. ML-DSA is platform-gated at runtime: vaults created where it is unavailable stay RSA-only, and version 3/4 archives cannot be read there. PQ vaults never silently become RSA-only.

Scope is signatures only. Record encryption (AES-256-GCM), RSA-OAEP key wrapping, and the PBKDF2 PIN derivation are unchanged classical cryptography; harvest-now/decrypt-later pressure on confidentiality is out of scope for this change. If the seed file is lost, the vault still opens, and the next save enrolls a fresh local key while retiring the old public key.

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

When a configured recovery certificate is missing or ineligible, vault creation, record saves, bulk renewal, phrase rotation and archive export fail before publication. Settings retains the missing selection when saving unrelated preferences. Explicitly selecting None allows subsequent writes with the primary recipient alone.

Renewal and recovery-phrase rotation build a complete replacement snapshot before publication. Failure or cancellation must preserve the prior complete vault rather than publish a partially renewed dataset.

## Export, import, and backups

**Verify backup** uses the import checks for archive signatures, recovery materials, and record integrity. It opens one record at a time and asks for each record PIN subject to the existing retry limits. The check leaves the active vault intact. It compares the SHA-256 digest of the bytes checked with the exact export originally published. The last export and verification dates and restore requirements are stored in current-user DPAPI-protected `backup-status.dat`. A separate-profile or replacement-PC restore also exercises destination enrollment and publication.

An encrypted `.vaultee` export contains sealed records, encrypted metadata, and public signing trust information. A fresh archive key encrypts the payload with AES-256-GCM; the selected encryption certificate and optional recovery certificate wrap that archive key. A signature authenticates the complete archive; version 3 and 4 archives add a second ML-DSA signature over the same bytes plus the in-band PQ public key.

Exports exclude private keys, the vault master and its phrase, record PINs, and PIN-cache contents. Import verifies independent signing trust, the archive and record signatures, and the entered recovery phrase. The destination protects its local snapshot and master under its own Windows user profile. Replacing an existing vault requires confirmation and an encrypted local backup.

The importer accepts an independently trusted public signing certificate, including an expired one. Both runtime targets reject private-key bundles in the certificate picker. Trust comes from the user's independent verification of the source certificate or signing key fingerprint. The archive has no trusted signing timestamp, so the certificate's validity period cannot establish when it was signed. The importer still verifies the archive signature and applies the destination's known signing-key revocations.

Opening an archive and opening its records are separate operations. Adding a new archive recipient does not automatically give that recipient access to the enclosed record keys. Renew the records when changing their encryption recipients.

Selection and export enforce the archive's RSA modulus limits for both recipients. The writer checks each actual wrapped key length against its modulus. The reader requires a 256–512 byte primary wrap and accepts a zero-length wrap only in the optional recovery slot.

Backups are snapshots. **Older exports retain their original certificate, recovery-key, phrase, and record-PIN requirements.** Renewing the active vault does not update files already exported. Create and verify a new export after renewal or phrase rotation, and retain the requirements of any older backups you keep.

The local `.previous` and `.before-import-*` backup files remain DPAPI-bound to the Windows profile; they are not portable exports. No backup can recreate a lost private key or forgotten record PIN.

Selective recovery merges chosen archive entries into the live vault (which keeps its identity) after the same archive, signer, and phrase checks as import. Each applied entry is opened with its own PIN and resealed to the destination; same-vault merges union revocation lists, other-vault merges keep the destination's, and entries from revoked signers are rejected. A local CSV import instead reads plaintext passwords into managed memory (kept out of logs; row numbers only in error reports), so delete the file after importing. Its entries share one explicitly consented batch PIN until the user splits them with per-record PIN changes.

## Portable TPM exports and their security levels

A TPM chip never releases its private key, so a TPM-bound (version 1) export is unreadable on any other computer unless a recovery card was enrolled. **File → Export portable vault (TPM)…** closes that gap for TPM-backed vaults with a version 2 envelope: while the source vault is unlocked, every record's random card key is translated under a fresh archive key, and that archive key is additionally wrapped by a password block (PBKDF2-HMAC-SHA256 with a fresh 16-byte salt at 600,000 iterations, AES-256-GCM). The original RSA wraps are retained, the source TPM still signs the whole file, and import verifies that signature against the independently trusted source certificate before anything else. Import then requires the export secret, the recovery phrase, and each record PIN, and mandatorily reseals every record to the destination TPM: no password-derived material survives an import. Card vaults are intentionally excluded — a card vault already moves with its card or recovery card.

Three levels, strongest first:

1. **TPM-bound export (version 1).** Useless off-chip without the recovery private key. There is nothing to guess offline. Use it whenever the destination has the card or recovery card.
2. **Portable export with generated code.** The code is 128 random bits shown once as twelve words. Offline guessing is infeasible, but the file plus the code opens the vault on any computer (with phrase and record PINs), with no hardware binding. This is the default portable choice.
3. **Portable export with your password.** Strength equals your password's entropy times the 600,000-iteration KDF. A short or reused password falls to offline guessing by anyone holding the file. Use at least 12 characters, unique to this export; prefer the generated code.

Handle every portable file as a full secret copy:

1. Store the file and its code/password in different places. Never email them together, never sync both to the same cloud folder, and never keep the code in a file next to the export.
2. Delete the portable file as soon as the destination import is verified. Vaultee cannot revoke an export: rotating the phrase or re-encrypting the live vault does not change files already exported, and an export's code/password cannot be changed afterwards.
3. Print the code with the sheet's **Print…** and keep the paper where only you can reach it. The code and password dialogs are capture-excluded, but do not screenshot them and do not leave them open.
4. On the destination, import directly from first-run setup (choosing TPM-backed storage) or from the File menu: the file, the export secret, the source recovery phrase, every record PIN, and the verified source public signing certificate are all required.

## Limits and validation

The Start Menu shortcut and Installed Apps entry use the icon embedded in the installed executable. The icon travels with the executable as part of the single-file release.

These protections do not make a compromised Windows session or computer safe. Other applications can read a password while it is on the live clipboard. Clipboard clearing, history/cloud exclusion flags, capture exclusion, session cancellation, and locked secret buffers reduce exposure but do not defeat every privileged inspection or capture path. Not every copy made by UI controls or cryptographic providers can be erased by the application.

Protect the Windows account, cards, recovery private keys, recovery phrase, and backups. Keep recovery material separately from the computer and verify recovery with a disposable test vault before relying on it.

Vaultee runs with standard user privileges and keeps its files in the user profile, so anything running as the same Windows user — including malware — can copy, damage, or delete those files. Stolen copies alone do not reveal passwords or note contents: those stay sealed until opened with the hardware private keys, record PINs, and recovery phrase, and forged or altered records fail signature verification on load (copied files can at most expose display metadata such as names, URLs, and usernames). But nothing in the user profile can stop same-user malware from corrupting or deleting the vault, and actively malicious software on the computer (keyloggers, memory scrapers) can capture secrets while you use them. Best practice is to keep verified encrypted backups in a separate location (see [Export, import, and backups](#export-import-and-backups)) and confirm you can restore from them.

Installation itself requires elevation and places the executable in Program Files, whose ACLs stop standard-user tampering with the program (a step up from the former per-user install location). The installer never writes user settings or profile files while elevated. Optionally it adds the installing user's vault folder to Defender Controlled Folder Access and allowlists the installed executable, as a ransomware layer that still cannot stop same-user deletion outside CFA's rules; enforcement applies machine-wide, so it is off unless selected.

Credential, generator and recovery-phrase text boxes suppress native copy, cut and context menus. The explicit copy actions publish through Vaultee's clipboard owner with Windows history and cloud exclusions.

Implementation and format details are in [MANUAL.md](MANUAL.md#9-local-vault--encrypted-transfer-formats-technical-reference); source references are in [CONTROLS.md](CONTROLS.md). See the [test coverage guide](../CLIENT/tests/README.md) for automated checks, actual test results, and remaining real-card, Windows-profile, and physical-storage validation. A documented security mechanism is not a claim that every deployment or recovery scenario has been certified.

## Native and archive buffer cleanup

DPAPI unprotection clears its native plaintext output before releasing it, including when copying fails. Returned managed plaintext remains caller-owned and must be cleared after use. Archive export payload cleanup begins before locked key allocation and random generation; import uses one bounded decrypted payload buffer that clears on success and failure, avoiding abandoned buffers from stream growth. Frame plaintext and unwrapped key copies also clear. This does not guarantee protection against process dumps, compromised endpoints or copies inside the runtime, UI or cryptographic providers.

Archive formats and cryptographic parameters are unchanged. The 256 MiB file limit keeps frame sequences far below the 64-bit nonce-counter limit. RNG failures abort export before publication.

Record opens dispose the decrypted password, notes and used PIN if post-decryption bookkeeping fails. Completed failed PIN attempts can update the protected counter even when a session locks during verification.

Publication uses an exclusively created temporary file, flushes and closes it before replacement, and cleans up only files the operation owns. Failed writes, flushes, closes and replacements preserve the prior complete destination. If cleanup also fails, both errors are reported and the owned temporary file may remain. Simulated failures do not establish physical power-loss durability or media sanitization.

## Automatic inactivity locking and deployment reports

Once the main vault window opens, Vaultee locks after five minutes without keyboard, mouse or pointer input within the application. Settings allows 1–120 minutes; inactivity locking cannot be disabled. Activity in another application does not extend the deadline. The background checker runs every 500 ms independently of the UI message loop. File replacement and session locking share a gate. If session locking wins, the operation cannot replace the file. A replacement already admitted finishes before the lock takes effect. A late input does not unlock an expired session.

The background PC/SC watcher starts before vault setup or unlock. Windows card removal and occupied-reader disconnect events invalidate the session on the watcher thread. Loss of monitoring also invalidates sessions and unlock attempts that require a card. Vaultee blocks new secret operations, cancels active ones, and clears cached PINs independently of the UI. Closing secret windows, clearing the main list, and clearing Vaultee-owned clipboard data depend on the UI thread responding. Copies already pasted into other applications remain under those applications' control.

PKI enrollment and unlock require one present card in a monitored USB reader. Vaultee opens the enrolled key containers for that reader and verifies the private-key challenges. It checks the monitoring generation again before opening the session. A backend failure discards the PC/SC context and triggers a retry. A fresh snapshot restores eligibility for explicit unlock. If a TPM session uses a recovery card, monitoring remains required until the session locks. The Windows card provider controls whether the challenge prompts for a fresh card PIN.

File > Save deployment security report writes JSON with the application/runtime/Windows versions, architecture, selected binary versions and SHA-256 hashes, diagnostics environment observation, Windows FIPS policy observation, selected certificate algorithm/validity/key-size metadata, and synthetic DPAPI/locked-memory probe results. No vault is read and no card private-key operation is requested. It excludes account names, vault paths, certificate subjects/thumbprints, PINs, passwords and private keys. Treat deployment inventory as operational information when sharing it.

A passing probe is functional evidence only. The report does not establish CMVP/FIPS validation, code-signing trust, CA revocation, hardware key storage, provider activation policy, cross-profile DPAPI isolation, or power-loss durability. Failed/unavailable checks remain explicit.

## DPAPI failure diagnosis

Current-user DPAPI requires usable Windows profile resources for the process identity. Error 2 is now preserved as an inner Win32Exception and accompanied by a safe profile/context hint; deployment probes record the numeric native error when available. The application continues to fail closed.

The independent diagnostic compares a native call with Microsoft's ProtectedData implementation using synthetic data. Both probes passed in the current validation environment. Run the diagnostic again under the intended deployment account and verify cross-profile isolation separately. [Independent diagnostic](../CLIENT/deployment/Test-CurrentUserDpapi.ps1) · [DPAPI troubleshooting](../CLIENT/deployment/DPAPI-TROUBLESHOOTING.md)

## Locking to the system tray

A lock notification clears the main list/search and hides the main window from the desktop/taskbar while retaining its tray icon. Owned managed dialogs are canceled, and secret dialogs continue to use session cancellation and clearing. UI visibility changes occur when the UI thread processes the notification; background invalidation still cancels operation tokens independently.

Tray **Show** and double-click open the Login window. **Unlock vault** checks the desktop and requires fresh proof from the enrolled hardware key. Failed or interrupted verification leaves the session locked. A card provider can reuse cached PIN authorization for the challenge.

## Browser integration development

The solution includes a separate development relay and a synthetic authenticated status lab. Desktop integration is opt-in and off by default; restrictive machine policy always wins, and builds with no authorized store extension fail closed. A desktop development build with an explicit extension allowlist exposes a local endpoint only while the user requests pairing or status from the capture-protected Settings dialog, or while the normal integration service runs its sequential bounded accept loop (one connection at a time, per-peer and global rate limits). The dialog requires TPM signing unless machine policy explicitly permits a labeled software channel identity, an unelevated interactive session, and machine policy permission. Lock suspends the endpoint. The protocol endpoint accepts no credential commands. Production activation, credential operations, and installation are pending independent review and deployment tests. [Development status](BROWSER-INTEGRATION.md) · [Browser threat model](BROWSER-THREAT-MODEL.md)

The desktop trust-store component protects public pairing metadata with current-user DPAPI and Windows ACLs and binds it to a vault and desktop identity. Pending entries confer no trust. The store requires the original guarded desktop session to commit an unexpired approval. The store writes a marker before serving authorized trust. A failed revocation or unclean close leaves the previously authorized peers unavailable until an explicit reset. Restoring old protected trust files can restore trust, so recovery procedures must address browser pairings before the store is enabled in the desktop app. [Persistent pairing and revocation](BROWSER-INTEGRATION.md#persistent-pairing-and-revocation)

The browser identity component uses a separate P-256 key. TPM enrollment verifies the Platform Crypto Provider and its export and signing policy. The software path requires explicit permission and stores the private key under current-user DPAPI. Identity handles expire with the originating unlocked desktop session. The extension pairing component stores a non-extractable key and its desktop pin in the same IndexedDB transaction. Browser key flags do not prevent a compromised extension or copied browser profile from using an available identity. [Persistent pairing and revocation](BROWSER-INTEGRATION.md#persistent-pairing-and-revocation)

The browser login lookup component uses canonical HTTPS origins and an existing signature-verified vault snapshot. It excludes secure notes and compromised signers and produces bounded metadata choices with expiring, one-use selection handles. The explicit development listener accepts an encrypted lookup from a paired peer and rechecks machine policy, peer trust, vault identity and session cancellation before returning metadata. It retains the same authenticated connection for one selection with the original document context and the next directional counters. Selection validates its handle without consuming (the future reviewed dispatcher consumes exactly once) and rechecks the record seal against a verified snapshot, without opening the record. The only selection result reports that independent review is required. Each selection closes with an authenticated applied/not-applied acknowledgment at the next counter and a bounded wait; missing or invalid acknowledgments close and discard. Connection exit invalidates all handles. Account metadata is rendered as text in the extension-owned popup and never sent to the content script. [Login lookup development](BROWSER-INTEGRATION.md#login-lookup-development)

The development extension tests one-shot fill through a toolbar grant on a loopback HTTPS fixture. It checks the active tab and browser document ID before and after authorization and revalidates the form and fields in the isolated world at delivery. The test values are fixed synthetic strings. The account workflow arms the login target before desktop approval; closing the chooser before a choice cancels, while closing after a valid choice preserves the operation so the user can approve in Desktop and complete with an explicit second toolbar action (or its equivalent shortcut) on the same focused top-level document within 30 seconds. [Browser fixture setup](../BROWSER-EXTENSION/README.md)

An inactive controller method prepares selected-login authorization for a future reviewed dispatcher. It requires an explicit confirmation callback, consumes the connection-scoped handle, verifies the record seal before and after existing record authorization, and rechecks peer/session authorization. It preserves the existing PIN cache and persistent retry paths and returns only the username and an owned locked password buffer, with notes and PINs confined to the existing record-opening scope. Browser commands cannot invoke this method. Its caller must hold the secret-operation lease through cleanup and validate the binding again at the guarded ciphertext-release point. Independent review and release-path integration remain required.

The prepared capture-protected fill approval dialog shows the browser's claimed canonical origin, profile label, extension ID, record name and username. It never displays the password or collects a PIN. Its helper requires a visible foreground desktop owner and uses normal owned-dialog behavior. It defaults to Cancel and renders Unicode formatting characters in record text as visible escapes. Session invalidation, operation cancellation and a two-minute deadline close it and clear its detail controls. The helper rechecks cancellation after the dialog returns, including cancellation immediately after an Allow click. Browser commands do not open this dialog; the future reviewed dispatcher must connect it to the authorization method. [BrowserFillApprovalForm.cs](../CLIENT/src/Vaultee/Forms/BrowserFillApprovalForm.cs)

The prepared delivery component takes ownership of one already encrypted application frame. Final admission is serialized with the desktop lock/publication gate, and the writer performs cancelable I/O outside that gate with a ten-second deadline. Session or connection cancellation discards an unclaimed frame; an in-flight frame stays owned by its writer until I/O finishes. Direct parent-token checks prevent delayed cancellation callbacks from admitting stale work. Consumed frames cannot be retried. The storage helper retains a verified snapshot under the existing store lock before admission enters the session gate, preserving the store-then-session lock order. Admission callbacks must not acquire storage/trust/UI locks or perform browser I/O. The future dispatcher still needs to connect peer/policy invalidation, context validation and stream teardown. This component is not a browser credential-release route. [BrowserSecretDelivery.cs](../CLIENT/src/Vaultee/Services/BrowserSecretDelivery.cs)

Phase 3 generation, save, and update commands are versioned and bounded (UTF-8 byte lengths, explicit result codes, per-command counter schedules, deferred acknowledgments) and dispatched only on explicit responder opt-in, which the product never enables before review. Desktop authorizers reuse trusted approval, existing PIN/cache/hardware authorization, and atomic compare-and-swap publication; generated candidates stage for 120 seconds bound to vault/origin/context/session, and update request IDs complete at most once per live session. The extension recognizes only unambiguous new-password forms, never writes current-password fields with generated values, refuses nonempty targets, and captures save/update candidates one-shot from explicit gestures. The per-user host installer requires a matching-signed local executable, canonical manifests, and conflict-safe HKCU registration with no elevation; uninstall removes only owned keys and files; Firefox fails closed. Extension packages build reproducibly from local sources with permission/CSP/remote-code gates. Nothing here is published or released; see the review package for open gates and residual risks. [Review package](BROWSER-REVIEW-PACKAGE.md)

## Enterprise administrative policies

Administrators can bound or disable security-sensitive behavior through `HKLM\SOFTWARE\Policies\Vaultee` and `HKCU\SOFTWARE\Policies\Vaultee`, resolved per setting with machine policy winning over user policy, user preference, and built-in default. Enforcement lives in the backend operations (controller gates, session timers, storage switches), not only in disabled menu items, and blocked operations name the controlling policy. Policies load before any vault opens, refresh on unlock and before exports and imports, and tighten without restart through registry monitoring.

HKCU values are a convenience layer, not a security boundary: software running as the same user can change them. Requirements that must hold against the user belong in HKLM, which only an administrator can write. Machine policies control the legitimate Vaultee application; they do not create a boundary against malware that can modify or inject code into the application itself, read an unlocked vault's memory, or copy passwords the user is authorized to view. For stronger enforcement, combine registry policies with signed binaries, administrator-protected installation directories, and Windows App Control (WDAC).

An absent, mistyped, out-of-range, or unreadable value means Not Configured and falls through to the next layer — never a crash, and never a bypass of mandatory protections. Administrative values can only restrict within their documented ranges: idle and cache caps cannot exceed their bounds, the PIN retry threshold cannot leave 3–10, the export password floor cannot drop below 12, and settings older than a policy (such as a shorter user timeout or a pre-policy archive password) keep working. Mandatory behavior — AES-256-GCM record encryption, hardware-backed keys, smart-card removal locking, and session-lock triggers — is asserted by policy but cannot be relaxed through it. [EnterprisePolicy.cs](../CLIENT/src/Vaultee.Core/Storage/EnterprisePolicy.cs)
