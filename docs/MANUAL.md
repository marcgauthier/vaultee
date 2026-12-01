# Vaultee User Manual

Vaultee is a standalone Windows password and secure-note vault built with .NET 8 Windows Forms. All data stays local on your computer—no account, cloud sync, or network connection is required. Each entry is individually encrypted using your smart-card/certificate key, a 6-digit record PIN, and your vault's 12-word recovery phrase, and the local vault file is protected with current-user Windows DPAPI.

---

## 1. Prerequisites and Installation

### Requirements
- Windows 10/11 (x64 or ARM64)
- [.NET 8 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/8.0)
- A usable encryption and signing certificate in your Windows current-user certificate store (for example, an Entrust or other supported smart card/reader)

### Command-Line Options
Run `Vaultee.exe` with any of the following optional arguments:

| Argument | What it does |
| --- | --- |
| *(none)* | Starts Vaultee. If a vault already exists, starts locked and opens the **Login** window so you can confirm your certificates. |
| `/install` (or `--install`) | Installs Vaultee for the current Windows user (no administrator privileges required) into `%LOCALAPPDATA%\Programs\Vaultee\Vaultee.exe`, creates a Start Menu shortcut, registers Vaultee in Windows **Installed Apps**, and asks whether Vaultee should start automatically with Windows. Existing vault data in `%LOCALAPPDATA%\Vaultee` is preserved. |
| `/uninstall` (or `--uninstall`) | Removes the per-user installation, Start Menu shortcut, startup entry, and Installed Apps entry. Your encrypted vault data in `%LOCALAPPDATA%\Vaultee` is **not** deleted. |
| `--tray` | Starts Vaultee locked and hidden in the Windows system tray. The **Login** window appears the first time you show Vaultee from the tray. |

---

## 2. First-Run Setup

When no vault exists yet in `%LOCALAPPDATA%\Vaultee\vault.vlt`, Vaultee opens the **Welcome to Vaultee** setup window:

- **Certificates…**: Opens **Settings** so you can choose your **Encryption**, **Signing / import trust**, and optional **Recovery** certificates before creating or importing a vault.
- **Create vault**: Tests RSA-OAEP decryption and RSA-PSS signing with your selected certificates, creates a fresh encrypted vault, and displays your **12-word Recovery Sheet**. Print or write down the recovery phrase and store it safely offline.
- **Import vault…**: Imports a portable `.vaultee` backup exported from another computer (see [Import encrypted vault…](#import-encrypted-vault)).

---

## 3. Login Window (Unlocking the Vault)

Whenever you restart Vaultee on an existing vault—or restore Vaultee after it has locked—the password list stays hidden and Vaultee opens the **Vaultee — Login** window:

- **Encryption certificate**: Dropdown listing eligible encryption certificates from your current-user Windows store (pre-selected from your saved settings).
- **Signing certificate**: Dropdown listing eligible signing certificates (pre-selected from your saved settings).
- **Refresh certificates**: Re-scans the Windows certificate store (use this if you inserted your smart card after the window opened).
- **Unlock vault**: Verifies that the selected certificates are available and unlocks the vault session, opening the main password list window. If you changed certificate selections, the confirmed choices are saved automatically once unlock succeeds.
- **Footer**: Shows copyright (`Copyright (c) Marc Gauthier 2026`), GNU GPLv3 free-software notice, and a link to `github.com/marcgauthier/vaultee`.

Closing (`X`) or minimizing the Login window hides it to the system tray without stopping Vaultee.

---

## 4. Main Vault Window & System Tray

Once unlocked, the main Vaultee window displays:
- **Menu bar**: **File**, **Items**, and **About** menus.
- **Header bar**: Vaultee logo and quick-action buttons (**Add password** and **Add secure note**).
- **Search box**: Filters the list in real time by matching text across **Name**, **URL**, and **Username** (case-insensitive).
- **Vault list**: Shows **Name**, **URL**, and **Username** metadata only (no passwords or note contents are decrypted until you open or copy a specific item). Double-clicking any row opens it in **View** mode. Right-clicking opens the item context menu.
- **Status bar**: Shows local vault status, active file path, or feedback after actions such as unlocking an item or rotating the recovery phrase.

### Closing, Minimizing, and the System Tray
- Clicking the window **Close (`X`)** button or **Minimize** hides Vaultee to the system tray instead of stopping the application.
- Right-clicking the Vaultee **"V"** shield icon in the system tray shows:
  - **Hide** *(when a Vaultee window is visible)*: Hides Vaultee to the system tray.
  - **Show** *(when Vaultee is hidden)*: Restores the main window if unlocked, or opens the **Login** window if locked.
  - **Exit**: Closes and stops Vaultee completely.
- Double-clicking the tray icon restores Vaultee (or opens the **Login** window if locked).

### Automatic Locking
Vaultee automatically locks, cancels active secret operations, closes secret and owned dialogs, clears cached PINs and owned clipboard data, and hides to the system tray when:
- You choose **File → Lock**.
- The configured **inactivity timeout** expires (default **5 minutes** without keyboard/mouse input inside Vaultee).
- Windows locks, disconnects, logs off, or suspends.

### Password Renewal Tray Alert
When the vault unlocks (and periodically every 6 hours while running unlocked), Vaultee checks password ages from local metadata. If any passwords are past or approaching your configured change limit (default **30 days**):
- A small notification window slides up from the bottom-right corner near the system tray showing **only counts** (never account names, URLs, usernames, or passwords).
- Click **Renew now…** to open the **Password age report** and update old passwords, or **Dismiss** to close the alert (it also auto-dismisses after 12 seconds and closes immediately if the vault locks).

### Appearance, High Contrast & Keyboard Navigation
- Vaultee uses standard Windows Forms controls and .NET drawing only (Segoe UI typography, dark navy palette, blue primary actions, embedded logo, and custom `"V"` shield icon)—no external UI packages, downloaded assets, or external fonts are required.
- Forms opened in **Windows High Contrast** mode automatically retain Windows system colors. Supported Windows 11 title bars use native frame-color attributes, while native file dialogs, message boxes, and smart-card provider prompts follow Windows/provider styling. Recovery QR codes and printed sheets keep black-on-white rendering.
- Dialogs support **Enter** for their primary action and **Escape** to cancel or close; multiline note fields retain **Enter** for new lines.
- Security protections remain fail-closed regardless of appearance: missing card capability, failed screen-capture exclusion, or failed memory locking blocks the affected action.

---

## 5. File Menu

### Export encrypted vault…
Creates a portable, signed, AES-GCM encrypted `.vaultee` archive of your entire vault for backup or transfer to another Windows PC.
- **Input**: Choose a destination file name (default `Vaultee-YYYYMMDD-HHMMSS.vaultee`). You cannot overwrite the active `vault.vlt` file.
- **What is exported**: All encrypted records, metadata, vault identity, and signer history.
- **What is NOT exported**: Private keys, record PINs, and the DPAPI-protected local master blob. To import on another PC you will need the `.vaultee` file, your 12-word recovery phrase, the matching encryption/recovery certificate, and the trusted signing certificate.

### Import encrypted vault…
Replaces the local vault with a portable `.vaultee` archive (import **replaces** rather than merges).
- **Inputs**:
  1. Select the `.vaultee` file to import.
  2. Enter the **12-word recovery phrase** (BIP-39 words separated by spaces) of the exported vault.
  3. Confirm replacement after Vaultee verifies the archive signature, decrypts the archive, and checks the recovery phrase verifier.
- **Safety & trust**: Trust comes exclusively from your independently selected Windows signing certificate—never from public keys embedded inside an untrusted archive. Before replacing an existing vault, Vaultee saves a DPAPI-protected backup at `%LOCALAPPDATA%\Vaultee\vault.vlt.before-import-<id>`. Same-vault imports cannot undo locally known signer revocations. Cached PINs and owned clipboard data are cleared on import. Older network formats and server backups are not supported import formats.

### Recovery sheet…
Displays your vault's current **12-word recovery phrase** together with a scannable **QR code**.
- **Actions**: **Print…** prints a paper recovery sheet (black on white); **Close** closes the dialog and clears secret controls.
- **Note**: The recovery phrase protects the vault master key; opening individual records still requires each record's smart-card/recovery key and 6-digit record PIN.

### Password age report…
Opens a metadata-only report listing all **passwords** that are past or within the warning window (up to 7 days, or `limit / 4` for shorter limits) of your configured **Password change limit** (default 30 days). Secure notes are excluded. No passwords are decrypted and no PINs are requested to view the report.
- **Columns**: `Name`, `App/URL`, `Username`, `Changed` (`yyyy-MM-dd`), `Age` (days), and `Status` (`Overdue by N d`, `Due today`, or `Due in N d`), sorted most urgent first.
- **Actions**: Select a row and click **Change password…** (or double-click a row) to open that item directly in **Edit** mode (using its normal card + PIN flow). Click **Close** to exit.

### Save deployment security report…
Saves a JSON inventory and diagnostic report for deployment/IT review without opening the vault or requesting any PIN.
- **Input**: Choose a `.json` destination **outside** `%LOCALAPPDATA%\Vaultee` (default `Vaultee-security-report.json`).
- **Contents**: Windows/runtime/app version and architecture, SHA-256 hashes and versions of `Vaultee.exe`, `System.Private.CoreLib.dll`, `crypt32.dll`, `bcrypt.dll`, and `ncrypt.dll`, selected certificate RSA key sizes/validity/algorithms, diagnostics environment and Windows FIPS policy observations, and synthetic DPAPI and locked-memory probe results.
- **Privacy**: Excludes vault contents, account names, certificate subjects/thumbprints, vault paths, PINs, passwords, and private keys.

### Settings…
Configures your certificates and application preferences (saved to `%LOCALAPPDATA%\Vaultee\local-settings.json`):

| Setting | Valid Input / Range | Default | Purpose |
| --- | --- | --- | --- |
| **Encryption** | Dropdown of eligible encryption certificates | *(Required)* | Primary certificate whose public key wraps new/renewed record keys and whose private key unwraps them. |
| **Signing / import trust** | Dropdown of eligible signing certificates | *(Required)* | Certificate used to sign saved records/exports and trusted when verifying imports. |
| **Recovery (optional)** | Dropdown of eligible encryption certificates or `None` | `None` | Optional backup certificate that receives a second key wrap on new/resealed records so records can still be opened if the primary card is lost. Adding or changing this applies to existing records after running **Renew record encryption…**. |
| **PIN cache minutes** | Integer `0`–`120` | `10` | How long verified 6-digit record PINs stay cached in locked memory during an unlocked session. Set `0` to disable caching and prompt on every open. Changing this clears the current cache. |
| **Lock after idle minutes** | Integer `1`–`120` | `5` | Minutes of inactivity inside Vaultee before automatically locking and hiding to the tray. Cannot be disabled. |
| **Password change limit (days)** | Integer `1`–`3650` | `30` | Maximum recommended age for passwords before they appear as overdue (or due soon) in **Password age report…** and the bottom-right tray alert. |
| **Show password timeout (seconds)** | Integer `1`–`300` | `15` | How long clicking **Show** on a password detail dialog reveals the password before automatically re-masking it. |
| **Launch at Windows login** | Checkbox | Unchecked | Adds or removes the current-user Windows `Run` startup entry for Vaultee. |

Click **Save** to apply and persist changes, or **Cancel** to discard.

### Enroll selected signing certificate…
Enrolls the signing certificate currently selected in **Settings** as the active signing authority for future saves and exports.
- **Requirements**: Your selected signing certificate must have an accessible private key (Vaultee tests signing/verification first) and must not be locally revoked. Up to 8 retired signing keys are retained in vault history so older records remain verifiable.

### Renew record encryption…
Re-encrypts every record in the vault to the **Encryption** and optional **Recovery** certificates currently selected in **Settings**, keeping your existing recovery phrase, record IDs, versions, and timestamps intact.
- **Requirements**: Access to the old decryption/recovery key(s) and each record's 6-digit PIN. PINs already in memory or entered during renewal are automatically tried across matching records.
- **Atomicity**: Runs as a single transaction; if cancelled or if any record fails, the existing vault remains completely unchanged.

### Rotate recovery phrase…
Generates a brand-new 12-word recovery phrase (vault master) and re-encrypts every record under the new phrase while preserving each record's own 6-digit PIN.
- **Requirements**: Every record must be unlocked with its card key and its own 6-digit PIN. PINs already in memory and PINs entered during rotation are tried automatically for matching records, so you are prompted at most once per distinct PIN not yet in memory (even when `PIN cache minutes` is `0`).
- **Output**: Displays the new **Recovery sheet** upon completion and updates the status bar with the count of re-encrypted records. Older `.vaultee` exports still require their original recovery phrase.

### Lock *(and Unlock when locked)*
- **Lock**: Immediately locks the vault session, cancels active operations, closes secret and owned dialogs, clears cached PINs and owned clipboard data, and hides Vaultee to the system tray.
- **Unlock**: Hidden while the vault is unlocked; restores unlock verification if the vault is locked.

### Exit
Stops Vaultee completely, removes the system tray icon, and clears in-memory secrets and owned clipboard data.

### Generate password…
Opens the standalone **Create a strong password** generator dialog:
- **Length**: Integer `4`–`64` (default `24`).
- **Character sets**: Checkboxes for **A–Z**, **a–z**, **0–9**, and **Special** (at least one must be checked).
- **Buttons**:
  - **Generate**: Creates a new cryptographically random password matching your options.
  - **Copy**: Copies the generated password to the clipboard (excluded from Windows clipboard history/cloud sync and auto-cleared after 30 seconds).
  - **Use**: Returns the generated password when opened from a password record dialog.
  - **Cancel**: Closes the dialog and clears the generated text.

---

## 6. Items Menu & ListView Right-Click Context Menu

All **Items** menu commands are also available by right-clicking the vault list.
- When **no item is selected**, only **Add password** and **Add secure note** are enabled; selection-dependent actions (`View`, `Edit`, `Delete`, `Mark signing key compromised…`, `Copy username`, `Copy password / note`) are disabled and **Unlock** is hidden.
- When **an item is selected**, all item actions are enabled and **Unlock** appears in the right-click context menu.
- When the vault is **locked**, the context menu cannot be opened.

### Add password
Opens the **Add password** dialog (screen-capture protected):
- **Name** *(required)*: Display name for the entry (e.g., `Company Email`).
- **App/URL** *(optional)*: Application name or website URL (e.g., `https://mail.example.com`).
- **Username** *(optional)*: Login username or email address.
- **Password** *(required)*: Masked by default. Inline buttons to the right:
  - **Generate…**: Opens the password generator and inserts the chosen password.
  - **Show** / **Hide**: Temporarily reveals the password for the configured **Show password timeout** (default 15 seconds) before automatically re-masking it.
  - **Copy**: Copies the password to the clipboard (30-second auto-clear, excluded from clipboard history/cloud sync).
- **Notes** *(optional)*: Multiline notes field (press Enter for new lines).
- **OK**: Prompts you to **Set record PIN**—enter and confirm a **6-digit numeric PIN** (`000000`–`999999`) for this item. A forgotten record PIN cannot be recovered.

### Add secure note
Opens the **Add secure note** dialog (screen-capture protected):
- **Title** *(required)*: Private title stored inside the encrypted payload (the list view shows only `Secure note` to keep note titles private).
- **Content** *(required)*: Multiline secret note text.
- **Copy**: Copies the note content to the clipboard (30-second auto-clear, excluded from history/cloud sync).
- **OK**: Prompts you to set and confirm a **6-digit numeric PIN** for this note.

### Unlock *(ListView right-click context menu only)*
Appears when you right-click on an item in the vault list.
- Verifies the selected item using your smart card and its 6-digit record PIN (prompting if the PIN is not yet cached), caches the PIN in locked memory for your configured **PIN cache minutes**, and immediately clears the decrypted secret buffers **without** opening the View dialog or copying anything to the clipboard.
- Useful for pre-unlocking an item's PIN before copying or opening multiple entries that share a PIN.

### View
Opens the selected item in read-only **View password** or **View secure note** mode (also triggered by double-clicking a row).
- Prompts for the item's 6-digit PIN if not already cached.
- Displays all fields read-only plus the `Created YYYY-MM-DD · Password changed YYYY-MM-DD` footer.
- Allows **Show** / **Hide** (with auto-hide timeout) and **Copy**.

### Edit
Opens the selected item in **Replace password** or **Edit secure note** mode.
- Prompts for the item's 6-digit PIN if not already cached.
- Lets you modify Name, App/URL, Username, Password (with **Generate…**, **Show**, **Copy**), or Notes/Content.
- Saving (`OK`) reuses the record's existing 6-digit PIN automatically, increments the record version, and updates `Password changed` only if the password value actually changed.

### Delete
Prompts for confirmation (`Yes` / `No`, defaulting to `No`), then removes the selected item from the active vault snapshot and clears any owned clipboard data.
- **Note**: Logical deletion removes the record from the current `vault.vlt`; prior backups (`vault.vlt.previous`, `vault.vlt.before-import-*`) and exported `.vaultee` archives retain their historical copies until you delete or sanitize them separately.

### Mark signing key compromised…
Marks the signing key that signed the selected item as **locally revoked** after confirmation.
- Blocks all future writes, exports, and re-enrollment using that compromised signing key.
- Pins exact hashes of existing verified records signed by that key so they remain readable while rejecting any tampered or newly forged copies.
- Clears cached PINs. To resume saving, select a new signing certificate in **Settings** and run **File → Enroll selected signing certificate…**.
- Revocation state is stored in the protected vault snapshot and travels in encrypted `.vaultee` exports. Because Vaultee is fully offline, there is no online freshness check, revocation service, or automatic cross-device propagation—move updated exports manually to other computers. A new computer cannot know about revocations absent from its imported snapshot or independently supplied trust.

### Copy username
Copies the selected item's **Username** from vault metadata to the clipboard (excluded from Windows clipboard history/cloud sync and auto-cleared after 30 seconds if Vaultee still owns the clipboard).

### Copy password / note
Decrypts the selected item (prompting for its 6-digit PIN if not cached) and copies its **Password** (or **Content** for a secure note) to the clipboard, then immediately clears the decrypted record from memory.
- Copied secrets are marked with Windows clipboard exclusion formats (no Win+V history or cloud sync) and automatically cleared after **30 seconds**, on row selection change, on vault lock, or on exit—without overwriting anything another application copies in the meantime.

---

## 7. About Menu

### License…
Opens the **About Vaultee — License** dialog showing the Vaultee logo, application version, copyright (`Copyright (c) Marc Gauthier 2026`), GNU GPLv3 notice, and clickable link to `github.com/marcgauthier/vaultee`.

### Help
Opens this manual in your default web browser (`https://github.com/marcgauthier/vaultee/blob/main/docs/MANUAL.md`).

---

## 8. File Locations, Backups & Recovery

| Path | Purpose |
| --- | --- |
| `%LOCALAPPDATA%\Programs\Vaultee\Vaultee.exe` | Installed single-file application (when installed via `/install`). |
| `%LOCALAPPDATA%\Vaultee\vault.vlt` | Active DPAPI-protected local vault file. |
| `%LOCALAPPDATA%\Vaultee\vault.vlt.previous` | Automatic previous snapshot retained on atomic saves. |
| `%LOCALAPPDATA%\Vaultee\vault.vlt.before-import-*` | Encrypted pre-import backup created automatically before any vault import replaces the active vault. |
| `%LOCALAPPDATA%\Vaultee\local-settings.json` | Local preferences (selected certificate thumbprints, cache/lock/age/reveal timeouts, startup toggle). Contains no secrets. |

> **Important**: `vault.vlt` is bound to your current Windows user profile via DPAPI. Copying `vault.vlt` directly to another computer or Windows account will not work—always use **File → Export encrypted vault…** and **File → Import encrypted vault…** to back up or transfer your vault.

### Transferring a Vault to Another Computer
Remote account adoption, server sync, and legacy data migration are not part of Vaultee (any old client data from legacy installations is left untouched and is not automatically migrated). To move a vault to another Windows PC:
1. Export an encrypted `.vaultee` archive from the source PC (**File → Export encrypted vault…**), and keep the matching encryption/recovery card, record PINs, and 12-word recovery phrase separately.
2. Install Vaultee on the destination PC, ensure the source's trusted signing certificate and matching encryption/recovery card are available in Windows, and select them in **Settings**.
3. Import the `.vaultee` file (**File → Import encrypted vault…**) and enter the source recovery phrase. Individual records still require their original card/recovery key and 6-digit record PIN when opened.

### Backup Integrity & Damage Recovery
- Normal saves flush a unique temporary file on the same volume before atomic replacement and retain `vault.vlt.previous`. Interrupted temporary files are never promoted automatically.
- Corrupt or unreadable local files fail closed and never trigger automatic re-enrollment or empty-vault creation.
- If the active `vault.vlt` is damaged, close Vaultee and preserve all existing files in `%LOCALAPPDATA%\Vaultee` before restoring a known-good local protected snapshot (`vault.vlt.previous` or `vault.vlt.before-import-*`) under the same Windows profile, or importing a portable `.vaultee` export. No automatic merge or server recovery exists.

---

## 9. Local Vault & Encrypted Transfer Formats (Technical Reference)

### Local Snapshot (`vault.vlt`)
- The active vault file is a current-user Windows DPAPI blob containing a version-1 `LocalVaultSnapshot` JSON document with fields: `Version`, `Identity`, `Records`, `RevokedCopies`, `RevokedKeys`, `DeviceMaster`, `MasterVerifier`, and `Created`.
- `DeviceMaster` is an independently DPAPI-protected 16-byte vault-master entropy value.
- `MasterVerifier` is `HMAC-SHA256(master, UTF-8("VAULTEE/MASTER-CHECK/1/" + vaultId))`, allowing Vaultee to validate recovery-phrase entry without decrypting record passwords.
- Records use version-3 signed per-record AES-256-GCM seals with RSA-OAEP-SHA256 key wraps, 12-byte nonces, and 16-byte authentication tags. New records require the `pbkdf2-vault-v1` PIN KDF, combining the unwrapped card key, 6-digit PIN, and vault master.
- Record authorship uses RSA-PSS-SHA256; vault identity retains the active signing key plus up to 8 historical public signing keys. Record ciphertext and signatures are copied unchanged during export/import. Secure-note titles and contents stay inside the encrypted record seal.

### Schema & Size Limits
- JSON nesting depth is capped at **16**.
- Duplicate JSON properties, duplicate records or signers, unknown fields, invalid key identities, invalid timestamps, unsupported versions, altered signatures, and modified copies from revoked signers are rejected.
- Maximum **10,000 records** per vault.
- Maximum **256 MiB** for local vault files and transfer archives (including envelope overhead).
- Per-record field limits: **4 KiB** for names, URLs, and usernames; **16 KiB** for passwords; **64 KiB** for notes.

### Transfer Envelope Version 1 (`.vaultee`)
All binary integers are little-endian except the frame nonce counter and frame AAD integers, which are big-endian. Binary lengths are signed 32-bit integers (`i32`) and are bounds-checked before allocation.

1. **Header (in order)**:
   - ASCII magic `VAULTEE-EXPORT-1` (no null terminator).
   - Total decrypted snapshot payload length (`i32`).
   - Primary RSA-OAEP-SHA256 wrap of a fresh 32-byte archive key: `i32` length followed by `256`–`512` bytes.
   - Optional recovery RSA-OAEP-SHA256 wrap of the same key: `i32` length followed by `256`–`512` bytes, or `0` if absent.
   - Random 4-byte nonce prefix.
2. **Encrypted Payload Frames**:
   - Payload is UTF-8 `LocalVaultSnapshot` JSON with `DeviceMaster` empty, `Created` set to export time, and no preferences, PIN caches, PINs, recovery phrase, master entropy, or private keys. Metadata, identity, and signer history are encrypted alongside the already-sealed records.
   - Each frame consists of `i32` ciphertext length (`0`–`65,536`), ciphertext bytes, and a 16-byte AES-256-GCM tag.
   - Frame nonce: `prefix || u64be(sequence)`, starting at `0`.
   - Frame AAD: `SHA256(exact header) || u64be(sequence) || i32be(frame length)`.
   - A final zero-length authenticated frame is mandatory. Readers require the exact declared payload length, strictly sequential framing, and zero trailing bytes between the terminal frame and the signature.
3. **Signature & Destination Verification**:
   - A trailing RSA-PSS-SHA256 signature covers every preceding byte (header, all ciphertext frames, and terminal frame), sized to the independently trusted signing RSA modulus.
   - Vaultee verifies this signature **before** unwrapping the archive key or decrypting any payload; an archive's embedded public key is never trusted to authenticate itself.
   - After decryption, the embedded current signer must match the independently selected signer and must not be revoked, and every enclosed record is individually schema-validated and signature-verified.
   - On import, Vaultee checks the entered recovery phrase against `MasterVerifier`, re-protects the master with destination-user DPAPI, preserves known same-vault revocations (rejecting any differing copies signed by revoked keys or locally revoked archive signers), and commits atomically.
   - Already-exported `.vaultee` files cannot be retroactively updated; they keep their original card, recovery phrase, and PIN requirements.

### Architecture & Validation Reference
Vaultee's solution is split into `Vaultee.Core` (cryptography, signing, single-file storage, transfer framing, and reporting) and `Vaultee` (Windows Forms UI, session/tray lifecycle, and controller orchestration). For automated controller, UI, smart-card, and manual validation details, see the [test coverage and execution guide](../CLIENT/tests/README.md).
