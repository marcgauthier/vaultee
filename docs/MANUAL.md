# Vaultee User Manual

Vaultee is a standalone Windows password and secure-note vault with builds for .NET 8 and .NET 10. All data stays local on your computer—no account, cloud sync, or network connection is required. Each entry is individually encrypted using your smart-card/certificate key, a 6-digit record PIN, and your vault's 12-word recovery phrase, and the local vault file is protected with current-user Windows DPAPI.

---

## 1. Prerequisites and Installation

### Requirements
- Windows 10/11 (x64 or ARM64)
- Install the Desktop Runtime that matches your Vaultee build from [DOWNLOAD.md](DOWNLOAD.md). [Download .NET 8](https://dotnet.microsoft.com/download/dotnet/8.0) · [Download .NET 10](https://dotnet.microsoft.com/download/dotnet/10.0)
- A supported PKI card and USB reader, or TPM 2.0 with the Windows Platform Crypto Provider

Run the downloaded executable directly from your own Windows account, or install it for all users: right-click `Vaultee.exe`, choose **Run as administrator**, and run with `/install`. Installation requires administrator privileges and writes to Program Files, the machine Start Menu, and machine registry; each user's vault data stays in their own profile. Your administrator may need to install the matching .NET Desktop Runtime or smart-card software and drivers separately.

### Command-Line Options
Run `Vaultee.exe` with any of the following optional arguments:

| Argument | What it does |
| --- | --- |
| *(none)* | Starts Vaultee. If a vault already exists, starts locked and opens the **Login** window so you can confirm your certificates. |
| `/install` (or `--install`) | Installs Vaultee for all users (administrator privileges required; refuses to run otherwise) into `C:\Program Files\Vaultee\Vaultee.exe`, creates a Start Menu shortcut, registers Vaultee in Windows **Installed Apps**, and offers automatic start with Windows, removal of a previous per-user install, and Controlled Folder Access protection for your vault folder. Vault data stays per user under `%LOCALAPPDATA%\Vaultee` and is preserved. |
| `/uninstall` (or `--uninstall`) | Removes the machine-wide installation, Start Menu shortcut, startup entry, Installed Apps entry, and Vaultee's Controlled Folder Access entries, plus any legacy per-user install remnants. Encrypted vault data in user profiles is **not** deleted. |
| `--tray` | Starts Vaultee locked and hidden in the Windows system tray. The **Login** window appears the first time you show Vaultee from the tray. |

The Vaultee executable includes the blue-and-white **V** shield used by its Start Menu shortcut. To refresh an existing shortcut, close Vaultee and run the updated executable with `/install` as administrator.

If Controlled Folder Access protection is selected, the installer adds your vault folder to Defender's protected folders, allowlists the installed executable, and turns enforcement on when it is currently off (enforcement applies machine-wide, not just to Vaultee). The per-user Installed Apps entry from a previous per-user install may remain listed until Windows refreshes it.

---

## 2. First-Run Setup

When no vault exists in `%LOCALAPPDATA%\Vaultee\vault.vlt`, choose **PKI card via USB reader** (the default) or **TPM-backed private store**.

- **PKI card via USB reader.** Insert your card, refresh the certificate list if needed, and choose its encryption and signing certificates. A certificate that supports both roles can be selected twice. Keep only the primary card inserted when creating or unlocking the vault. Windows handles the card PIN prompt.
- **TPM-backed private store.** Vaultee checks for TPM 2.0 and asks you to enter and confirm a six-digit vault PIN. Windows creates the non-exportable key and its certificate under your user account. This PIN is separate from Windows Hello and the PIN on each record.
- Both methods support an optional independent PKI recovery certificate. Choose **Create vault** to start a new vault and display its **12-word Recovery Sheet**. Choose **Restore from backup…** to enroll the selected destination hardware and restore an encrypted export using the [Import encrypted vault](#import-encrypted-vault) steps. A restore keeps the source vault's recovery phrase and record PINs.

Vault creation requires usable hardware. An existing file with an unsupported format or missing enrollment is left in place. New vaults also get a post-quantum signing key (ML-DSA-65) when this computer supports it; otherwise the setup window says so and the vault uses classical signatures only.

---

## 3. Login Window (Unlocking the Vault)

Whenever you restart Vaultee on an existing vault—or restore Vaultee after it has locked—the password list stays hidden and Vaultee opens the **Vaultee — Login** window:

- For a **PKI card vault**, insert the enrolled card in its USB reader and choose **Unlock vault**. Vaultee reloads the enrolled certificates and challenges both keys. Windows may prompt for the card PIN.
- For a **TPM vault**, choose **Unlock vault** and enter the six-digit TPM vault PIN. Vaultee checks the enrolled TPM key on every unlock.
- If the enrolled key is lost, restore an encrypted export after enrolling new hardware. A recovery card can decrypt an export that was wrapped to it. You also need the recovery phrase and each record PIN.
- **Footer**: Shows copyright (`Copyright (c) Marc Gauthier 2026`), GNU GPLv3 free-software notice, and a link to `github.com/marcgauthier/vaultee`.

Closing (`X`) or minimizing the Login window hides it to the system tray without stopping Vaultee.

### PKI card certificate expiry

Vaultee shows tray reminders when an enrolled PKI encryption or signing certificate has 30, 14, or 7 days left, then daily until it expires. Reminders can appear while the vault is locked or minimized. If Vaultee was closed when a reminder was due, it shows the latest applicable reminder when it runs again. A certificate must have been visible to Vaultee at least once so it can learn its expiration date.

Create and verify an encrypted export before the certificate expires. If either enrolled certificate expires, the next unlock identifies the affected certificate role. To recover, enroll new hardware in a new vault and follow [Import encrypted vault](#import-encrypted-vault) using an existing export, the required keys, the recovery phrase, and each record PIN.

---

## 4. Main Vault Window & System Tray

Once unlocked, the main Vaultee window displays:
- **Menu bar**: **File**, **Items**, and **About** menus.
- **Header bar**: Vaultee logo and quick-action buttons (**Add password** and **Add secure note**).
- **Search box**: Filters the list in real time by matching text across **Name**, **URL**, **Username**, and group tags (case-insensitive).
- **Groups sidebar**: `All Items`, `Ungrouped`, and one node per group tag with entry counts. Selecting a node filters the list; the search box then filters within that group. See [Groups sidebar](#groups-sidebar).
- **Vault list**: Shows **Name**, **URL**, and **Username** metadata only (no passwords or note contents are decrypted until you open or copy a specific item). Double-clicking a row opens it in **View** mode (single selection only). Select several rows (`Ctrl`/`Shift`-click) to move or delete them together. Right-clicking opens the item context menu; right-clicking a selected row keeps a multi-selection.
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
- Windows reports that a present **smart card was removed** or that an occupied reader was unplugged. Loss of reader monitoring also locks a session using card-backed or unidentified keys.
- Windows locks, disconnects, logs off, or suspends.
- An administrator set `MaxSessionSeconds` and the absolute session length expired, or set `LockOnMinimize` and the window was minimized. See [Enterprise Administrative Policies](#10-enterprise-administrative-policies).

To unlock a card-backed vault again, reconnect the reader, insert the card, and choose **Unlock vault**. If monitoring remains unavailable, confirm that the Windows Smart Card service is running. Vaultee retries monitoring in the background and requires an explicit unlock after monitoring recovers. TPM-backed vaults can unlock without a reader. If the vault locks during first-run setup, reopen Vaultee to continue.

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

### Export portable vault (TPM)…
Available only for TPM-backed vaults. Creates a version 2 `.vaultee` archive that opens on another computer without the source TPM chip or a recovery card.
- **Inputs**: Choose the protection — a **generated export code** (twelve random words shown once; recommended) or **your own password** (at least 12 characters, typed twice) — then choose a destination file name (default `Vaultee-portable-YYYYMMDD-HHMMSS.vaultee`). You cannot overwrite the active `vault.vlt` file.
- **Security levels**: TPM-bound export (strongest, useless off-chip) above portable-with-code (128 random bits, infeasible to guess) above portable-with-password (only as strong as your password against offline guessing). See the security guide's portable-export levels.
- **Handling**: The file plus its code/password opens your vault on any computer together with the recovery phrase and record PINs. Store them separately, never send them together, and delete the file after the destination import is verified. An export's code/password cannot be changed afterwards.

### Import encrypted vault…
Replaces the local vault with a portable `.vaultee` archive (import **replaces** rather than merges).
- **Inputs**:
  1. Select the `.vaultee` file to import.
  2. Choose the independently trusted source signing certificate. Browse to a public `.cer` file or confirm the selected signing certificate. The public certificate can be expired. Confirm its fingerprint through a trusted source before importing.
  3. If the enrolled destination key cannot open the archive, select its source or recovery card. Enter the exported vault's **12-word recovery phrase**.
  4. Confirm replacement after Vaultee verifies the archive signature, decrypts the archive, and checks the recovery phrase verifier.
  5. Enter each restored record's PIN as requested. Vaultee reseals and signs the records for the enrolled destination hardware before replacing the vault.
- **Portable files**: after step 2, Vaultee detects a portable (version 2 or 4) archive and asks for its 12-word export code or export password instead of a card. The recovery phrase, per-record resealing to the destination hardware, backup, and confirmation work as above. No password-derived material remains in the imported vault.
- **Post-quantum archives**: exports from PQ-enrolled vaults use envelope versions 3 (standard) and 4 (portable) with dual RSA + ML-DSA signatures. Before reading one, Vaultee shows the archive's 64-character PQ fingerprint: confirm it against the source computer's **Settings** fingerprint through a trusted source, as with the signing certificate. On computers without ML-DSA support these archives cannot be imported; version 1 and 2 archives still work everywhere.
- **Safety & trust**: Vaultee verifies archive signatures with the source certificate you independently trust. Before replacing an existing vault, Vaultee saves a DPAPI-protected backup at `%LOCALAPPDATA%\Vaultee\vault.vlt.before-import-<id>`. Same-vault imports cannot undo locally known signer revocations. Cached PINs and owned clipboard data are cleared on import. Older network formats and server backups are not supported import formats.
- **Fresh installs** use **Restore from backup…** in the first-run window. The restored vault is enrolled to the hardware you select during setup.

### Recover selected entries…
Recovers chosen entries from a `.vaultee` archive into the current vault without replacing it. The archive, signer, and recovery-phrase checks work exactly as in **Import encrypted vault…**, but instead of a replacement confirmation Vaultee shows a preview comparing the archive against your vault:
- **Rows**: `New` (only in the archive), `Conflict` (same entry changed on one or both sides, with both versions shown), and `Identical` (byte-equal, auto-skipped). Entries from a revoked signer are `Blocked` and cannot be selected.
- **Choices**: Uncheck rows to skip them. New rows import; conflicts resolve per row to **Take incoming**, **Keep both copies** (the incoming copy gets a fresh id), or **Skip** via the **Action…** button or right-click.
- **Apply**: Only applied entries request their record PINs. Each is resealed to this vault and keeps its PIN; the live vault keeps its identity, a `.before-import-*` backup is saved first, and applying is all-or-nothing — a cancelled PIN or failure leaves the vault unchanged.

### Import from CSV…
Imports password entries from a local `.csv` file (for example, an export from another manager). The first row must be a header naming each column; comma, semicolon, and tab separators are detected automatically.
- **Map columns**: Match each header to Name (required), Password (required), App/URL, Username, Notes, or Tags, or ignore it. Common header names are pre-mapped.
- **Review entries**: New rows default to selected; rows duplicating an existing Name/Username/URL default to unselected but may still import as separate entries. Invalid rows (missing name/password, overlong fields, bad tags) are listed with row numbers and reasons, never values.
- **Batch PIN**: All imported entries share one PIN you set next, after an explicit warning — sharing is weaker than individual PINs, so use **Change PIN…** afterwards for entries that deserve their own. Saving is atomic with a `.before-import-*` backup.
- **Afterwards**: Delete the CSV file; it holds plaintext passwords and Vaultee cannot protect it.

### Backup status…

Open **File → Backup status…** while the vault is unlocked. It shows the last successfully recorded export for this vault on this PC, the materials needed for restore, and when all records in that export were last verified.

Choose **Verify backup…** and select the encrypted `.vaultee` file. Supply the trusted signer and the required recovery materials. Vaultee opens each record individually and checks each record PIN with its normal retry limits. A moved or renamed copy can update the latest export's status if the file contents match. The check leaves the live vault intact. A separate-profile or replacement-PC restore additionally tests destination enrollment and saving.

### Recovery sheet…
Displays your vault's current **12-word recovery phrase** together with a scannable **QR code**.
- **Actions**: **Print…** prints a paper recovery sheet (black on white); **Close** closes the dialog and clears secret controls.
- If Vaultee locks while the Windows print dialog is open, unlock and reopen the recovery sheet to print. The old confirmation cannot submit a print job.
- **Note**: The recovery phrase protects the vault master key; opening individual records still requires each record's smart-card/recovery key and 6-digit record PIN.

### Password age report…
Opens a metadata-only report listing all **passwords** that are past or within the warning window (up to 7 days, or `limit / 4` for shorter limits) of their effective change limit: your configured **Password change limit** policy (default 30 days), unless the entry sets its own limit or opts out in **Add password** / **Edit**. Secure notes are excluded. No passwords are decrypted and no PINs are requested to view the report.
- **Columns**: `Name`, `App/URL`, `Username`, `Changed` (`yyyy-MM-dd`), `Age` (days), `Status` (`Overdue by N d`, `Due today`, or `Due in N d`), and `Limit` (effective days), sorted most urgent first.
- **Actions**: Select a row and click **Change password…** (or double-click a row) to open that item directly in **Edit** mode (using its normal card + PIN flow). Click **Close** to exit.

### Password reuse check…
Runs an on-demand scan for passwords used in more than one entry. Vaultee opens each password record once using its normal card + PIN flow (cached PINs apply; missing PINs prompt once per record) and compares password hashes that are cleared immediately and never stored. Secure notes are excluded.
- **Cancelling** a PIN prompt stops the whole check; a wrong PIN or a PIN lockout skips that record only. Re-run the check afterwards—records opened before a stop stay cached per your PIN cache setting.
- **Report**: Groups entries that share a password (`Name`, `App/URL`, `Username`, and who else shares it) plus a **Not checked** section naming skipped records and why. No passwords or hashes are shown.
- **Actions**: Select a row and click **Change password…** (or double-click a row) to open that item directly in **Edit** mode. The report is a snapshot: re-run **File → Password reuse check…** after changing passwords.

### Save deployment security report…
Saves a JSON inventory and diagnostic report for deployment/IT review without opening the vault or requesting any PIN.
- **Input**: Choose a `.json` destination **outside** `%LOCALAPPDATA%\Vaultee` (default `Vaultee-security-report.json`).
- **Contents**: Windows/runtime/app version and architecture, SHA-256 hashes and versions of `Vaultee.exe`, `System.Private.CoreLib.dll`, `crypt32.dll`, `bcrypt.dll`, and `ncrypt.dll`, selected certificate RSA key sizes/validity/algorithms, diagnostics environment and Windows FIPS policy observations, and synthetic DPAPI and locked-memory probe results.
- **Privacy**: Excludes vault contents, account names, certificate subjects/thumbprints, vault paths, PINs, passwords, and private keys.

### Settings…
Shows the enrolled certificates and configures application preferences saved to `%LOCALAPPDATA%\Vaultee\local-settings.json`.

| Setting | Valid Input / Range | Default | Purpose |
| --- | --- | --- | --- |
| **Encryption** | Assigned at setup | Required | Wraps and unwraps record encryption keys. |
| **Signing** | Assigned at setup | Required | Authorizes unlock and signs records and exports. |
| **Recovery (optional)** | Assigned at setup | `None` | Receives a second key wrap on records and exports. If the configured public certificate is unavailable, restore it to the Windows Personal store before saving or exporting. |
| **Post-quantum key** | Read-only | Fingerprint, `Not enrolled`, or `No vault yet` | The vault's ML-DSA signing-key fingerprint for confirming transfer archives. Vaults created where ML-DSA is unsupported show `Not enrolled`. |
| **PIN cache minutes** | Integer `0`–`120` | `10` | How long verified 6-digit record PINs stay encrypted in locked memory during an unlocked session. Expiry erases entries in the background. Set `0` to disable caching and prompt on every open. Changing this clears the current cache. |
| **Lock after idle minutes** | Integer `1`–`120` | `5` | Minutes of inactivity inside Vaultee before automatically locking and hiding to the tray. Cannot be disabled. |
| **Password change limit (days)** | Integer `1`–`3650` | `30` | Policy default for the maximum recommended password age before entries appear as overdue (or due soon) in **Password age report…** and the bottom-right tray alert. Each password can inherit this, set its own day count, or opt out via its **Change limit** field. |
| **Show password timeout (seconds)** | Integer `1`–`300` | `15` | How long clicking **Show** on a password detail dialog reveals the password before automatically re-masking it. |
| **Launch at Windows login** | Checkbox | Unchecked | Adds or removes the current-user Windows `Run` startup entry for Vaultee. |

Click **Save** to apply and persist changes, or **Cancel** to discard.

### Renew record encryption…
Re-encrypts every record in the vault to the enrolled **Encryption** and optional **Recovery** certificates, keeping your existing recovery phrase, record IDs, versions, and timestamps intact.
- **Requirements**: Access to the old decryption/recovery key(s) and each record's 6-digit PIN. A cached PIN applies only to the original record and seal.
- **Atomicity**: Runs as a single transaction; if cancelled or if any record fails, the existing vault remains completely unchanged.
- **Post-quantum keys**: records are re-signed with the vault's enrolled PQ key; if its seed is unavailable, a fresh local key is enrolled instead and the old public key is retired for verification.

### Rotate recovery phrase…
Generates a brand-new 12-word recovery phrase (vault master) and re-encrypts every record under the new phrase while preserving each record's own 6-digit PIN.
- **Requirements**: Every record must be unlocked with its card key and its own 6-digit PIN. With caching disabled, expect a separate prompt for every record.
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
- When **no item is selected**, only **Add password** and **Add secure note** are enabled; selection-dependent actions (`View`, `Edit`, `Delete`, `Mark signing key compromised…`, `Copy username`, `Copy password / note`, `Change PIN…`, `Move to group`, `Remove from this group`) are disabled and **Unlock** is hidden.
- When **one item is selected**, all item actions are enabled and **Unlock** appears in the right-click context menu, except **Change PIN…**, which additionally requires the item to be unlocked first, and **Remove from this group**, which additionally requires a group node to be selected in the sidebar.
- When **several items are selected**, **Delete**, **Move to group**, and **Remove from this group** act on the whole selection; single-item actions (`View`, `Edit`, `Mark signing key compromised…`, `Copy username`, `Copy password / note`, `Change PIN…`, `Unlock`) are disabled.
- When the vault is **locked**, the context menu cannot be opened.

### Add password

Use **Account MFA** to record whether the account has multi-factor authentication enabled. Choose **Unknown**, **Not enabled**, or **Enabled**. With **Enabled**, select any methods you know and optionally add a short identifying hint, such as a masked email address, the last four digits of a phone number, or the authenticator app and device name. Keep verification codes, authenticator setup secrets, and recovery codes out of this section. View shows the saved details after you unlock the record. Saving **Unknown** or **Not enabled** clears saved methods and hints.
Opens the **Add password** dialog (screen-capture protected):
- **Name** *(required)*: Display name for the entry (e.g., `Company Email`).
- **App/URL** *(optional)*: Application name or website URL (e.g., `https://mail.example.com`).
- **Username** *(optional)*: Login username or email address.
- **Password** *(required)*: Masked by default. Inline buttons to the right:
  - **Generate…**: Opens the password generator and inserts the chosen password.
  - **Show** / **Hide**: Temporarily reveals the password for the configured **Show password timeout** (default 15 seconds) before automatically re-masking it.
  - **Copy**: Copies the password to the clipboard (30-second auto-clear, excluded from clipboard history/cloud sync).
- **Notes** *(optional)*: Multiline notes field (press Enter for new lines).
- **Tags** *(optional)*: Comma- or semicolon-separated group names (e.g., `Work, Lab`). Shown in the groups sidebar; up to 128 tags of 1024 characters each, without commas or semicolons inside a name.
- **Change limit** *(optional)*: Which age reminder applies to this credential — **Use policy default**, **Never remind** (exempt from the age report and tray alert), or a **Custom** day count (`1`–`3650`) for accounts with actual rotation requirements.
- **OK**: If the password looks weak (short, commonly used, or matching this entry's name, address, or username), Vaultee explains why and offers **Generate…**, **Save anyway**, or **Back to editing**—the warning never blocks saving. Then prompts you to **Set record PIN**—enter and confirm a **6-digit numeric PIN** (`000000`–`999999`) for this item. A forgotten record PIN cannot be recovered.

### Add secure note
Opens the **Add secure note** dialog (screen-capture protected):
- **Title** *(required)*: Private title stored inside the encrypted payload (the list view shows only `Secure note` to keep note titles private).
- **Content** *(required)*: Multiline secret note text.
- **Tags** *(optional)*: Comma- or semicolon-separated group names, same rules as passwords.
- **Copy**: Copies the note content to the clipboard (30-second auto-clear, excluded from history/cloud sync).
- **OK**: Prompts you to set and confirm a **6-digit numeric PIN** for this note.

### Unlock *(ListView right-click context menu only)*
Appears when you right-click on an item in the vault list.
- Verifies the selected item using your smart card and its 6-digit record PIN, prompting when a cached PIN is unavailable. Vaultee encrypts the cached PIN in locked memory for your configured **PIN cache minutes** and clears the decrypted record without opening the View dialog or copying anything to the clipboard.
- Use it to pre-authorize the selected item's current seal for viewing or copying.

### View
Opens the selected item in read-only **View password** or **View secure note** mode (also triggered by double-clicking a row).
- Prompts for the item's 6-digit PIN if not already cached.
- Displays all fields read-only plus the `Created YYYY-MM-DD · Password changed YYYY-MM-DD` footer.
- Allows **Show** / **Hide** (with auto-hide timeout) and **Copy**.

### Edit
Opens the selected item in **Replace password** or **Edit secure note** mode.
- Prompts for the item's 6-digit PIN if not already cached.
- Lets you modify Name, App/URL, Username, Password (with **Generate…**, **Show**, **Copy**), Notes/Content, Tags, or the password's **Change limit** (policy default, never remind, or custom days).
- Saving (`OK`) reuses the record's existing 6-digit PIN automatically, increments the record version, and updates `Password changed` only if the password value actually changed. When the password did change and looks weak, the same advisory warning as **Add password** appears before saving.

### Delete
Prompts for confirmation (`Yes` / `No`, defaulting to `No`), then removes the selected item(s) from the active vault snapshot and clears any owned clipboard data.
- **Note**: Logical deletion removes the record from the current `vault.vlt`; prior backups (`vault.vlt.previous`, `vault.vlt.before-import-*`) and exported `.vaultee` archives retain their historical copies until you delete or sanitize them separately.

### Mark signing key compromised…
Marks the signing key that signed the selected item as **locally revoked** after confirmation.
- Blocks all future writes, exports, and re-enrollment using that compromised signing key.
- Pins exact hashes of existing verified records signed by that key so they remain readable while rejecting any tampered or newly forged copies.
- Shows a warning icon beside each affected password and secure note. The details window shows a yellow warning. When a record is saved or re-encrypted under a replacement signer, its warning clears.
- Clears cached PINs. Recovery from a lost enrolled key uses a previously created portable export and its independent recovery recipient.
- Revocation state is stored in the protected vault snapshot and travels in encrypted `.vaultee` exports. Because Vaultee is fully offline, there is no online freshness check, revocation service, or automatic cross-device propagation—move updated exports manually to other computers. A new computer cannot know about revocations absent from its imported snapshot or independently supplied trust.

### Copy username
Copies the selected item's **Username** from vault metadata to the clipboard (excluded from Windows clipboard history/cloud sync and auto-cleared after 30 seconds if Vaultee still owns the clipboard).

### Copy password / note
Decrypts the selected item (prompting for its 6-digit PIN if not cached) and copies its **Password** (or **Content** for a secure note) to the clipboard, then immediately clears the decrypted record from memory.

### Change PIN…
Replaces the selected item's 6-digit record PIN. Enabled only while the item is unlocked (its PIN is cached for the current seal); unlock the item first.
- Prompts you to enter and confirm the new 6-digit PIN. The record is immediately re-encrypted (record version increments) and the new PIN is cached for the current seal.
- The previous PIN stops working as soon as the change completes.

### Move to group
Replaces the selected entries' tags with one group, without asking for record PINs (only metadata changes; the sealed secrets are untouched and each record is re-signed over its new tags).
- Choose an existing group from the submenu, or **New group…** to name one (up to 1024 characters, no commas or semicolons). The sidebar jumps to the new group.
- Works on one or many selected entries from the **Items** menu or the right-click menu.

### Remove from this group
Removes the sidebar-selected group from the selected entries, keeping their other tags. Enabled only while a group node is selected in the sidebar. Entries left with no tags appear under **Ungrouped**.

### Groups sidebar
The left pane organizes entries by tag: **All Items**, **Ungrouped** (entries with no tags), and one node per group with entry counts. An entry with several tags appears under each of them, and the search box filters within the selected node. Right-click a group node for:
- **New group…**: Names a group and moves the selected entries into it (select entries first).
- **Rename…**: Renames the group on every entry that carries it.
- **Delete…**: Asks for confirmation (defaulting to `No`), then removes the group from every entry that carries it; the entries themselves are kept and entries with no remaining tags become **Ungrouped**.
- Groups are organizational only and never change unlock, PIN, recovery, or signing requirements. If production credentials need independent access controls, keep them in a separate vault with its own unlock and recovery setup.

Use Vaultee's **Copy** buttons or item-menu actions. Record, generator, PIN and phrase fields block native copy, cut and context menus, including while a password is revealed. Type record PINs using the number row or numeric keypad. Record PIN fields block paste. Other editable secret fields support keyboard paste.
- Copied secrets are marked with Windows clipboard exclusion formats (no Win+V history or cloud sync) and automatically cleared after **30 seconds**, on row selection change, on vault lock, or on exit—without overwriting anything another application copies in the meantime.

### Per-Record PIN Retry Limit & Lockout
Vaultee persists failed user-entered PIN attempts per record in `%LOCALAPPDATA%\Vaultee\pin-lockout.dat` (DPAPI-protected, storing only hashed record keys—never names or PINs):
- Only an explicit wrong PIN counts toward failures. Cached PINs apply to a single record seal, including during rotation.
- If Vaultee reports missing initialized retry state, close it and restore the current `pin-lockout.dat` under the same Windows profile. If unavailable, import a verified portable backup under a clean profile using the original recovery materials.
- After **5 consecutive failed attempts** on the same record (administrators can set 3–10 via `MaxFailedUnlockAttempts`), that record is temporarily locked with escalating cooldowns: **1 minute** at the threshold, then **5 minutes**, **15 minutes**, **1 hour**, and **24 hours** per further failure.
- Other records remain usable while one record is locked out. Entering the correct PIN after the cooldown expires clears the failure counter. Corrupt lockout state files or backwards system-clock jumps fail closed.

### Issuing-CA Certificate Revocation Checks
When you unlock the vault (or change certificate selections in **Settings**), Vaultee runs a background check against any embedded CA revocation URL (CRL Distribution Point or OCSP AIA) on your selected Encryption, Signing, and Recovery certificates via Windows `X509Chain` without blocking the UI:
- If the issuing CA confirms a selected certificate is **revoked**, Vaultee warns you every time you try to add or edit an entry (or enroll/reseal onto that certificate) and blocks writing with it.
- Issuing-CA revocation checks gate certificate-dependent writes. Recovery after loss of enrolled hardware uses a portable export created with an independent recovery certificate.
- Saves, renewals, rotation, signer enrollment and exports wait for their relevant revocation checks. Retry when the checks finish. A completed offline or unavailable check permits local work. Confirmed revocations remain enforced until Vaultee exits, including across a session lock or certificate refresh.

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
| `C:\Program Files\Vaultee\Vaultee.exe` | Installed single-file application (when installed via `/install` as administrator). |
| `%LOCALAPPDATA%\Vaultee\vault.vlt` | Active DPAPI-protected local vault file. |
| `%LOCALAPPDATA%\Vaultee\vault.vlt.previous` | Automatic previous snapshot retained on atomic saves. |
| `%LOCALAPPDATA%\Vaultee\vault.vlt.before-import-*` | Encrypted pre-import backup created automatically before any vault import replaces the active vault. |
| `%LOCALAPPDATA%\Vaultee\pin-lockout.dat` | DPAPI-protected per-record PIN failure counter and cooldown lockout state (hashed record keys only; excluded from `.vaultee` exports). |
| `%LOCALAPPDATA%\Vaultee\pin-lockout.dat.initialized` | Marks a profile that has initialized retry state. Keep it with the protected retry file. |
| `%LOCALAPPDATA%\Vaultee\pq-seed.dat` | DPAPI-protected post-quantum signing seed, bound to the active vault id (absent on vaults without PQ enrollment). Keep it with `vault.vlt`; without it the vault still opens, and the next save enrolls a fresh local key (retiring the old public key). |
| `%LOCALAPPDATA%\Vaultee\local-settings.json` | Local preferences (selected certificate thumbprints, cache/lock/age/reveal timeouts, startup toggle). Contains no secrets. |

> **Important**: `vault.vlt` is bound to your current Windows user profile via DPAPI. Copying `vault.vlt` directly to another computer or Windows account will not work—always use **File → Export encrypted vault…** and **File → Import encrypted vault…** to back up or transfer your vault.

### Transferring a Vault to Another Computer
Remote account adoption, server sync, and legacy data migration are not part of Vaultee (any old client data from legacy installations is left untouched and is not automatically migrated). To move a vault to another Windows PC:
1. Export an encrypted `.vaultee` archive from the source PC (**File → Export encrypted vault…**), and keep the matching encryption/recovery card, record PINs, and 12-word recovery phrase separately.
2. Install Vaultee on the destination PC. On first launch, choose the destination hardware and **Restore from backup…** (or use **File → Import encrypted vault…** if a vault already exists there). Keep a verified copy of the source's public signing certificate available for the import picker. For a version 3 or 4 archive, also confirm the shown PQ fingerprint against the source computer's **Settings** fingerprint.
3. Import the `.vaultee` file and enter the source recovery phrase. Individual records still require their original card/recovery key and 6-digit record PIN when opened.

For a TPM-backed vault without a recovery card, use **File → Export portable vault (TPM)…** on the source PC instead of step 1, choosing the generated export code or your own password. On the destination PC, import the portable file directly from first-run setup (choosing TPM-backed storage): enter the export code/password when asked, followed by the source recovery phrase and each record PIN. Records are resealed to the destination TPM during import. Delete the portable file after verifying the import, and keep its code/password stored separately from the file at all times.

### Backup Integrity & Damage Recovery
- Normal saves flush a unique temporary file on the same volume before atomic replacement and retain `vault.vlt.previous`. Interrupted temporary files are never promoted automatically.
- Corrupt or unreadable local files fail closed and never trigger automatic re-enrollment or empty-vault creation.
- If the active `vault.vlt` is damaged, close Vaultee and preserve all existing files in `%LOCALAPPDATA%\Vaultee` before restoring a known-good local protected snapshot (`vault.vlt.previous` or `vault.vlt.before-import-*`) under the same Windows profile, or importing a portable `.vaultee` export. No automatic merge or server recovery exists.

---

## 9. Local Vault & Encrypted Transfer Formats (Technical Reference)

### Local Snapshot (`vault.vlt`)

MFA details are an optional field inside a sealed password record. Records without the field display **Unknown**. Older VAULTEE builds that predate this field cannot open records containing it or restore archives that require opening those records. Use an updated build when moving an MFA-enabled entry or an entry marked **Not enabled**.
- The active vault file is a current-user Windows DPAPI blob containing a version-2 `LocalVaultSnapshot` JSON document with fields: `Version`, `Hardware`, `Identity`, `Records`, `RevokedCopies`, `RevokedKeys`, `DeviceMaster`, `MasterVerifier`, and `Created`. PQ-enrolled identities additionally carry `PqSigningKeyId`, `PqSigningPublicKey` (base64 raw ML-DSA-65 key), and `RetiredPqSigningKeys` (up to 8).
- `DeviceMaster` is an independently DPAPI-protected 16-byte vault-master entropy value.
- `MasterVerifier` is `HMAC-SHA256(master, UTF-8("VAULTEE/MASTER-CHECK/1/" + vaultId))`, allowing Vaultee to validate recovery-phrase entry without decrypting record passwords.
- Records use version-3 signed per-record AES-256-GCM seals with RSA-OAEP-SHA256 key wraps, 12-byte nonces, and 16-byte authentication tags. New records require the `pbkdf2-vault-v1` PIN KDF, combining the unwrapped card key, 6-digit PIN, and vault master.
- Record authorship uses RSA-PSS-SHA256; vault identity retains the active signing key plus up to 8 historical public signing keys. Records in PQ-enrolled vaults additionally carry a `PqSignature` slot with an ML-DSA-65 signature over the same signable bytes (RSA-only records keep byte-identical JSON with the slot omitted); both signatures must verify. Record ciphertext and signatures are copied unchanged during export/import. Secure-note titles and contents stay inside the encrypted record seal.

### Schema & Size Limits
- JSON nesting depth is capped at **16**.
- Duplicate JSON properties, duplicate records or signers, unknown fields, invalid key identities, invalid timestamps, unsupported versions, altered signatures, and modified copies from revoked signers are rejected.
- Maximum **10,000 records** per vault.
- Maximum **256 MiB** for local vault files and transfer archives (including envelope overhead).
- Per-record field limits: **4 KiB** for names, URLs, and usernames; **16 KiB** for passwords; **64 KiB** for notes.

### Transfer Envelope Version 1 (`.vaultee`)

Primary and recovery recipients must each use a supported 2048–4096-bit RSA key. An unsupported recipient stops export before the destination file is replaced.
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

### Transfer Envelope Version 2 (`.vaultee`, portable TPM export)

Same conventions as version 1 (little-endian `i32` lengths, bounds-checked before allocation; big-endian frame counters). The payload JSON keeps the version 1 portable shape (no `Hardware`, empty `DeviceMaster`), and records travel byte-identically; the password translation lives only in the envelope, which the trailing signature covers in full.

1. **Header (in order)**:
   - ASCII magic `VAULTEE-EXPORT-2` (no null terminator).
   - Total decrypted snapshot payload length (`i32`).
   - Primary RSA-OAEP-SHA256 wrap of the fresh 32-byte archive key, exactly as in version 1.
   - Optional recovery RSA-OAEP-SHA256 wrap of the same key, exactly as in version 1.
   - Password block: `i32` length (must be exactly `81`), one kind byte (`1` = generated code, `2` = user password; a display hint only), 16-byte salt, `i32` PBKDF2-HMAC-SHA256 iteration count (accepted `100,000`–`10,000,000`; writers use `600,000`), 12-byte nonce, and the 48-byte AES-256-GCM wrap of the archive key. AAD is `SHA256` of every preceding envelope byte. A wrong secret fails GCM authentication with no kind distinction.
   - Record wrap section: `i32` entry count (`0`–`10,000`, must equal the payload record count with no duplicates and exact id agreement), then that many fixed 76-byte entries: raw 16-byte record id, 12-byte nonce, 48-byte AES-256-GCM wrap of the record's random card key under the archive key. AAD is `VAULTEE/PORTABLE-WRAP/2` plus the record id, `u64be` record version, and raw 32-byte wrapping key id.
   - Random 4-byte nonce prefix.
2. **Encrypted Payload Frames**: identical framing, nonces, AAD, and terminal-frame rules as version 1, over the header hash of the version 2 header above.
3. **Signature & Destination Verification**:
   - The trailing RSA-PSS-SHA256 signature covers every preceding byte and is verified before any password KDF or decryption, with the independently trusted source key only.
   - After decryption, the embedded signer must match the trusted signer and must not be revoked; every record is schema- and signature-verified; every wrap tag is verified before any record PIN is requested.
   - Import additionally requires the export secret and the recovery phrase, then reseals every record to the destination hardware: imported vaults contain no password-derived material. Version 1 readers reject version 2 files as an unsupported format, and vice versa.

### Transfer Envelope Versions 3 and 4 (`.vaultee`, dual-signed)

Version 3 extends the version 1 standard envelope and version 4 extends the version 2 portable envelope with post-quantum authentication. Layout deltas only:

1. **Header**: magic `VAULTEE-EXPORT-3` (standard) or `VAULTEE-EXPORT-4` (portable), then the raw ML-DSA-65 public key bytes, then the version 1 (respectively 2) header, frames, and password/wrap sections unchanged. Frame AADs therefore bind the PQ key as part of the header hash.
2. **Signatures**: the RSA-PSS-SHA256 signature covers every preceding byte including the PQ key (as in versions 1 and 2), followed by an ML-DSA-65 signature over the same bytes. Both must verify; size bounds come from the ML-DSA-65 parameter set, never from the file.
3. **Trust**: the RSA key is the independently trusted signing certificate as before; the PQ key id must equal the fingerprint confirmed at import time, and the decrypted snapshot's PQ identity must match it. Version 1 and 2 readers reject version 3 and 4 files (and vice versa) as an unsupported format.

### Architecture & Validation Reference
Vaultee's solution is split into `Vaultee.Core` (cryptography, signing, single-file storage, transfer framing, and reporting) and `Vaultee` (Windows Forms UI, session/tray lifecycle, and controller orchestration). For automated controller, UI, smart-card, and manual validation details, see the [test coverage and execution guide](../CLIENT/tests/README.md).

### Browser integration development

Settings shows **Browser integration** and an opt-in checkbox (off by default; a machine administrator can force it off for all users). The dialog pairs a test Chrome or Edge profile and verifies encrypted status. The setup uses an unelevated Windows session and a separate TPM signing identity. If the dialog opens successfully, choose **Create pairing code**, enter the one-time code in the development extension, compare the desktop fingerprint, and approve the browser on both sides. The desktop label is for recognizing the profile later. The dialog also shows native-host registration and service status, and offers one-shot status, cancellation, per-browser revocation, revoke-all, and trust reset. Closing or locking Vaultee cancels the pending operation. Normal builds list no authorized store extension yet, so pairing and listening stay unavailable outside development builds until store release. [Development setup](../BROWSER-EXTENSION/README.md)

On the loopback HTTPS login fixture, the development extension's toolbar button (or its Ctrl+Shift+L shortcut) tests a one-shot fill with synthetic values. On other eligible HTTPS login pages, a paired profile requests matching account metadata and shows account choices in an extension-owned popup. An unpaired profile opens the development settings. Closing the popup before choosing cancels; after a valid choice, approve in Vaultee Desktop, then return to the website and click Vaultee again within 30 seconds to complete. Tab switches, navigation, or timeouts cancel. [Browser fixture setup](../BROWSER-EXTENSION/README.md)

The development desktop's **Listen for browser** button accepts authenticated status or a metadata lookup followed by one account selection on the same connection. Select an account within 60 seconds. The desktop validates the selection, waits for the encrypted completion acknowledgment, and reports that credential release is disabled pending independent security review. No actual password is opened or filled by this development account workflow.

Controller tests also exercise a prepared fill-authorization method using synthetic records and PINs. That method has no browser-command route and adds no currently available password-fill feature.

A prepared desktop fill-approval dialog shows the claimed website and paired profile, with Cancel selected initially. It closes on session lock, cancellation or a two-minute timeout and requires Vaultee to be in the foreground. This dialog is currently exercised by tests and is not reachable from the browser extension.

Development also includes a tested encrypted delivery handoff with lock/cancellation checks and a bounded write deadline. It remains disconnected from browser credential commands; selecting an account still reports that independent review is required.

Password generation, saving new logins, and updating changed passwords are implemented behind the same review gate and are not yet reachable from any browser: the desktop authorizers, per-user host installer (Settings dialog, no elevation), and reproducible extension packages exist and are tested, but the product channel opts into no Phase 3 command until independent protocol and release-path reviews pass. The extension offers Generate, Save, and Update actions only through explicit context-menu or keyboard gestures with consent UI; there is no automatic submit detection or background capture. Portable mode keeps integration disabled. Firefox is refused until its identifier encoding is reviewed. To remove the browser component, disable integration in Settings, revoke browsers or reset trust in the browser dialog, choose Remove browser component there, and remove the extension itself through each browser's own extension UI; the vault and retry state are preserved. Reinstalling requires pairing again. [Review package](BROWSER-REVIEW-PACKAGE.md)

A generated password lives only in memory until it is filled or saved: if the browser closes first, generate again rather than expecting recovery. If a save or update reports failure after the website already changed, the vault keeps its previous snapshot; re-enter or re-capture the new password explicitly and retry — Vaultee never blindly repeats a write. Browser activity never delays the desktop inactivity lock; approve desktop prompts promptly or the request cancels and must be started over. In managed environments the administrator can disable integration or require hardware channel identity for all users.

Compatibility: desktop and relay builds exist for Windows 10/11 on x64 and ARM64 with .NET 8 and .NET 10, but execution is currently proven only on Windows 11 x64; the extension is tested against real Chrome and Edge releases only. Firefox and Brave are unsupported and refused; private windows, iframes, HTTP pages, and closed shadow roots never fill. Protocol version 1 only — unknown versions reject rather than downgrade.

## 10. Enterprise Administrative Policies

An organization can manage Vaultee through the Windows Registry without a separate application build. Policies live under `HKLM\SOFTWARE\Policies\Vaultee` (machine, highest priority) and `HKCU\SOFTWARE\Policies\Vaultee` (user). Each value resolves individually per setting: a machine value wins over the user value, otherwise the user's own preference in `%LOCALAPPDATA%\Vaultee\local-settings.json` applies, otherwise the built-in default. An absent, mistyped, or out-of-range value means Not Configured and falls through to the next layer. Vaultee loads policies at startup before opening any vault, re-reads them on unlock and before exports and imports, and applies registry changes without restart.

Value types: booleans, durations (seconds), and numeric limits are `REG_DWORD` (`0`/`1` for booleans); URLs and paths are `REG_SZ`; domain and certificate lists are `REG_MULTI_SZ`. All reads use the 64-bit registry view and require no elevation.

Phase 1 enforced settings:

- `MaxIdleLockSeconds` (60–7200): upper bound on the idle-lock timeout. Users may still choose a shorter timeout.
- `MaxPINCacheSeconds` (0–7200): upper bound on record PIN caching. Under 60 seconds disables caching.
- `MaxSessionSeconds` (300–86400): absolute session length; the vault locks after this long regardless of activity.
- `AllowPINCache` (0/1): `0` disables record PIN caching entirely.
- `LockOnMinimize` (0/1): `1` locks the vault when the main window is minimized instead of hiding to the tray.
- `MaxFailedUnlockAttempts` (3–10, default 5): record PIN failures before the escalating cooldown lockout.
- `AllowEncryptedExport`, `AllowPortableExport`, `AllowVaultImport`, `AllowPortableImport`, `AllowPrinting` (0/1): permit each operation. Blocked operations fail in the application logic with a message naming the policy; menus disable accordingly.
- `AllowLocalBackup` (0/1): `0` skips the vault `.previous` and `.before-import` safety copies. Imports still require explicit confirmation.
- `AllowUserBackupLocation` (0/1) with `VaultStoragePath` (path): when locations are forbidden and the directory is set, exports must be saved under that directory.
- `RequireReauthOnExport` (0/1): `1` re-proves hardware possession before every export — fresh smart-card key operations, or a newly entered TPM vault PIN.
- `MinExportPassphraseLength` (0–128): floor for new portable-export passwords, never below the built-in 12. Opening archives created earlier is unaffected.

The server, synchronization, TLS, offline-access, secure-desktop, plaintext/bulk-export, and attachment values are parsed but not enforced yet: Vaultee currently has no server, updater, secure desktop, plaintext/bulk export, or attachment surface. HKCU policy values are not a security boundary against software running as the same user; requirements that must hold against the user belong in HKLM. See [SECURITY.md](SECURITY.md) for the policy trust model.

Browser integration policies (read directly from HKLM, 64-bit view; a future update may move them onto this engine): `DisableBrowserIntegration` (nonzero DWORD disables integration for all users; the Settings checkbox shows the forced state) and `RequireHardwareBrowserIdentity` (absent or nonzero requires a TPM channel identity; explicit `0` permits a labeled software channel identity for test machines only and never authorizes software vault keys). Deployment needs no administrator rights: the per-user relay installs under `%LOCALAPPDATA%\Programs\Vaultee`, registers `HKCU\...\NativeMessagingHosts\com.vaultee.browser`, and never enables itself — each user still opts in and pairs explicitly. Managed browsers may block user-level native hosts (Edge `NativeMessagingUserLevelHosts`); Vaultee reports that as policy-blocked guidance rather than working around it. Approve releases by signed publisher and version; never pre-authorize peers or distribute pairing secrets.
