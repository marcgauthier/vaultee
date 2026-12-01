<p align="center">
  <img src="vaultee.jpg" alt="Vaultee" width="520" />
</p>

# Vaultee

Vaultee is a standalone Windows password and secure-note vault built with .NET 8 Windows Forms. No service, server account, network connection, or automatic synchronization is required. There are no external packages.

The Windows client uses .NET 8, Windows Forms and Windows OS APIs only. There are no PackageReference entries, NuGet dependencies.

Windows integrations include current-user DPAPI, smart-card certificate providers, clipboard controls, capture exclusion, session events and native locked memory. The smart-card provider and .NET Desktop Runtime are installed separately on the destination Windows computer.

Build tooling uses the .NET SDK. Production signing uses operator-supplied code-signing credentials; no private keys are included in the repository.


## Storage and protection

The active vault is `%LOCALAPPDATA%\Vaultee\vault.vlt`. Its complete snapshot, including names and usernames, is protected with current-user Windows DPAPI. Each record retains independent AES-GCM encryption, smart-card RSA-OAEP key wrapping, a six-digit record PIN, vault-master binding, and an RSA-PSS authorship signature. Only the selected record is opened for viewing, editing, or copying. The twelve-word recovery phrase represents the vault master; it does not replace the card or record PIN.

Preferences use `local-settings.json`. The vault master is DPAPI-protected inside the single vault file. PINs are cached only in memory for the configured lifetime. Corrupt files fail closed and are never replaced with an empty vault automatically.

Saves flush a unique temporary file on the same volume before atomic replacement. The previous complete file remains at `vault.vlt.previous`. Import additionally creates a uniquely named encrypted `vault.vlt.before-import-*` backup. These files are tied to the current Windows profile. Disk hardware, network filesystems, and removable media may have different durability guarantees; the application does not promise survival of every power failure.

## Start and transfer

1. Run `Vaultee.exe /install` to install Vaultee for the current Windows user into `%LOCALAPPDATA%\Programs\Vaultee\Vaultee.exe` (with a Start Menu shortcut, Installed Apps entry, and optional launch-at-Windows-login prompt; vault data remains in `%LOCALAPPDATA%\Vaultee`). Run `Vaultee.exe /uninstall` to remove the per-user installation while preserving vault data.
2. Run the application on Windows with the .NET 8 Desktop Runtime and supported smart-card provider installed.
2. Select encryption and signing certificates, then choose **Create vault** or **Import vault**. New-vault setup tests card decryption and signing. Store the displayed recovery phrase safely.
3. Add passwords or secure notes from **Items**. All saves and deletes work locally.
4. Choose **File → Export encrypted vault…** to create a portable `.vaultee` snapshot for transfer or backup.
5. On the destination PC, select the source's trusted signing certificate and the matching encryption/recovery card. Import the file and enter the source vault's recovery phrase. Opening individual records still requires their original card/recovery key and record PIN.

Imports validate the signed archive and every record before confirmation. Import replaces the current vault, rather than merging it. Existing data is backed up before replacement; a backup failure prevents replacement. No private keys, PINs, or vault-master entropy are exported. Copying the DPAPI-bound active file to another Windows profile is not a transfer method.

**Settings** selects certificates and PIN-cache lifetime. Explicit menu actions enroll a replacement signing certificate, re-encrypt all records to selected encryption/recovery certificates, or rotate the recovery phrase. Complete renewal snapshots are published only after every record succeeds. Older exports retain their original key and phrase requirements. Compromised signing keys are blocked locally; transfer updated vault snapshots manually to propagate revocations. Same-vault imports cannot undo revocations already known to the destination.

This release supports fresh vaults and its new export format only. Old credential directories, settings and legacy vaults are neither migrated nor removed. The repository's server implementation and client networking have been removed; no remote deployment is modified.

## Build and validation

Run `build.bat` on Windows to publish the Release single-file application into `build\Vaultee.exe`. The script requires the .NET SDK, works from any current directory, and returns a nonzero exit code on failure. The output is a framework-dependent single-file executable requiring only the .NET 8 Desktop Runtime, with no separate `.dll` files in `build`. Use `build.bat --no-restore` when a successful restore is already cached and network access is unavailable. Close a running copy of Vaultee before rebuilding. For signed distribution, follow the [deployment guide](CLIENT/deployment/README.md).

From the repository root:

```text
dotnet build CLIENT/Vaultee.sln -c Release
dotnet run --project CLIENT/tests/Vaultee.Core.Tests -c Release
dotnet run --project CLIENT/tests/Vaultee.Windows.Tests -c Release
```

Use `VAULTEE_TEST_WINDOWS_INTERACTIVE=1` only on a test desktop: clipboard tests replace clipboard contents. When NuGet's audit service is unreachable, restore/build this package-free solution with `-p:NuGetAudit=false --ignore-failed-sources`; this does not change application security checks.

Implementation validation on 2026-11-30: Release solution build passed with zero warnings/errors. Fifty new tests cover controller workflows, import confirmation/cancellation, interactive WinForms behavior, optional real cards and startup integration. The expanded Windows run had 58 passes, three opt-in skips (two hardware, one real login registry test), and one DPAPI failure (Win32 error 2). All 47 new software/controller/UI cases passed, including the real 30-second clipboard expiry check in the retained suite. The last Core run had 73 passes and four failures caused by Windows refusing locked-memory allocations. Neither failure is suppressed or treated as a pass. Real smart-card and real cross-account/computer DPAPI behavior still require the hardware/manual checks in the test guide. Tests also found and fixed disabled PIN caching, tray teardown and clipboard sequence timing; production memory locking, DPAPI and record verification remain mandatory.

Detailed test coverage, group filters, hardware configuration and manual acceptance steps are in [tests/README.md](CLIENT/tests/README.md).

See [client guide](CLIENT/docs/README.md), [file formats](CLIENT/docs/WIRE_FORMAT.md), [security controls](CONTROLS.md), and [deployment](CLIENT/deployment/README.md).

## Reporting security vulnerabilities

To report a security vulnerability privately, please email [marc.gauthier3@gmail.com](mailto:marc.gauthier3@gmail.com). Do not include real passwords, PINs, private keys, recovery phrases, or vault files in your report.

## Contributions, bug reports, and change requests

Pull requests are not accepted for this repository. Change requests and bug reports can be submitted by email to [marc.gauthier3@gmail.com](mailto:marc.gauthier3@gmail.com).
