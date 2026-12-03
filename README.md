<p align="center">
  <img src="images/vaultee_white.jpg" alt="Vaultee" width="520" />
</p>

# Vaultee — Vault Enterprise Edition

**Vaultee (Vault Enterprise Edition)** is an offline Windows password and secure-note protection application designed for enterprises, businesses, and government organizations that already operate Public Key Infrastructure (PKI) certificate services—typically issued on hardware PKI smart cards.

Built with Windows Forms for .NET 8 and .NET 10 with zero external NuGet dependencies, Vaultee secures credentials locally on the workstation using existing organizational encryption and signing certificates—requiring no server, cloud account, network connection, or automatic synchronization.

- **[Download Vaultee for Windows (.NET 10 & .NET 8, x64 & ARM64)](docs/DOWNLOAD.md)**
- **[User Manual & Format Reference](docs/MANUAL.md)** · **[Security Architecture](docs/SECURITY.md)** · **[Security Controls](docs/CONTROLS.md)**

The Windows client uses .NET, Windows Forms and Windows OS APIs. Its only NuGet package is the pinned ML-DSA polyfill on the .NET 8 target (the .NET 10 target uses the inbox API).

Windows integrations include current-user DPAPI, smart-card certificate providers, clipboard controls, capture exclusion, session events and native locked memory. The smart-card provider and .NET Desktop Runtime are installed separately on the destination Windows computer.

Build tooling uses the .NET SDK. Production signing uses operator-supplied code-signing credentials; no private keys are included in the repository.


## Storage and protection

The active vault is `%LOCALAPPDATA%\Vaultee\vault.vlt`. Its complete snapshot, including names and usernames, is protected with current-user Windows DPAPI. Each record retains independent AES-GCM encryption, smart-card RSA-OAEP key wrapping, a six-digit record PIN, vault-master binding, and an RSA-PSS authorship signature. Only the selected record is opened for viewing, editing, or copying. The twelve-word recovery phrase represents the vault master; it does not replace the card or record PIN.

Preferences use `local-settings.json`. The vault master is DPAPI-protected inside the single vault file. PINs are cached only in memory for the configured lifetime. Corrupt files fail closed and are never replaced with an empty vault automatically.

Saves flush a unique temporary file on the same volume before atomic replacement. The previous complete file remains at `vault.vlt.previous`. Import additionally creates a uniquely named encrypted `vault.vlt.before-import-*` backup. These files are tied to the current Windows profile. Disk hardware, network filesystems, and removable media may have different durability guarantees; the application does not promise survival of every power failure.

## Start and transfer

Run Vaultee from your normal Windows account. Portable use works with standard-user privileges; `/install` requires administrator privileges. Install the matching .NET Desktop Runtime and any required smart-card middleware or drivers separately.

1. Open the downloaded executable directly, or run `Vaultee.exe /install` as administrator to install it for all users. The installer places the app in `C:\Program Files\Vaultee\Vaultee.exe`, creates a Start Menu shortcut and Installed Apps entry, and offers sign-in startup, legacy per-user install removal, and Controlled Folder Access vault protection. Vault data stays per user in `%LOCALAPPDATA%\Vaultee` and is preserved by `/uninstall`.
2. Select encryption and signing certificates, then choose **Create vault** or **Import vault**. New-vault setup tests card decryption and signing. Store the displayed recovery phrase safely.
3. On later launches, unlock with the vault's enrolled signing key. If it is lost, the local recovery procedure uses your current phrase and an encryption or recovery card. Add passwords or secure notes from **Items**. All saves and deletes work locally.
4. Choose **File → Export encrypted vault…** to create a portable `.vaultee` snapshot for transfer or backup. TPM-backed vaults without a recovery card can use **File → Export portable vault (TPM)…** instead, protected by a generated export code or your own password; handle that file as a full secret copy (see the security levels).
5. On the destination PC, select the matching encryption or recovery card and use the source's independently trusted public signing certificate in the import picker. Import the file and enter the source vault's recovery phrase. Opening individual records still requires their original card/recovery key and record PIN.

Imports validate the signed archive and every record before confirmation. Import replaces the current vault, rather than merging it. Existing data is backed up before replacement; a backup failure prevents replacement. No private keys, PINs, or vault-master entropy are exported. Copying the DPAPI-bound active file to another Windows profile is not a transfer method.

**Settings** selects certificates and PIN-cache lifetime. Explicit menu actions enroll a replacement signing certificate, re-encrypt all records to selected encryption/recovery certificates, or rotate the recovery phrase. Complete renewal snapshots are published only after every record succeeds. Older exports retain their original key and phrase requirements. Compromised signing keys are blocked locally; transfer updated vault snapshots manually to propagate revocations. Same-vault imports cannot undo revocations already known to the destination.

This release supports fresh vaults and its new export format only. Old credential directories, settings and legacy vaults are neither migrated nor removed. The repository's server implementation and client networking have been removed; no remote deployment is modified.

## Build and validation

Run `build.bat` on Windows for the .NET 8 build (`build\Vaultee.exe`), `build.bat --net10` for the .NET 10 build, `build.bat --all` to publish all four binaries (`.NET 8` and `.NET 10` for both `win-x64` and `win-arm64`) into `build\`, or `build.bat --all --sign` to build and sign all four binaries with Microsoft Azure Artifact Signing via [Publish-Signed.ps1](CLIENT/deployment/Publish-Signed.ps1). Publish restore files are stored under `obj\vaultee-publish` by framework and architecture. Run a normal build for the desired target before using `--no-restore` with that target. Close a running copy before rebuilding. For signed distribution, follow the [deployment guide](CLIENT/deployment/README.md).

From the repository root:

```text
dotnet build CLIENT/Vaultee.sln -c Release
dotnet run --project CLIENT/tests/Vaultee.Core.Tests -c Release
dotnet run --project CLIENT/tests/Vaultee.Windows.Tests -c Release
```

These commands use .NET 8 by default. Add `-p:VaulteeTargetFramework=net10.0` to build or test the .NET 10 target.

Use `VAULTEE_TEST_WINDOWS_INTERACTIVE=1` only on a test desktop: clipboard tests replace clipboard contents. The .NET 8 target restores one pinned NuGet package (`Microsoft.Bcl.Cryptography`, for ML-DSA; see the AGENTS.md exception) while the .NET 10 target uses the inbox API; both publish to a single executable with no loose assemblies. When NuGet's audit service is unreachable, restore/build with `-p:NuGetAudit=false --ignore-failed-sources`; this does not change application security checks.

The v1.0 .NET 10 Release build passed with zero warnings or errors. Core passed 130 tests and the interactive Windows suite passed 105, including clipboard expiry and the current-user DPAPI round trip. Two real-card cases and the login registry integration were skipped. The independent current-user DPAPI probes passed.

Lost-card recovery is implemented, and the local vault uses current-user Windows DPAPI for profile isolation. Two manual acceptance tests remain pending. One restores an encrypted export on a separate Windows profile using a physical recovery card with the original card absent. The other confirms that a separate Windows profile cannot decrypt a copy of the original profile’s `vault.vlt`. Verification of the Authenticode-signed release also remains pending.

Detailed test coverage, group filters, hardware configuration and manual acceptance steps are in [tests/README.md](CLIENT/tests/README.md).

See the [download page](docs/DOWNLOAD.md), [user manual & format reference](docs/MANUAL.md), [security architecture](docs/SECURITY.md), [security controls](docs/CONTROLS.md), and [deployment](CLIENT/deployment/README.md).

Optional local browser integration (Chrome/Edge, off by default, no credential release until independent review) is described in [browser integration status](docs/BROWSER-INTEGRATION.md), the [browser protocol](docs/BROWSER-PROTOCOL.md), the [browser threat model](docs/BROWSER-THREAT-MODEL.md), and the [independent-review package](docs/BROWSER-REVIEW-PACKAGE.md). For development, `run.bat` (unelevated) launches a disposable browser profile with the unpacked prototype extension, the dev relay and registration, and the dev desktop build; see [browser extension lab](BROWSER-EXTENSION/README.md).

## Security architecture

![Vaultee security architecture: offline vault, hardware-bound record encryption with dual signatures, session guard with DPAPI profile isolation, and the optional browser channel](images/vaultee-security.png)

Hardware-bound record encryption, session locking, per-profile isolation, and the opt-in browser channel. See [security architecture](docs/SECURITY.md) for details, residual risks, and the threat model.

## Reporting a bug or a security vulnerability

To report an issue privately, please email [marc.gauthier3@gmail.com](mailto:marc.gauthier3@gmail.com). Do not include real passwords, PINs, private keys, recovery phrases, or vault files in your report.

## Contributions, bug reports, and change requests

Pull requests are not accepted for this repository. Change requests and bug reports can be submitted by email to [marc.gauthier3@gmail.com](mailto:marc.gauthier3@gmail.com).
