<p align="center">
  <img src="../images/vaultee_white.jpg" alt="Vaultee" width="420" />
</p>

# Download Vaultee for Windows

Vaultee is distributed as a standalone, framework-dependent single-file Windows executable with zero external NuGet dependencies. Pick the build that matches your Windows CPU architecture and installed .NET Desktop Runtime.

> **Runtime recommendation**: Prefer the **.NET 10** builds for actively serviced deployments. Microsoft ended .NET 8 support on November 10, 2026; the **.NET 8** builds are provided for compatibility with environments that still run .NET 8.

---

## Prebuilt Windows Binaries (`v1.0.0`)

Published 2026-12-04 00:56 UTC from the `main` branch (unsigned development binaries; signed releases additionally carry an Azure Artifact Signing signature).

### .NET 10 (Recommended)

Requires the [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0).

| Architecture | File | Direct Download | SHA-256 |
| --- | --- | --- | --- |
| **Windows x64** (Intel / AMD 64-bit) | `Vaultee-net10-win-x64.exe` | [Download](https://github.com/marcgauthier/vaultee/raw/main/build/Vaultee-net10-win-x64.exe) | `0885D8AB28E6CDCC9BCBE0B4684DF48428C0266BA3A94013BCAA3B18BE1F5270` |
| **Windows ARM64** | `Vaultee-net10-win-arm64.exe` | [Download](https://github.com/marcgauthier/vaultee/raw/main/build/Vaultee-net10-win-arm64.exe) | `B30AC0302D67E12211C89A1CA658E403B92376D2F7A50321546D46E967794746` |

### .NET 8 (Compatibility)

Requires the [.NET 8 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/8.0).

| Architecture | File | Direct Download | SHA-256 |
| --- | --- | --- | --- |
| **Windows x64** (Intel / AMD 64-bit) | `Vaultee-net8-win-x64.exe` | [Download](https://github.com/marcgauthier/vaultee/raw/main/build/Vaultee-net8-win-x64.exe) | `6DE1CB32BDA61A619C57BE1308062657EEA7356EDBF6207287089C7680355EFC` |
| **Windows ARM64** | `Vaultee-net8-win-arm64.exe` | [Download](https://github.com/marcgauthier/vaultee/raw/main/build/Vaultee-net8-win-arm64.exe) | `BBC0AE457DBF30C26CAEDAE87EB6DA1162AE38B7CDEBB4A1593273956CA44FBB` |

---

## Verify Your Download

Before running a downloaded executable, verify its SHA-256 hash (and Authenticode signature on signed releases) in PowerShell:

```powershell
Get-FileHash .\Vaultee-net10-win-x64.exe -Algorithm SHA256
Get-AuthenticodeSignature .\Vaultee-net10-win-x64.exe
```

Compare the SHA-256 value against the table above. Signed releases are signed via Microsoft Azure Artifact Signing and timestamped by `http://timestamp.acs.microsoft.com`.

---

## Install or Run

Open a regular PowerShell window under the Windows account that will use Vaultee. Launching Vaultee, installing it with `/install`, and removing it with `/uninstall` all work with standard-user privileges. The matching .NET Desktop Runtime and any required smart-card middleware or drivers are separate prerequisites that your administrator may need to install.

1. **Per-user installation**
   ```powershell
   .\Vaultee-net10-win-x64.exe /install
   ```
   Installs Vaultee into `%LOCALAPPDATA%\Programs\Vaultee\Vaultee.exe`, creates a Start Menu shortcut, registers Vaultee in Windows **Installed Apps**, and asks whether Vaultee should start with Windows. Vault data is stored in `%LOCALAPPDATA%\Vaultee`.

2. **Uninstall and preserve vault data**
   ```powershell
   & "$env:LOCALAPPDATA\Programs\Vaultee\Vaultee.exe" /uninstall
   ```

3. **Portable run**. Double-click the downloaded executable to start Vaultee. Portable mode stores your encrypted vault in `%LOCALAPPDATA%\Vaultee`.

---

## Building and Signing from Source

From the repository root on Windows with the .NET SDK installed:

- `build.bat --all` — builds all 4 binaries (`.NET 8` and `.NET 10`, `win-x64` and `win-arm64`) into `build\`.
- `build.bat --all --sign` — builds all 4 binaries and signs each one using [Publish-Signed.ps1](../CLIENT/deployment/Publish-Signed.ps1) with Microsoft Azure Artifact Signing.

For full usage, setup, and recovery instructions, see the [Vaultee User Manual](MANUAL.md) and [Deployment Guide](../CLIENT/deployment/README.md).
