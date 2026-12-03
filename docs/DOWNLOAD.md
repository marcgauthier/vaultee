<p align="center">
  <img src="../images/vaultee_white.jpg" alt="Vaultee" width="420" />
</p>

# Download Vaultee for Windows

Vaultee is distributed as a standalone, framework-dependent single-file Windows executable with zero external NuGet dependencies. Pick the build that matches your Windows CPU architecture and installed .NET Desktop Runtime.

> **Runtime recommendation**: Prefer the **.NET 10** builds for actively serviced deployments. Microsoft ended .NET 8 support on November 10, 2026; the **.NET 8** builds are provided for compatibility with environments that still run .NET 8.

---

## Prebuilt Windows Binaries (`v1.0.0`)

### .NET 10 (Recommended)

Requires the [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0).

| Architecture | File | Direct Download | SHA-256 |
| --- | --- | --- | --- |
| **Windows x64** (Intel / AMD 64-bit) | `Vaultee-net10-win-x64.exe` | [Download](https://github.com/marcgauthier/vaultee/raw/main/build/Vaultee-net10-win-x64.exe) | `BC10EDA4E9850B09582601BBD891C492117B32BF0CEBFB43CE5109B309BCF315` |
| **Windows ARM64** | `Vaultee-net10-win-arm64.exe` | [Download](https://github.com/marcgauthier/vaultee/raw/main/build/Vaultee-net10-win-arm64.exe) | `75ACFE6621706C8F373037F4D4E27CF6AB7EE55DC7CC8F219CB19A323747A1B9` |

### .NET 8 (Compatibility)

Requires the [.NET 8 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/8.0).

| Architecture | File | Direct Download | SHA-256 |
| --- | --- | --- | --- |
| **Windows x64** (Intel / AMD 64-bit) | `Vaultee-net8-win-x64.exe` | [Download](https://github.com/marcgauthier/vaultee/raw/main/build/Vaultee-net8-win-x64.exe) | `F0965D5F967F2273FAC28EF6DE036F950C76BF5330C96CAC2D5BAFBEF5F4F942` |
| **Windows ARM64** | `Vaultee-net8-win-arm64.exe` | [Download](https://github.com/marcgauthier/vaultee/raw/main/build/Vaultee-net8-win-arm64.exe) | `9A303517CDB1BBA9DD81D4302481F9D47335BB30865D399D3D5CAE79E2D29B6E` |

Published binaries built 2026-12-03 00:00 UTC from this commit via `build.bat --all` (unsigned; signing remains pending per TODO.md). Hashes above match exactly these files.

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
