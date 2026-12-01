<p align="center">
  <img src="../images/vaultee.jpg" alt="Vaultee" width="420" />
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
| **Windows x64** (Intel / AMD 64-bit) | `Vaultee-net10-win-x64.exe` | [Download](https://github.com/marcgauthier/vaultee/raw/main/build/Vaultee-net10-win-x64.exe) | `1502B1AC64E9CEA03534D3C9F7EA011F70410DED4E45430B20522DEF795FD991` |
| **Windows ARM64** | `Vaultee-net10-win-arm64.exe` | [Download](https://github.com/marcgauthier/vaultee/raw/main/build/Vaultee-net10-win-arm64.exe) | `3A680CB412B6BD00396123C18437E5E25C517C4B74CB4E43C21E2221335F4057` |

### .NET 8 (Compatibility)

Requires the [.NET 8 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/8.0).

| Architecture | File | Direct Download | SHA-256 |
| --- | --- | --- | --- |
| **Windows x64** (Intel / AMD 64-bit) | `Vaultee-net8-win-x64.exe` | [Download](https://github.com/marcgauthier/vaultee/raw/main/build/Vaultee-net8-win-x64.exe) | `2DF5B1E721BA38100DA9E068E4B1FEBA852B6906AD49906BCC60DB37EB9A58F5` |
| **Windows ARM64** | `Vaultee-net8-win-arm64.exe` | [Download](https://github.com/marcgauthier/vaultee/raw/main/build/Vaultee-net8-win-arm64.exe) | `990788770CD176AA8E08FDE9796F9121C6615B1F38F3C4ED253315698EF847D8` |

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

1. **Per-user installation (recommended, no administrator privileges required)**:
   ```powershell
   .\Vaultee-net10-win-x64.exe /install
   ```
   Installs Vaultee into `%LOCALAPPDATA%\Programs\Vaultee\Vaultee.exe`, creates a Start Menu shortcut, registers Vaultee in Windows **Installed Apps**, and asks whether Vaultee should start with Windows. Vault data is stored in `%LOCALAPPDATA%\Vaultee`.

2. **Uninstall (preserves vault data)**:
   ```powershell
   "%LOCALAPPDATA%\Programs\Vaultee\Vaultee.exe" /uninstall
   ```

3. **Portable run**: You can also run any downloaded executable directly without `/install`; it still stores your encrypted vault in `%LOCALAPPDATA%\Vaultee`.

---

## Building and Signing from Source

From the repository root on Windows with the .NET SDK installed:

- `build.bat --all` — builds all 4 binaries (`.NET 8` and `.NET 10`, `win-x64` and `win-arm64`) into `build\`.
- `build.bat --all --sign` — builds all 4 binaries and signs each one using [Publish-Signed.ps1](../CLIENT/deployment/Publish-Signed.ps1) with Microsoft Azure Artifact Signing.

For full usage, setup, and recovery instructions, see the [Vaultee User Manual](MANUAL.md) and [Deployment Guide](../CLIENT/deployment/README.md).
