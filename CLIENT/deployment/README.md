# Windows client production deployment

Install supported Windows 11, the Desktop Runtime that matches the selected Vaultee executable,
and the required smart-card provider and reader drivers. These prerequisites may
require administrator privileges to provision. Run Vaultee directly or use
`/install` under the intended standard Windows user account. The installer writes
the executable and shortcut to that user's profile and registers Installed Apps
and the optional startup entry under `HKEY_CURRENT_USER`.
The .NET 8 build is available for environments that require compatibility. Microsoft
ended .NET 8 support on November 10, 2026. Use .NET 10 for deployments that require an
actively serviced runtime. [Microsoft lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/microsoft-net-and-net-core)

## Signed releases (Microsoft Azure Artifact Signing)

Use `Publish-Signed.ps1` on Windows with **Microsoft Azure Artifact Signing** (`signtool.exe`, Microsoft's `Azure.CodeSigning.Dlib.dll`, and a local `metadata.json` containing `Endpoint`, `CodeSigningAccountName`, and `CertificateProfileName`). Do not commit `metadata.json`, credentials, or private keys to the repository.

Configure environment variables (or pass `-MetadataPath`, `-DlibPath`, and optionally `-SignToolPath`):

```powershell
$env:VAULTEE_AZURE_SIGNING_METADATA = "C:\secure\vaultee-signing-metadata.json"
$env:VAULTEE_AZURE_SIGNING_DLIB     = "C:\tools\TrustedSigning\Azure.CodeSigning.Dlib.dll"
```

Sign in with `az login`, then either:
- Build and sign all four binaries (`.NET 8` and `.NET 10`, `win-x64` and `win-arm64`) into `build\` via `build.bat --all --sign`, or
- Publish and sign a single release directory via `.\CLIENT\deployment\Publish-Signed.ps1 -OutputDirectory .\dist\v1.0.0 -Runtime win-x64 -TargetFramework net8.0 -ExpectedVersion 1.0.0` (pass `-TargetFramework net10.0` for .NET 10; choose a new output directory for each release).

The script signs with SHA-256 and timestamps via `http://timestamp.acs.microsoft.com`, then fails closed unless `Get-AuthenticodeSignature` reports `Valid` with a present timestamp certificate. It prints the executable path, version, signer, and SHA-256 of the signed file.

Release startup runs an early, secret-free bootstrap. Unless diagnostics were
already disabled before runtime startup, it launches a new process with
`DOTNET_EnableDiagnostics=0` before constructing controllers or opening secrets.
Shortcuts and login startup may target the normal apphost. Debug builds retain
diagnostics. This closes the managed diagnostics channel, not arbitrary native
inspection or administrator-created dumps.

## Administrator-managed device protections

The application never installs machine-wide security policies and does not
require App Control or Memory Integrity to start. `Check-DeviceProtection.ps1`
is a read-only status helper; verify reported status with Windows Security and
your organization's policy-management tools. Memory Integrity requires suitable
hardware/virtualization settings and compatible drivers. Enable it through your
Windows security management baseline, reboot and test the Entrust reader/provider.

Use an existing organization App Control base policy initially in audit mode,
with supplemental policies enabled. Run `AppControl-Audit.ps1` with only the
reviewed signed release directory, output XML and the base policy GUID. The
script generates a supplemental FilePublisher/hash policy; it does not activate
it. Audit versus enforcement is controlled by the organization's base policy.
Supplemental policy must never be used as a stand-alone permissive base policy.

Review CodeIntegrity operational events on representative Windows 11 devices.
Explicitly review the .NET runtime, Entrust provider DLLs/reader drivers,
Windows components and your update/signing chain. Do not automatically allow
all files from a workstation or elevate unknown audit observations into rules.
Test install/update, login startup, local import/export, OAEP/PSS, cancellation, reader removal,
clipboard exclusion, capture exclusion, session lock and recovery before moving
the organization base policy from audit to enforcement. Follow Microsoft's
supported signed-policy deployment/removal procedure and keep a tested managed
recovery path. Do not enable Microsoft-only DLL guards or dynamic-code bans
blindly: .NET JIT and third-party card providers need compatibility testing.

## Fail-closed behavior and validation

Secret dialogs exclude supported capture APIs before displaying or accepting
secret text and after handle recreation. Capture-exclusion failure blocks that
dialog. App-owned secret buffers require native page locking; failure blocks the
operation. The app requests a bounded increase to its own working-set minimum
(32 MiB) to accommodate locked buffers, but never assumes locking succeeded.

Session lock/disconnect/logoff/suspend invalidates operation tokens and closes
secret dialogs through the UI queue. Explicit Unlock verifies desktop/certificate
availability. A noninterruptible provider call can finish later, but its result
is discarded and secrets cleared before publication. Candidate local snapshots are discarded before publication when the session is invalidated.

Perform actual Windows checks: confirm clipboard items do not appear in Win+V
or cloud sync, supported capture tools omit secret dialogs, Release has no
managed diagnostic endpoint, lock cancels secret UI/work, and locking/capture
failures preserve encrypted state. Verify real cards and enterprise audit/enforced
policies. Linux Core tests and cross-target compilation cannot certify these.

Page locking prevents these allocations being paged out. It does not exclude
all dumps, erase immutable UI strings, or control compression/crypto-provider
copies. Application signing and device policies reduce attack opportunities;
they do not make a compromised endpoint safe.

References: [App Control](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/),
[Memory Integrity](https://learn.microsoft.com/windows/security/application-security/application-control/introduction-to-virtualization-based-security-and-appcontrol),
[diagnostic ports](https://learn.microsoft.com/dotnet/core/diagnostics/diagnostic-port).

## Export a deployment security report

In Vaultee choose **File > Save deployment security report…** and save a JSON file outside the application's data directory. This works without opening the vault or requesting a card PIN. The report inventories Windows/runtime/app versions and architecture, hashes and versions of selected app/runtime/Windows crypto binaries, selected certificate algorithm/key-size/validity metadata, diagnostics environment and machine FIPS policy observations. Synthetic DPAPI and locked-memory probes report Passed/Failed; failures include the exception type and numeric native error when available, without arbitrary exception messages.

Keep the report alongside your release and endpoint acceptance evidence. Hashes identify observed files and do not verify publisher trust. Complete the remaining checks separately: exact card/provider/module inventory, approved service and CMVP security-policy mapping, signed release verification, real-card behavior, different Windows profiles, and endpoint policies. FIPS policy Enabled is not proof that Vaultee or every operation is validated/compliant. Generating the report never changes machine security policies.

## Diagnosing DPAPI error 2

Run the DPAPI diagnostic under the intended signed-in Windows account. It compares native and Microsoft ProtectedData current-user protection without accessing the vault. The report retains numeric native errors when available. Verify isolation between real Windows profiles separately. [DPAPI troubleshooting](DPAPI-TROUBLESHOOTING.md)
