# Investigating Windows current-user DPAPI failures

Vaultee uses CryptProtectData/CryptUnprotectData with current-user scope and UI disabled. It does not substitute machine scope or a different account when protection fails.

## Findings on this execution host (2026-11-30)

Three independent paths failed under the tool-launched Windows process:

| Path | Result |
| --- | --- |
| Vaultee's native wrapper | CryptProtectData failed, native error 2 |
| Minimal independent native CryptProtectData call | Failed, native error 2 |
| Microsoft .NET Framework ProtectedData CurrentUser | Failed with CryptographicException |

There was no thread impersonation. HKEY_USERS did not expose a hive for the process token's SID, while HKEY_CURRENT_USER/Software was accessible and the roaming application-data directory existed. This is evidence consistent with unavailable/isolated profile resources in this execution context. It does not prove the exact missing resource or that the same failure occurs in a normal interactive desktop process.

Microsoft documents that DPAPI depends on profile key data, and that a missing profile can produce error 2 in the underlying cryptographic context. [ProtectedData profile requirements](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.protecteddata?view=net-8.0), [CryptAcquireContext error definitions](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptacquirecontexta).

No Vaultee-specific interop discrepancy was identified. The wrapper's DATA_BLOB layout, parameters, UI-forbidden flag and LocalFree ownership match the [native API contract](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata).

## Reproduce under the intended Windows account

Open Windows PowerShell from the signed-in desktop for the account that will own the vault. From the repository root run:

```powershell
powershell.exe -NoProfile -NonInteractive -File .\CLIENT\deployment\Test-CurrentUserDpapi.ps1
```

The script runs a minimal native protect call and an independent Microsoft ProtectedData round trip using synthetic data. It clears owned test buffers and prints only status, profile visibility, impersonation state and error codes. It exits nonzero on failure. It does not read the vault, request a card PIN, load/repair a Windows profile or change security policy. PowerShell's -NoProfile only suppresses PowerShell startup scripts; it does not unload the Windows logon profile.

If both independent probes pass, run Vaultee's acceptance test from that same terminal:

```powershell
$env:VAULTEE_TEST_FILTER = 'windows/dpapi'
dotnet run --project CLIENT/tests/Vaultee.Windows.Tests -c Release --no-restore
Remove-Item Env:VAULTEE_TEST_FILTER
```

If the independent probes fail too, correct the Windows launch/account/profile context with the host operator and repeat. For a service or impersonating harness, the launcher must supply the intended user's properly loaded profile. Vaultee should not load another profile automatically or require administrative privileges to repair its host.

Do not switch to machine scope to make the test pass: Microsoft documents that any user on that computer can then decrypt the protected data. Do not reset/delete DPAPI master-key material belonging to an existing vault. If independent probes pass while the wrapper fails in the same context, retain that discrepancy as a code defect requiring investigation.

## Code and test changes

DPAPI exceptions now retain the native code as an inner Win32Exception, with a profile/context hint for error 2. Deployment JSON probes include NativeErrorCode when available; they never export exception messages containing arbitrary context. The native acceptance test stays mandatory and clears its synthetic buffers even on failure. No failed test was converted to a skip or a pass.

Validation: Release build passed with zero warnings/errors; ownership tests 24/24 passed; deployment tests 2/2 passed. The independent diagnostic and mandatory DPAPI acceptance test still fail in this execution context. A successful interactive-user acceptance run remains outstanding.
