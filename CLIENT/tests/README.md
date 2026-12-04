# Test coverage and execution

The tests use the existing dependency-free runners; no NuGet test framework or external package is required. Run commands from the repository root. A passing build is separate from a passing test run.

## Automated coverage

| Feature / boundary | Tests |
| --- | --- |
| Fresh enrollment, duplicate enrollment, restart, legacy data preservation and corrupt-vault refusal | Windows workflow create/restart, missing certificates and corrupt-vault cases |
| Password add/view/edit/delete, persistence, version increments and secret-input cleanup | Windows workflow CRUD and invalid-save cases; UI main-menu creation and edit/cancel cases |
| Secure-note title/content privacy, edit/delete, record-type preservation and resealing | Windows secure-note workflow and UI cases |
| Search by name/URL/username, case-insensitivity, empty results and alphabetical list order | UI search case |
| PIN validation, wrong/cancelled PINs, active cache expiry and encryption, disabling caching, clear-on-import and session cancellation | Core PIN tests, Windows workflow and session tests |
| Typed-only PIN creation and access, mismatch handling, protected accessibility values, clipboard rejection and lock cancellation | Interactive Windows PIN workflow tests | requested length and Use behavior | Core generator tests and UI generator case |
| Recovery phrase encoding, entry, QR/recovery sheet and empty/nonempty vault rotation | Core mnemonic/QR tests, UI phrase case, workflow rotation cases |
| Certificate renewal, adding recovery to existing records, unchanged timestamps/versions and interrupted whole-vault renewal | Windows renewal/recovery workflow cases |
| Missing/lost primary key with and without an existing recovery wrap | Windows workflow recovery cases using synthetic private keys |
| Signing-key enrollment/rotation, historical records, history cap, unregistered/revoked writers and revoked-copy tampering | Windows signing workflow cases |
| Export encryption/authentication, wrong signer/key, recovery recipient, framing, duplicates, truncation and publication failures | Core local-vault tests and Windows transfer workflows |
| Independent destination protection, replacement backup, wrong phrase, replacement failure, retained revocations and cache invalidation | Windows transfer/import workflows |
| TPM-only export unusable on a different computer, recovery-card export fully recovered there, TPM key non-exportable | recovery-transfer TPM cross-machine case, hardware TPM non-exportability case |
| Portable TPM export (code/password): envelope round-trips, tampering rejected, cross-machine controller recovery, import-dialog orchestration, consent/password UI | portable/ Core cases, recovery-transfer portable cases, hardware TPM portable roundtrip, import-dialog portable cases, UI password/choice cases |
| File-selection cancellation, phrase cancellation, invalid phrase, declined replacement, confirmed replacement and phrase-buffer disposal | Five import-dialog orchestration tests |
| First-run options and actual enrollment/recovery-sheet flow | UI first-run cases |
| Certificate/preference persistence, PIN-cache preference, startup toggle request and corrupt settings | Windows workflow preferences and UI settings case |
| Tray minimization, restore and teardown | UI tray case |
| Clipboard exclusion flags, preserving another owner, cleanup/disposal, contention, locked-session rejection and actual timer expiry | Windows clipboard tests |
| Windows session cancellation/unlock races, capture-affinity recreation and closing secret dialogs | Windows session/capture tests |
| Real DPAPI, real card encryption/signing/transfer and replacement-card renewal | DPAPI test and opt-in hardware cases |
| Actual Windows Run entry enable/disable and exact prior-value restoration | Opt-in windows-login test |
| Standard-user execution levels in the four published Windows executables | Release manifest check |
| Blocked upgrades and retries after shortcut or registration failures | Windows installer failure tests |

The expanded suite adds 30 controller workflows, three local-certificate selection/lookup cases, five import-dialog cases, twelve interactive UI cases, two hardware cases and one login integration case (53 tests). Existing Core and Windows security tests remain in place. UI tests exercise actual WinForms controls and dialogs rather than checking source text.

## Run software workflows

~~~text
dotnet build CLIENT/Vaultee.sln -c Release
dotnet run --project CLIENT/tests/Vaultee.Core.Tests -c Release
~~~

In PowerShell, select a Windows test group using the runner's existing filter:

~~~powershell
$env:VAULTEE_TEST_FILTER = 'workflow/'
dotnet run --project CLIENT/tests/Vaultee.Windows.Tests -c Release
$env:VAULTEE_TEST_FILTER = 'import-dialog/'
dotnet run --project CLIENT/tests/Vaultee.Windows.Tests -c Release
Remove-Item Env:VAULTEE_TEST_FILTER
~~~

Controller tests use synthetic RSA certificates and an authenticated in-memory test protector with a different key per fixture. They run the real controller, record encryption, signatures, file persistence, transfers and rotations. No certificates are installed in the user's store, and no real vault is opened. Simulated independent protectors test destination rebinding; they do not certify Windows DPAPI across actual user profiles.

The production constructors still use Windows DPAPI and the Windows certificate store. Internal injection supplies test resources; it does not disable certificate capability checks, record authentication, secret-memory locking or import validation. Import dialog injection supplies user choices while running the normal validation and replacement orchestration.

## Locally generated certificates

Automated workflow, import and UI tests create self-signed RSA-2048 certificates locally using .NET CertificateRequest/CreateSelfSigned. The certificates and private keys are held in the test process, disposed after each fixture, and are not installed in the Windows certificate store or written as PFX files. These are real cryptographic keys: the tests execute RSA wrapping/signing, AES encryption, verification, transfer and renewal through the application code.

The local-certificates/ group specifically verifies separate encryption/signing selection when several certificates exist, lookup of the original record certificate despite unrelated selected certificates, and rejection of an automatically substituted reissued certificate with a different fingerprint, even when it uses the same RSA key.

~~~powershell
$env:VAULTEE_TEST_FILTER = 'local-certificates/'
dotnet run --project CLIENT/tests/Vaultee.Windows.Tests -c Release
Remove-Item Env:VAULTEE_TEST_FILTER
~~~

No smart card, hardware opt-in or certificate thumbprint configuration is required for these tests. They test certificate-handling logic, not physical card behavior or Windows DPAPI. Real-card tests remain a separate optional integration group.

## Run interactive Windows tests

Use a dedicated test desktop. Tests open windows, temporarily replace clipboard contents with synthetic text, and wait approximately 30 seconds for clipboard expiry. The login preference UI test captures the requested change without writing the real Run key.

~~~powershell
$env:VAULTEE_TEST_WINDOWS_INTERACTIVE = '1'
dotnet run --project CLIENT/tests/Vaultee.Windows.Tests -c Release
Remove-Item Env:VAULTEE_TEST_WINDOWS_INTERACTIVE
~~~

The filter ui/ runs only the twelve new UI cases. The filter windows/clipboard runs the clipboard group. Leave the interactive flag unset for unattended software-only runs; desktop cases are reported as skipped.

To test the real Run entry separately on a test account, set VAULTEE_TEST_WINDOWS_LOGIN=1 and filter windows-login/. That test preserves the original Vaultee registry value and restores it in a finally block, but process termination can prevent cleanup; use a disposable test account.

## Check release execution levels

On Windows, pass the directory containing the four executables staged for release:

~~~powershell
powershell.exe -NoProfile -File .\CLIENT\tests\Test-ReleaseExecutionLevel.ps1 -ArtifactDirectory .\build
~~~

The checker reads the embedded process manifest without launching the executable. It requires `level="asInvoker"` and `uiAccess="false"` on the .NET 8 and .NET 10 x64 and ARM64 files. Missing or unreadable executables and invalid manifest settings fail the check.

Run the checker regression in Windows PowerShell:

~~~powershell
powershell.exe -NoProfile -File .\CLIENT\tests\Test-ReleaseExecutionLevelFixtures.ps1
~~~

The regression generates disposable executables, accepts the expected manifest, and verifies rejection of `requireAdministrator` and `uiAccess="true"` independently. It reads the fixtures as data and leaves release binaries untouched.

Run the Windows installer tests with `VAULTEE_TEST_FILTER=deployment/user-installer`. The failure cases hold the destination executable open or inject failures in shortcut creation and Installed Apps registration. They verify that retries complete setup, preserve the synthetic vault, and leave no temporary executable behind.

## Standard-user installer acceptance

Run this checklist for each runtime on a Windows machine of the corresponding native architecture. Use a fresh, disposable Windows account that is not an administrator and has no existing Vaultee installation or vault. Provision the matching .NET Desktop Runtime separately. Run all Vaultee commands in a regular PowerShell window under the disposable account.

1. Double-click the staged executable. Verify that it opens **Welcome to Vaultee** without an elevation prompt. Close the setup window.
2. Run the same executable with `/install` and select **Start Vaultee automatically when Windows starts**. Verify that installation completes without elevation. Check for `%LOCALAPPDATA%\Programs\Vaultee\Vaultee.exe`, the Vaultee shortcut in the current user's Start Menu, and the Vaultee entry in **Installed Apps**. The entry should be registered under `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Vaultee`.
3. Check that the `Vaultee` value under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` points to the installed executable. Launch Vaultee from its shortcut, verify that setup opens without elevation, and close it.
4. Run `/install` again and clear the startup checkbox. Verify that the `Vaultee` Run value is removed.
5. Create a harmless marker file in `%LOCALAPPDATA%\Vaultee`. Run `& "$env:LOCALAPPDATA\Programs\Vaultee\Vaultee.exe" /uninstall` and confirm removal. Verify that there is no elevation prompt, that the executable is removed after the uninstaller exits, and that the shortcut, Installed Apps entry, and Run value are gone. Verify that the marker file is still present.

Record the staged executable's name, Windows build, and pass/fail status for each combination. Mark untested combinations as pending.

| Runtime | x64 live acceptance | ARM64 live acceptance |
| --- | --- | --- |
| .NET 8 | Pending | Pending |
| .NET 10 | Pending | Pending |

## Run real-card tests

Run `hardware/tpm-enrollment-and-restart` with `VAULTEE_TEST_TPM=1` and `VAULTEE_TEST_WINDOWS_INTERACTIVE=1` on a disposable TPM 2.0 test profile. It creates a disposable TPM key and vault, checks wrong-PIN rejection after reopening and relocking, and verifies export and restore. Failed PIN attempts can count toward the device's TPM lockout threshold.

Run `hardware/tpm-mixed-operations-soak` with the same flags for a 500+ operation soak: seeded add/view/change-PIN/delete mixes with lock/unlock and restart cycles, recovery-phrase rotations, signer revocation (writes blocked, reads kept, re-unlock refused), and old-PIN rejection spot checks. It cleans up its TPM key, certificate, and vault afterwards.

Run `hardware/tpm-key-is-non-exportable` with the same flags to verify the TPM key has no export policy, its private material cannot be exported, and a TPM-only export opens on the same computer but not with any other key. Run `recovery-transfer/tpm-export-to-different-computer` with no flags: it models the destination as an independent protector holding only public source certificates, and verifies a TPM-only export is rejected there while a recovery-card export fully recovers there.

Run `hardware/tpm-portable-export-roundtrip` with the same flags for a real-chip portable export, wrong-code rejection, and re-import resealed to the same enrolled TPM. Run the `portable/` Core group and the `recovery-transfer/tpm-portable-*` cases with no flags: envelope round-trips for both secret kinds, re-signed tampering fixtures, fail-closed translation, and full controller recovery on an independent destination holding no source private key. Run `hardware/tpm-fresh-import-portable` with the same flags for a first-run style import: a fresh TPM enrollment adopts a portable export from another vault and opens its records. Run `hardware/tpm-discard-enrollment-cleans-up` with the same flags to verify a cancelled first-run enrollment removes its TPM key and certificate without writing a vault. Run the `recovery-transfer/fresh-hardware-import-*` cases with no flags: synthetic-certificate coverage for fresh standard import, wrong-phrase rejection, portable resealing, and the fresh import-dialog flow.

Post-quantum coverage lives in the `pqc/` Core group (ML-DSA roundtrip, seed store, identity validation, dual record signatures, v3/v4 envelopes, legacy-file compatibility, unsupported-platform fail-closed), the `workflow/pq-*` cases (enrollment, custody, dual seal/open, reseal), and the `recovery-transfer/pq-*` cases (version selection, fingerprint ceremony flow and decline, first-save local-key adoption, portable v4 flow, pre-ceremony abort). Pre-PQ transfer tests that assert v1/v2 behavior run RSA-pinned via `WorkflowTests.WithoutPqSupport`; hardware TPM tests peek the envelope and dispatch to the matching reader. ML-DSA-dependent cases skip where `MLDsa.IsSupported` is false; fail-closed cases use the support probe and run everywhere.

These cases require Windows DPAPI and dedicated test smart cards with available private keys. They create only temporary synthetic vaults, never operate on the user's real vault, never export private keys and never print recovery phrases. Windows/provider PIN prompts are expected.

Set VAULTEE_TEST_HARDWARE=1, VAULTEE_TEST_FILTER=hardware/, VAULTEE_TEST_CARD_ENC_THUMBPRINT and VAULTEE_TEST_CARD_SIGN_THUMBPRINT. Optionally set VAULTEE_TEST_CARD_RECOVERY_THUMBPRINT. Keep the primary card inserted in its USB reader. The reseal case verifies that changing preferences cannot replace the enrolled card. Once hardware testing is opted in, missing configuration is a failure rather than a silent software-key substitution.

## Cross-profile DPAPI isolation (native and QEMU)

Two drivers prove that one Windows profile cannot open another profile's copied vault file, with an authorized-export import as the positive control. Probes live in the `xprofile/` Windows test group and skip without `VAULTEE_XPROFILE_ROLE`; shared run-as helpers live in `CLIENT/tests/xprofile/RunAs.ps1`.

Native (same machine, two local profiles; requires elevation plus TPM 2.0):

~~~powershell
powershell -NoProfile -ExecutionPolicy Bypass -File CLIENT/tests/xprofile/Test-CrossProfileIsolation.ps1
~~~

The driver creates disposable users, runs `xprofile/setup-vault` as A (real TPM enrollment, one record, portable export), copies A's vault directory into B's profile, runs `xprofile/negative-open` as B (must fail with `DPAPI unprotection failed`, Win32 `-2146893813`/`0x8009000B` `NTE_BAD_KEY_STATE`), then wipes B and runs `xprofile/positive-import` as B (fresh TPM enrollment plus authorized import must succeed). Users, profiles, and staging are removed afterwards; `-KeepUsers` preserves them for inspection.

QEMU (separate Windows 11 machine; requires the `C:\temp\vaultee-vm` scaffold with ISO, plus elevation):

~~~powershell
powershell -NoProfile -ExecutionPolicy Bypass -File CLIENT/tests/xprofile/Start-VmCrossProfileTest.ps1
~~~

The orchestrator re-runs the native leg for host vault artifacts, boots the guest (unattended install on first run), and drives guest tasks over a host-only HTTP channel: runtime install, guest users, DPAPI probe as guest A, copied-vault refusal as guest A and guest B, and TPM-absent confirmation. The guest has no TPM (QEMU needs an external `swtpm`, which has no native Windows build), so in-guest vault enrollment and the guest-side import control stay out of scope until then; the native leg covers the authorized-import control on real hardware.

## Manual acceptance that automation cannot certify here

Use fresh test vaults and record each result as pass/fail/pending:

1. Transfer a synthetic encrypted export between two real Windows accounts or computers. With the matching card, phrase and record PIN, verify passwords and notes. Verify that copying the active DPAPI vault directly to another profile fails without replacing destination data.
2. Remove/reinsert the physical card, cancel the Windows card-PIN prompt, and repeat opening and renewal. Test the configured recovery private key with the primary card physically absent.
3. Renew to a genuinely replaced card/certificate while the old card remains usable. Remove the old card afterward and reopen every test item. Check that older exports still require their original keys and phrase.
4. Check native file-picker cancel/overwrite behavior, import cancellation and default-to-cancel confirmation on supported Windows versions. Test the recovery-sheet print dialog using a chosen test printer; automated tests do not send print jobs.
5. Verify actual login startup after sign-out/sign-in, capture exclusion with supported capture tools, Windows lock/disconnect/suspend and clipboard history/cloud exclusion under deployed policy.
6. Test interrupted writes, disk-full/permission failures and physical power loss on supported disks/filesystems. Fault injection proves application failure paths, not storage hardware guarantees.

## Latest validation

See the root README for recorded build and test results. Skipped hardware checks and DPAPI failures must not be represented as passing evidence. No percentage or exhaustive branch-coverage claim is made.

## Recovery and archive gap tests (2026-11-30)

This expansion adds 23 cases: 19 Core malformed-archive/fixture tests, three recovery-transfer workflows and one explicitly labeled CA-revocation characterization. All 23 passed in targeted runs; the Release solution builds with zero warnings/errors. These targeted results do not supersede the earlier DPAPI/locked-memory failures or establish real-card/real-profile acceptance.

- recovery-transfer/lost-card-recover-renew-export-import removes both original encryption and signing certificates from the synthetic certificate source. It opens passwords and notes using preconfigured recovery, enrolls a replacement signing key, reseals to a replacement encryption certificate, removes the recovery key, then exports/imports to an independent destination and checks record contents and metadata.
- recovery-transfer/secure-notes-and-distinct-pins-roundtrip transfers a password and secure note with different record PINs, checks note metadata privacy, rejects the wrong PIN without changing the vault, and verifies the correct PIN opens the note.
- recovery-transfer/missing-recovery-blocks-renewal-preserves-vault verifies renewal cannot rescue records without an applicable private key and preserves the complete live file.
- malformed-archive/ uses an independent test encoder and re-signs deliberately malformed archives with a trusted local signing key. This reaches parser/GCM checks rather than stopping every case at signature verification. Cases include bad magic, invalid lengths/limits, truncated/reordered/duplicated frames, bad GCM tags, missing terminal frames, trailing data, mismatched totals, duplicate/unknown JSON, unsupported versions and embedded master material. An independent valid fixture is a positive control.
- `recovery-transfer/untrusted-local-crl-offline-policy` uses an isolated CA and signed CRL that Windows cannot independently verify in the test setup. Separate deterministic tests inject a confirmed revocation or pending check before publication and verify that writes stop.

Run each group by setting VAULTEE_TEST_FILTER to recovery-transfer/, malformed-archive/, or known-gap/ and invoking the corresponding Windows or Core test project. They create certificates and synthetic encrypted data locally and require no card. No production security behavior changed in this expansion.

## Priorities 1–4 regression tests

Filter the Core runner with `VAULTEE_TEST_FILTER=ownership/` after building Release.

The 23 cases cover native wiping before release and failed managed-copy cleanup; archive cleanup after partial decryption and invalid JSON; export RNG, locked-allocation, signing and publication failures; nonce encoding and 65,536-byte frame boundaries; 256 seeded, re-signed malformed archives; and first-time/existing-file publication failures at creation, partial write, flush, close, replacement and cleanup. Collision cases verify that unowned files survive. Cleanup failure preserves both errors and may leave the owned temporary file.

Validation (2026-11-30): Release build passed without warnings; focused suite 23 passed. Complete Core run before the last two collision cases: 113 passed, four pre-existing locked-memory failures. Complete interactive Windows run: 65 passed, three hardware/login skips, one pre-existing real DPAPI failure (Win32 error 2). Mandatory protections remain enabled. These tests do not replace real-card/profile, power-loss, sustained fuzzing or independent review.

## Inactivity lock and deployment report tests

Windows test filters `idle/` and `deployment/` cover the five-minute default, 1–120-minute bounds, old-settings compatibility, persistence, exact deadline, application input versus unrelated messages, expired-session behavior, failed/successful unlock, timeout changes and disposal. The interactive background test expires a synthetic clock without pumping the UI, verifies cancellation, then checks secret-window closure, metadata/clipboard clearing and PIN-cache invalidation. No multi-minute wait or change to machine idle/session policy is needed.

Report tests use locally generated self-signed certificates and injected failed/successful probes. They check binary hashes, JSON output, absence of certificate identifiers/private-key material, and that generation does not create a vault. The real-probe test checks that results are recorded; a recorded Failed result is not a passing DPAPI acceptance test. Native DPAPI acceptance remains the separate windows/dpapi-protect-roundtrip case.

Run these cases on an interactive test desktop with `VAULTEE_TEST_WINDOWS_INTERACTIVE=1`. The settings UI test also verifies that the idle preference persists.

Final priorities 5–6 run (2026-11-30): Release build passed with zero warnings/errors. Complete Core: 115 passed, four existing locked-memory failures (119 total). Complete interactive Windows: 70 passed, three opt-in skips, one existing DPAPI error 2 failure (74 total). All five new idle/report cases and the updated settings UI case passed.

## DPAPI investigation

See [DPAPI troubleshooting](../deployment/DPAPI-TROUBLESHOOTING.md). Both independent native and Microsoft ProtectedData calls fail in the current execution context, consistent with a profile/context prerequisite issue. No wrapper-specific interop defect was identified. The mandatory windows/dpapi-protect-roundtrip test remains a failure, not a skip. Error-path tests now verify native codes 2/5/13 are preserved and only error 2 receives a profile hint; deployment report tests verify the numeric code without exporting arbitrary exception messages. Targeted validation: ownership 24 passed; deployment 2 passed; native DPAPI 1 failed with error 2.

## Native form styling and inline password actions

The UI suite now has 17 cases. The added layout checks verify Generate/Copy to the right of the password field at normal and 150% logical scale, compact button widths, complete dialog action bounds and uncropped recovery QR display. Tests initialize Windows visual styles to match the application. All 14 passed on the final UI code, and the Release solution build passed with zero warnings/errors.

The broader regression run also passed existing session cancellation, idle lock, secret-window closure, capture-affinity recreation and clipboard cases. Real DPAPI acceptance remains unavailable in the agent execution context; the user's independent interactive-user diagnostic passed. This UI change does not remove that acceptance requirement.

An optional VAULTEE_TEST_UI_PREVIEW path renders only the main window with synthetic fixture metadata. Secret forms are never captured for previews. Test actual monitor DPI/text-size combinations, keyboard navigation and High Contrast mode before release.

## Lock-to-tray regression coverage

The three added UI cases cover manual lock hiding, taskbar removal, a persistent tray icon, closure/cancellation of owned Settings, clearing search/items, tray Open and double-click without automatic unlock, failed verification remaining locked, successful explicit unlock using locally created certificates, unchanged vault bytes, an already-locked initial window, and stale queued lock notifications. The idle integration also asserts that locking hides the main window and removes it from the taskbar.

Validation: Release solution build passed without warnings/errors; UI 17 passed, idle 3 passed and session 4 passed. No DPAPI acceptance failure was skipped or reclassified.

## Dark theme verification

The shared dark palette was visually reviewed on the synthetic main-window preview. All 17 UI and three idle cases passed; Windows integration checks passed 11 with one existing agent-context DPAPI failure. This includes native capture-affinity recreation, session lock/unlock behavior and clipboard expiry. No secret form was captured. Palette contrast calculations were 13.09:1 (normal), 8.00:1 (muted) and 5.20:1 (primary-button white text); actual High Contrast, assistive-technology and monitor/DPI acceptance remain manual. Native QR/printing remains black on white.

The release regression suite covers restoration with an expired public signer and a replacement signing key, record-scoped PINs, missing retry state, deterministic secret disposal, and session locking at file replacement. For physical acceptance, restore a disposable archive on a separate profile with the original card physically absent. Use the independently verified public signing certificate, recovery card, recovery phrase, and record PINs.

The .NET 10 Release build passed with zero warnings and errors. Core passed 130 tests. Interactive Windows passed 105 tests with three opt-in skips covering two real-card cases and the login registry integration. Both independent current-user DPAPI probes passed. In a clean source copy, `build.bat` and `build.bat --no-restore` each produced a single Windows x64 executable with product version 1.0.0.

Lost-card recovery and current-user DPAPI protection are implemented. Manual acceptance is pending for both a restore using a physical recovery card with the original card absent and a cross-profile attempt to decrypt a copy of `vault.vlt`. The existing DPAPI probes validate operation within one Windows profile. Authenticode signing also remains pending.

The signed-publish script passed seven staging and verification checks with simulated Authenticode results. It rejected an unexpected executable, extra output, a wrong version, a wrong signer, a missing timestamp and an existing destination. It promoted the expected v1.0.0 binary and reported its SHA-256 when verification succeeded.

## Menu and dialog coverage tests

The `UiCoverageTests` suite (36 tests) covers menu wiring and dialog behaviors the workflow suites never clicked: File-menu recovery sheet/License/generator/settings, Items-menu delete confirmation (both choices), signer revocation, password/note copying, signer enrollment, encryption renewal and phrase rotation with its new sheet. It also covers recovery-sheet print rendering (including tiny printable areas and the locked-session guard), URL-launch failure handling, first-run creation errors without certificates, hardware first-run import option, Settings PQ fingerprint display, production import-dialog signer choice and replacement confirmation, deployment report path validation, export filename shape, self-removal command escaping, unlock-form certificate disposal, settings certificate disposal and validation, invalid phrase entry, controller certificate disposal, PIN auto-submit on the sixth digit, and record PIN change. Hardware enforcement is unit-tested in Core (`certs/hardware-backing-required`); all Windows suites run with the `AllowNonHardwareKeysForTests` bypass since they use synthetic certificates.

Confirmations and error dialogs use internal test hooks (`MainForm.ConfirmHandler`, `FirstRunForm.ErrorHandler`, `VaultImportDialogs.ConfirmMessage`) that default to the production `MessageBox` calls; production behavior is unchanged. Native file pickers, the print dialog itself, single-instance mutex handling, and the install/uninstall UI flows are covered by the real-input E2E suite below; browser launching stays manual acceptance.

## Real-input end-to-end suite (Vaultee.E2E.Tests)

Over one hundred scenarios drive the built application exactly like a user: genuine `SendInput` keystrokes (Unicode, layout-independent) and mouse clicks, with UI Automation used only to find controls and read non-secret labels. Coverage: TPM first-run enrollment and cancel paths, first-run restore from backup with the independent `.cer` signer pick, lock/unlock with typed PINs and wrong-PIN rejection, settings roundtrips (including cancel-discards, locked hardware certificate picks, and the launch-at-login registry roundtrip), enterprise policy enforcement (printing kill switch, passphrase floor, export reauth accept/cancel), password/note add/view/edit/delete with validation errors and the weak-password choice, password auto-hide and in-dialog copy, per-record age limits and MFA fields, multi-select delete, search (match, no-match, clear), tag groups (filter, ungrouped, new/rename/delete, invalid rename, move/remove), clipboard copies, PIN change and the five-failure lockout, generator use/copy/toggles/length, all reports, deployment-report export, license dialog, recovery sheet with print-dialog cancel, encrypted and portable (code/password) export/import roundtrips with cancel coverage at every import step, CSV import/mapping/preview/duplicates/skipped-rows, selective-recovery merge (recover, skip, take-incoming, keep-both, cancel), phrase rotation, encryption renewal, idle lock, tray hide with the single-instance guard, exit, signer revocation (cancel, blocked writes, allowed reads, compromised warning), and (elevated only) the machine install/uninstall roundtrip. Also covered: note-content validation, password auto-hide and in-dialog copy, per-record age limits and MFA set/view, multi-select delete, search no-match, ungrouped filtering, invalid group rename, the five-failure PIN lockout, export overwrite confirm and missing-file handling, cancel coverage at every dialog step, CSV skipped-row reporting and duplicate selection, and merge skip/take-incoming resolutions. Excluded: smart-card flows (need physical cards/readers plus vendor-specific out-of-process PIN prompts; covered in-process with real cards), workstation-lock and card-removal reactions (cannot unlock programmatically), tray-icon mouse interaction (not UI Automation addressable), and About→Help browser launching (stays manual acceptance).

Run only on a disposable, never-locked, TPM 2.0 Windows machine or VM with no real vault. The runner refuses locked/headless sessions and a running Vaultee, moves any existing `%LOCALAPPDATA%\Vaultee` aside during the run, and restores it afterwards. Close everything, then from the repo root:

```powershell
dotnet build CLIENT/Vaultee.sln -c Release
$env:VAULTEE_E2E = '1'
dotnet run --project CLIENT/tests/Vaultee.E2E.Tests -c Release --no-build
Remove-Item Env:VAULTEE_E2E
```

`VAULTEE_TEST_FILTER=<substring>` selects scenarios; add `-p:VaulteeTargetFramework=net10.0` for the .NET 10 target. Filtered E2E runs now replay every preceding scenario as explicitly labelled setup to reconstruct the legacy shared fixture. They stop at the first failure. Filtering a late scenario can therefore take almost as long as a full run; scenarios are not yet isolated fixtures. For install coverage, run elevated with `VAULTEE_E2E_INSTALL=1` after `build.bat` produced `build\Vaultee.exe`. Never run this suite on a machine with a real vault or while using the machine: it types, clicks, and replaces the clipboard. It stays out of CI by design (CI has no interactive TPM desktop).

### Randomized regression additions

Default runs generate a fresh synthetic-data seed. Set `VAULTEE_E2E_SEED` to a signed 32-bit integer to reproduce fixture inputs. Named E2E data streams are independent of selection order. Seeds reconstruct synthetic inputs only; application keys, recovery phrases, encryption randomness and generated export codes still use production cryptographic randomness. Never use these fixtures as real credentials.

The E2E runner prints a path to a sanitized JSON report in the temporary directory. Reports include seed, runtime, case IDs, setup/test role, timing, outcomes and exception types; they omit exception text and credential values. `complete` is false on skips or failures. A zero exit code alone does not certify complete coverage. UI control dumps redact both names and values. Profile restoration and fixture-directory cleanup failures fail the process.

Check data initialization without interacting with a desktop, certificate store or vault:

~~~powershell
$env:VAULTEE_E2E_SEED = '20261203'
dotnet run --project CLIENT/tests/Vaultee.E2E.Tests -c Release -- --check-data
Remove-Item Env:VAULTEE_E2E_SEED
~~~

Run software-only randomized transfer and validation campaigns:

~~~powershell
$env:VAULTEE_TEST_FILTER = 'portable/,randomized/'
$env:VAULTEE_E2E_MODE = 'extended' # omit for full; portable campaign accepts full/extended
dotnet run --project CLIENT/tests/Vaultee.Core.Tests -c Release
Remove-Item Env:VAULTEE_TEST_FILTER
Remove-Item Env:VAULTEE_E2E_MODE
~~~

| Addition | Assertions | Execution status (2026-12-03) |
| --- | --- | --- |
| Randomized portable transfers, both secret kinds | Empty, single and 3–8 record datasets; exact sealed-record preservation and opened contents; wrong PIN/secret/signer; empty, truncated, bit-flipped, appended and unsupported-version files | Passed full on .NET 8 and 10; ten-dataset extended campaign passed on .NET 10 |
| Randomized validation | 100 generated PIN/tag/CSV datasets (1,000 in extended mode); quoted Unicode, multiline and delimiter roundtrips; duplicate detection; every generator class combination; UTF-8 password-size boundaries | Passed on .NET 8 and 10 |
| E2E fixture initialization | Stable named streams, eight distinct valid PIN roles, complete record routing | Passed with seeds 20261203 and -1234 |
| Standard/portable import and fresh restore | Copy and compare both original passwords and note contents after restarting the application | Built; interactive TPM execution pending |
| Rotation and renewal | Original secret contents still accessible after restart | Built; interactive TPM execution pending |
| Seven new transfer-failure E2E cases | Five archive-corruption categories, wrong export password, secret cancellation; protected live vault byte-identical and contents accessible after restart | Built; interactive TPM execution pending |
| Seven new validation E2E cases | Empty/whitespace names, export-password lengths 0/1/11, partial PIN cancellation | Built; interactive TPM execution pending |

These additions do not certify the entire proposed coverage matrix. Remaining work includes independently isolated E2E fixtures, randomized UI operation sequences, complete per-policy/menu validation, stronger report-content checks, every late cancellation/rollback boundary, exhaustive field-boundary UI coverage, and test-owned TPM/certificate resource tracking. Physical PKI-card behavior remains excluded from this E2E suite. Core/controller tests continue to cover many of these boundaries separately; use their actual execution results rather than treating them as desktop E2E results.

Validation on 2026-12-03: the full .NET 10 Core run passed 206 tests with no skips; the unattended .NET 8 Windows run passed 137, skipped 102 opt-in cases, and failed none. Solution builds passed on .NET 8 and .NET 10 (the latter uses the existing CI `WarningsNotAsErrors=SYSLIB0057` setting). These results do not include an interactive E2E run.

The .NET 8 and .NET 10 targets each built with zero warnings or errors, passed all 131 Core tests, and produced a single Windows x64 executable. Both targets passed the public-certificate loader test, including rejection of a private-key bundle. The signing script selected and reported the requested target in simulated signing runs. The .NET 8 interactive Windows rerun passed 105 tests with three opt-in skips after a clipboard expiry timeout in the first run. The .NET 10 unattended Windows run passed 62 tests with 46 skips.
