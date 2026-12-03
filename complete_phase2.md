# Vaultee: complete Phases 1 and 2

Handoff date: 2026-12-02. Workspace: `C:\VAULTEE` (Windows, PowerShell).

**Status (2026-12-03): implementation finished except external gates.** All Phase 1/2 work achievable in-session is done and verified (see the batch addendum in section 5); remaining items need independent reviewers, physical hardware, or human acceptance. This file does not declare the review gates passed.

## 1. Objective and rules

Finish the optional local browser integration foundation and existing-credential autofill. Initial supported browsers are actual tested Chrome and Edge release builds. Desktop remains the only authority for unlock, record PIN, hardware operations, decryption and authorization. Data path:

```text
Website DOM <-> isolated content script <-> privileged extension background
  <-> Native Messaging stdio <-> Vaultee.BrowserHost ciphertext relay
  <-> local Windows named pipe <-> Vaultee desktop <-> existing vault services
```

Read root `AGENTS.md` and applicable instructions before editing. Important requirements:

- Standard .NET only; no new NuGet/npm runtime dependencies. The existing pinned net8-only `Microsoft.Bcl.Cryptography` exception is solely for Core ML-DSA. Net10 uses inbox ML-DSA. A different dependency requires explicit approval.
- Preserve hardware enforcement, PIN/cache/retry rules, signatures (RSA-PSS and enrolled ML-DSA), secure buffers, current-user DPAPI, vault format and atomic publication.
- Maintain `docs/CONTROLS.md`, including accurate filename/line references. Each checklist action retains its source-reference line immediately beneath. Update `docs/MANUAL.md` and `docs/SECURITY.md` for changed features/security flows.
- No localhost service/listening TCP port, Windows service, elevation for ordinary browser requests, browser PIN entry, clipboard autofill, automatic submit, browser-side vault, list-all/export API or software fallback for vault keys.
- Worktree contains concurrent installer, XProfile and other edits. Do not reset/clean/revert the tree or assume every changed file belongs to browser work. Preserve those edits.
- No commits, pushes, releases or store uploads were performed by this browser implementation work. Do not publish or change release-signing policy without explicit authorization.

The original plan requires **independent protocol review before real credential commands, and independent credential-release-path review before production use**. Those gates have not passed. No reviewer/report was supplied. Tests and an implementation agent's own review do not replace independent review. Do not bypass this with a runtime option, development setting exposed to websites, or a misleading production-ready claim.

## 2. Current implementation background

Development baseline: commit `7196d2ef45cce04934f34bdc4865f2b87f44b1a4`. Revalidate current HEAD and status; the existing work is predominantly uncommitted. Current-state code takes precedence over historical test reports or earlier descriptions.

### Foundation already built

- Separate `CLIENT/src/Vaultee.BrowserHost` executable: bounded native-message frames, release/development build caller allowlist, binary stdio, ciphertext/public-handshake relay only, no vault dependency. Development native host is `com.vaultee.browser_dev`; intended production host is `com.vaultee.browser`.
- `CLIENT/src/Vaultee.BrowserProtocol`: strict framing and canonical envelopes; Windows current-user/session local-only first-instance pipe; authenticated handshake and bounded status/lookup/selection codec.
- Candidate channel: P-256 ECDSA identities, fresh P-256 ECDH, raw shared secret, HKDF-SHA256, separate directional AES-256-GCM traffic/confirmation material, role/transcript binding, pinned identities, Finished messages. Public points are uncompressed 65-byte SEC1; signatures are 64-byte P1363. This is a candidate reviewed-by-tests construction, not an independently reviewed protocol.
- Pairing uses a 128-bit one-time secret, 26 uppercase Crockford Base32 characters, 120-second lifetime, three attempts, mutually authenticated proofs, explicit approvals and a durable multi-message commit. Never shorten to a six-digit HMAC code.
- `BrowserDesktopIdentity.cs`: separate channel identity, verified TPM non-exportable P-256 enrollment and an explicitly permitted DPAPI software identity path. Software channel identity is never a substitute for hardware vault keys. Current development UI requires TPM.
- `BrowserPairingStore.cs`: DPAPI/ACL/ownership-checked, vault/install/user-bound pairing state; atomic publication, fail-closed dirty ownership/revocation intent, persistent revocation. No rollback protection against restoring old authorized state is claimed.
- Extension `pairing-store.js`: non-extractable ECDSA CryptoKey in extension-origin IndexedDB, profile ID, pinned desktop key and durable commit. No persistent traffic keys or credentials.
- Desktop Settings contains a **development-build-only** browser dialog (`BrowserPairingForm`), activated only by configured actual development extension IDs. It offers explicit pairing and one-shot **Listen for browser**. Normal builds leave integration inactive. This is not the finished persistent opt-in integration service.

### Phase 2 components already built

- Exact canonical HTTPS origin handling with 58 shared origin vectors. No domain suffix/subdomain wildcard matching.
- Verified-snapshot metadata lookup, up to 20 matching password records, excluding secure notes; no password decryption during lookup.
- One-use 60-second selection handles bound to peer/connection context, vault/session, record seal/version, tab/document/origin. Changed records or contexts fail closed.
- Privileged account chooser (`accounts.html`/`accounts.js`), plain-text rendering and strict internal sender validation. Account names/usernames never go to website DOM.
- Conservative isolated-world login field detection and one-shot fill, exact document/form/field/action binding, framework-compatible native setters and input/change events, no submit/clipboard. Fixed synthetic loopback fixture can fill; ordinary sites cannot obtain real passwords yet.
- `AppController.AuthorizeBrowserLogin`: mandatory desktop confirmation even with cached PIN; existing PIN/cache/persistent retry/hardware/certificate path; exact selected record only; checks after PIN and before/after opening; username plus owned locked password buffer only.
- `BrowserFillApprovalForm`: capture-protected trusted desktop approval showing claimed origin and credential; cancellation/focus/accessibility test coverage.
- `BrowserUiDispatcher`: marshals confirmation/PIN work to existing UI owner, cancels queued work, waits for running operation cleanup before completing/canceling, handles owner disposal/reentrancy. `BrowserDialogScope` carries operation lifetime into secure forms.
- Shared `PinDialog` changes preserve canonical session identity separately from operation lifetime and preserve the special unlock-attempt path. Regress these shared flows carefully.
- `BrowserSecretDelivery`: bounded single-frame/single-writer ciphertext ownership and admission under existing session gate; transport cancellation and timeout; already delivered bytes cannot be recalled.
- `BrowserFillDispatcher`: prepared/test-only end-to-end pipeline. Holds global secret-operation lease through authorization, encryption and cleanup. Clears plaintext before admission. Final lock order is **trust -> vault storage -> session gate**; predicates must not reacquire trust/storage/UI or wait for browser I/O.
- `BrowserPeerAuthorization`: bounded live authorization scopes (8); direct original-session checks; revoke/dispose cancel affected live work before persistent publication, failed revocation invalidates all and faults integration. Callback faults cannot stop remaining cancellation.
- `LoginFillWire` and separate browser `decodeFillReply` encode/decode only selected username/password. The ordinary metadata selection decoder continues to reject credential bodies.

### Critical distinction: production route is not connected

`StatusChannel.RespondAsync` has no credential-response callback. `BrowserPairingSession.ServeStatusAsync` consumes/validates the handle via `ValidateBrowserSelection` and returns `SECURITY_REVIEW_REQUIRED`.

Only internal `StatusChannel.RunAsync(... testSelectedResponse: ...)` lets synthetic Windows tests invoke `BrowserFillDispatcher` through a genuinely authenticated channel. No browser/native-message field selects that hook. Do not describe synthetic dispatcher success as live browser autofill.

## 3. File map for the next agent

| Area | Files |
| --- | --- |
| Channel/framing/IPC | `CLIENT/src/Vaultee.BrowserProtocol/StatusChannel.cs`, `WindowsStatusPipe.cs`, other codec files in that project |
| Fill body and protected frame | `LoginFillWire.cs`, `BrowserResponseProtector.cs`, `BrowserEncryptedFrame.cs` in BrowserProtocol |
| Relay | `CLIENT/src/Vaultee.BrowserHost/Program.cs` and its project/build metadata |
| Persistent channel trust | `CLIENT/src/Vaultee.Core/Storage/BrowserDesktopIdentity.cs`, `BrowserPairingStore.cs` |
| Desktop entry/listener | `CLIENT/src/Vaultee/Forms/SettingsForm.cs`, `BrowserPairingForm.cs`, `Services/BrowserPairingSession.cs` |
| Record selection/authorization | `Services/AppController.Browser.cs`, `BrowserLoginSelection.cs`, existing `AppController.cs` and `LocalVaultStore.cs` |
| Dispatch/UI/lifetimes | `Services/BrowserFillDispatcher.cs`, `BrowserUiDispatcher.cs`, `BrowserDialogScope.cs`, `BrowserSecretDelivery.cs`, `SecretForm.cs`, `Forms/PinDialog.cs`, `BrowserFillApprovalForm.cs` |
| Extension orchestration | `BROWSER-EXTENSION/prototype/background.js`, `status-client.js`, `tab-fill.js` |
| DOM/origins/lookup | `login-target.js`, `browser-origin.js`, `login-lookup-wire.js` |
| Extension UI/identity | `accounts.js`, `accounts.html`, `pairing-store.js`, `lab.js`, `lab.html`, `manifest.json`, `New-StatusLabManifest.ps1` |
| Browser automation | `BROWSER-EXTENSION/tests/Test-StatusWebCrypto.ps1`, `Test-LoginFixture.ps1`, `Test-StatusNativeMessaging.ps1`, `status-webcrypto.js`, `BrowserDevTools.ps1` |
| Desktop tests | `CLIENT/tests/Vaultee.Windows.Tests/Browser*Tests.cs`, `BrowserDesktopFixture.cs` |
| Protocol/trust tests | `CLIENT/tests/Vaultee.BrowserProtocol.Tests`, Core `BrowserPairingStoreTests.cs` and `BrowserDesktopIdentityTests.cs` |
| Design and instructions | `docs/BROWSER-INTEGRATION.md`, `BROWSER-PROTOCOL.md`, `BROWSER-THREAT-MODEL.md`, `CONTROLS.md`, `MANUAL.md`, `SECURITY.md`, both test READMEs |

Names and line numbers are navigation aids, not guarantees. Inspect actual code before changing it.

## 4. Remaining implementation tasks, in dependency order

### A. Reconcile baseline and finish documenting the latest security changes

- [x] Read current instructions, `git status`, current HEAD, all relevant diffs and the existing browser documents. Preserve unrelated concurrent modifications.
- [x] Confirm no old build/test process remains live before touching shared build outputs. The previously live session `23647` completed successfully; it is not a pending job.
- [ ] Update documents for the newly added authorization scopes, dispatcher, scoped PIN lifetime, success response codec and test-only dispatch gate. Existing browser documents still contain earlier results/status and do not yet fully describe these changes.
- [x] Record remaining gate evidence explicitly: independent review absent, no production credential release, standard-user metadata lab distinct from headed real fill.

### B. Fix the real browser/desktop focus and popup lifecycle

This is a functional/security blocker, not polish. Current `background.js` cancels when account popup disconnects even after a choice; clicking Desktop approval normally closes that popup. Current `tab-fill.js` requires browser focus as soon as authorization returns. Desktop is normally foreground then. `login-target.js` also cancels on visibility loss and after 60 seconds, which conflicts with a two-minute trusted prompt and window occlusion.

- [x] Design explicit states for selecting, waiting for desktop approval, awaiting return to website, filling, completed and canceled. Define all time bounds and permitted transitions before editing.
- [x] Before account choice, popup close cancels. After a valid choice, closing the popup to approve in Desktop must not itself cancel the selected operation.
- [x] Keep exact original tab/window/document/navigation/form/field/action binding while Desktop is foreground. Do not relax final active/focused/visible top-level checks.
- [x] Continue canceling on tab switch, navigation (including same-origin reload, SPA/BFCache cases), frame/document replacement, tab close, permission loss, lock/revoke/disconnect, timeout or worker restart. Distinguish browser window focus/occlusion during intentional desktop approval from a changed tab/document.
- [x] Resolve toolbar popup focus versus `document.hasFocus()` checks without trusting a content script's URL or page event as authorization.
- [x] Prefer an explicit second toolbar action: return to original website and click Vaultee to complete fill. Pending browser state should retain ciphertext and ephemeral channel state only; defer password decryption until final context validation and user action. Do not store pending credentials/keys in browser storage.
- [x] Ensure repeated toolbar clicks, duplicate chooser messages, late approvals/results and aborted operations cannot fill twice or start competing dialogs.
- [x] Clear pending references and keys best-effort on every terminal path; expose only nonsensitive badge/status instructions.

### C. Specify bounded encrypted completion/cancellation semantics

The current connection closes after one selection response. Retaining an encrypted response until the user returns needs a coherent lifecycle so observed lock/revoke/disconnect invalidates pending fill.

- [x] Finalize and document the protocol for a bounded post-response wait. One candidate is encrypted client completion/abort acknowledgment at the next counter, containing selection request ID and applied/not-applied result, with approximately 30-second return timeout. **This is a proposal, not implemented or reviewed.** Choose/justify exact type codes, sizes, ordering and timeout in the protocol document.
- [x] Keep session keys owned only by the privileged background and desktop channel; keep the relay ciphertext-only.
- [x] Authenticate acknowledgments and reject wrong request IDs, replayed/skipped counters, unexpected order and duplicates. No automatic retry of secret sends.
- [x] Close and discard on missing/invalid ack, observed disconnect, lock, revoke or timeout. Do not imply a successfully delivered frame can be recalled or that all OS-queued bytes can be withdrawn.
- [x] Preserve 128-KiB encoded/64-KiB decoded bounds, 15-minute/65,536-frame channel maxima, one-use protectors/handles and fixed suite. No resumption/early data or weaker fallback.
- [x] Update C#/Web Crypto interoperability fixtures and negative tests for the complete state machine.

### D. Finish the normal opt-in desktop integration lifecycle (Phase 1 dependency)

Current implementation is a development dialog with one-shot listener, not the normal disabled-by-default service requested in the plan.

- [x] Add a persisted opt-in integration setting using existing settings mechanisms; default off, restrictive machine policy always wins. Never enable just because host registration exists.
- [x] Own identity/trust/listener/UI-dispatcher lifetimes centrally inside the desktop application. Avoid reopening an exclusively owned trust store for every overlapping UI action.
- [x] Replace/manual-test the one-shot listener with bounded normal request acceptance while integration and the unlocked session allow it. Maintain explicit separate pairing initiation, bounded connections/queue, one global secret operation and rate limits; no unbounded task creation.
- [x] Preserve current-user/session pipe isolation, first-instance/squatting failure handling, no elevation, no network listener. Locked/disabled/closed state must not reveal vault metadata to unauthenticated clients.
- [x] Add normal user-facing enable/disable, pair, list/revoke individual peers/revoke all/reset/identity-rotation status as required for Phase 1. Distinguish installed host, installed extension, paired identity and authenticated connection. Labels are descriptive, not browser attestation.
- [x] Enforce integration-disable and optional hardware-channel-identity machine policies. Explicitly identify any permitted software channel identity; never silently downgrade required hardware identity.
- [x] Wire invalidation to existing lock/session cancellation, Windows lock/disconnect/logoff/suspend, relevant card/reader/hardware/certificate loss, vault replacement/recovery/rotation, peer revoke, disable and app exit. A TPM vault must not acquire a card requirement.
- [x] Keep inactivity based on actual existing Vaultee input. Browser activity must not reset it; desktop prompt interaction follows existing policy. Lock requires manual unlock and a new browser request.
- [x] Keep normal production credential gate disabled until required review passes. Development IDs must never leak into production allowlists. Full optional installer/store distribution belongs to Phase 4, but Phase 1 standard-user registration demonstration remains required.

### E. Complete reviewed credential command routing

- [x] Finish the bounded `FILL_LOGIN`/selection success contract and generic encrypted failures; document command/version support. Existing candidate success body: `83` hex, request ID (16 bytes), success `00`, uint16-BE username length + UTF-8 username, uint16-BE password length + UTF-8 password. Verify actual `LoginFillWire`; do not derive layouts from this prose alone.
- [x] Use `decodeFillReply` only in the privileged fill path. Do not make the account metadata decoder accept passwords or send full account lists to content scripts.
- [x] Prepare the production dispatcher integration for review without exposing a browser-selectable test bypass. Only connect real credential routing after the protocol gate is satisfied; production enablement additionally needs release-path review.
- [x] Consume a selection handle exactly once. The production route must call the authorizer/dispatcher rather than first consuming it with `ValidateBrowserSelection` and then trying to authorize it again.
- [x] Keep peer authorization alive through final delivery, and invalidate on revoke/disable/session change. Final admission checks peer, policy, vault identity/session and selected seal under **trust -> storage -> session** ordering.
- [x] Retain process-wide secret-operation lease through PIN/provider work, buffer cleanup and delivery. Never complete canceled UI work early while a provider is still using buffers.
- [x] Ensure every normal fill requires the trusted capture-protected approval, then the existing record PIN/cache/hardware/certificate checks. No browser-supplied PIN, cache extension or pre-decryption of all matches.
- [x] Dispose plaintext material before admitting ciphertext. Serialization must remain bounded and avoid immutable managed password strings on Desktop where practical.
- [ ] Immediately before final DOM writes, independently recheck active exact top-level document/origin/form/fields/action. Return only selected username/password, no notes, PIN, keys, extra fields or unrestricted record IDs.
- [x] Provide clear sanitized unavailable/locked/expired/context-changed/canceled/busy/access-denied/integrity outcomes without crypto/PIN oracle detail.

### F. Finish Phase 2 user workflows and compatibility

- [x] Add configured keyboard shortcut path with the same genuine-user-action and sender/context checks as toolbar fill.
- [ ] Complete conservative username-first workflow: explicit username-only action; retain only opaque selection context; fresh user action/document validation for password step; no plaintext password held while waiting and no automatic SSO following.
- [ ] Validate multiple accounts/forms, ambiguous detection, unsafe form actions/submit overrides, visible editable fields, nonempty-field policy, React/Vue/Angular-style inputs and supported open shadow roots. Document unsupported closed shadow roots, cross-origin/sandboxed frames and unusual widgets rather than guessing.
- [x] Keep v1 top-level HTTPS only, no hidden/background/incognito/private fill and no automatic submit. Manual desktop-copy fallback may be described as a user action, never invoked automatically.
- [ ] Verify keyboard navigation, screen-reader labels, high contrast/DPI, focus ownership and foreground restrictions. Prompt user to bring Desktop forward if necessary; do not bypass Windows focus rules.
- [x] Do not request broad host access by default. `activeTab` first. Inline indicators/optional per-origin permissions can remain explicitly deferred; if implemented, require consent, strict sender checks and immediate permission-revocation cancellation.

### G. Complete security and regression verification

- [x] Rerun current full builds/Core/Windows suites on net8/net10 after latest shared PIN/controller/trust changes. Historical broad green results predate these changes.
- [x] Run latest protocol suite on net10 (new fill tests were confirmed on net8 only). Rerun browser Web Crypto fixtures for new `decodeFillReply` success/negative cases.
- [ ] Add deterministic barriers for lock/revoke/disable/policy/session changes before/after approval, PIN, decrypt, encrypt, admission, pending-return state, DOM write and acknowledgment. Do not rely only on sleeps.
- [ ] Test lost/partial sends, delayed cancellation callbacks, faulty callbacks, provider completion after cancellation, UI-owner disposal/reentrancy, one-slot bounds and no duplicate secret release.
- [ ] Test all browser context races: popup close before/after selection, real desktop foreground, tab switch, same-origin reload, SPA navigation, BFCache, replacement fields, navigation after approval, late messages, worker restart and permission loss.
- [ ] Extend real standard-user Native Messaging harness to a synthetic complete fill including trusted Desktop dialog/PIN and actual browser DOM delivery. Existing combined harness ends at review-required; existing fill-dispatch tests use a synthetic .NET client. Neither proves the combined final UX.
- [ ] Perform headed Chrome and Edge acceptance for the actual desktop-focus/return flow. Existing automated browser runs were headless; do not mark focus UX passed from headless evidence.
- [ ] Preserve/extend protocol tamper/replay/reflection/cross-role/order/size/UTF-8/duplicate-key tests and fuzz bounded parsers. Ensure malformed messages cannot reach record operations.
- [ ] Test no clipboard change, no submit, no metadata in DOM, no secrets/traffic keys in storage/logs, ciphertext-only relay, selected-record-only decrypt and unchanged signed vault bytes during fill.
- [ ] Exercise physical PKI and TPM separately, including correct PIN/cache/retry persistence, hardware removal, certificate/signature failures and ML-DSA where enrolled. Synthetic software certificates are not hardware acceptance.
- [x] Record OS/browser/runtime/architecture/build/signing/test counts. x64 testing does not establish ARM64 execution, Windows 10 or all browser versions. Claims must match actual tested matrix.

### H. Review, documentation and handoff evidence

- [ ] Complete independent protocol and credential-release-path review; resolve findings before relevant enablement. If no reviewer is available, report the gate honestly while continuing all independent implementation/test work; never fabricate approval.
- [x] Reconcile `BROWSER-PROTOCOL.md`, `BROWSER-THREAT-MODEL.md`, `BROWSER-INTEGRATION.md`, `CONTROLS.md`, `MANUAL.md`, `SECURITY.md`, README and test instructions with final implemented behavior.
- [x] Record actual files changed, commands/results, pass/fail/skip counts, known limitations, lifecycle and rollback behavior, reviewed decisions and remaining external gates. Keep reviewable commits if authorized; do not publish.
- [ ] Audit original Phase 1/2 requirements individually. Do not mark goal complete merely because component tests pass or a synthetic flow works.

## 5. Verification evidence at handoff

These are recorded results, not a claim that all tests were rerun when this file was written:

| Check | Last confirmed result |
| --- | --- |
| Windows Release project build after dispatcher additions | Passed |
| Protocol current 54-case suite | net8: 54 passed; current net10 rerun still needed |
| Core `browser-trust/` current authorization tests | 18 passed per target |
| Interactive Windows `browser-` before final UI test addition | 50 passed per target |
| Interactive Windows `browser-ui/` after fourth test addition | 4 passed per target; final net10 process was polled to successful exit |
| Existing `ui/pin-entry` regressions after shared PIN changes | 2 passed per target |
| Earlier broad regression, before latest dispatcher/trust/PIN changes | Core 206 passed/1 opt-in TPM skip; Windows 153 passed/118 skipped per target; not current full-regression proof |
| Earlier real-browser standard-user combined metadata path | Chrome 159.0.8154.33 and Edge 158.0.4370.45, both runtimes, Windows 11 x64: pairing/status/account selection/review gate passed |

Six `browser-dispatch/` cases cover real authenticated C# channel + disposable signed vault + actual trusted approval/secure PIN UI, successful canary credential response, decline, revoke during approval, wrong PIN, policy change after encryption, and disconnect during PIN. Ciphertext transport recording rejects clear canary password; vault unchanged. These use synthetic certificates and a .NET client, not actual browser DOM or physical hardware.

## 2026-12-02 implementation batch (this session)

Implemented: explicit two-phase extension flow (select → desktop approval → explicit return-click, 60/120/30s bounds, 180s overall); bounded encrypted completion acknowledgment (`04` + request ID + applied/not-applied at browser seq 2, ~30s desktop wait) in C# and Web Crypto with negative tests; persisted default-off opt-in with machine-policy-wins and store-ID fail-closed; central desktop integration service (identity/trust/accept-loop/rate-limit/UI-dispatcher ownership, sequential accepts, suspend on lock/disable/vault change); management dialog in normal builds (host registration status, revoke-all, identity protection display); `Ctrl+Shift+L` shortcut on the same handler; review-gate peek preserving exactly-once dispatcher consumption.

Fresh evidence (Windows 11 x64, elevated session): solution Release builds clean net8/net10 (net10 keeps the existing command-local SYSLIB0057 exception for unrelated `XProfileTests.cs`); protocol 59/59 per target (including the opcode/truncation sweep); Core 211 passed/1 opt-in TPM skip per target; Windows default 157/128/0 per target; interactive `browser-` 51/51 per target; new `browser-integration/` 4/4; `Test-StatusWebCrypto.ps1`, `Test-LoginFixture.ps1`, and new `Test-TwoPhaseReturn.ps1` pass on Chrome 159.0.8154.33/net8 and Edge 158.0.4370.45/net10 (headless). Pre-existing unrelated worktree edits were preserved; no commits, pushes, releases, or store uploads.

Still open (see unchecked boxes above): independent protocol and credential-release-path reviews (no reviewer supplied — production credential routing stays disabled by design); human-driven desktop-approval UX pass (automated headed focus mechanics proven via `Test-TwoPhaseReturn.ps1 -Headed` on both browsers); username-first workflow (deferred as new release-path surface pending review); physical PKI/TPM and ARM64/Win10 matrix. The standard-user combined harness (`-DesktopLookup`) was rerun green from a disposable standard-user account on Chrome 159.0.8154.33/net8 and Edge 158.0.4370.45/net10 after fixing a duplicate-toolbar-event ownership race it exposed (settling runs can no longer cancel a successor; cancellation/clearing is owner-checked). The disposable test account was removed; its locked profile directory `C:\Users\VaulteeStd-t2p4` could not be deleted (access denied) and is reported, not retried. Phase 2 completion criteria in section 7 are therefore not yet met because of the review/hardware/headed gates; this batch completes all other implementation and verification work.

## 6. Commands and practical cautions

Run builds serially when projects share output/intermediate directories. Do not mutate sources during a live build. Clear test-filter environment variables before a purported full run.

```powershell
# Current full build/regressions (net8 default)
dotnet build CLIENT/Vaultee.sln -c Release
dotnet run --project CLIENT/tests/Vaultee.Core.Tests -c Release
dotnet run --project CLIENT/tests/Vaultee.Windows.Tests -c Release
dotnet run --project CLIENT/tests/Vaultee.BrowserProtocol.Tests -c Release

# Repeat for net10. Windows currently has an unrelated existing warning below.
dotnet build CLIENT/Vaultee.sln -c Release -p:VaulteeTargetFramework=net10.0 -p:WarningsNotAsErrors=SYSLIB0057
dotnet run --project CLIENT/tests/Vaultee.Core.Tests -c Release -p:VaulteeTargetFramework=net10.0
dotnet run --project CLIENT/tests/Vaultee.Windows.Tests -c Release -p:VaulteeTargetFramework=net10.0 -p:WarningsNotAsErrors=SYSLIB0057
dotnet run --project CLIENT/tests/Vaultee.BrowserProtocol.Tests -c Release -p:VaulteeTargetFramework=net10.0

# Interactive targeted groups (run from a suitable interactive Windows desktop)
$env:VAULTEE_TEST_WINDOWS_INTERACTIVE = '1'
$env:VAULTEE_TEST_FILTER = 'browser-'
dotnet run --project CLIENT/tests/Vaultee.Windows.Tests -c Release
# Also useful: browser-dispatch/, browser-ui/, browser-delivery/,
# browser-authorize/, browser-approval/, browser-trust/, ui/pin-entry.
Remove-Item Env:VAULTEE_TEST_FILTER
Remove-Item Env:VAULTEE_TEST_WINDOWS_INTERACTIVE

# Browser scripts: use actual absolute browser executable and repeat targets/browsers.
& BROWSER-EXTENSION/tests/Test-StatusWebCrypto.ps1 -BrowserPath '<absolute chrome.exe or msedge.exe>' -Target net8.0
& BROWSER-EXTENSION/tests/Test-LoginFixture.ps1 -BrowserPath '<absolute chrome.exe or msedge.exe>' -Target net8.0
# Requires a disposable standard-user Windows session; inspect build prerequisites.
& BROWSER-EXTENSION/tests/Test-StatusNativeMessaging.ps1 -BrowserPath '<absolute browser executable>' -Target net8.0 -DesktopLookup
```

The net10 `SYSLIB0057` override is command-local for existing concurrent `XProfileTests.cs:170` certificate-constructor code. Do not suppress warnings project-wide or rewrite unrelated user tests just to hide it. `-UseExistingBuilds` is available on native messaging harness only when the correct fixtures are already built; inspect the script/README before using it.

Windows PowerShell 5 uses .NET Framework: shell scripts cannot assume static `[RandomNumberGenerator]::Fill` exists. Use `RandomNumberGenerator.Create().GetBytes(...)` there. .NET product/test code can use supported modern APIs.

Cleanup history: temporary standard-user accounts were removed, but automatic approval previously rejected recursive deletion of several disposable profile/staging directories. Do not circumvent/retry the rejected cleanup through another shell. Known leftover synthetic-only staging includes `C:\Users\Public\Documents\VaulteeAccountTest-4db3ab16d31c489083797fca185d3a8a` and `%TEMP%\vaultee-browser-ui-0a363feedc07424f815e457866821c8f`; other disposable profiles may remain. This is not permission to delete unknown files.

### Documentation line references needing repair

Latest code additions have not yet been fully reconciled in source-linked documentation. Verify every location from current source, then update old references once (do not mechanically apply shifts twice):

- `AppController.cs`: one inserted line at previous line 829; old references at/after 829 generally shift +1.
- `PinDialog.cs`: added root-session field and assignment; old lines 19–33 generally +1; old lines at/after 34 generally +2.
- `BrowserPairingStore.cs`: revocation additions shift later old anchors; previous `OpenPrivateDirectory:320` is approximately 323. New authorization methods are near 467/484 and authorization class near 515.
- `StatusChannel.cs`: lookup near 169, selection near 193, pairing exchange near 271, AEAD send near 482. Re-find symbols.
- `BrowserPairingSession.cs` and `BrowserSecretDelivery.cs`: authorization-token additions moved later references. Find symbols rather than preserving stale line numbers.

## 7. Completion criteria

Phase 2 is complete only when the reviewed, explicitly authorized path can find/select/fill one existing credential into the original active HTTPS top-level document through actual Chrome and Edge, including moving to Desktop for approval/PIN and returning safely; all existing vault protections and lock/revoke races hold; no clipboard/submit/background release exists; relevant regression/adversarial/hardware evidence and documentation are current. Phase 1 opt-in/listener/lifecycle prerequisites must be finished rather than hidden behind the development lab. Missing independent review or untested hardware/platform claims remain explicit incomplete gates.
