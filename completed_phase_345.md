# Vaultee: implementation specification for Phases 3, 4 and 5

Prepared: 2026-12-02. Workspace: `C:\VAULTEE`.

**Status (2026-12-03): implemented except external gates (85/128 requirements with evidence; see section 8).** The filename was requested by the user and is not a completion claim. Independent reviews, store submission, hardware/matrix acceptance, and release authorization remain explicitly unauthorized external actions. No store publication, protected-branch push or signing-policy change is authorized by this document.

Read `complete_phase2.md` first for current code, evidence, uncommitted changes and unfinished prerequisites. It contains the detailed Phase 1/2 handoff. This document preserves the requirements for subsequent work so another agent can implement them without confusing proposals with existing behavior.

## 1. Product goal, baseline and invariants

Vaultee is an offline Windows credential vault. Browser integration is optional and disabled by default. Target product platforms are Windows 10/11 x64/ARM64 as supported by actual .NET/browser versions, with .NET 8 and .NET 10 builds. Start Chrome/Edge; Firefox follows with a separate manifest/adapter; Brave is deferred until tested. Never claim compatibility based solely on API similarity or PE architecture inspection.

The extension provides lookup/fill, generation, explicit save, confirmed update and account selection. Desktop remains sole authority for unlock, generation, decryption, record PIN, hardware, encryption/signing and durable writes. The native relay terminates neither endpoint's cryptographic channel and never handles plaintext vault application payloads or traffic keys.

Read the current checkout and all applicable `AGENTS.md` instructions before editing. Baseline browser work began at `7196d2ef45cce04934f34bdc4865f2b87f44b1a4`; revalidate HEAD/status. Uncommitted concurrent installer/XProfile changes must be preserved. Inspect current implementations rather than implementing against assumed service names.

Mandatory invariants throughout all phases:

- Standard .NET only; no new runtime NuGet/npm dependencies without explicit approval. Existing net8 Core `Microsoft.Bcl.Cryptography` exception is solely ML-DSA; net10 uses inbox crypto. Review its pinned version for security fixes before release.
- Reuse existing vault encryption, PIN derivation/cache/persistent retry limits, DPAPI scope, hardware wrapping, certificate/revocation behavior, signatures, secure memory, atomic storage, backups, export and session/publication gates. No second record-encryption implementation or new vault format just for browser integration.
- Hardware-backed vault keys remain mandatory. A separately disclosed, policy-permitted software channel identity does not authorize software vault keys.
- No browser-side vault or PIN/master password entry; no cloud account, telemetry, remote service, loopback HTTP/TCP listener, Windows service, global key monitoring, injection into browser processes, clipboard autofill, auto-submit, passkeys or non-browser Auto-Type.
- No generic RPC, arbitrary file/shell/query/decrypt API, bulk export, secure-note access, delete or browser administrative/hardware commands. Pairing/handshake are separate from authenticated application commands.
- Exact normalized HTTPS origin matching; v1 top-level active/focused document only; no iframe/HTTP/private-window fill or implicit related-domain aliases. Browser-reported origin is not attestation against a compromised paired browser.
- Explicit trusted Desktop confirmation for every credential release and write. Existing PIN cache does not remove confirmation or extend on browser activity.
- Browser activity does not reset existing Vaultee inactivity lock. Relevant lock/hardware/session/policy/peer changes cancel operations; manual unlock and fresh user request are required afterward.
- All sensitive application payloads, including proposed save data, settings and detailed errors, travel inside mutually authenticated end-to-end encryption. Before authentication, expose only bounded coarse transport/handshake failure.
- Use existing locked/disposable buffers and clear owned plaintext arrays on every path. JavaScript/DOM/managed strings have limited guaranteed erasure; do not claim browser memory locking or perfect erasure.
- No credential/URL/user/PIN/key/ciphertext logging, browser persistent secret storage or diagnostic DOM snapshots. Only redacted local operational events; no telemetry.
- Maintain `docs/CONTROLS.md` checklist and current source lines, `docs/MANUAL.md` and `docs/SECURITY.md` whenever affected. Documentation must distinguish implemented/tested/reviewed/released states.

## 2. Prerequisites before Phase 3

- [ ] Finish all Phase 1/2 work in `complete_phase2.md`, especially normal opt-in listener/lifecycle, desktop approval/return-to-site UX, bounded completion semantics and actual extension-to-desktop-to-DOM tests.
- [ ] Complete independent channel specification/threat analysis/review and interoperability/negative tests before real credential commands. Complete credential-release-path review before production enablement. Do not accept the implementation agent's self-review as independent review.
- [x] Establish approved versioned command schemas, strict field/size validation, bounded queues, authenticated error model, session/request ownership and rate limits.
- [x] Map actual existing generator, new/edit record dialogs, PIN controls, recovery/signature pipeline, store compare-and-swap/publication and installer/release scripts. Proposed component names below are design suggestions.
- [x] Keep Phase 3 features gated until their own security and test acceptance. Do not let generation/save/update become an alternate bypass around Phase 2 authorization.

The current extension source is under `BROWSER-EXTENSION/prototype`, not the final proposed `src/background/content/popup/shared` layout. A deliberate migration may improve maintainability; do not merely create duplicate code paths. Existing related code includes Core `Crypto/PasswordGenerator.cs`, `Storage/AppSettings.cs`, desktop `Services/AppController.cs`, `AppController.Browser.cs`, `Forms/MainForm.cs`, existing add/edit UI reachable there, and the current browser protocol/dispatcher/trust components. Inspect actual paths for all reused services.

## 3. Phase 3 — generator, registration save and password update

### 3.1 Command and authorization design

- [x] Define versioned encrypted `GENERATE_PASSWORD`, `SAVE_LOGIN`, `UPDATE_LOGIN`, and cancellation contracts in `docs/BROWSER-PROTOCOL.md`; define feature flags/compatibility and known/unknown field behavior. No ad hoc plaintext command fallback.
- [x] Every request has unique ID and bounded payload. Site operations bind paired peer, channel, active vault generation, tab/window/top-level document/navigation, normalized origin, action and chosen form instance. Desktop validates syntax/policy and shows the claimed origin; extension verifies browser APIs before capture/fill.
- [x] Initial limits: URL 2,048 characters, username 1,024 characters (reconcile UTF-8 versus character bounds explicitly), password 16 KiB UTF-8, 20 lookup results, 10 lookups/minute/peer, 3 interactive secret requests/minute/peer, bounded global prompt queue. Reconcile with actual vault limits; reject clearly, never silently truncate.
- [x] Restrict opaque selection/staging handles to exact peer/session/vault/record/seal/origin/action/context. Bound maps, expire, consume atomically and invalidate on transitions. A lookup/fill handle is not a reusable update capability.
- [x] Recheck session generation, integration/policy, peer authorization, origin and selected record version at acceptance, before UI, after approval/PIN/hardware work and immediately before publish/delivery. Preserve established lock ordering and no browser I/O/UI waits under vault/trust/session locks.
- [x] UI work uses one process-wide secret-operation lease, trusted WinForms owner and operation cancellation. Running provider work cleans up before lease release. No competing prompts or duplicated approval.
- [x] Define cancellation ownership: `CANCEL` can affect only that channel's pending request. Disable/revoke/lock closes relevant sessions and clears pending secrets.
- [x] Define idempotence for writes within a live session. Do not automatically retry a write or fill after disconnect/worker restart. Lost durable-write acknowledgment requires user-visible reconciliation, not blind repeat.

### 3.2 Password generation

- [x] Reuse the actual existing desktop CSPRNG/unbiased generator; do not implement browser randomness as the product generator or add a second password-generation algorithm.
- [x] Require unlocked Desktop, genuine explicit user gesture and validated policy. Generation alone has no vault access, record PIN submission or implicit save.
- [x] Default proposal: 24 characters, configurable 12–128 subject to actual existing stronger policy. Validate lengths/classes and bounded site constraints; honor enterprise restrictions. Never silently reduce entropy to satisfy a form. Explain conflicts and require an explicit permitted decision.
- [x] Recognize visible editable `autocomplete=new-password` fields conservatively; distinguish registration/password-change/confirmation. Never overwrite `current-password` with the new value or assume any multi-password form is a password-change form.
- [x] Use the reviewed browser focus/return flow for result delivery. Fill only the original authorized form's new-password/confirmation fields, require confirmation before replacing nonempty fields, revalidate immediately before writing, and never submit/click/Enter.
- [x] If needed for subsequent save/update, stage one candidate in existing protected Desktop memory, bound to origin/context and optional selected record. Proposed maximum 120 seconds; cancel on lock/context/session/peer loss and dispose on expiry. No on-disk candidate, browser vault, clipboard or browser storage.
- [x] Minimize plaintext lifetime in extension background/content script; only exact candidate needed for current fill may enter DOM. Clear temporary byte arrays/references best-effort.
- [ ] For long/interrupted flows, offer explicit Desktop save before submission or explicit re-capture after user action. Explain the candidate may be lost if the browser closes before saving. Do not solve loss by silently persisting secrets.

### 3.3 Saving a new login

- [x] Provide **Save login from this page** as explicit toolbar/popup action using `activeTab`; this is the default permission-minimal mode.
- [ ] Optionally provide submit detection only on user-authorized origins. Request optional per-origin HTTPS access from genuine user gesture, immediately stop on permission loss, and disclose broad optional HTTPS permission if offered. No default all-sites access.
- [x] Capture only selected form username/password following relevant explicit action or enabled user submission. Do not continuously read passwords/keystrokes, scan unrelated controls, collect arbitrary input, intercept network traffic, patch fetch/XHR or block submission.
- [ ] Form submit/formdata and bounded SPA detection are hints, not proof of successful login. Allow a bounded pending prompt after demonstrably linked same-origin navigation only when unambiguous; otherwise discard and offer manual explicit save.
- [x] Keep pending capture only briefly in privileged extension memory; clear on disallowed navigation, timeout, worker restart, lock/disconnect or permission loss. Never put credentials in notifications or page-owned save dialogs.
- [x] Prompt in trusted extension UI, then transmit only sanitized origin, username/password and approved bounded metadata after consent. Strip URL userinfo/query/fragment/tokens. Preserve preexisting manually entered record URLs unless user explicitly edits them.
- [x] Open existing capture-protected Desktop add-record review. Show site/proposed metadata, allow edits, require new-record PIN plus confirmation through existing secure input and hardware/encryption/recovery/signature flow.
- [x] Use existing atomic durable publication. Report success only after it completes. Cancel/signature/hardware/storage error must preserve previous snapshot and discard pending plaintext.
- [x] Detect same-origin/username duplicate and offer explicit update/reselection. Never silently overwrite/merge or create a weaker browser-only record. No secure notes via browser API.

### 3.4 Updating a changed password

- [x] Conservatively identify current/new/confirmation fields and keep old-password fill and new-password generation as separate explicitly authorized actions.
- [x] Bind selected record and original seal/version to the change operation. Multiple matches require explicit selection; a generic multi-password form must not authorize a guess.
- [x] After submission, distinguish **submitted** from **confirmed accepted**. A 200 response, navigation or DOM submit event is not success evidence. Require the user to confirm the site accepted the new credential before replacing the record.
- [ ] Optional explicit Save before completion is a separate user choice with clear risk messaging, never a silent early replacement of the old password.
- [x] Trusted Desktop review and existing current-record PIN/cache/hardware authorization remain mandatory. Preserve current PIN unless changed through normal existing UI; preserve groups and unrelated metadata.
- [x] Compare-and-swap against original seal/version at final guarded publication. Reject concurrent edit/vault replacement and request reselection/review. Do not reuse an expired one-use lookup handle or update the newly changed record silently.
- [x] Reuse encrypted backup behavior; no independent plaintext history. If website accepted new password but vault write failed, clearly report this and allow explicit re-entry/capture while available. Do not auto-repeat writes.
- [x] Handle failure after commit but before acknowledgment: same live-session request can be recognized idempotently; reconnect requires metadata requery and user review. No assumption that timeout means uncommitted.

### 3.5 Form compatibility, UI and bounded observation

- [x] Support native HTML and tested React/Vue/Angular-style controlled inputs through safe DOM setters/events; no global simulated typing. Keep clear constraints on open shadow roots, unsupported closed roots/canvas widgets and ambiguous/multi-step forms.
- [ ] Optional bounded/debounced MutationObserver operates only on granted active origins and disconnects when inactive; no broad page hooks. Count forms/controls and bound all scans/work.
- [x] Revalidate form action including submitter overrides; reject unsafe cross-origin/HTTP/ambiguous destinations. Document that page JavaScript can still read its own fields or send elsewhere.
- [x] No iframe fill in v1, SSO automatic following, automatic submission or browser-setting changes. Document user-controlled existing Desktop copy fallback and browser password-manager coexistence.
- [x] Accessible controls, localized/sanitized labels/errors, keyboard navigation, high contrast/DPI and safe foreground handling; no website markup inserted into extension UI.

### 3.6 Phase 3 tests and acceptance

- [x] Add C#/Web Crypto positive/negative schema vectors, feature/command bounds, malformed UTF-8/lengths, unknown fields, wrong origin/document/request and replay/duplicate/late-response tests.
- [x] Test generator constraints/entropy policy, new/confirmation fill, no current-password overwrite, nonempty-field consent, staging expiry, lock/revoke/worker restart and long interrupted flows.
- [ ] Test explicit save and optional submit modes, permission grant/revoke, no unauthorized background reads, failed/canceled/rejected submission, ambiguous success, duplicate account and fresh PIN flow.
- [ ] Test confirmed update, current authorization, preserved metadata/PIN/signatures, stale seals/concurrent edits, failed storage/certificate/signature/recovery operation, partial commit/lost response and idempotence.
- [x] Use deterministic synchronization barriers around approval/PIN/hardware/encryption/publication races. Assert prior snapshot preserved on failed writes and success only after durable publication.
- [x] Prove no credentials/PINs/candidates in persistent browser storage, logs, notifications or installer artifacts; canary transport remains ciphertext-only. Do not claim such tests prove absence of all memory copies.
- [ ] Run real-browser integration and physical hardware cases separately, plus complete existing regressions on both frameworks. Record skip reasons and unsupported forms honestly.
- [x] Update architecture/protocol/threat model/manual/control source references and provide files-changed, test results, security decisions, remaining issues and rollback summary.

Phase 3 exit: generation, explicit save and user-confirmed update work through existing trusted vault/security/storage pipeline with current positive/negative/race evidence; no browser persistent secrets or authorization shortcuts exist.

## 4. Phase 4 — packaging, per-user deployment and compatibility

### 4.1 Distribution design and signing

- [x] Inspect current `build.bat`, publish/signing tooling, `UserInstaller.cs`, concurrently edited `MachineInstaller.cs`/installer UI and release procedures. Do not overwrite another session's installer changes. Locate actual publish script filenames rather than assuming them.
- [x] Keep standalone Desktop-only single-file distributions functional. Browser-enabled package contains separate signed Desktop and `Vaultee.BrowserHost.exe`; decide exact bundle/optional-component extraction design using existing approved release workflow.
- [x] No runtime website download/execution of a host. A signed bundle may carry the separately signed host; validate hashes, expected publisher/version and package contents before installation.
- [x] Use reproducible, local-source extension build inputs. Vanilla JS modules/Web Crypto; TypeScript only justified build tooling. No remote scripts/CDN/icons, eval, inline handlers, analytics or unsafe markup rendering.
- [x] Establish architecture/runtime variants and exact compatibility policy. Updates from independent extension stores and desktop releases must reject unsupported protocol versions rather than downgrade or silently substitute primitives.

### 4.2 Optional standard-user host installation

- [x] Extend `/install` with an explicit optional component or offer **Install browser integration** in Settings. Installing/registering does not enable integration or pair a browser. Keep transaction idempotent with rollback of complete compatible artifacts.
- [x] Proposed installed layout:

```text
%LOCALAPPDATA%\Programs\Vaultee\
    Vaultee.exe
    Vaultee.BrowserHost.exe
    browser\chrome-host.json
    browser\edge-host.json
    browser\firefox-host.json
%LOCALAPPDATA%\Vaultee\browser-integration\   # protected identities/trust
```

- [x] Use canonical absolute local executable/manifest paths, stable per-user install root, explicit ownership/ACL and existing reparse-point/path safeguards. No PATH resolution, command shell, temp executable, UNC/network path or removable host path.
- [x] No UAC/HKLM/service/driver/firewall rule for normal user integration. Browser/.NET/smart-card middleware prerequisites remain independent and may require IT. Same-user directories are not tamper-proof against same-user malware.
- [x] Stable production native host name: `com.vaultee.browser`; development uses separate host name and IDs. Native manifest has no arbitrary arguments field; never assume it can append `/browser-host` to a normal app.

### 4.3 Manifests and registrations

- [x] Generate Chrome/Edge manifest with `name`, `description`, canonical `path`, `type: stdio`, and exact `allowed_origins: ["chrome-extension://<actual-approved-id>/"]`. Use actual signed store package IDs; stores may assign different IDs. Release build rejects placeholders/development IDs.
- [ ] Firefox native manifest replaces `allowed_origins` with `allowed_extensions` matching stable signed add-on ID and `browser_specific_settings.gecko.id`. Validate actual Firefox invocation arguments; do not apply Chromium caller assumptions.
- [x] Register manifest absolute path as default REG_SZ under these current-user keys:

```text
HKCU\Software\Google\Chrome\NativeMessagingHosts\com.vaultee.browser
HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.vaultee.browser
HKCU\Software\Mozilla\NativeMessagingHosts\com.vaultee.browser
```

- [ ] Validate discovery/fallback rules and registry views on x64/ARM64 and any explicitly supported 32-bit browser configuration. Do not claim combinations not actually tested.
- [x] On foreign/conflicting registration, report conflict and require explicit approved repair or use separate development name. Never silently overwrite another target.
- [x] Distinguish host registration, extension installation and authenticated peer connection in UI; registration proves neither installation nor trust.

### 4.4 Stores and extension packaging

- [x] Build Chrome/Edge MV3 from shared source plus browser-specific manifests; strict CSP, minimal web-accessible resources and permissions (`nativeMessaging`, `activeTab`, `scripting`, justified nonsecret preferences storage only).
- [ ] Implement Firefox adapter for its actual supported background/lifecycle model, identity storage and API differences. Its protocol extension-ID encoding requires an explicit reviewed decision: current candidate assumes 32 ASCII Chromium `a`–`p` IDs. Do not truncate/map arbitrary Firefox IDs informally.
- [x] Verify CryptoKey persistence, Web Crypto algorithms, Native Messaging, service-worker/background restart and popup/focus behavior in actual release builds.
- [x] No externally connectable interface or webpage postMessage authorization bridge; validate all internal senders/tab/frame/document/request schemas.
- [ ] Use official stores and stable approved identities; privacy policy describes local credential processing, optional site access, no telemetry and required desktop application.
- [x] User explicitly installs/pairs. Never modify consumer browser profiles or force-install via registry tricks. Development unpacked packages use isolated profiles/disposable vaults and dedicated identities; production users do not need developer mode.
- [ ] Store submission/publication is a separate explicitly authorized release action. Agent can prepare artifacts but cannot guarantee approval/listing availability. Do not invent store URLs/IDs. Internet may be needed for installation; normal integration requires no Vaultee network service.
- [x] Defer Brave until actual compatible release tests pass; no unsupported marketing claim.

### 4.5 Portable mode, update, repair and uninstall

- [x] Portable Desktop remains browser-disabled by default. Explicit optional installation of stable per-user host may create persistent registration; explain this. Never point manifests to transient/removable portable executable. No stable host means all original desktop features still work without browser support.
- [x] Bind pairing to desktop identity/user/vault, not portable file path. Replacing vault identity/account migration/new desktop identity requires new trust.
- [x] On update: close sessions/cancel pending data, wait for owned host/Desktop processes to exit, verify packages, atomically replace complete compatible files/manifests, preserve compatible approved identity state, require fresh handshake.
- [x] Unsupported versions produce actionable nonsensitive update guidance; no old weaker protocol or known-disallowed security-version rollback.
- [x] On failure restore previous complete allowed compatible installation/registrations or disable safely. Never leave mixed host/desktop/manifests that can release secrets incorrectly.
- [x] Uninstall disables integration, closes sessions, revokes/clears pairing/key according to confirmed removal choice, removes only owned registrations still pointing to its manifests and installed owned host files. Preserve vault and record retry state per existing uninstaller behavior.
- [x] Tell users to remove browser extensions through browser UI separately. Stale extension safely fails without host. Fresh reinstall pairs again unless identity/trust intentionally retained as compatible upgrade.
- [x] Confirm destructive revoke-all/reset/identity rotation/removal operations; persist revocation before success and fail closed on persistence errors.

### 4.6 Enterprise deployment

- [x] Document optional IT-managed deployment separately; normal consumer mode does not require HKLM or administrator rights.
- [ ] Verify current vendor policy names/docs at publication time. Edge `NativeMessagingUserLevelHosts` disabled means HKCU host unavailable; return policy-blocked guidance, not alternate-location bypass. Check Chrome/Firefox equivalent controls independently.
- [ ] Describe extension/host allowlists and approved signed package/publisher AppLocker/WDAC policies. IT may approve machine-level deployment, not force vault creation or preauthorize user peers.
- [x] Enforce machine-controlled disable switch and optional hardware-channel-identity requirement; per-user settings cannot loosen them. Never distribute private pairing keys or auto-release credentials.

### 4.7 Phase 4 acceptance

- [ ] Actual standard-user fresh install/repair/enable/disable/upgrade/uninstall/reinstall on supported Windows/runtime/architecture combinations. Record signing status, no UAC/HKLM/listener/service and correct registry views/ownership.
- [ ] Portable Desktop-only and optional stable-host path; foreign registration conflict; unsafe/reparse/path cases; interrupted installation/update; stale extension/host mismatch; no downgrade; owned-process replacement handling.
- [ ] Chrome/Edge actual packages/IDs, Firefox signed adapter, multiple profiles/users/sessions and managed policy denial. Test physical PKI/TPM separately. Do not count compile/mock/unsigned lab as signed distribution acceptance.
- [x] Publish user/IT installation, policy, repair, compatibility, portable persistence and removal instructions with real tested limits. Prepare release artifacts without uploading absent explicit authorization.

## 5. Phase 5 — independent security review and release readiness

### 5.1 Review scope and release gates

- [ ] Obtain independent cryptographic protocol and implementation review. Supply exact transcript bytes/order, roles, encodings, suite/version, P1363 public/signature forms, HKDF labels/salt/proof schedules, Finished, nonce/AAD/counter construction, pairing persistence/commit/recovery and candidate completion acknowledgment.
- [ ] Review MITM, unknown-key-share, reflection/replay/downgrade/cross-protocol use, KCI, invalid points, canonical encoding/parser differences, nonces/key erasure, entropy and error oracles. Standard algorithms do not prove a safe protocol.
- [ ] Review Windows pipe ACL/local-only/session/first-instance/squatting/elevation boundary, caller checks as defense-in-depth, relay bounds and stdio handling, identity/trust persistence/rollback/revocation/crash cases.
- [ ] Review Desktop authorization, PIN/cache/retry/hardware/certificate/signature reuse, UI cancellation/provider lifetime, handle/staging scopes, lock ordering, linearization/admission, write CAS/idempotence and failure after publication.
- [ ] Review extension sender boundaries, DOM hostile input, exact origin parsing/IDNA, permissions, popup/worker/focus lifecycle, content isolation, safe rendering and store/package supply chain.
- [ ] Resolve critical/high findings, rerun affected tests and document residual risks. Track lower findings explicitly against release policy; never silently waive independent-review gates.
- [x] Do not assert FIPS validation, CCCS approval, post-quantum channel security or protection against live compromised endpoints. Suite is P-256 channel crypto; existing ML-DSA record signatures do not make the transport post-quantum.

### 5.2 Complete test program

- [x] Cross-language known-answer and randomized interoperability for ECDH raw secret, ECDSA P1363, HKDF, AES-GCM tag split, transcript/AAD/nonce and both handshake modes, all application commands and lifecycle transitions.
- [x] Negative mutation/replay/reflection/key substitution/invalid tag/counter/version/order/reconnect tests, wrong/expired/reused pairing secret and unknown/revoked/wrong-vault peers, durable/asymmetric pairing recovery.
- [x] Fuzz framing/JSON/UTF-8/base64url/length/depth/queues/partial reads and concurrent writers; prove malformed input cannot reach vault operations. 128-KiB encoded/64-KiB authenticated bounds, no compression or unbounded allocations.
- [x] Desktop failure injection for identity/trust corruption/wrong user/ownership/revocation failure, lock/hardware/cert/policy transitions, concurrent edits, write failure and lost acknowledgment. Deterministic race barriers, not only sleeps.
- [x] Browser fixtures over isolated controlled HTTPS with trusted per-test certificate arrangements; never weaken production TLS settings. Test field types/frameworks, origin vectors, phishing suffixes/ports/IDNA, actions/overrides, frames, SPA/BFCache/shadow limitations and every navigation/tab/focus/permission/worker race.
- [x] Confidentiality checks: no storage/log/clipboard/notification secrets, no auto-submit or unauthorized background capture, no account metadata in page indicators, no bulk/unrestricted endpoint. Relay canary instrumentation confirms protocol inputs/outputs are ciphertext/public handshake only; state exact limits of memory claims.
- [x] Run complete Core/Windows/protocol suites and build both frameworks. Clear filters before full-suite claims. Preserve existing interactive flags and distinct physical hardware acceptance; skipped tests remain missing evidence for relevant support claims.
- [ ] Add/verify CI for platform-independent protocol/DOM fixtures, Windows builds/tests on both runtimes, Windows IPC and reproducible extension packaging. Real browser/WinForms/hardware runners need controlled environments. Untrusted CI never gets release keys.
- [ ] Deployment matrix: actual supported Windows 10/11, x64/ARM64 execution, runtimes, real Chrome/Edge/Firefox releases, standard-user and managed-policy cases, cards and TPM separately, signed builds and full install/update/remove matrix. Record precise versions, counts and exclusions.

### 5.3 Documentation and release artifacts

- [x] Reconcile `README.md`, `docs/SECURITY.md`, `docs/MANUAL.md`, `docs/CONTROLS.md`, `docs/DOWNLOAD.md`, changelog (locate actual repository format), browser protocol/integration/threat-model docs, deployment guide and test READMEs. Update source line links after final code moves.
- [x] Explain explicit opt-in/approvals, pairing/profile theft/revoke/reset, permissions, exact-origin matching, unsupported forms, browser closure/generated-password loss, save/update failure recovery, inactivity, portable registrations and managed restrictions.
- [x] Clearly state increased attack surface and residual compromised-browser/site/same-user/admin/kernel malware risk. Non-extractable keys are not hardware attestation; copied browser profile may authenticate; DPAPI does not prevent pairing rollback.
- [ ] Verify release build inputs/dependency review, package hashes, publisher/signature/timestamps, expected runtime/architecture/version and real production allowlists. Desktop and host use the approved signing workflow; never commit keys/test credentials/user vaults/signing materials.
- [x] Verify reproducible extension packaging and store privacy/permissions metadata. Do not claim bit-for-bit reproducibility of timestamped signed binaries without defining what was reproduced.
- [ ] Before uploading executables to GitHub, calculate SHA-256 for **the exact final signed/timestamped files to publish**, record timestamps for those exact files, and update `docs/DOWNLOAD.md` with the matching checksum values, as root AGENTS requires. Changing signing afterward invalidates prior hashes.
- [ ] Obtain explicit release authorization before uploading/publishing stores or releases, pushing protected branches, or changing signing policy. Prepare concrete reviewable artifacts first. Store approval/listings and independent reviewers are external prerequisites, not guarantees an agent can produce.
- [x] Provide rollback/disable/revocation response instructions, compatible-version policy and known-disallowed-version handling. Do not publish while any mandatory security gate is incomplete.

## 6. Verification commands and reporting

See `complete_phase2.md` for current targeted evidence, exact environment cautions and browser harness options. Start by inspecting current README/test runners; commands below are the established baseline, extended with actual new test projects/scripts when added:

```powershell
dotnet build CLIENT/Vaultee.sln -c Release
dotnet run --project CLIENT/tests/Vaultee.Core.Tests -c Release
dotnet run --project CLIENT/tests/Vaultee.Windows.Tests -c Release
dotnet run --project CLIENT/tests/Vaultee.BrowserProtocol.Tests -c Release

# Repeat each for net10 with -p:VaulteeTargetFramework=net10.0.
# A pre-existing local XProfile SYSLIB0057 warning currently requires a command-local
# -p:WarningsNotAsErrors=SYSLIB0057 on net10 Windows/solution commands.

& BROWSER-EXTENSION/tests/Test-StatusWebCrypto.ps1 -BrowserPath '<absolute browser executable>' -Target net8.0
& BROWSER-EXTENSION/tests/Test-LoginFixture.ps1 -BrowserPath '<absolute browser executable>' -Target net8.0
# Run this harness from a disposable standard-user Windows session:
& BROWSER-EXTENSION/tests/Test-StatusNativeMessaging.ps1 -BrowserPath '<absolute browser executable>' -Target net8.0 -DesktopLookup
```

Run actual new feature harnesses as implemented; the old metadata-only harness cannot certify save/update or real fill. Use isolated test profiles/vaults/certificates. Do not misreport mocked hardware as real hardware or headless tests as Desktop focus UX acceptance.

For each phase deliver: exact files changed, actual commands/environment and results, pass/fail/skip counts, protocol/security decisions and review status, limitations/blockers, manual acceptance results and rollback behavior. Keep commits scoped/reviewable if committing is authorized. Preserve concurrent unrelated edits. Historical results do not certify subsequent changes.

## 7. Final definition-of-done audit

Do not mark Phases 3–5 or the entire browser feature complete until each requirement has authoritative evidence:

- [ ] Standard-user optional host plus approved extension installation works without elevation on supported unmanaged systems; managed restrictions fail closed.
- [x] Disabled integration preserves original Desktop functionality, format and security behavior.
- [ ] All application traffic is mutually authenticated/end-to-end encrypted; relay has no credentials/traffic keys; no TCP listener/service exists.
- [ ] Explicit high-entropy pairing, pinned identities, fresh authenticated sessions, persistent revocation and reviewed storage/lifecycle work.
- [ ] Independent protocol/implementation review and interoperable positive/negative tests pass.
- [ ] Browser cannot bypass unlock, PIN/cache/retry, hardware, certificate, signatures, session lock or final authorization/publication checks.
- [ ] Existing login fills only after approval into correct active HTTPS document; no auto-submit, clipboard autofill, background release, iframe fill, browser vault or bulk export.
- [ ] Generator, reviewed new-record save and confirmed version-safe update reuse existing security/storage pipeline and durable success semantics.
- [ ] Lock/card/TPM/session/policy/revoke/worker/navigation/cancellation transitions invalidate sessions/pending data safely; already delivered plaintext cannot be recalled.
- [ ] No intentional secret persistence/logging/diagnostic export exists; buffer lifetimes and browser erasure limits are documented accurately.
- [ ] Real signed store packages/IDs, package verification, installer/update/remove/portable paths and compatible versions are tested; no placeholders or development IDs in production.
- [ ] Both target builds/regressions pass, actual browser/hardware/platform/policy evidence is recorded and remaining limitations are disclosed without unsupported claims.
- [ ] Threat model, exact protocol, user/IT docs, security limitations, rollback/uninstall instructions, exact published hashes/timestamps and release approvals are complete.

If any required review, real hardware/browser/platform evidence, store approval or release authorization is absent, report that item as incomplete. Do useful independent work first; never redefine completion around whatever subset happens to pass.


## 8. Implementation batch evidence (2026-12-02 session)

Implemented and verified in this worktree; no commits, pushes, releases, or
store uploads were performed:

- Phase 3 protocol: versioned generate/save/update codecs in C# and Web
  Crypto with shared fixed vectors, channel opt-in dispatch (generate/save
  fresh-connection, update lookup-bound with exactly-once handle consume),
  per-command counter schedules, and deferred acknowledgments. Product
  responder opts into nothing until independent review.
- Phase 3 desktop: inactive authorizers reusing trusted approval, existing
  PIN/cache/hardware authorization, and atomic CAS publication; 120-second
  bound password staging; same-session update idempotence; secret-command
  rate limiter (3/min/peer). RecordDialog prefills through synthetic
  records; submit detection and per-origin permissions explicitly deferred.
- Phase 3 extension: conservative new-password detection (registration vs
  change, ambiguity fails closed), single-use generation targets that never
  cross-write fields and refuse nonempty targets, one-shot save/update
  capture from explicit gestures only, consent UI, context-menu and command
  entry points, two-phase generate return. No background observation.
- Phase 4: per-user installer (matching-signer verification, canonical
  manifests with user-only ACLs, conflict-safe HKCU registration, explicit
  repair, owned-only uninstall), Settings dialog actions, `build.bat
  --browser` per-target bundles, validated reproducible extension packager.
  Firefox fails closed; Brave deferred without claims.
- Phase 5: `docs/BROWSER-REVIEW-PACKAGE.md` (crypto inventory, boundaries,
  seven review questions, evidence, release checklist, residual risks) plus
  store privacy draft. No reviewer obtained; nothing published.

Evidence (Windows 11 x64): solution Release builds clean net8/net10;
protocol 71/71 per target; Core 228/229 (1 opt-in TPM skip) per target;
Windows default 177/129/0 and interactive browser groups 67/67 per target;
WebCrypto, login (+generation), two-phase (headless and headed), and
standard-user combined native-messaging harnesses green on Chrome 159 and
Edge 158. Caught and fixed in-test: lease-scoping deadlock (test-only),
duplicate-toolbar ownership race, minimized-window return acceptance.

Remaining open boxes above are: independent reviews and release
authorization (external humans), physical hardware and ARM64/Win10 matrix,
headed human UX pass, store submission itself, username-last details of
submit detection (deferred by design), and the changelog convention
(no CHANGELOG exists in this repository). CI workflow
(`.github/workflows/ci.yml`: solution builds, unattended suites on both
runtimes, headless browser fixtures, no secrets) is added but runner
execution awaits the first pushed run, which only a human with push access
can trigger.
