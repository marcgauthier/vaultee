# Browser integration review package

Prepared for independent cryptographic protocol and implementation review. This package assembles exact pointers; it does not substitute for the review itself. No reviewer or report has been supplied yet. Production credential commands stay disabled until review passes.

## 1. Scope and documents

- Transport, handshake, pairing commit, lookup/selection, completion acknowledgment, Phase 3 commands: [BROWSER-PROTOCOL.md](BROWSER-PROTOCOL.md).
- Threat model and residual risks: [BROWSER-THREAT-MODEL.md](BROWSER-THREAT-MODEL.md).
- Implementation status and test evidence: [BROWSER-INTEGRATION.md](BROWSER-INTEGRATION.md).
- Desktop security checklist: [CONTROLS.md](CONTROLS.md). User/IT docs: [MANUAL.md](MANUAL.md), [SECURITY.md](SECURITY.md).

## 2. Cryptographic inventory (exact)

- Suite: ECDSA P-256/SHA-256 identities (65-byte uncompressed SEC1 points, 64-byte P1363 signatures), ephemeral ECDH P-256 (32-byte raw big-endian secret, never prehashed), HKDF-SHA-256, AES-256-GCM with 16-byte tags. No other primitives; no compression, resumption, early data, downgrade, or fallback.
- Roles: browser initiator `01`, desktop responder `02`. Modes: normal `01`, pairing `02`.
- Transcript: `T = SHA256(D("hello") || clientHello || serverHello))`, `TH = SHA256(D("transcript") || T || responderProof || initiatorProof)`, where `D(label)` is ASCII `Vaultee Browser v1/` + label + NUL. Identity proof signs `D("identity proof") || role || T`.
- Pairing: 128-bit secret (26-char Crockford Base32, 120 s, 3 attempts), pairing MAC key via HKDF-Extract(T, secret)/Expand(info `D("pairing proof key") || role`), MAC over `D("pairing proof") || role || T || signature`; pairing salt via HKDF on TH with `D("pairing salt")`.
- Session key: `PRK = HKDF-Extract(salt, rawECDH)` with salt TH (normal) or pairing salt (pairing). Directional keys/nonces via HKDF-Expand of PRK with info `D("confirmation key"|"confirmation nonce"|"traffic key"|"traffic nonce") || role`.
- Finished: each side encrypts `TH || senderRole` with its confirmation key/nonce at sequence 0; browser first.
- Frame AAD: `D("frame") || senderRole || kindByte || sid || u64(seq)`; kind 1 Finished, 2 data. Nonce: direction base XOR `00000000 || u64(seq)`. Web Crypto appends tag to ciphertext; the envelope splits the last 16 bytes.
- Session ID: 16 fresh random bytes per handshake. Counters: per-direction u64 from 0, strict order, no gaps/duplicates. Bounds: 128-KiB encoded / 64-KiB decoded frames, 15-minute / 65,536-frame channel maxima, one-use protectors/handles, fixed suite.
- Application ops: `01` status, `02` lookup, `03` selection, `04` completion ack, `05/06/07` generate/save/update, `81/82/83/85/86/87` responses. Lookup/selection/update share one connection (0/1/2 schedule); generate/save use fresh connections (0/0/1 schedule). All text lengths are UTF-8 bytes.

Primary implementation: `CLIENT/src/Vaultee.BrowserProtocol/StatusChannel.cs` (handshake, confirmation, dispatch), `BrowserFrame.cs` (framing), `LoginLookupWire.cs`, `LoginSelectionWire.cs`, `LoginFillWire.cs`, `LoginCompletionWire.cs`, `BrowserCommandWire.cs`, `BrowserEncryptedFrame.cs`, `BrowserResponseProtector.cs`, `WindowsStatusPipe.cs`. Extension mirror: `BROWSER-EXTENSION/prototype/status-client.js`, `login-lookup-wire.js`, `phase3-wire.js`, `pairing-store.js`.

## 3. Trust, storage, and platform boundaries

- Channel identity (`BrowserDesktopIdentity.cs`): TPM non-exportable P-256 in the Platform Crypto Provider, verified provider/export/usage/hardware flags; explicitly permitted DPAPI software path only (never a vault-key substitute). Session-bound handles, auto-dispose on lock.
- Pairing trust (`BrowserPairingStore.cs`): current-user DPAPI, user-only ACLs, fixed-drive dedicated directory, vault/install/user binding, exclusive ownership marker, atomic publication, revocation-intent-first, persistent revocation, fail-closed dirty state. No rollback protection against snapshot restore (documented residual).
- Pipe (`WindowsStatusPipe.cs`): local current-user/session first-instance overlapped pipe, user-only ACL, remote-client rejection, peer session verification, elevation refusal. Relay (`Vaultee.BrowserHost`) is ciphertext/public-handshake only with build-time caller allowlist; never sees traffic keys or plaintext.
- Desktop authorization (`AppController.Browser.cs`, `AppController.BrowserPhase3.cs`): verified-snapshot reads, one-use selection handles bound to peer/connection/vault/session/record-seal/tab/document/origin, mandatory trusted approval, existing PIN/cache/retry/hardware/certificate pipeline, compare-and-swap publication, same-session idempotence for updates.
- UI lifetimes (`BrowserUiDispatcher.cs`, `BrowserDialogScope.cs`, `BrowserFillApprovalForm.cs`, `PinDialog.cs`): owner-marshaled confirmation, queued-work cancellation, provider cleanup before lease release, capture protection, default-cancel.
- Delivery (`BrowserSecretDelivery.cs`): single-frame/single-writer ciphertext ownership, admission under the session gate as the release linearization point, trust→storage→session lock order, bounded cancelable I/O outside the gate.
- Extension boundaries: privileged background owns identity/traffic keys; isolated content scripts see only authorized one-shot values; website DOM controls post-insertion fate; `activeTab` first, no broad host access, no persistent secrets, plain-text account rendering with strict sender checks.

## 4. Open review questions

1. Channel construction: transcript ambiguity, unknown-key-share, reflection, replay, downgrade, cross-protocol use, key-compromise impersonation, invalid-point handling, canonical encoding/parser differentials (C# vs Web Crypto), nonce/key erasure, entropy, error oracles.
2. Pairing: 120 s / 3-attempt envelope, mutual MAC proofs, durable two-sided commit and asymmetric recovery, enrollment replacement rules.
3. Completion acknowledgment and return flow: 30 s bounded wait, applied/not-applied semantics, deferred ack for credential delivery, already-delivered recall limits.
4. Phase 3 commands: op codes, context binding, seal-based update via consumed handle, staging lifetime, idempotence scope, duplicate handling, refusal codes.
5. Windows: pipe ACL/squatting/first-instance/session checks, caller allowlist depth, stdio bounds, identity/trust crash and rollback cases, revocation failure modes.
6. Desktop: PIN/cache/retry/hardware/certificate reuse, UI cancellation races, handle/staging scopes, lock ordering, CAS/idempotence, failure-after-publication behavior.
7. Extension: sender validation, origin parsing/IDNA, popup/worker/focus lifecycle, content isolation, safe rendering, supply chain (no build step, no remote content — enforced by the packager).

## 5. Interoperability evidence

- 58 shared origin vectors plus codec vectors asserted byte-for-byte in both C# (`Vaultee.BrowserProtocol.Tests`) and real Chrome/Edge (`Test-StatusWebCrypto.ps1`).
- Authenticated channel exchanges (pairing, status, lookup, selection, ack, generate, save, lookup-bound update) exercised C#-to-C# with tamper/replay/order/size/UTF-8 negatives.
- Real-browser standard-user end-to-end (`Test-StatusNativeMessaging.ps1 -DesktopLookup`): pairing, durable identity, fresh status, two-account selection with review gate, explicit return completion, popup-close and reload cancellation, vault-unchanged.
- Deterministic negative sweeps over every truncation and opcode byte for all login and command codecs.

## 6. Release checklist (no authorization to publish yet)

- [ ] Independent reviews from section 4 complete; critical/high findings resolved and rerun; residual risks recorded.
- [ ] Both target builds and full suites green on the release commit; browser matrix (Chrome/Edge releases × net8/net10) recorded; physical PKI/TPM acceptance recorded separately.
- [ ] Desktop and host built via `build.bat --all --browser --sign`; expected publisher verified on the exact files.
- [ ] Extension packages built via `Build-ExtensionPackage.ps1`; store IDs/privacy metadata verified; Firefox still refused.
- [ ] SHA-256 computed for the exact final signed/timestamped files; `docs/DOWNLOAD.md` updated with matching checksums and timestamps (AGENTS.md requirement).
- [ ] Threat model, manual, security docs, and controls references reconciled with final code locations.
- [ ] Rollback/disable/revocation instructions published: disable integration in Settings, revoke all browsers, reset trust, remove the per-user component, remove the extension via browser UI. Downgrade to weaker protocols is never offered.

## 7. Residual risks (do not claim otherwise)

Compromised paired browser or Windows user defeats endpoint guarantees; copied browser profiles may authenticate; DPAPI gives no rollback protection; delivered bytes cannot be recalled; ciphertext length/timing is observable; the channel is P-256 (existing ML-DSA record signatures do not make transport post-quantum); no FIPS/CCCS validation claimed.
