# Vaultee browser protocol review draft

This document proposes a v1 handshake for independent cryptographic review. The development relay implements the transport envelope and frame limits. The desktop responder and Chromium prototype implement authenticated pairing, key confirmation, and the four-message pairing commit. The isolated relay lab also supports one synthetic status exchange using manually exchanged public pins. Production pairing and credential operations require the review and interoperability gates in the implementation plan.

## Transport envelope

Native Messaging and the Windows pipe carry the same sequence of frames. Each frame begins with its unsigned 32-bit little-endian JSON byte length, followed by exactly that many UTF-8 bytes. The length must be 1–131,072. EOF before a prefix means disconnect. EOF inside a frame means failure. Each direction has one writer. Native Messaging uses the Windows native byte order. [Chrome Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) · [Edge Native Messaging](https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging)

Each frame is a flat JSON object with exactly the listed keys. Keys can appear in any order. Reject escapes in names and values, duplicate or unknown keys, trailing values, malformed bytes and unknown versions or kinds. JSON whitespace is permitted. The JSON representation does not enter the transcript.

| `kind` | Exact fields | Values |
| --- | --- | --- |
| `hello`, `proof` | `v`, `kind`, `b` | `v` is the JSON number token `1`. `b` is 1–1,024 decoded bytes. |
| `finished`, `data` | `v`, `kind`, `sid`, `seq`, `ct`, `tag` | `sid` and `tag` decode to 16 bytes each. `ct` decodes to 1–65,536 bytes. `seq` is a decimal string from `0` to `18446744073709551615` with no leading zeroes. |

Binary strings use unpadded base64url with zero unused bits in the last character. Validate bounds before decoding. Envelope validation establishes syntax only. Only authenticated endpoint state can interpret a valid envelope. The relay never extracts application fields.

## Proposed authenticated handshake

Use ECDSA P-256/SHA-256 identities, ephemeral ECDH P-256, HKDF-SHA-256 and AES-256-GCM with 16-byte tags. The browser is initiator (role byte `01`). Desktop is responder (role byte `02`). Mode is `01` for normal and `02` for pairing. The candidate supports Chromium identities, which are exactly 32 ASCII lowercase characters in `a`–`p`. Firefox requires a reviewed encoding decision before support is added.

`D(label)` means ASCII `Vaultee Browser v1/` followed by the exact ASCII label in this document and one NUL byte. `||` concatenates bytes. Integers in cryptographic inputs are unsigned big-endian. Hash means SHA-256. Every wire byte length below excludes JSON and base64url overhead.

| Hello | Binary body in order |
| --- | --- |
| Initiator | Mode (1), extension ID (32), random browser profile ID (16), identity point (65), fresh ephemeral point (65), fresh random nonce (32). |
| Responder | Mode (1), fresh random session ID (16), identity point (65), fresh ephemeral point (65), fresh random nonce (32). |

Points use `04 || X || Y`, with 32-byte coordinates. Validate point, curve and exact length using the platform primitives. Normal connections require exact equality with the pinned peer point. Match the allowlisted extension ID and pinned profile ID at Desktop, and enforce vault binding and current trust state before attempting normal authentication. The desktop identity fingerprint is the uppercase hexadecimal SHA-256 of its encoded point. Desktop creates and checks pairing state only in an explicitly opened, unlocked pairing dialog.

Allow one pairing dialog and one outstanding pairing attempt globally. Starting to send a responder pairing proof consumes one of three confirmation attempts, including if the initiator subsequently disconnects. Invalidate the code at 120 seconds, after the third unsuccessful confirmation, on explicit cancellation, or on a relevant desktop security transition. Once both endpoints have verified their proofs, reserve the code to that connection. Complete or cancel the approval and persistence steps before permitting a new code.

1. Send initiator hello, then responder hello. Reject unexpected messages, modes, lengths and invalid state. Let `T = Hash(D("hello") || initiatorHello || responderHello)` using the raw decoded bodies.
2. Desktop sends its `proof`, then the browser sends its `proof` only after verifying Desktop's. A proof contains the 64-byte ECDSA P1363 signature over `D("identity proof") || roleByte || T`, using ECDSA with SHA-256. In pairing, append the 32-byte `HMAC-SHA-256(pairingProofKey, D("pairing proof") || roleByte || T || signature)` to the proof. Derive `pairingProofKey` using HKDF-Expand of `HKDF-Extract(T, pairingSecret)` with info `D("pairing proof key") || roleByte` and output length 32. Verify pairing MACs in constant time. A pairing secret is the 16 decoded random bytes. Accept uppercase Crockford Base32 with optional separator hyphens removed, exactly 26 characters remaining, with the high two unused bits of the first character zero. Reject aliases, whitespace and bad padding. Never send the secret.
3. Let `TH = Hash(D("transcript") || T || responderProof || initiatorProof)` using raw proof bodies. For normal mode `salt = TH`. For pairing mode `salt = HKDF-Expand(HKDF-Extract(TH, pairingSecret), D("pairing salt"), 32)`. Compute `PRK = HKDF-Extract(salt, rawECDHSecret)` with a 32-byte raw, big-endian ECDH secret. In both modes erase temporary secret inputs as soon as the endpoint has derived the needed keys. Never substitute a prehashed ECDH result.
4. For each direction derive four values using HKDF-Expand of `PRK`, appending the sender role byte to `D(label)` as info. Labels and lengths are `confirmation key` (32), `confirmation nonce` (12), `traffic key` (32), and `traffic nonce` (12). The browser sends `finished` first and Desktop responds only after verifying it. Each `finished` uses its confirmation key and nonce base at sequence zero, encrypting `TH || senderRole`. Verify plaintext and tag. Both sides must complete confirmation before using traffic keys.

## Protected frames and pairing commit

AEAD associated data is `D("frame") || senderRole || kindByte || sid || uint64(seq)`, with kind `01` for `finished` and `02` for `data`. Each nonce is its direction's nonce base XOR `00000000 || uint64(seq)`, where `00000000` denotes four zero bytes. Browser Web Crypto appends the tag to ciphertext. Split off the final 16 bytes for the envelope and reassemble in that order when decrypting. Desktop uses separate buffers. Compare `sid` with the active session identifier before decryption. Reject invalid tags, wrong session, duplicate, skipped, out-of-order and unexpected frames. An accepted frame consumes its sequence. The first `data` sequence is zero in each direction. Close after 65,536 data frames in either direction, 15 minutes from successful confirmation, any terminal error or a relevant security transition. Reconnect with new ephemeral keys and fresh authentication. Failed sends close the channel and consume the old keys.

In pairing mode, the only `data` payloads are the following one-byte messages in order. Each side must approve in its own trusted UI after confirmation. Desktop labels are local descriptive metadata. Desktop never trusts a label as peer identity.

1. Browser sends `01` after popup approval.
2. Desktop persists a pending peer after desktop approval and sends `02`. Pending peers cannot authenticate a normal connection.
3. Browser atomically stores its pin and sends `03` only after IndexedDB transaction completion.
4. Desktop durably commits the peer and sends `04`. Both close the pairing channel. The next operation requires a fresh normal handshake.

On any unsuccessful pre-commit path invalidate the one-time code and remove or leave the Desktop peer pending and ineligible. If the popup persisted a pin but Desktop never committed, a normal handshake fails and the user explicitly resets and pairs again. If the final acknowledgment is lost after both stores committed, the popup can verify the result with a new handshake using the same pin. It never accepts a replacement key on this path. No application payload is defined for pairing mode. The first synthetic milestone defines one normal-mode request byte `01` for status and one response byte `81` for authenticated availability. Any richer status, error or credential schema requires its own specification and tests.

## Origin and document context for login lookup

The origin string for a login request is canonical HTTPS scheme, ASCII host, and a decimal non-default port when present. Host names are lowercase. IPv6 is written as eight lowercase hexadecimal groups inside brackets, with no leading zeros within a group. Port 443 is omitted. The request carries no URL path, query string, fragment, or user information. Desktop rejects a request unless re-parsing the claimed origin returns the identical string.

The origin parsers accept HTTPS URLs up to 2,048 UTF-16 code units. They reject whitespace, backslashes, user information, percent-encoding in the authority, trailing DNS dots, nonstandard IPv4 spellings, IPv6 scope IDs and embedded IPv4 aliases. The stored URL must use ASCII for the authority. An internationalized host can be stored with its ASCII A-label. When Chromium accepts an A-label the desktop IDNA implementation rejects, the desktop denies the lookup. Original manually entered record URLs stay intact. [WHATWG host parsing](https://url.spec.whatwg.org/#host-parsing) · [.NET URI host parsing](https://learn.microsoft.com/en-us/dotnet/api/system.uri.idnhost?view=net-10.0)

Desktop selection state belongs to one authenticated connection and its unlocked session. A lookup requires a nonnegative tab ID, top-level frame ID zero, an opaque browser document identifier, and a canonical origin. Repeating a lookup resets prior selection state. A handle is valid for 60 seconds and a successful selection clears the entire lookup. The consumed binding identifies the vault, record, version and signed record hash. A later open must validate the binding against the verified snapshot used for that open. The extension must still verify tab activity, current document, navigation and field identity before applying a fill.

## Encrypted one-shot login lookup

A responder may explicitly opt into one lookup request in an authenticated normal session. The default status responder accepts only `01`. Pairing sessions accept only the pairing approval and commit messages. Both normal-session operations use the first application frame in each direction, with sequence zero. When selection is also enabled and lookup finds matches, the responder keeps the same connection for one selection request and response, using sequence one in each direction. No other requests are accepted on that connection. Empty lookup results end the exchange immediately.

| Message | Plaintext fields in order |
| --- | --- |
| Login lookup request | Operation `02`, request ID (16 fresh random bytes), tab ID (nonnegative signed 32-bit big-endian), document ID length (one byte), document ID (1–64 ASCII letters, digits or hyphens), origin length (unsigned 16-bit big-endian), canonical HTTPS origin UTF-8 bytes. The implied frame is the top-level frame. |
| Login lookup response | Operation `82` in hexadecimal, matching request ID (16 bytes), result count (one byte, at most 20), then that many entries. Each entry is a handle (16 bytes), name length (unsigned 16-bit big-endian), name UTF-8 bytes (at most 256), username length (unsigned 16-bit big-endian) and username UTF-8 bytes (at most 1,024). |

The selection request is operation `03`, then the lookup request layout with a fresh request ID, followed by the selected handle (16 bytes). Tab, document and origin must equal the original lookup. The request ID must differ from the lookup request ID. The selection response is operation `83` in hexadecimal, matching selection request ID (16 bytes), and result `01` meaning `SECURITY_REVIEW_REQUIRED`. This draft response cannot carry credentials.

Reject trailing data, truncation, noncanonical origins, invalid UTF-8, control characters in response names and usernames, duplicate handles, a result count above 20 and a mismatched response request ID. Invalid input closes the channel. The opaque handle is encoded as lowercase hexadecimal only in application memory. The post-lookup selection wait is bounded to 60 seconds and the handle retains its original 60-second lifetime. Desktop rechecks peer trust and policy, consumes the handle, and validates its record seal against a newly verified snapshot. All selections are invalidated when the connection ends. Production fill still requires trusted desktop approval, existing PIN/hardware authorization, the secret-release gate and independent review.

## Encrypted completion acknowledgment

After a selection response (desktop sequence 1), the browser sends one completion acknowledgment at browser sequence 2, then both sides close. The ack plaintext is exactly 18 bytes: operation `04`, the selection request ID (16 bytes), and a result byte (`00` applied, `01` not-applied). Desktop waits approximately 30 seconds for the ack; a missing, truncated, replayed, out-of-order, duplicate, or wrong-request-ID ack — or a result byte other than `00`/`01` — closes the channel and discards pending state. There is no automatic retry of secret sends, no resumption, and no weaker fallback; bounds (128-KiB encoded/64-KiB decoded, 15-minute/65,536-frame channel maxima, one-use protectors/handles, fixed suite) are unchanged. Session keys stay owned by the privileged background and desktop channel; the relay remains ciphertext-only. A successfully delivered frame cannot be recalled, and not all OS-queued bytes can be withdrawn.

The review-gate path sends not-applied immediately since it writes nothing to the DOM. A future credential path must defer the ack until applied/not-applied is known after return validation: observed lock, revoke, disable, disconnect, or timeout before the ack invalidates the pending fill, while bytes already delivered cannot be recalled.

## Versioned Phase 3 commands (review-gated)

Generate and save each run on a fresh authenticated connection with their own handshake: request at browser sequence 0, response at desktop sequence 0, completion acknowledgment (operation `04`, the command request ID, applied/not-applied) at browser sequence 1 with the same ~30-second wait and close-and-discard rules. Update selects on its lookup connection instead: lookup request/response at sequence 0, the update request (handle plus new password) at browser sequence 1, the update response at desktop sequence 1, and the acknowledgment at browser sequence 2 — the same counter schedule as selection, so the opaque handle never leaves its connection. There is no other multiplexing: one command per connection, unknown operations reject, and closing the connection cancels. The product responder opts into none of these commands until the independent protocol and release-path reviews pass. All text lengths are UTF-8 bytes.

| Message | Plaintext fields in order |
| --- | --- |
| Generate request `05` | Request ID (16), tab ID (i32-BE), document length (u8) + document ID (1–64 ASCII letters/digits/hyphens), origin length (u16-BE) + canonical origin, password length (u8, 12–128), class mask (u8: bit 0 upper, 1 lower, 2 digits, 3 special; at least one set, bits 4–7 zero). |
| Generate response `85` | Matching request ID (16), success `00`, password length (u16-BE, 12–128) + UTF-8 password. |
| Save request `06` | Request ID (16), tab/document/origin context as above, name length (u16-BE) + name (≤256 bytes, no controls), username length (u16-BE) + username (≤1024 bytes, no controls), password length (u16-BE) + password (1–16384 bytes valid UTF-8). No URL path, query, or userinfo. |
| Save response `86` | Matching request ID (16), result (1 byte: `00` saved, `01` duplicate — run lookup to reselect for update). |
| Update request `07` (sequence 1, after lookup) | Request ID (16, must differ from the lookup ID), context as above (must equal the lookup context), selected handle (16 bytes), new-password length (u16-BE) + password (1–16384 bytes). The opaque handle is consumed exactly once and resolves to the desktop-side vault/record/version/seal binding; the seal is validated against a live snapshot at acceptance, before UI, after approval, and compare-and-swapped at publication. |
| Update response `87` | Matching request ID (16), result (1 byte: `00` updated, `01` stale — reselect, `02` rejected). |

Bounds: origin ≤2048 bytes, name ≤256, username ≤1024, password ≤16 KiB (generated ≤128), 20 results, 10 lookups/minute/peer; interactive secret commands (generate/save/update) are limited to 3/minute/peer with a single global prompt slot — excess requests are rejected busy, never queued unboundedly. Desktop rechecks peer trust, policy, vault identity/session, origin, and record seal at acceptance, before UI, after approval/PIN/hardware work, and immediately before publication/delivery. Save opens the existing add-record review with user editing and a new-record PIN; update reuses the existing current-record PIN/cache/hardware authorization and preserves groups, unrelated metadata, and the current PIN.

## Required review and verification

The channel's existing AEAD sender now prepares an owned `BrowserEncryptedFrame` before writing. Its encoded bytes are consumed once, cleared after completion/failure, and cannot be retried from that object. Public handshake messages cannot be wrapped as encrypted frames. The wire format, cryptographic suite, transcript, AAD and counters are unchanged. This ownership wrapper does not itself authenticate arbitrary encoded input; only the protocol assembly constructs runtime frames after channel encryption.

The prepared desktop delivery handoff accepts one encrypted application frame for a cancelable desktop session and connection. It revalidates bounded local state and admits the frame under the existing session gate. That admission is the proposed credential-release linearization point. Its single writer runs outside the session/storage gates, has a ten-second I/O deadline, and discards an unclaimed frame on invalidation. It checks parent cancellation flags directly as well as the linked token, so callback ordering cannot permit admission after a parent has canceled. The caller must close the channel after any write failure or cancellation; partial or completed OS-buffered messages cannot be recalled.

Storage and publication keep their existing store-then-session lock order. `LocalVaultStore.WithVerifiedSnapshot` holds the storage scope while loading/verifying the snapshot and running a synchronous callback. Final admission may be nested inside that callback, with the selected binding checked against the provided snapshot. The admission predicate must not acquire storage, trust-store or UI locks and must not wait for browser I/O. Peer/policy lifecycle invalidation and final guarded binding checks still have to be connected by the reviewed dispatcher. No browser credential command currently uses this delivery handoff.

Review the construction for transcript ambiguity, unknown-key-share, reflection, replay, downgrade, cross-protocol use, key-compromise impersonation, entropy and state persistence. Generate independent cross-language vectors for both modes, nonce and AAD construction, and valid and invalid transitions. Run negative tests on both target frameworks and actual Chromium releases. No third-party protocol library is approved by the current repository instructions. If a reviewed, compatible implementation is proposed, obtain approval for the dependency before adoption.
