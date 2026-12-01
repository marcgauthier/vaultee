# Local vault and encrypted transfer formats

## Local snapshot

The active file is a current-user DPAPI blob containing a version-1 LocalVaultSnapshot JSON document. Its fields are Version, Identity, Records, RevokedCopies, RevokedKeys, DeviceMaster, MasterVerifier and Created. DeviceMaster is independently DPAPI-protected 16-byte vault-master entropy. MasterVerifier is HMAC-SHA256(master, UTF-8("VAULTEE/MASTER-CHECK/1/" + vaultId)). It validates recovery-phrase entry without decrypting record passwords.

Records retain their version-3 signed per-record AES-256-GCM seals, RSA-OAEP-SHA256 key wraps, 12-byte nonces and 16-byte tags. New records require the pbkdf2-vault-v1 PIN KDF: card key, six-digit PIN and vault master are all needed. Record authorship uses RSA-PSS-SHA256; identity carries the current and up to eight historical public signing keys. Record ciphertext and signatures are copied unchanged during transfer. Secure-note title/content remain inside the record seal.

JSON depth is limited to 16. Duplicate properties, duplicate records/signers, unknown fields, invalid key identities, invalid timestamps, unsupported versions, altered signatures and changed copies from revoked signers are rejected. At most 10,000 records are supported. Local files and transfers are capped at 256 MiB, including envelope overhead; record field limits remain 4 KiB for names/URLs/usernames, 16 KiB for passwords and 64 KiB for notes.

## Transfer envelope version 1

All integers are little-endian except the nonce counter and frame AAD integers, which are big-endian. Binary lengths are signed 32-bit integers and must be bounded before allocation.

Header, in order:

- ASCII magic VAULTEE-EXPORT-1, with no terminator.
- Total decrypted snapshot payload length (i32).
- Primary RSA-OAEP-SHA256 wrapping of a fresh 32-byte archive key: i32 length followed by 256–512 bytes.
- Optional recovery wrapping of the same key: i32 length followed by 256–512 bytes, or zero length.
- Random four-byte nonce prefix.

Payload is UTF-8 snapshot JSON with DeviceMaster empty, Created set to export time, and no preferences, PIN caches, PINs, recovery phrase, master entropy or private keys. Metadata, identity and signer information are encrypted along with the already sealed records.

Each frame is i32 ciphertext length (0–65,536), ciphertext bytes, then a 16-byte AES-256-GCM tag. Its nonce is prefix || u64be(sequence), starting at zero. AAD is SHA256(exact header) || u64be(sequence) || i32be(frame length). A final zero-length authenticated frame is mandatory. Readers require the exact declared payload length, strictly sequential framing and no bytes between the terminal frame and signature.

A final RSA-PSS-SHA256 signature covers every preceding byte, including header, all ciphertext frames and terminal commitment. Its size is the independently trusted signing RSA modulus size. Verify this signature before unwrapping or decrypting; never trust an archive's embedded public key to authenticate itself. After decryption, the embedded current signer must match the independently selected signer and must not be revoked. Every enclosed record is separately schema-validated and signature-verified.

The destination checks the entered master against MasterVerifier, re-protects it with destination-user DPAPI, preserves known same-vault revocations, and commits the complete replacement snapshot. A locally revoked archive signer is rejected. Corrupt/unreadable local files never cause automatic re-enrollment or empty-vault publication.

This format has no server, synchronization permissions, ETags, tombstones, automatic merge or legacy-format import. Copies already exported cannot be retroactively updated; they keep their original card, phrase and PIN requirements.
