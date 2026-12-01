# Local signing trust and revocation

Every stored record is signed and verified against the vault's enrolled current/historical public keys. Choose **Items → Mark signing key compromised…** for an item signed by the compromised key. Its key is blocked for future signing, while only the already verified exact local record copies remain readable. Enroll a different signing certificate before making further changes or exports.

Signing-key enrollment proves private-key possession and retains historical public keys, up to eight retired keys. A revoked key cannot be re-enrolled. Revocation state lives in the protected vault snapshot and travels in encrypted exports. Same-vault imports preserve destination revocations and reject differing copies signed by those keys.

There is no online freshness check, revocation service or automatic cross-device propagation. Move updated exports manually. A new computer cannot know about revocations absent from its imported snapshot or independently supplied trust.
