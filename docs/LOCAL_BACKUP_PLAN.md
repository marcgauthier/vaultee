# Implemented local backup and restore

The former proposal has been replaced by the single-file storage and encrypted transfer implementation. See [WIRE_FORMAT.md](WIRE_FORMAT.md) for the current format.

Export copies verified encrypted records and public trust information. It does not open password/note plaintext, export PINs/private keys, or include device master secrets. Import authenticates and validates the complete snapshot, checks the entered recovery phrase, requests replacement confirmation and saves an encrypted pre-import backup before publication.

Normal saves retain a previous protected version. Interrupted temporary files are never promoted automatically. If the active vault is damaged, close the app and preserve all files before restoring a known-good local protected snapshot under the same Windows profile, or use an encrypted portable export. No automatic merge or server recovery exists.

Automated tests cover normal snapshots, portable encryption/recovery recipients, invalid phrases, tampering, duplicate records, truncation and injected write/flush/publication failures. Actual disk power-loss testing and cross-profile card-backed recovery remain manual release checks.
