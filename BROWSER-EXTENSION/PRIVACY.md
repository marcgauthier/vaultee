# Vaultee browser extension privacy notice (draft for store listing)

Vaultee is a local credential vault. The browser extension relays your requests to the Vaultee desktop application on the same computer and inserts approved credentials into web pages. It does not create accounts, does not contact any Vaultee server (there is none), collects no telemetry, and sends no data anywhere except to the desktop application over the operating system's local native-messaging channel.

- Credentials and vault contents are encrypted and decrypted only by the desktop application. The extension never sees vault keys and stores no passwords, PINs, or keys persistently.
- Website access is minimal: the extension reads or fills page fields only immediately after you explicitly invoke it (toolbar button, keyboard shortcut, or context menu) on the current tab. It does not observe browsing in the background.
- Pairing stores a device key in the extension's local browser storage to authenticate this browser profile to your desktop vault. Removing the extension or choosing Forget/Unpair deletes it; also revoke the browser in the desktop application.
- Optional per-origin permissions, if enabled in a future release for submit detection, apply only to origins you explicitly authorize and stop immediately when revoked.
- Diagnostics stay on your machine: failures surface as local status text only. No data leaves the device.

Questions: see the Vaultee repository documentation (`docs/SECURITY.md`, `docs/BROWSER-THREAT-MODEL.md`).
