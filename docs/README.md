# Windows client guide

Vaultee runs locally on Windows. See the root [README](../../README.md) for setup, file locations, transfer instructions and current validation results.

The solution contains Core, Windows Forms, Core tests and Windows tests. Core provides record encryption, signing, single-file storage and transfer framing. The controller coordinates operations; forms own dialogs and session-bound controls. The server and all client transports, synchronization schedulers, remote administration and interoperability tests have been removed.

Use **Items** for passwords and secure notes, **File** for encrypted import/export and recovery, and **Settings** for certificates and PIN-cache lifetime. Minimize to the tray and double-click the tray icon to reopen. Optional Windows-login startup is configured in Settings.

List/search operations inspect metadata without unwrapping record keys. Secret windows retain capture exclusion, owned clipboard expiry and session-lock cancellation. Missing card capability, failed capture exclusion or failed memory locking blocks the affected action.

Back up through encrypted export, and retain the matching card/recovery key, record PINs and recovery phrase separately. Use import for manual transfer or replacement restore. Never copy current-user DPAPI files as a portable backup.

Old client data is left untouched and is not automatically migrated. Older network formats and server backups are not supported import formats.

See the [test coverage and execution guide](../tests/README.md) for controller, UI, real-card and manual validation.

## Appearance and keyboard use

Forms use standard Windows Forms controls and .NET drawing only, with shared Segoe UI typography, consistent spacing, a dark palette, blue primary actions and system colors when opened in Windows High Contrast mode. The main vault includes shortcuts for adding passwords and secure notes.

Password dialogs place compact Generate and Copy actions to the right of the password field. View mode offers Copy; secure notes keep a separate copy action. Dialogs support Enter for their primary action and Escape to cancel/close; multiline note fields retain Enter for new lines. Password masking, record PINs, session cancellation and capture exclusion remain in place.

Recovery, generator and settings layouts provide more space for their controls and action buttons. The recovery QR is displayed at its full generated size. Automated UI checks cover normal and enlarged password layouts and check that dialog buttons and the QR fit; representative monitor DPI, text-size and High Contrast configurations remain manual acceptance checks.

## Locked window and tray

Locking Vaultee hides the main window and removes it from the taskbar. The tray icon remains visible and identifies the locked state. The same behavior applies to manual lock, inactivity lock and Windows session invalidation once the UI processes the lock notification. Secret windows close and owned managed dialogs such as Settings are canceled.

Double-click the tray icon or right-click it and choose Open to bring the window back. It remains locked, with an empty item list and an Unlock vault button. Choose Unlock vault (or File > Unlock) to run the existing desktop/certificate availability checks. Tray restoration alone does not unlock the vault. Provider PIN caching still applies.

## Dark theme

Vaultee uses dark navy backgrounds, lighter input/list surfaces, readable light text and blue primary actions throughout its forms and application/tray menus. The compact Generate/Copy controls remain alongside the password field. No UI packages, downloaded assets or external fonts are required.

Forms opened in Windows High Contrast mode retain system colors. Supported Windows 11 title bars use native frame-color attributes; other Windows versions may keep the system title bar. Native file dialogs, message boxes and card-provider prompts follow Windows/provider styling. Recovery QR codes and printed sheets keep their black-on-white rendering.

The dark palette does not change capture exclusion, masking, clipboard clearing, cancellation, PIN handling or storage encryption.
