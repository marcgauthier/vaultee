Do not use any external dependencies: standard .NET packages only, no NuGet packages. 

The core purpose of this application is to securely store credentials. All new and modified code must preserve or strengthen its security: do not introduce vulnerabilities, weaken existing protections, or bypass security checks for convenience. Review changes for their effect on credential confidentiality, integrity, authentication, authorization, encryption, local storage, synchronization, and secret handling. Keep plaintext credentials, keys, and PINs out of logs and persistent storage; minimize their lifetime in memory and clear owned secret buffers after use. Fail closed when security checks or required protections fail. Validate security-sensitive changes with appropriate checks and tests before considering them complete.

Maintain `./docs/CONTROLS.md` whenever client security flows change. Keep its action checklist accurate and its source filenames and line numbers current, including when code moves. Preserve concise action phrases with source references on the second line beneath each action.

Keep `./docs/MANUAL.md` and `./docs/SECURITY.md` up to date whenever code changes affect user-facing features, menus, dialogs, settings, command-line options, file formats, backup/recovery behavior, or security architecture and threat-model assumptions.
