# Vaultee synthetic browser status lab

The unpacked development extension performs one authenticated status check. Its service worker holds a fresh synthetic identity in memory and connects only to `com.vaultee.browser_dev`. The lab uses public pins exchanged manually between the extension and its stand-alone listener. Use a disposable browser profile and an ordinary unelevated Windows session.

## Quick dev loop (`run.bat`)

From an ordinary unelevated session at the repo root:

```powershell
run.bat [chrome|edge] [--net10] [--fresh] [--no-build] [--listener] [--no-desktop] [--headless] [--clean]
```

This launches a disposable browser profile, loads `prototype` unpacked, publishes the dev relay stamped with the live extension ID, registers the HKCU `com.vaultee.browser_dev` native host, opens the lab page, and starts the dev desktop build. `run.bat --help` lists options and manual steps. The dev desktop uses `%LOCALAPPDATA%\Vaultee`, so use a disposable Windows profile for vault experiments. `run.bat --clean` removes the owned registration and temp directory. The numbered steps below remain the explicit manual equivalent.

1. Use the browser's extensions page to load `BROWSER-EXTENSION/prototype` as an unpacked extension. Open its extension settings and copy the displayed extension ID, profile ID, and browser public point. Keep the lab page open. Closing it discards the synthetic identity.
2. In a console, build the development relay and generate a manifest. Use a new local directory for these files. The example uses `win-x64`; select `win-arm64` on ARM64.

   ```powershell
   $extensionId = '<ID from the lab page>'
   $labDirectory = Join-Path ([IO.Path]::GetTempPath()) ('vaultee-status-lab-' + [Guid]::NewGuid().ToString('N'))
   New-Item -ItemType Directory -Path $labDirectory
   dotnet publish CLIENT/src/Vaultee.BrowserHost -c Release -r win-x64 --self-contained false -o $labDirectory `
     -p:VaulteeBrowserDevelopmentHost=true "-p:VaulteeBrowserChromeExtensionId=$extensionId"
   $manifest = Join-Path $labDirectory 'status-host.json'
   & BROWSER-EXTENSION/prototype/New-StatusLabManifest.ps1 -ExtensionId $extensionId `
     -HostPath (Join-Path $labDirectory 'Vaultee.BrowserHost.exe') -ManifestPath $manifest
   ```

3. Register the manifest with the browser under your current user. Choose `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.vaultee.browser_dev` for Chrome or `HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.vaultee.browser_dev` for Edge. If the key already exists, use a fresh Windows test profile. Set the key's default `REG_SZ` value to the absolute path in `$manifest`. [Chrome Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) · [Edge Native Messaging](https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging)
4. Start the isolated listener with the public values from the lab page.

   ```powershell
   dotnet run --project CLIENT/tests/Vaultee.BrowserProtocol.Tests -c Release -- `
     --listen-status $extensionId '<profile ID>' '<browser public point>'
   ```

5. Enter the listener's synthetic desktop public pin in the extension's trusted lab page and choose **Check status**. The listener exits after one request or after its deadline. A successful check displays **Authenticated synthetic status received**. Reload the lab page for a fresh identity and run the listener with the new values.
6. Remove the unpacked extension, the development registration you created, and the generated directory. The prototype keeps no trust state to migrate or revoke.

The automated browser check exercises .NET-generated pairing and normal-session fixtures with browser Web Crypto. It uses a temporary profile and deletes its synthetic key material with the fixture directory.

```powershell
& BROWSER-EXTENSION/tests/Test-StatusWebCrypto.ps1 -BrowserPath '<absolute browser executable>' -Target net8.0
& BROWSER-EXTENSION/tests/Test-StatusWebCrypto.ps1 -BrowserPath '<absolute browser executable>' -Target net10.0
```

The full Native Messaging check runs from a disposable standard-user Windows session. It builds the test listener and relay, opens a fresh browser profile, and uses the browser's local DevTools interface to load the development extension and operate its lab page. It creates only the browser's `com.vaultee.browser_dev` current-user registration and removes it and the temporary profile after the run. Use a build of Chrome or Edge that supports loading unpacked extensions through DevTools. [Chromium DevTools extension loading](https://chromium.googlesource.com/chromium/src/+/dddf05b0e69f88da95c3d6d4698521b775f20c2a)

```powershell
& BROWSER-EXTENSION/tests/Test-StatusNativeMessaging.ps1 -BrowserPath '<absolute chrome.exe or msedge.exe>' -Target net8.0
& BROWSER-EXTENSION/tests/Test-StatusNativeMessaging.ps1 -BrowserPath '<absolute chrome.exe or msedge.exe>' -Target net10.0
```

Add `-RejectWrongPin` to verify that the extension rejects a different valid P-256 desktop public point and the listener terminates the incomplete session.
Use `-Pair` to exercise the extension's pairing ceremony with a synthetic test responder, reopen the extension page, and authenticate a fresh status request using the persisted browser identity.

Use `-DesktopLookup` for the combined desktop test. This implies pairing and builds the Windows test executable as well as the relay and protocol fixture. It runs the actual desktop pairing coordinator and lookup/selection controller against two synthetic records in a disposable signed vault. The unpacked extension uses its unchanged background, content scripts and account popup. After pairing and status, the test selects the second account, checks the review-gate response, then repeats lookup and cancels by closing the popup and by reloading the same-origin page. It verifies no field changes, no submit, no account names in the webpage DOM, and unchanged vault bytes. Pairing is automatically approved only inside the test executable. This test uses software test certificates and an explicitly permitted software channel identity; it does not validate physical hardware or the desktop approval dialog.

```powershell
& BROWSER-EXTENSION/tests/Test-StatusNativeMessaging.ps1 -BrowserPath '<absolute chrome.exe or msedge.exe>' -Target net8.0 -DesktopLookup
& BROWSER-EXTENSION/tests/Test-StatusNativeMessaging.ps1 -BrowserPath '<absolute chrome.exe or msedge.exe>' -Target net10.0 -DesktopLookup
```

Run from a disposable standard-user Windows session. The controlled HTTPS fixture uses a per-run SPKI pin only in its temporary browser invocation; it does not change system trust. `-UseExistingBuilds` skips rebuilding the desktop and protocol fixtures when an isolated standard-user runner receives already-built test binaries from the same source. The native relay is still published with that run's actual development extension ID. The Windows .NET 10 build currently allows the existing local `XProfileTests.cs` certificate-constructor warning through a command-line `WarningsNotAsErrors` override.

## Desktop development pairing

Build Vaultee Desktop with the same development build properties and extension ID used for the relay. Run it unelevated with an unlocked disposable vault on a Windows TPM test machine. Open **Settings** and choose **Browser integration**. The standalone manual-pin listener should be closed because both endpoints intentionally use the same development pipe.

1. On the desktop, choose **Create pairing code**. In the development extension's settings page, enter the one-time code and choose **Request pairing**.
2. Compare the desktop fingerprint on both screens and choose **Confirm desktop** in the browser. In Vaultee, review the displayed browser identity, enter a profile label, and choose **Approve browser**.
3. After the browser reports that pairing committed, reload its settings page. In Vaultee choose **Listen for browser**, then choose **Check status** in the browser.
4. To remove the pairing, revoke the browser from the desktop development dialog and choose **Forget desktop pairing** on the browser settings page.

For metadata lookup, choose **Listen for browser**, visit an eligible HTTPS top-level login form, and click the toolbar action (or its `Ctrl+Shift+L` shortcut). Matching accounts appear in an extension-owned popup. Select one within 60 seconds. The desktop validates the handle and revalidates the record, then reports `SECURITY_REVIEW_REQUIRED`. Credential release remains disabled. Closing the popup before choosing cancels; after a valid choice, approve in Desktop, then return to the website and click Vaultee again within 30 seconds to complete. Metadata remains inside the privileged background and popup. The special loopback fixture route continues to use fixed synthetic credentials.

The HTTPS fixture test also opens the account popup with synthetic metadata through a temporary background test hook. It checks that markup-like account labels render as plain text, selection resolves once, and closing the popup cancels. This test does not exercise native messaging or desktop authorization for the popup.

## HTTPS toolbar fixture

Run the following against an installed Chromium browser that supports the DevTools extension action command. The script uses a disposable profile and a loopback TLS server from the protocol test project. The browser invocation accepts the generated fixture key by SPKI hash for that run. System certificate trust and existing browser profiles are outside the test. The script invokes the toolbar action, checks both field values and input/change events, and verifies that no submit event fires. It checks that a cross-origin form action, a replacement password field, and a reload of the same URL block fill. For the last two tests the script instruments a temporary extension copy to hold synthetic authorization while it changes the page. [Chromium extension action protocol](https://raw.githubusercontent.com/ChromeDevTools/devtools-protocol/master/pdl/domains/Extensions.pdl)

```powershell
& BROWSER-EXTENSION/tests/Test-LoginFixture.ps1 -BrowserPath '<absolute chrome.exe or msedge.exe>' -Target net8.0
& BROWSER-EXTENSION/tests/Test-LoginFixture.ps1 -BrowserPath '<absolute chrome.exe or msedge.exe>' -Target net10.0
```

## Two-phase return fixture

`Test-TwoPhaseReturn.ps1` drives the desktop-approval tab binding headlessly: it arms the login target, validates the return to the same focused document without writing to the page, and proves that a same-URL reload or an explicit cancel invalidates the pending return. It uses the same disposable profile and loopback TLS server as the toolbar fixture, plus a fixture-only host permission in the temporary extension copy so the worker can see the test tab without a toolbar gesture.

```powershell
& BROWSER-EXTENSION/tests/Test-TwoPhaseReturn.ps1 -BrowserPath '<absolute chrome.exe or msedge.exe>' -Target net8.0
& BROWSER-EXTENSION/tests/Test-TwoPhaseReturn.ps1 -BrowserPath '<absolute chrome.exe or msedge.exe>' -Target net10.0
```

With `-Headed`, the same script additionally drives real window focus transitions on an interactive desktop: it arms while focused, minimizes (the pending return must survive occlusion but validation while minimized must fail), restores, and completes validation. The return probe mirrors the fill path's own visible/focused document requirements.
