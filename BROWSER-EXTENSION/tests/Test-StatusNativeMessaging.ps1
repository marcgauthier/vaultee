param(
    [Parameter(Mandatory)] [string] $BrowserPath,
    [ValidateSet('net8.0', 'net10.0')] [string] $Target = 'net8.0',
    [switch] $RejectWrongPin,
    [switch] $Pair,
    [switch] $DesktopLookup,
    [switch] $UseExistingBuilds
)

$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_NOLOGO = '1'
if ($DesktopLookup) { $Pair = $true }
if ($Pair -and $RejectWrongPin) { throw 'Choose either pairing or wrong-pin rejection.' }
$browser = (Resolve-Path -LiteralPath $BrowserPath).ProviderPath
$browserName = [IO.Path]::GetFileName($browser)
switch ($browserName) {
    'chrome.exe' { $vendorKey = 'Google\Chrome'; $extensionProperty = 'VaulteeBrowserChromeExtensionId' }
    'msedge.exe' { $vendorKey = 'Microsoft\Edge'; $extensionProperty = 'VaulteeBrowserEdgeExtensionId' }
    default { throw 'Select the Chrome or Edge browser executable.' }
}

$currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    if ([Security.Principal.WindowsPrincipal]::new($currentUser).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this test in a disposable standard-user Windows session.'
    }
} finally { $currentUser.Dispose() }

$runtimeId = switch ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
    'X64' { 'win-x64' }
    'Arm64' { 'win-arm64' }
    default { throw 'This test requires Windows x64 or ARM64.' }
}

. (Join-Path $PSScriptRoot 'BrowserDevTools.ps1')

function Test-PairingStore($BrowserEndpoint, $ExtensionId) {
    $labUrl = "chrome-extension://$ExtensionId/lab.html"
    $page = Invoke-RestMethod -Uri "$BrowserEndpoint/json/new?$labUrl" -Method Put -TimeoutSec 5
    Wait-ExtensionPage $page.webSocketDebuggerUrl $ExtensionId
    $evaluation = @'
(async () => {
    const storage = await import(chrome.runtime.getURL("pairing-store.js"));
    const browser = await storage.createPendingIdentity();
    const desktop = await storage.createPendingIdentity();
    if (await storage.readDesktopPin() !== null) return false;
    await storage.commitDesktopPin(browser, desktop.publicPoint);
    try {
        await storage.commitDesktopPin(browser, browser.publicPoint);
        return false;
    } catch {
        return true;
    }
})()
'@
    try {
        if (!(Read-PageValue $page.webSocketDebuggerUrl $evaluation)) { throw 'Browser pairing pin replacement was accepted.' }
    } finally {
        Invoke-RestMethod -Uri "$BrowserEndpoint/json/close/$($page.id)" -TimeoutSec 5 | Out-Null
    }

    $page = Invoke-RestMethod -Uri "$BrowserEndpoint/json/new?$labUrl" -Method Put -TimeoutSec 5
    Wait-ExtensionPage $page.webSocketDebuggerUrl $ExtensionId
    $verification = @'
(async () => {
    const storage = await import(chrome.runtime.getURL("pairing-store.js"));
    const pairing = await storage.readDesktopPin();
    if (!pairing || pairing.privateKey.extractable ||
        pairing.publicPoint.every((byte, index) => byte === pairing.desktopPoint[index])) return false;
    await storage.clearDesktopPin();
    return await storage.readDesktopPin() === null;
})()
'@
    try {
        if (!(Read-PageValue $page.webSocketDebuggerUrl $verification)) { throw 'Browser pairing key did not survive page closure or reset.' }
    } finally {
        Invoke-RestMethod -Uri "$BrowserEndpoint/json/close/$($page.id)" -TimeoutSec 5 | Out-Null
    }
}

function Wait-ExtensionPage($Endpoint, $ExtensionId) {
    $deadline = [datetime]::UtcNow.AddSeconds(8)
    do {
        $ready = Read-PageValue $Endpoint "typeof chrome !== 'undefined' && chrome.runtime?.id === '$ExtensionId' && document.readyState === 'complete'"
        if ($ready) { return }
        Start-Sleep -Milliseconds 100
    } while ([datetime]::UtcNow -lt $deadline)
    throw 'The extension page did not finish loading.'
}

function Read-ListenerLine($Listener, $Timeout = 5000) {
    $line = $Listener.StandardOutput.ReadLineAsync()
    if (!$line.Wait($Timeout)) { throw 'The synthetic listener did not respond.' }
    $line.Result
}

function Test-DesktopAccountLookup($Endpoint, $BrowserControl, $ExtensionId, $Listener, $Page, $Site) {
    for ($attempt = 0; $attempt -lt 3; $attempt++) {
        if ((Read-ListenerLine $Listener) -ne 'DESKTOP_LOOKUP_READY') { throw 'The desktop lookup listener did not open.' }
        $deadline = [datetime]::UtcNow.AddSeconds(8)
        do {
            $ready = Read-PageValue $Page.webSocketDebuggerUrl 'document.readyState === "complete" && Boolean(globalThis.fixtureEvents) && window.isSecureContext'
            if ($ready) { break }
            Start-Sleep -Milliseconds 100
        } while ([datetime]::UtcNow -lt $deadline)
        if (!$ready) { throw 'The controlled account page did not load.' }
        Invoke-BrowserCommand $Page.webSocketDebuggerUrl 'Page.bringToFront' @{} | Out-Null
        $tab = (Invoke-BrowserCommand $BrowserControl 'Target.getTargets' @{ filter = @(@{ type = 'tab' }) }).targetInfos |
            Where-Object { $_.url -ceq $Site } | Select-Object -First 1
        if (!$tab) { throw 'The active account fixture tab was unavailable.' }
        Invoke-BrowserCommand $BrowserControl 'Extensions.triggerAction' @{ id = $ExtensionId; targetId = $tab.targetId } | Out-Null
        $deadline = [datetime]::UtcNow.AddSeconds(10)
        do {
            $popup = (Invoke-RestMethod -Uri "$Endpoint/json/list" -TimeoutSec 5) |
                Where-Object { $_.url -ceq "chrome-extension://$ExtensionId/accounts.html" } | Select-Object -First 1
            if ($popup) { break }
            Start-Sleep -Milliseconds 100
        } while ([datetime]::UtcNow -lt $deadline)
        if (!$popup) { throw 'Paired desktop metadata did not open the account popup.' }
        $deadline = [datetime]::UtcNow.AddSeconds(5)
        do {
            $choices = Read-PageValue $popup.webSocketDebuggerUrl @'
Array.from(document.querySelectorAll("#accounts button"), button => button.textContent).join("|") ===
"Demo 1 (synthetic-user-1)|Demo 2 (synthetic-user-2)"
'@
            if ($choices) { break }
            Start-Sleep -Milliseconds 100
        } while ([datetime]::UtcNow -lt $deadline)
        if (!$choices) { throw 'The popup did not display the exact paired-vault accounts.' }
        if ($attempt -eq 0) {
            Read-PageValue $popup.webSocketDebuggerUrl 'document.querySelectorAll("#accounts button")[1].click(); true' | Out-Null
            if ((Read-ListenerLine $Listener) -ne 'DESKTOP_SELECTION_COMPLETE') { throw 'The desktop did not validate the selected account.' }
            $deadline = [datetime]::UtcNow.AddSeconds(5)
            do {
                $gated = Read-PageValue $popup.webSocketDebuggerUrl 'document.getElementById("result").textContent.includes("disabled pending independent security review")'
                if ($gated) { break }
                Start-Sleep -Milliseconds 100
            } while ([datetime]::UtcNow -lt $deadline)
            if (!$gated) { throw 'The desktop review gate did not reach the trusted popup.' }
            Invoke-BrowserCommand $BrowserControl 'Target.closeTarget' @{ targetId = $popup.id } | Out-Null
            # Second toolbar action completes the pending return on the same
            # focused document; the badge proves the operation cleared.
            Invoke-BrowserCommand $BrowserControl 'Extensions.triggerAction' @{ id = $ExtensionId; targetId = $tab.targetId } | Out-Null
            $workerTarget = (Invoke-RestMethod -Uri "$Endpoint/json/list" -TimeoutSec 5) |
                Where-Object { $_.type -eq 'service_worker' -and $_.url -ceq "chrome-extension://$ExtensionId/background.js" } | Select-Object -First 1
            if (!$workerTarget) { throw 'The extension worker was unavailable for the return check.' }
            $deadline = [datetime]::UtcNow.AddSeconds(10)
            do {
                $badge = Read-PageValue $workerTarget.webSocketDebuggerUrl @'
(async () => {
    const [active] = await chrome.tabs.query({active: true, lastFocusedWindow: true});
    return active ? await chrome.action.getBadgeText({tabId: active.id}) : null;
})()
'@
                if ($badge -ceq 'OK') { break }
                Start-Sleep -Milliseconds 100
            } while ([datetime]::UtcNow -lt $deadline)
            if ($badge -cne 'OK') { throw 'The explicit return to the website did not complete.' }
        } elseif ($attempt -eq 1) {
            Invoke-BrowserCommand $BrowserControl 'Target.closeTarget' @{ targetId = $popup.id } | Out-Null
            if ((Read-ListenerLine $Listener) -ne 'DESKTOP_LOOKUP_CANCELED') { throw 'Closing the popup did not close the desktop channel.' }
        } else {
            Invoke-BrowserCommand $Page.webSocketDebuggerUrl 'Page.reload' @{} | Out-Null
            if ((Read-ListenerLine $Listener) -ne 'DESKTOP_LOOKUP_CANCELED') { throw 'Same-origin document replacement did not close the desktop channel.' }
            Invoke-BrowserCommand $BrowserControl 'Target.closeTarget' @{ targetId = $popup.id } | Out-Null
        }
        $deadline = [datetime]::UtcNow.AddSeconds(5)
        do {
            $untouched = Read-PageValue $Page.webSocketDebuggerUrl @'
document.readyState === "complete" && Boolean(globalThis.fixtureEvents) &&
document.getElementById("user").value === "" && document.getElementById("pass").value === "" &&
fixtureEvents.input === 0 && fixtureEvents.change === 0 && fixtureEvents.submit === 0 &&
!document.documentElement.textContent.includes("synthetic-user-")
'@
            if ($untouched) { break }
            Start-Sleep -Milliseconds 100
        } while ([datetime]::UtcNow -lt $deadline)
        if (!$untouched) { throw 'Account selection changed the page or exposed account metadata in its DOM.' }
    }
}

$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).ProviderPath
$extension = Join-Path $repo 'BROWSER-EXTENSION/prototype'
$hostProject = Join-Path $repo 'CLIENT/src/Vaultee.BrowserHost'
$listenerProject = Join-Path $repo 'CLIENT/tests/Vaultee.BrowserProtocol.Tests'
$desktopProject = Join-Path $repo 'CLIENT/tests/Vaultee.Windows.Tests'
if (!$UseExistingBuilds) {
    dotnet build $listenerProject -c Release "-p:VaulteeTargetFramework=$Target"
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build the synthetic listener.' }
    if ($DesktopLookup) {
        dotnet build $desktopProject -c Release "-p:VaulteeTargetFramework=$Target" -p:WarningsNotAsErrors=SYSLIB0057
        if ($LASTEXITCODE -ne 0) { throw 'Failed to build the disposable desktop fixture.' }
    }
}

$registryPath = "Software\$vendorKey\NativeMessagingHosts\com.vaultee.browser_dev"
$registry = [Microsoft.Win32.Registry]::CurrentUser
$existingKey = $registry.OpenSubKey($registryPath)
if ($existingKey) { $existingKey.Dispose(); throw 'A development registration already exists. Use a clean Windows test profile.' }

$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$rootName = 'vaultee-native-status-' + [Guid]::NewGuid().ToString('N')
$root = Join-Path $tempBase $rootName
New-Item -ItemType Directory -Path $root | Out-Null
$profile = Join-Path $root 'browser-profile'
$manifest = Join-Path $root 'native-host.json'
$browserProcess = $null
$browserControl = $null
$listener = $null
$registered = $false
$https = $null
try {
    $tlsArguments = @()
    if ($DesktopLookup) {
        $httpsDll = Join-Path $listenerProject "bin/Release/$Target/Vaultee.BrowserProtocol.Tests.dll"
        $start = [Diagnostics.ProcessStartInfo]::new((Get-Command dotnet).Source, ('"{0}" --serve-https-login-fixture' -f $httpsDll))
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $https = [Diagnostics.Process]::Start($start)
        $port = Read-ListenerLine $https
        $tlsPin = Read-ListenerLine $https
        if ($port -cnotmatch '^\d{1,5}$' -or $tlsPin -cnotmatch '^[A-Za-z0-9+/]{43}=$') { throw 'Invalid HTTPS fixture endpoint.' }
        $site = "https://127.0.0.1:$port/vaultee-account-fixture"
        $origin = ([uri] $site).GetLeftPart([UriPartial]::Authority)
        $tlsArguments = @("--ignore-certificate-errors-spki-list=$tlsPin")
    }
    $browserArguments = @('--headless=new', '--disable-background-networking', '--no-first-run',
        '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0', "--user-data-dir=`"$profile`"", 'about:blank') + $tlsArguments
    $browserProcess = Start-Process -FilePath $browser -ArgumentList $browserArguments -WindowStyle Hidden -PassThru
    $marker = Join-Path $profile 'DevToolsActivePort'
    $deadline = [datetime]::UtcNow.AddSeconds(10)
    do {
        $debugPort = Get-Content -LiteralPath $marker -TotalCount 1 -ErrorAction SilentlyContinue
        if ($debugPort -match '^\d+$') { break }
        Start-Sleep -Milliseconds 100
    } while ([datetime]::UtcNow -lt $deadline -and !$browserProcess.HasExited)
    if ($debugPort -notmatch '^\d+$') { throw 'The disposable browser did not open its automation endpoint.' }

    $endpoint = "http://127.0.0.1:$debugPort"
    $version = Invoke-RestMethod -Uri "$endpoint/json/version" -TimeoutSec 5
    $browserControl = $version.webSocketDebuggerUrl
    $installed = Invoke-BrowserCommand $version.webSocketDebuggerUrl 'Extensions.loadUnpacked' @{ path = $extension }
    $extensionId = $installed.id
    if ($extensionId -notmatch '^[a-p]{32}$') { throw 'The browser did not return a valid development extension ID.' }
    Test-PairingStore $endpoint $extensionId

    $hostFolder = Join-Path $root 'host'
    dotnet publish $hostProject -c Release -r $runtimeId --self-contained false -o $hostFolder `
        "-p:VaulteeTargetFramework=$Target" -p:VaulteeBrowserDevelopmentHost=true "-p:$extensionProperty=$extensionId"
    if ($LASTEXITCODE -ne 0) { throw 'Failed to publish the development relay.' }
    & (Join-Path $extension 'New-StatusLabManifest.ps1') -ExtensionId $extensionId `
        -HostPath (Join-Path $hostFolder 'Vaultee.BrowserHost.exe') -ManifestPath $manifest

    $key = $registry.CreateSubKey($registryPath)
    try {
        if ($key.ValueCount -ne 0 -or $key.SubKeyCount -ne 0) { throw 'The development registration is already in use.' }
        $key.SetValue('', $manifest, [Microsoft.Win32.RegistryValueKind]::String)
        $registered = $true
    } finally { $key.Dispose() }

    $page = Invoke-RestMethod -Uri "$endpoint/json/new?chrome-extension://$extensionId/lab.html" -Method Put -TimeoutSec 5
    $deadline = [datetime]::UtcNow.AddSeconds(10)
    do {
        $public = Read-PageValue $page.webSocketDebuggerUrl "JSON.stringify({profile:document.getElementById('profile')?.value,point:document.getElementById('public')?.value})" | ConvertFrom-Json
        if ($public.profile -match '^[A-Za-z0-9_-]{22}$' -and $public.point -match '^[A-Za-z0-9_-]{87}$') { break }
        Start-Sleep -Milliseconds 100
    } while ([datetime]::UtcNow -lt $deadline)
    if ($public.profile -notmatch '^[A-Za-z0-9_-]{22}$' -or $public.point -notmatch '^[A-Za-z0-9_-]{87}$') {
        throw 'The extension did not generate a synthetic identity.'
    }

    $dll = if ($DesktopLookup) { Join-Path $desktopProject "bin/Release/$Target-windows/Vaultee.Windows.Tests.dll" }
        else { Join-Path $listenerProject "bin/Release/$Target/Vaultee.BrowserProtocol.Tests.dll" }
    $listenerArguments = if ($DesktopLookup) { '"{0}" --browser-desktop-fixture {1} {2}' -f $dll, $extensionId, $origin }
        elseif ($Pair) { '"{0}" --pair-status-lab {1}' -f $dll, $extensionId }
        else { '"{0}" --listen-status {1} {2} {3}' -f $dll, $extensionId, $public.profile, $public.point }
    $info = [Diagnostics.ProcessStartInfo]::new((Get-Command dotnet).Source, $listenerArguments)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $listener = [Diagnostics.Process]::Start($info)
    if ($Pair) {
        if ((Read-ListenerLine $listener 30000) -ne 'Synthetic pairing code:') { throw 'The pairing fixture did not open the pipe.' }
        $code = Read-ListenerLine $listener
        $fingerprint = Read-ListenerLine $listener
        if ($code -cnotmatch '^[0-7][0-9A-HJKMNP-TV-Z]{25}$' -or $fingerprint -cnotmatch '^[0-9A-F]{64}$') {
            throw 'The pairing fixture did not supply a canonical synthetic code and fingerprint.'
        }
        Read-PageValue $page.webSocketDebuggerUrl "document.getElementById('code').value='$code'; document.getElementById('pair-form').requestSubmit(); true" | Out-Null
        $code = $null
        $deadline = [datetime]::UtcNow.AddSeconds(10)
        do {
            $shown = Read-PageValue $page.webSocketDebuggerUrl "document.getElementById('fingerprint').textContent"
            if ($shown) { break }
            Start-Sleep -Milliseconds 100
        } while ([datetime]::UtcNow -lt $deadline)
        if ($shown -cne $fingerprint) { throw 'The extension did not authenticate the synthetic desktop fingerprint.' }
        Read-PageValue $page.webSocketDebuggerUrl "document.getElementById('approve').click(); true" | Out-Null
        if ((Read-ListenerLine $listener) -ne 'Synthetic trust committed.') { throw 'The test listener did not commit pairing.' }
        $deadline = [datetime]::UtcNow.AddSeconds(8)
        do {
            $paired = Read-PageValue $page.webSocketDebuggerUrl "document.getElementById('result').textContent"
            if ($paired -match 'committed|failed') { break }
            Start-Sleep -Milliseconds 100
        } while ([datetime]::UtcNow -lt $deadline)
        if ($paired -ne 'Browser pairing committed.') { throw 'The extension did not receive the pairing commit.' }
        Invoke-RestMethod -Uri "$endpoint/json/close/$($page.id)" -TimeoutSec 5 | Out-Null
        $page = Invoke-RestMethod -Uri "$endpoint/json/new?chrome-extension://$extensionId/lab.html" -Method Put -TimeoutSec 5
        $deadline = [datetime]::UtcNow.AddSeconds(8)
        do {
            $reopened = Read-PageValue $page.webSocketDebuggerUrl "document.getElementById('reset')?.hidden === false && !document.getElementById('status').disabled"
            if ($reopened) { break }
            Start-Sleep -Milliseconds 100
        } while ([datetime]::UtcNow -lt $deadline)
        if (!$reopened) { throw 'The paired extension did not reopen its persistent identity.' }
        Read-PageValue $page.webSocketDebuggerUrl "document.getElementById('status-form').requestSubmit(); true" | Out-Null
    } else {
        if ((Read-ListenerLine $listener) -ne 'Synthetic desktop public pin:') { throw 'The synthetic listener did not open the pipe.' }
        $pin = Read-ListenerLine $listener
        if ($pin -notmatch '^[A-Za-z0-9_-]{87}$') { throw 'The synthetic listener did not supply a valid public pin.' }
        if ($RejectWrongPin) {
            if ($public.point -ceq $pin) { throw 'The negative test requires distinct synthetic identities.' }
            $pin = $public.point
        }
        Read-PageValue $page.webSocketDebuggerUrl "document.getElementById('pin').value='$pin'; document.getElementById('status-form').requestSubmit(); true" | Out-Null
    }

    $deadline = [datetime]::UtcNow.AddSeconds(12)
    do {
        $status = Read-PageValue $page.webSocketDebuggerUrl "document.getElementById('result').textContent"
        if ($status -match 'received|failed|disconnected') { break }
        Start-Sleep -Milliseconds 100
    } while ([datetime]::UtcNow -lt $deadline)
    $expectedStatus = if ($RejectWrongPin) { 'Synthetic status exchange failed.' } else { 'Authenticated synthetic status received.' }
    $expectedExit = if ($RejectWrongPin) { 1 } else { 0 }
    if ($status -ne $expectedStatus) {
        throw 'The standard-user Native Messaging test did not reach the expected result.'
    }
    if ($DesktopLookup) {
        if ((Read-ListenerLine $listener) -ne 'DESKTOP_STATUS_COMPLETE') { throw 'The desktop did not complete authenticated status.' }
        Invoke-RestMethod -Uri "$endpoint/json/close/$($page.id)" -TimeoutSec 5 | Out-Null
        $login = Invoke-RestMethod -Uri "$endpoint/json/new?$site" -Method Put -TimeoutSec 5
        Test-DesktopAccountLookup $endpoint $browserControl $extensionId $listener $login $site
        if ((Read-ListenerLine $listener) -ne 'DESKTOP_FIXTURE_COMPLETE') { throw 'The desktop fixture did not finish.' }
    }
    if (!$listener.WaitForExit(3000) -or $listener.ExitCode -ne $expectedExit) {
        throw 'The standard-user Native Messaging listener did not reach the expected exit.'
    }
} finally {
    if ($browserControl -and $browserProcess -and !$browserProcess.HasExited) {
        try { Invoke-BrowserCommand $browserControl 'Browser.close' @{} | Out-Null }
        catch { } # A clean shutdown can close DevTools before replying.
        [void] $browserProcess.WaitForExit(5000)
    }
    if ($https -and !$https.HasExited) {
        $https.StandardInput.Close()
        [void] $https.WaitForExit(5000)
    }
    foreach ($process in @($listener, $browserProcess, $https)) {
        if ($process) {
            try { if (!$process.HasExited) { $process.Kill(); [void] $process.WaitForExit(3000) } }
            finally { $process.Dispose() }
        }
    }
    if ($registered) {
        $key = $registry.OpenSubKey($registryPath)
        if ($key) {
            try { $owned = $key.ValueCount -eq 1 -and $key.SubKeyCount -eq 0 -and $key.GetValue('') -ceq $manifest }
            finally { $key.Dispose() }
            if ($owned) { $registry.DeleteSubKey($registryPath, $false) }
        }
    }
    $resolved = (Resolve-Path -LiteralPath $root).ProviderPath
    if ([IO.Path]::GetDirectoryName($resolved) -ne $tempBase -or [IO.Path]::GetFileName($resolved) -ne $rootName -or
        ((Get-Item -LiteralPath $resolved).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected test directory. Cleanup aborted.'
    }
    for ($attempt = 0; $attempt -lt 10; $attempt++) {
        try {
            if (Test-Path -LiteralPath $resolved) { Remove-Item -LiteralPath $resolved -Recurse -Force }
            break
        } catch [IO.IOException] {
            if ($attempt -eq 9) { throw }
            Start-Sleep -Milliseconds 250
        }
    }
}

$productVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($browser).ProductVersion
$scenario = if ($DesktopLookup) { 'paired desktop, authenticated status, selected account with explicit return, and canceled on popup close and navigation' }
    elseif ($Pair) { 'committed synthetic pairing and authenticated fresh status' }
    elseif ($RejectWrongPin) { 'rejected a mismatched desktop pin' } else { 'authenticated synthetic status' }
Write-Output "PASS $browserName $productVersion $runtimeId $Target standard-user Native Messaging $scenario"
