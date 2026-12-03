param(
    [Parameter(Mandatory)] [string] $BrowserPath,
    [ValidateSet('net8.0', 'net10.0')] [string] $Target = 'net8.0',
    [switch] $Headed
)

# Headless two-phase desktop-approval tab binding: arm while the website is
# foreground, then validate the return to the same active, focused document
# without any DOM credential write. No native host or desktop pairing needed.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'BrowserDevTools.ps1')
$browser = (Resolve-Path -LiteralPath $BrowserPath).ProviderPath
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).ProviderPath
$extension = Join-Path $repo 'BROWSER-EXTENSION/prototype'
$project = Join-Path $repo 'CLIENT/tests/Vaultee.BrowserProtocol.Tests'
dotnet build $project -c Release "-p:VaulteeTargetFramework=$Target"
if ($LASTEXITCODE) { throw 'Failed to build the HTTPS login fixture.' }

$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$rootName = 'vaultee-test-twophase-' + [Guid]::NewGuid().ToString('N')
$root = Join-Path $tempBase $rootName
New-Item -ItemType Directory -Path $root | Out-Null
$profile = Join-Path $root 'profile'
$testExtension = Join-Path $root 'prototype'
$server = $null
$browserProcess = $null
$browserControl = $null

try {
    Copy-Item -LiteralPath $extension -Destination $root -Recurse
    # The disposable copy gets fixture-only host permission so the worker can
    # see the test tab URL without a toolbar gesture. Production keeps activeTab.
    $manifestPath = Join-Path $testExtension 'manifest.json'
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $manifest | Add-Member -NotePropertyName 'host_permissions' -NotePropertyValue @('https://127.0.0.1/*') -Force
    Set-Content -LiteralPath $manifestPath -Value ($manifest | ConvertTo-Json -Depth 10)
    [IO.File]::AppendAllText((Join-Path $testExtension 'background.js'), @'

import { armDesktopFill as hookArm, validateDesktopReturn as hookValidate, cancelDesktopFill as hookCancel } from "./tab-fill.js";
globalThis.vaulteeArmDesktop = hookArm;
globalThis.vaulteeValidateDesktop = hookValidate;
globalThis.vaulteeCancelDesktop = hookCancel;
'@)
    $dll = Join-Path $project "bin/Release/$Target/Vaultee.BrowserProtocol.Tests.dll"
    $start = [Diagnostics.ProcessStartInfo]::new((Get-Command dotnet).Source, ('"{0}" --serve-https-login-fixture' -f $dll))
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardInput = $true
    $server = [Diagnostics.Process]::Start($start)
    $portRead = $server.StandardOutput.ReadLineAsync()
    if (!$portRead.Wait(10000) -or $portRead.Result -notmatch '^\d{1,5}$') { throw 'The loopback fixture did not start.' }
    $site = "https://127.0.0.1:$($portRead.Result)/vaultee-login-fixture"
    $pinRead = $server.StandardOutput.ReadLineAsync()
    if (!$pinRead.Wait(5000) -or $pinRead.Result -cnotmatch '^[A-Za-z0-9+/]{43}=$') { throw 'Missing synthetic TLS key pin.' }

    $headedFlags = if ($Headed) { @('--start-maximized', '--disable-gpu') } else { @('--headless=new') }
    $arguments = @($headedFlags + @('--disable-background-networking', '--no-first-run',
        '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0', "--user-data-dir=`"$profile`"",
        "--ignore-certificate-errors-spki-list=$($pinRead.Result)", 'about:blank'))
    $browserProcess = Start-Process -FilePath $browser -ArgumentList $arguments -WindowStyle Hidden -PassThru
    $marker = Join-Path $profile 'DevToolsActivePort'
    $deadline = [datetime]::UtcNow.AddSeconds(10)
    do {
        $debugPort = Get-Content -LiteralPath $marker -TotalCount 1 -ErrorAction SilentlyContinue
        if ($debugPort -match '^\d+$') { break }
        Start-Sleep -Milliseconds 100
    } while ([datetime]::UtcNow -lt $deadline -and !$browserProcess.HasExited)
    if ($debugPort -notmatch '^\d+$') { throw 'The disposable browser did not open its automation endpoint.' }

    $endpoint = "http://127.0.0.1:$debugPort"
    $browserControl = (Invoke-RestMethod -Uri "$endpoint/json/version" -TimeoutSec 5).webSocketDebuggerUrl
    $installed = Invoke-BrowserCommand $browserControl 'Extensions.loadUnpacked' @{ path = $testExtension }
    $page = Invoke-RestMethod -Uri "$endpoint/json/new?$site" -Method Put -TimeoutSec 5
    $deadline = [datetime]::UtcNow.AddSeconds(10)
    do {
        $ready = Read-PageValue $page.webSocketDebuggerUrl 'document.readyState === "complete" && Boolean(globalThis.fixtureEvents) && window.isSecureContext'
        if ($ready) { break }
        Start-Sleep -Milliseconds 100
    } while ([datetime]::UtcNow -lt $deadline)
    if (!$ready) { throw 'The controlled HTTPS page did not load.' }

    Invoke-BrowserCommand $page.webSocketDebuggerUrl 'Page.bringToFront' @{} | Out-Null
    Invoke-BrowserCommand $browserControl 'Target.activateTarget' @{ targetId = $page.id } | Out-Null
    Start-Sleep -Milliseconds 500
    $worker = (Invoke-RestMethod -Uri "$endpoint/json/list" -TimeoutSec 5) |
        Where-Object { $_.type -eq 'service_worker' -and $_.url -eq "chrome-extension://$($installed.id)/background.js" } |
        Select-Object -First 1
    if (!$worker) { throw 'The extension worker was unavailable.' }

    # Phase 1 -> phase 2 on the unchanged document validates the return and
    # writes nothing to the page.
    $roundtrip = Read-PageValue $worker.webSocketDebuggerUrl @'
(async () => {
    const [live] = await chrome.tabs.query({active: true, lastFocusedWindow: true});
    const pending = await globalThis.vaulteeArmDesktop(live, new AbortController().signal);
    if (!pending) return "ARM_FAILED";
    return await globalThis.vaulteeValidateDesktop(pending) ? "OK" : "VALIDATE_FAILED";
})()
'@
    if ($roundtrip -cne 'OK') { throw "Two-phase arm/validate roundtrip failed: $roundtrip." }
    $untouched = Read-PageValue $page.webSocketDebuggerUrl @'
document.getElementById("user").value === "" && document.getElementById("pass").value === "" &&
fixtureEvents.input === 0 && fixtureEvents.change === 0 && fixtureEvents.submit === 0
'@
    if (!$untouched) { throw 'Return validation wrote to the page.' }

    if ($Headed) {
        # Real focus transitions: arm while focused, minimize (pending must
        # survive occlusion), validation while minimized must fail strictly,
        # and validation after restore must succeed.
        $focused = Read-PageValue $worker.webSocketDebuggerUrl @'
(async () => {
    const [live] = await chrome.tabs.query({active: true, lastFocusedWindow: true});
    const pending = await globalThis.vaulteeArmDesktop(live, new AbortController().signal);
    if (!pending) return "ARM_FAILED";
    globalThis.headedPending = pending;
    return "ARMED";
})()
'@
        if ($focused -cne 'ARMED') { throw "Headed arm while focused failed: $focused." }
        $window = Invoke-BrowserCommand $browserControl 'Browser.getWindowForTarget' @{ targetId = $page.id }
        Invoke-BrowserCommand $browserControl 'Browser.setWindowBounds' @{ windowId = $window.windowId; bounds = @{ windowState = 'minimized' } } | Out-Null
        Start-Sleep -Milliseconds 800
        $whileHidden = Read-PageValue $worker.webSocketDebuggerUrl @'
(async () => {
    try { return await globalThis.vaulteeValidateDesktop(globalThis.headedPending) ? "ACCEPTED" : "REJECTED"; }
    finally { delete globalThis.headedPending; }
})()
'@
        if ($whileHidden -cne 'REJECTED') { throw "Minimized return was accepted: $whileHidden." }
        Invoke-BrowserCommand $browserControl 'Browser.setWindowBounds' @{ windowId = $window.windowId; bounds = @{ windowState = 'normal' } } | Out-Null
        Start-Sleep -Milliseconds 400
        Invoke-BrowserCommand $browserControl 'Browser.setWindowBounds' @{ windowId = $window.windowId; bounds = @{ windowState = 'maximized' } } | Out-Null
        Invoke-BrowserCommand $page.webSocketDebuggerUrl 'Page.bringToFront' @{} | Out-Null
        Start-Sleep -Milliseconds 800
        $restored = Read-PageValue $worker.webSocketDebuggerUrl @'
(async () => {
    const [live] = await chrome.tabs.query({active: true, lastFocusedWindow: true});
    const pending = await globalThis.vaulteeArmDesktop(live, new AbortController().signal);
    if (!pending) return "ARM_FAILED";
    return await globalThis.vaulteeValidateDesktop(pending) ? "OK" : "VALIDATE_FAILED";
})()
'@
        if ($restored -cne 'OK') { throw "Headed arm/validate after restore failed: $restored." }
    }

    # A same-URL reload between arm and return invalidates the pending document.
    $stale = Read-PageValue $worker.webSocketDebuggerUrl @'
(async () => {
    const [live] = await chrome.tabs.query({active: true, lastFocusedWindow: true});
    const pending = await globalThis.vaulteeArmDesktop(live, new AbortController().signal);
    if (!pending) return "ARM_FAILED";
    globalThis.stalePending = pending;
    return "ARMED";
})()
'@
    if ($stale -cne 'ARMED') { throw "Second arm failed: $stale." }
    Invoke-BrowserCommand $page.webSocketDebuggerUrl 'Page.reload' @{} | Out-Null
    $deadline = [datetime]::UtcNow.AddSeconds(8)
    do {
        $reloaded = Read-PageValue $page.webSocketDebuggerUrl 'document.readyState === "complete" && Boolean(globalThis.fixtureEvents)'
        if ($reloaded) { break }
        Start-Sleep -Milliseconds 100
    } while ([datetime]::UtcNow -lt $deadline)
    if (!$reloaded) { throw 'The fixture did not reload.' }
    $rejected = Read-PageValue $worker.webSocketDebuggerUrl @'
(async () => {
    try { return await globalThis.vaulteeValidateDesktop(globalThis.stalePending) ? "ACCEPTED" : "REJECTED"; }
    finally { delete globalThis.stalePending; }
})()
'@
    if ($rejected -cne 'REJECTED') { throw "Reloaded document was accepted: $rejected." }

    # Cancel clears the armed target so a later validate cannot succeed.
    $canceled = Read-PageValue $worker.webSocketDebuggerUrl @'
(async () => {
    const [live] = await chrome.tabs.query({active: true, lastFocusedWindow: true});
    const pending = await globalThis.vaulteeArmDesktop(live, new AbortController().signal);
    if (!pending) return "ARM_FAILED";
    await globalThis.vaulteeCancelDesktop(pending);
    return await globalThis.vaulteeValidateDesktop(pending) ? "ACCEPTED" : "REJECTED";
})()
'@
    if ($canceled -cne 'REJECTED') { throw "Canceled target validated: $canceled." }
} finally {
    if ($browserControl -and $browserProcess -and !$browserProcess.HasExited) {
        try { Invoke-BrowserCommand $browserControl 'Browser.close' @{} | Out-Null }
        catch { }
        [void] $browserProcess.WaitForExit(5000)
    }
    if ($server -and !$server.HasExited) {
        $server.StandardInput.Close()
        [void] $server.WaitForExit(5000)
    }
    foreach ($process in @($browserProcess, $server)) {
        if ($process) {
            try { if (!$process.HasExited) { $process.Kill(); [void] $process.WaitForExit(3000) } }
            finally { $process.Dispose() }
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

$version = [Diagnostics.FileVersionInfo]::GetVersionInfo($browser).ProductVersion
$mode = if ($Headed) { 'headed focus transitions, ' } else { '' }
Write-Output "PASS $([IO.Path]::GetFileName($browser)) $version two-phase arm/validate, reload rejection, cancel, and $($mode)no page writes"
