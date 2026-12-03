param(
    [Parameter(Mandatory)] [string] $BrowserPath,
    [ValidateSet('net8.0', 'net10.0')] [string] $Target = 'net8.0'
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'BrowserDevTools.ps1')
$browser = (Resolve-Path -LiteralPath $BrowserPath).ProviderPath
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).ProviderPath
$extension = Join-Path $repo 'BROWSER-EXTENSION/prototype'
$project = Join-Path $repo 'CLIENT/tests/Vaultee.BrowserProtocol.Tests'
dotnet build $project -c Release "-p:VaulteeTargetFramework=$Target"
if ($LASTEXITCODE) { throw 'Failed to build the HTTPS login fixture.' }

$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$rootName = 'vaultee-test-login-' + [Guid]::NewGuid().ToString('N')
$root = Join-Path $tempBase $rootName
New-Item -ItemType Directory -Path $root | Out-Null
$profile = Join-Path $root 'profile'
$testExtension = Join-Path $root 'prototype'
$server = $null
$browserProcess = $null
$browserControl = $null

function Test-StaleLoginTarget($WorkerEndpoint, $PageEndpoint, $Site, [switch] $Reload) {
    Read-PageValue $PageEndpoint @'
document.querySelector("form").action = "/submit";
true
'@ | Out-Null
    Read-PageValue $WorkerEndpoint @'
(async () => {
    const [tab] = await chrome.tabs.query({active: true, lastFocusedWindow: true});
    const gate = {};
    globalThis.fixtureAuthorization = gate;
    gate.result = globalThis.vaulteeFixtureFill(tab, (context, signal) => new Promise(resolve => {
        signal.addEventListener("abort", () => resolve(null), {once: true});
        gate.origin = context.origin;
        gate.release = () => resolve({username: "fixture-replacement-user", password: "fixture-replacement-password"});
    }));
    return true;
})()
'@ | Out-Null
    $deadline = [datetime]::UtcNow.AddSeconds(5)
    do {
        $armed = Read-PageValue $WorkerEndpoint 'globalThis.fixtureAuthorization?.origin ?? null'
        if ($armed) { break }
        Start-Sleep -Milliseconds 100
    } while ([datetime]::UtcNow -lt $deadline)
    if ($armed -cne ([uri] $Site).GetLeftPart([UriPartial]::Authority)) {
        throw 'The extension did not arm the expected HTTPS form before authorization.'
    }
    if ($Reload) {
        Read-PageValue $PageEndpoint 'document.documentElement.dataset.oldDocument = "yes"; true' | Out-Null
        Invoke-BrowserCommand $PageEndpoint 'Page.reload' @{} | Out-Null
        $deadline = [datetime]::UtcNow.AddSeconds(8)
        do {
            $reloaded = Read-PageValue $PageEndpoint 'Boolean(globalThis.fixtureEvents) && !document.documentElement.dataset.oldDocument'
            if ($reloaded) { break }
            Start-Sleep -Milliseconds 100
        } while ([datetime]::UtcNow -lt $deadline)
        if (!$reloaded) { throw 'The HTTPS fixture did not open a fresh document.' }
    } else {
        Read-PageValue $PageEndpoint @'
const field = document.getElementById("pass");
field.replaceWith(field.cloneNode());
true
'@ | Out-Null
    }
    $filled = Read-PageValue $WorkerEndpoint @'
(async () => {
    const gate = globalThis.fixtureAuthorization;
    gate.release();
    try { return await gate.result; }
    finally { delete globalThis.fixtureAuthorization; }
})()
'@
    $expectedEvents = if ($Reload) { 0 } else { 2 }
    $unchanged = Read-PageValue $PageEndpoint @"
document.getElementById("user").value === "" && document.getElementById("pass").value === "" &&
fixtureEvents.input === $expectedEvents && fixtureEvents.change === $expectedEvents && fixtureEvents.submit === 0
"@
    if ($filled -ne $false -or !$unchanged) { throw 'The extension filled after the field or document was replaced.' }
}

try {
    # Expose the authorization seam to DevTools in the disposable copy only.
    Copy-Item -LiteralPath $extension -Destination $root -Recurse
    [IO.File]::AppendAllText((Join-Path $testExtension 'background.js'), @'

import { fillAfterAuthorization as fixtureFill } from "./tab-fill.js";
globalThis.vaulteeFixtureFill = fixtureFill;
globalThis.vaulteeFixtureChoose = () => {
    const lifetime = new AbortController();
    const signal = AbortSignal.any([lifetime.signal, AbortSignal.timeout(10000)]);
    globalThis.fixtureChoiceResult = (async () => {
        const [tab] = await chrome.tabs.query({active: true, lastFocusedWindow: true});
        try {
            const handle = await chooseAccount([{handle: "0".repeat(32), name: "<img src=x>", username: "synthetic-account"}],
                "https://example.test", lifetime, signal, tab.windowId);
            chooser.port.postMessage({kind: "result", result: "SECURITY_REVIEW_REQUIRED"});
            chooser.choices = [];
            return handle;
        } catch { return "CANCELLED"; }
        finally { chooser = undefined; }
    })();
    return true;
};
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

    $arguments = @('--headless=new', '--disable-background-networking', '--no-first-run',
        '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0', "--user-data-dir=`"$profile`"",
        "--ignore-certificate-errors-spki-list=$($pinRead.Result)", 'about:blank')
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
    if (!$ready) {
        $state = Read-PageValue $page.webSocketDebuggerUrl 'JSON.stringify({state:document.readyState,title:document.title,scheme:location.protocol,fixture:Boolean(globalThis.fixtureEvents),secure:window.isSecureContext,error:document.querySelector(".error-code")?.textContent})'
        throw "The controlled HTTPS page did not load. State $state"
    }

    Invoke-BrowserCommand $page.webSocketDebuggerUrl 'Page.bringToFront' @{} | Out-Null
    $tab = (Invoke-BrowserCommand $browserControl 'Target.getTargets' @{ filter = @(@{ type = 'tab' }) }).targetInfos |
        Where-Object { $_.url -ceq $site } | Select-Object -First 1
    if (!$tab) { throw 'The controlled browser tab was unavailable.' }
    $toolbarAction = @{ id = $installed.id; targetId = $tab.targetId }
    Invoke-BrowserCommand $browserControl 'Extensions.triggerAction' $toolbarAction | Out-Null
    $deadline = [datetime]::UtcNow.AddSeconds(8)
    do {
        $success = Read-PageValue $page.webSocketDebuggerUrl @'
document.getElementById("user").value === "vaultee-fixture-user" &&
document.getElementById("pass").value === "synthetic-login-only" &&
fixtureEvents.input === 2 && fixtureEvents.change === 2 && fixtureEvents.submit === 0
'@
        if ($success) { break }
        Start-Sleep -Milliseconds 100
    } while ([datetime]::UtcNow -lt $deadline)
    if (!$success) { throw 'The toolbar action did not fill the eligible form exactly once.' }

    $registerSite = $site -replace 'vaultee-login-fixture$', 'vaultee-register-fixture'
    $register = Invoke-RestMethod -Uri "$endpoint/json/new?$registerSite" -Method Put -TimeoutSec 5
    $deadline = [datetime]::UtcNow.AddSeconds(10)
    do {
        $registerReady = Read-PageValue $register.webSocketDebuggerUrl 'document.readyState === "complete" && Boolean(globalThis.fixtureEvents) && window.isSecureContext'
        if ($registerReady) { break }
        Start-Sleep -Milliseconds 100
    } while ([datetime]::UtcNow -lt $deadline)
    if (!$registerReady) { throw 'The controlled register page did not load.' }
    Invoke-BrowserCommand $register.webSocketDebuggerUrl 'Page.bringToFront' @{} | Out-Null
    $registerTab = (Invoke-BrowserCommand $browserControl 'Target.getTargets' @{ filter = @(@{ type = 'tab' }) }).targetInfos |
        Where-Object { $_.url -ceq $registerSite } | Select-Object -First 1
    if (!$registerTab) { throw 'The controlled register tab was unavailable.' }
    Invoke-BrowserCommand $browserControl 'Extensions.triggerAction' @{ id = $installed.id; targetId = $registerTab.targetId } | Out-Null
    $deadline = [datetime]::UtcNow.AddSeconds(8)
    do {
        $generated = Read-PageValue $register.webSocketDebuggerUrl @'
document.getElementById("newpass").value === "synthetic-generated-00" &&
document.getElementById("confirm").value === "synthetic-generated-00" &&
document.getElementById("user").value === "" &&
fixtureEvents.input === 2 && fixtureEvents.change === 2 && fixtureEvents.submit === 0
'@
        if ($generated) { break }
        Start-Sleep -Milliseconds 100
    } while ([datetime]::UtcNow -lt $deadline)
    if (!$generated) { throw 'The toolbar action did not fill the new-password pair exactly once.' }
    Invoke-BrowserCommand $browserControl 'Target.closeTarget' @{ targetId = $register.id } | Out-Null
    Invoke-BrowserCommand $browserControl 'Target.activateTarget' @{ targetId = $page.id } | Out-Null
    Invoke-BrowserCommand $page.webSocketDebuggerUrl 'Page.bringToFront' @{} | Out-Null
    Start-Sleep -Milliseconds 300

    Read-PageValue $page.webSocketDebuggerUrl @'
document.querySelector("form").action = "https://127.0.0.1:1/submit";
document.getElementById("user").value = "";
document.getElementById("pass").value = "";
true
'@ | Out-Null
    Invoke-BrowserCommand $browserControl 'Extensions.triggerAction' $toolbarAction | Out-Null
    # The worker's badge is terminal for each operation. Read it through the
    # extension's own isolated service worker, never from the fixture website.
    $worker = (Invoke-RestMethod -Uri "$endpoint/json/list" -TimeoutSec 5) |
        Where-Object { $_.type -eq 'service_worker' -and $_.url -eq "chrome-extension://$($installed.id)/background.js" } |
        Select-Object -First 1
    if (!$worker) { throw 'The extension worker was unavailable.' }
    $deadline = [datetime]::UtcNow.AddSeconds(8)
    do {
        $badge = Read-PageValue $worker.webSocketDebuggerUrl @'
(async () => {
    const [tab] = await chrome.tabs.query({active: true, lastFocusedWindow: true});
    return await chrome.action.getBadgeText({tabId: tab.id});
})()
'@
        if ($badge -eq 'X') { break }
        Start-Sleep -Milliseconds 100
    } while ([datetime]::UtcNow -lt $deadline)
    if ($badge -ne 'X' -or !(Read-PageValue $page.webSocketDebuggerUrl @'
document.getElementById("user").value === "" && document.getElementById("pass").value === "" &&
fixtureEvents.input === 2 && fixtureEvents.change === 2 && fixtureEvents.submit === 0
'@)) { throw 'The extension did not reject the changed form origin.' }
    Test-StaleLoginTarget $worker.webSocketDebuggerUrl $page.webSocketDebuggerUrl $site
    Test-StaleLoginTarget $worker.webSocketDebuggerUrl $page.webSocketDebuggerUrl $site -Reload
    foreach ($cancelChooser in @($false, $true)) {
        Read-PageValue $worker.webSocketDebuggerUrl 'globalThis.vaulteeFixtureChoose()' | Out-Null
        $deadline = [datetime]::UtcNow.AddSeconds(8)
        do {
            $popup = (Invoke-RestMethod -Uri "$endpoint/json/list" -TimeoutSec 5) |
                Where-Object { $_.url -ceq "chrome-extension://$($installed.id)/accounts.html" } | Select-Object -First 1
            if ($popup) { break }
            Start-Sleep -Milliseconds 100
        } while ([datetime]::UtcNow -lt $deadline)
        if (!$popup) { throw 'The extension account popup did not open.' }
        $deadline = [datetime]::UtcNow.AddSeconds(5)
        do {
            $safe = Read-PageValue $popup.webSocketDebuggerUrl @'
document.getElementById("origin").textContent === "https://example.test" &&
document.querySelector("#accounts button")?.textContent === "<img src=x> (synthetic-account)" &&
document.querySelectorAll("img").length === 0
'@
            if ($safe) { break }
            Start-Sleep -Milliseconds 100
        } while ([datetime]::UtcNow -lt $deadline)
        if (!$safe) { throw 'Account metadata was not rendered as plain text in the extension popup.' }
        if ($cancelChooser) {
            Invoke-BrowserCommand $browserControl 'Target.closeTarget' @{ targetId = $popup.id } | Out-Null
        } else {
            Read-PageValue $popup.webSocketDebuggerUrl 'document.querySelector("#accounts button").click(); true' | Out-Null
        }
        $choice = Read-PageValue $worker.webSocketDebuggerUrl 'globalThis.fixtureChoiceResult'
        $expectedChoice = if ($cancelChooser) { 'CANCELLED' } else { '0' * 32 }
        if ($choice -cne $expectedChoice) { throw 'Account selection or popup-close cancellation did not complete correctly.' }
        if (!$cancelChooser) {
            $gated = Read-PageValue $popup.webSocketDebuggerUrl 'document.getElementById("result").textContent.includes("disabled pending independent security review")'
            if (!$gated) { throw 'The account popup did not explain the credential-release gate.' }
            Invoke-BrowserCommand $browserControl 'Target.closeTarget' @{ targetId = $popup.id } | Out-Null
        }
    }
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
Write-Output "PASS $([IO.Path]::GetFileName($browser)) $version HTTPS toolbar fill, new-password pair fill, context rejection, safe account popup, and popup-close cancellation"
