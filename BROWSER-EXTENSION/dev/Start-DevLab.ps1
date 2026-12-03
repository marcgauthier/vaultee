# Starts the Vaultee development lab: disposable browser profile with the
# unpacked prototype extension, dev native-messaging relay + registration,
# and the dev desktop build. Invoked via run.bat; run unelevated.
$ErrorActionPreference = 'Stop'

function Show-Usage {
    Write-Output @'
Usage: run.bat [chrome|edge] [options]

One-command dev lab. Launches a disposable browser profile, loads
BROWSER-EXTENSION/prototype unpacked, publishes the dev relay stamped with
the live extension ID, registers the HKCU com.vaultee.browser_dev native
host, opens the lab page, and starts the dev desktop build.

Options:
  --browser-path <exe>  Use an explicit chrome.exe/msedge.exe.
  --net10               Build for net10.0 (default net8.0).
  --fresh               Wipe the dev directory and start over.
  --no-build            Reuse previous host/desktop builds.
  --listener            Also run the automated synthetic status check.
  --no-desktop          Skip launching the desktop app.
  --headless            Headless browser (automation style).
  --clean               Remove owned dev registration + dev dir, then exit.
  --help                Show this help.

Manual steps after launch:
  1. Status check without --listener: copy Profile ID + Browser public
     point from the lab page, run this from the repo root, then paste the
     printed pin into the lab page and choose Check status:
       dotnet run --project CLIENT/tests/Vaultee.BrowserProtocol.Tests -c Release -- `
         --listen-status <id> <profile> <point>
  2. Desktop pairing (needs a TPM test machine): unlock a disposable vault,
     open Settings > Browser integration, choose Create pairing code, enter
     it in the lab page, compare fingerprints, approve both sides.
  3. Iterate on extension JS: edit BROWSER-EXTENSION/prototype, reload the
     extension on chrome://extensions, retest. Re-run run.bat after C# edits.
  4. Clean up: run.bat --clean removes the owned HKCU dev registration and
     the temp dev directory (browser profile, relay, manifest).

Runs unelevated only. The dev desktop uses %LOCALAPPDATA%\Vaultee, so use
a disposable Windows profile for vault experiments.
'@
}

$browserName = 'edge'
$target = 'net8.0'
$explicitBrowserPath = ''
$fresh = $false
$noBuild = $false
$wantListener = $false
$noDesktop = $false
$headless = $false
$clean = $false
$showHelp = $false
$positionals = @()

$index = 0
while ($index -lt $args.Count) {
    $token = [string]$args[$index]
    $index++
    if ($token -match '^(--|-|/)(.+)$') {
        $flag = $Matches[2].ToLowerInvariant()
        switch ($flag) {
            { $_ -in 'h', '?', 'help' } { $showHelp = $true }
            'clean' { $clean = $true }
            'fresh' { $fresh = $true }
            { $_ -in 'no-build', 'nobuild' } { $noBuild = $true }
            'listener' { $wantListener = $true }
            { $_ -in 'no-desktop', 'nodesktop' } { $noDesktop = $true }
            'headless' { $headless = $true }
            'net10' { $target = 'net10.0' }
            'target' {
                if ($index -ge $args.Count) { Show-Usage; throw 'Missing value for --target (net8.0 or net10.0).' }
                $target = [string]$args[$index]; $index++
                if ($target -notin 'net8.0', 'net10.0') { Show-Usage; throw 'Target must be net8.0 or net10.0.' }
            }
            'browser' {
                if ($index -ge $args.Count) { Show-Usage; throw 'Missing value for --browser (chrome or edge).' }
                $positionals += [string]$args[$index]; $index++
            }
            { $_ -in 'browser-path', 'browserpath' } {
                if ($index -ge $args.Count) { Show-Usage; throw 'Missing value for --browser-path.' }
                $explicitBrowserPath = [string]$args[$index]; $index++
            }
            default { Show-Usage; throw "Unknown option: $token." }
        }
    } else {
        $positionals += $token
    }
}
if ($showHelp) { Show-Usage; exit 0 }
if ($positionals.Count -gt 1) { Show-Usage; throw 'Specify at most one browser (chrome or edge).' }
if ($positionals.Count -eq 1) {
    $browserName = $positionals[0].ToLowerInvariant()
    if ($browserName -notin 'chrome', 'edge') { Show-Usage; throw 'Browser must be chrome or edge.' }
}

$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).ProviderPath
$extensionDir = Join-Path $repo 'BROWSER-EXTENSION/prototype'
$hostProject = Join-Path $repo 'CLIENT/src/Vaultee.BrowserHost'
$desktopProject = Join-Path $repo 'CLIENT/src/Vaultee'
$listenerProject = Join-Path $repo 'CLIENT/tests/Vaultee.BrowserProtocol.Tests'
$manifestScript = Join-Path $extensionDir 'New-StatusLabManifest.ps1'
. (Join-Path $repo 'BROWSER-EXTENSION/tests/BrowserDevTools.ps1')

$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$devRoot = Join-Path $tempBase 'vaultee-dev-lab'
$profile = Join-Path $devRoot "profile-$browserName"
$portFile = Join-Path $devRoot "debug-port-$browserName.txt"
$idFile = Join-Path $devRoot "extension-id-$browserName.txt"
$hostDir = Join-Path $devRoot 'host'
$hostExe = Join-Path $hostDir 'Vaultee.BrowserHost.exe'
$manifest = Join-Path $devRoot "dev-host-$browserName.json"

function Remove-DevRoot($Root, $Base) {
    if (!(Test-Path -LiteralPath $Root)) { return }
    $resolved = (Resolve-Path -LiteralPath $Root).ProviderPath
    if ([IO.Path]::GetDirectoryName($resolved) -ne $Base -or [IO.Path]::GetFileName($resolved) -ne 'vaultee-dev-lab' -or
        ((Get-Item -LiteralPath $resolved).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected dev directory. Cleanup aborted.'
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}

function Get-LiveEndpoint($PortFile) {
    if (!(Test-Path -LiteralPath $PortFile)) { return $null }
    $port = Get-Content -LiteralPath $PortFile -TotalCount 1
    if ($port -notmatch '^\d+$') { return $null }
    try {
        $version = Invoke-RestMethod -Uri "http://127.0.0.1:$port/json/version" -TimeoutSec 3
        if ($version.webSocketDebuggerUrl) { return @("http://127.0.0.1:$port", $version.webSocketDebuggerUrl) }
    } catch { }
    return $null
}

function Wait-ExtensionPage($Endpoint, $ExtensionId, $Seconds = 10) {
    $deadline = [datetime]::UtcNow.AddSeconds($Seconds)
    do {
        $ready = Read-PageValue $Endpoint "typeof chrome !== 'undefined' && chrome.runtime?.id === '$ExtensionId' && document.readyState === 'complete'"
        if ($ready) { return }
        Start-Sleep -Milliseconds 100
    } while ([datetime]::UtcNow -lt $deadline)
    throw 'The extension page did not finish loading.'
}

function Test-ExtensionId($Endpoint, $ExtensionId) {
    try {
        $probe = Invoke-RestMethod -Uri "$Endpoint/json/new?chrome-extension://$ExtensionId/lab.html" -Method Put -TimeoutSec 5
        try { Wait-ExtensionPage $probe.webSocketDebuggerUrl $ExtensionId 8; return $true }
        finally { Invoke-RestMethod -Uri "$Endpoint/json/close/$($probe.id)" -TimeoutSec 5 | Out-Null }
    } catch { return $false }
}

function Read-ListenerLine($Listener, $Timeout = 5000) {
    $line = $Listener.StandardOutput.ReadLineAsync()
    if (!$line.Wait($Timeout)) { throw 'The synthetic listener did not respond.' }
    $line.Result
}

if ($clean) {
    foreach ($name in 'chrome', 'edge') {
        if (Get-LiveEndpoint (Join-Path $devRoot "debug-port-$name.txt")) {
            throw "Close the dev browser ($name profile) before --clean."
        }
    }
    foreach ($vendor in 'Google\Chrome', 'Microsoft\Edge') {
        $keyPath = "Software\$vendor\NativeMessagingHosts\com.vaultee.browser_dev"
        $existing = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($keyPath)
        if ($existing) {
            try { $owned = $existing.ValueCount -eq 1 -and $existing.SubKeyCount -eq 0 -and ([string]$existing.GetValue('')).StartsWith($devRoot, [StringComparison]::OrdinalIgnoreCase) }
            finally { $existing.Dispose() }
            if ($owned) { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey($keyPath, $false) }
            else { Write-Warning "Keeping non-dev registration $keyPath." }
        }
    }
    Remove-DevRoot $devRoot $tempBase
    Write-Output 'Cleaned dev registration and dev directory.'
    exit 0
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run run.bat from an ordinary unelevated session. The dev pipe, browser, and relay all refuse elevated processes.'
    }
} finally { $identity.Dispose() }

if ($fresh) {
    foreach ($name in 'chrome', 'edge') {
        if (Get-LiveEndpoint (Join-Path $devRoot "debug-port-$name.txt")) {
            throw "Close the dev browser ($name profile) before --fresh."
        }
    }
    Remove-DevRoot $devRoot $tempBase
}
New-Item -ItemType Directory -Path $devRoot -Force | Out-Null

if ($explicitBrowserPath -ne '') {
    $browserExe = (Resolve-Path -LiteralPath $explicitBrowserPath).ProviderPath
    $exeName = [IO.Path]::GetFileName($browserExe).ToLowerInvariant()
    if ($exeName -eq 'chrome.exe') { $browserName = 'chrome' }
    elseif ($exeName -eq 'msedge.exe') { $browserName = 'edge' }
    else { throw 'Select the Chrome (chrome.exe) or Edge (msedge.exe) browser executable.' }
    $profile = Join-Path $devRoot "profile-$browserName"
    $portFile = Join-Path $devRoot "debug-port-$browserName.txt"
    $idFile = Join-Path $devRoot "extension-id-$browserName.txt"
    $manifest = Join-Path $devRoot "dev-host-$browserName.json"
} else {
    $search = if ($browserName -eq 'chrome') {
        @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
          "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
          "$env:LocalAppData\Google\Chrome\Application\chrome.exe")
    } else {
        @("$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
          "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe")
    }
    $browserExe = $search | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $browserExe) { throw "Could not find $browserName. Pass --browser-path <exe>." }
}
if ($browserName -eq 'chrome') {
    $vendorKey = 'Google\Chrome'; $idProperty = 'VaulteeBrowserChromeExtensionId'
    $otherProperty = 'VaulteeBrowserEdgeExtensionId'; $otherName = 'edge'
} else {
    $vendorKey = 'Microsoft\Edge'; $idProperty = 'VaulteeBrowserEdgeExtensionId'
    $otherProperty = 'VaulteeBrowserChromeExtensionId'; $otherName = 'chrome'
}

if (!(Get-Command dotnet -ErrorAction SilentlyContinue)) { throw 'Install the .NET SDK to run the dev lab.' }
$runtimeId = switch ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
    'X64' { 'win-x64' }
    'Arm64' { 'win-arm64' }
    default { throw 'This lab requires Windows x64 or ARM64.' }
}

$live = Get-LiveEndpoint $portFile
if ($live) {
    $endpoint, $browserControl = $live
    Write-Output "Reusing running dev browser ($browserName)."
} else {
    if (Test-Path -LiteralPath $portFile) { Remove-Item -LiteralPath $portFile -Force }
    $browserArguments = @("--user-data-dir=`"$profile`"", '--remote-debugging-address=127.0.0.1',
        '--remote-debugging-port=0', '--no-first-run', '--disable-background-networking', 'about:blank')
    if ($headless) { $browserArguments = @('--headless=new') + $browserArguments }
    $startArgs = @{ FilePath = $browserExe; ArgumentList = $browserArguments; PassThru = $true }
    if ($headless) { $startArgs.WindowStyle = 'Hidden' }
    $browserProcess = Start-Process @startArgs
    $marker = Join-Path $profile 'DevToolsActivePort'
    $debugPort = $null
    $deadline = [datetime]::UtcNow.AddSeconds(25)
    do {
        $candidate = Get-Content -LiteralPath $marker -TotalCount 1 -ErrorAction SilentlyContinue
        if ($candidate -match '^\d+$') { $debugPort = $candidate; break }
        Start-Sleep -Milliseconds 150
    } while ([datetime]::UtcNow -lt $deadline -and !$browserProcess.HasExited)
    if ($debugPort -notmatch '^\d+$') { throw 'The dev browser did not open its automation endpoint.' }
    Set-Content -LiteralPath $portFile -Value $debugPort -NoNewline
    $endpoint = "http://127.0.0.1:$debugPort"
    $browserControl = (Invoke-RestMethod -Uri "$endpoint/json/version" -TimeoutSec 5).webSocketDebuggerUrl
    Write-Output "Started dev browser ($browserName, profile $profile)."
}

$extensionId = $null
if (Test-Path -LiteralPath $idFile) {
    $cached = ([string](Get-Content -LiteralPath $idFile -TotalCount 1)).Trim()
    if ($cached -match '^[a-p]{32}$' -and (Test-ExtensionId $endpoint $cached)) {
        $extensionId = $cached
        Write-Output "Reusing cached extension ID $extensionId."
    }
}
if (-not $extensionId) {
    try {
        $installed = Invoke-BrowserCommand $browserControl 'Extensions.loadUnpacked' @{ path = $extensionDir }
        if ($installed.id -match '^[a-p]{32}$') { $extensionId = $installed.id }
    } catch { Write-Warning "loadUnpacked did not return an ID ($($_.Exception.Message)). Scanning open targets." }
    if (-not $extensionId) {
        $found = @((Invoke-RestMethod -Uri "$endpoint/json/list" -TimeoutSec 5) |
            ForEach-Object { if ($_.url -match '^chrome-extension://([a-p]{32})/') { $Matches[1] } } |
            Select-Object -Unique)
        if ($found.Count -eq 1 -and (Test-ExtensionId $endpoint $found[0])) { $extensionId = $found[0] }
    }
    if ($extensionId -notmatch '^[a-p]{32}$') {
        throw 'Could not determine the dev extension ID. Remove the extension from the dev profile or re-run with --fresh.'
    }
    Set-Content -LiteralPath $idFile -Value $extensionId -NoNewline
    Write-Output "Loaded unpacked extension $extensionId."
}

$needHost = $true
if ((Test-Path -LiteralPath $hostExe) -and (Test-Path -LiteralPath $manifest)) {
    try {
        $existingManifest = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
        if ($existingManifest.allowed_origins -contains "chrome-extension://$extensionId/") { $needHost = $false }
    } catch { }
}
if ($needHost -and $noBuild) { throw 'Dev relay is missing or stale. Re-run without --no-build.' }
$extraIdArgs = @()
$otherIdFile = Join-Path $devRoot "extension-id-$otherName.txt"
if (Test-Path -LiteralPath $otherIdFile) {
    $otherId = ([string](Get-Content -LiteralPath $otherIdFile -TotalCount 1)).Trim()
    if ($otherId -match '^[a-p]{32}$' -and $otherId -cne $extensionId) { $extraIdArgs += "-p:$otherProperty=$otherId" }
}
if ($needHost) {
    dotnet publish $hostProject -c Release -r $runtimeId --self-contained false -o $hostDir `
        "-p:VaulteeTargetFramework=$target" -p:VaulteeBrowserDevelopmentHost=true "-p:$idProperty=$extensionId" @extraIdArgs
    if ($LASTEXITCODE -ne 0) { throw 'Failed to publish the dev relay.' }
    if (Test-Path -LiteralPath $manifest) { Remove-Item -LiteralPath $manifest -Force }
    & $manifestScript -ExtensionId $extensionId -HostPath $hostExe -ManifestPath $manifest
    Write-Output 'Published dev relay and manifest.'
} else {
    Write-Output 'Reusing published dev relay.'
}

$registryPath = "Software\$vendorKey\NativeMessagingHosts\com.vaultee.browser_dev"
$registry = [Microsoft.Win32.Registry]::CurrentUser
$currentValue = $null
$key = $registry.OpenSubKey($registryPath)
if ($key) { try { $currentValue = $key.GetValue('') -as [string] } finally { $key.Dispose() } }
if ($currentValue -and $currentValue -cne $manifest) {
    throw "A foreign com.vaultee.browser_dev registration exists ($currentValue). Remove it or use a clean Windows profile."
}
$key = $registry.CreateSubKey($registryPath)
try { $key.SetValue('', $manifest, [Microsoft.Win32.RegistryValueKind]::String) }
finally { $key.Dispose() }
Write-Output "Registered dev native host (HKCU\$registryPath)."

$lab = Invoke-RestMethod -Uri "$endpoint/json/new?chrome-extension://$extensionId/lab.html" -Method Put -TimeoutSec 5
Wait-ExtensionPage $lab.webSocketDebuggerUrl $extensionId
Write-Output "Lab page open: chrome-extension://$extensionId/lab.html"

if (-not $noDesktop) {
    if (-not $noBuild) {
        dotnet build $desktopProject -c Release "-p:VaulteeTargetFramework=$target" `
            -p:VaulteeBrowserDevelopmentHost=true "-p:$idProperty=$extensionId" @extraIdArgs
        if ($LASTEXITCODE -ne 0) { throw 'Failed to build the dev desktop.' }
    }
    $desktopDll = Join-Path $desktopProject "bin/Release/$target-windows/Vaultee.dll"
    if (!(Test-Path -LiteralPath $desktopDll)) { throw 'Dev desktop build is missing. Re-run without --no-build.' }
    if (Get-Process Vaultee -ErrorAction SilentlyContinue) {
        Write-Warning 'A Vaultee process is already running. The dev instance is single-instance and will only show "already running" until you close it.'
    }
    Write-Warning 'The dev desktop uses your real vault location %LOCALAPPDATA%\Vaultee. Use a disposable Windows profile for vault experiments.'
    Start-Process -FilePath (Get-Command dotnet).Source -ArgumentList "`"$desktopDll`""
    Write-Output 'Started dev desktop.'
}

if ($wantListener) {
    if (-not $noBuild) {
        dotnet build $listenerProject -c Release "-p:VaulteeTargetFramework=$target"
        if ($LASTEXITCODE -ne 0) { throw 'Failed to build the synthetic listener.' }
    }
    $dll = Join-Path $listenerProject "bin/Release/$target/Vaultee.BrowserProtocol.Tests.dll"
    if (!(Test-Path -LiteralPath $dll)) { throw 'Listener build is missing. Re-run without --no-build.' }
    $page = Invoke-RestMethod -Uri "$endpoint/json/new?chrome-extension://$extensionId/lab.html" -Method Put -TimeoutSec 5
    try {
        Wait-ExtensionPage $page.webSocketDebuggerUrl $extensionId
        $deadline = [datetime]::UtcNow.AddSeconds(10)
        do {
            $peerIdentity = Read-PageValue $page.webSocketDebuggerUrl "JSON.stringify({profile:document.getElementById('profile')?.value,point:document.getElementById('public')?.value})" | ConvertFrom-Json
            if ($peerIdentity.profile -match '^[A-Za-z0-9_-]{22}$' -and $peerIdentity.point -match '^[A-Za-z0-9_-]{87}$') { break }
            Start-Sleep -Milliseconds 100
        } while ([datetime]::UtcNow -lt $deadline)
        if ($peerIdentity.profile -notmatch '^[A-Za-z0-9_-]{22}$' -or $peerIdentity.point -notmatch '^[A-Za-z0-9_-]{87}$') {
            throw 'The extension did not generate a synthetic identity.'
        }
        $startInfo = [Diagnostics.ProcessStartInfo]::new((Get-Command dotnet).Source,
            ('"{0}" --listen-status {1} {2} {3}' -f $dll, $extensionId, $peerIdentity.profile, $peerIdentity.point))
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardOutput = $true
        $listener = [Diagnostics.Process]::Start($startInfo)
        try {
            if ((Read-ListenerLine $listener) -ne 'Synthetic desktop public pin:') { throw 'The synthetic listener did not open the pipe.' }
            $pin = Read-ListenerLine $listener
            if ($pin -notmatch '^[A-Za-z0-9_-]{87}$') { throw 'The synthetic listener did not supply a valid public pin.' }
            Read-PageValue $page.webSocketDebuggerUrl "document.getElementById('pin').value='$pin'; document.getElementById('status-form').requestSubmit(); true" | Out-Null
            $deadline = [datetime]::UtcNow.AddSeconds(12)
            do {
                $status = Read-PageValue $page.webSocketDebuggerUrl "document.getElementById('result').textContent"
                if ($status -match 'received|failed|disconnected') { break }
                Start-Sleep -Milliseconds 100
            } while ([datetime]::UtcNow -lt $deadline)
            Write-Output "Synthetic status result: $status"
            if ($status -ne 'Authenticated synthetic status received.') { throw 'Synthetic status check did not succeed.' }
        } finally {
            try { if (!$listener.HasExited) { $listener.Kill() } } catch { }
            $listener.Dispose()
        }
    } finally {
        try { Invoke-RestMethod -Uri "$endpoint/json/close/$($page.id)" -TimeoutSec 5 | Out-Null } catch { }
    }
}

$targetArg = if ($target -eq 'net8.0') { '' } else { " -p:VaulteeTargetFramework=$target" }
Write-Output ''
Write-Output 'Dev lab ready.'
Write-Output "  Browser:    $browserName ($browserExe)"
Write-Output "  Profile:    $profile"
Write-Output "  Extension:  $extensionId"
Write-Output "  Relay:      $hostExe"
Write-Output "  Manifest:   $manifest"
Write-Output "  Registry:   HKCU\$registryPath"
Write-Output "  Lab page:   chrome-extension://$extensionId/lab.html"
Write-Output ''
Write-Output 'Next steps:'
if ($wantListener) {
    Write-Output '  Status:  synthetic check passed (see result above).'
} else {
    Write-Output "  Status:  dotnet run --project CLIENT/tests/Vaultee.BrowserProtocol.Tests -c Release$targetArg -- --listen-status $extensionId <profile> <point>"
    Write-Output '           (profile/point from the lab page; paste the printed pin back and Check status)'
}
Write-Output '  Pairing: Settings > Browser integration > Create pairing code (needs TPM test machine).'
Write-Output '  Iterate: edit prototype JS, reload the extension, retest; re-run run.bat after C# edits.'
Write-Output '  Clean:   run.bat --clean'
Write-Output '  Note:    the synthetic listener and desktop "Listen for browser" share the dev pipe; run one at a time.'
