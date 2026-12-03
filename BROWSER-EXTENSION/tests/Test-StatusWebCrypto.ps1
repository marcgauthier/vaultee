param(
    [Parameter(Mandatory)] [string] $BrowserPath,
    [ValidateSet('net8.0', 'net10.0')] [string] $Target = 'net8.0'
)

$ErrorActionPreference = 'Stop'
$browser = (Resolve-Path -LiteralPath $BrowserPath).ProviderPath
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).ProviderPath
$project = Join-Path $repo 'CLIENT/tests/Vaultee.BrowserProtocol.Tests'
dotnet build $project -c Release "-p:VaulteeTargetFramework=$Target"
if ($LASTEXITCODE -ne 0) { throw 'Failed to build the synthetic fixture generator.' }

$fixture = dotnet (Join-Path $project "bin/Release/$Target/Vaultee.BrowserProtocol.Tests.dll") --webcrypto-fixture
if ($LASTEXITCODE -ne 0 -or @($fixture).Count -ne 1) { throw 'Failed to generate the fixture.' }

$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$tempName = 'vaultee-status-webcrypto-' + [Guid]::NewGuid().ToString('N')
$testRoot = Join-Path $tempBase $tempName
New-Item -ItemType Directory -Path $testRoot | Out-Null
try {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'status-webcrypto.html') -Destination $testRoot
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'status-webcrypto.js') -Destination $testRoot
    [IO.File]::WriteAllText((Join-Path $testRoot 'fixture.js'), "globalThis.vaulteeSyntheticFixture = $fixture;")
    $fixture = $null
    $vectors = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'origin-vectors.json'))
    $originPath = Join-Path $repo 'BROWSER-EXTENSION/prototype/browser-origin.js'
    $originModule = [Convert]::ToBase64String([IO.File]::ReadAllBytes($originPath))
    $loginPath = Join-Path $repo 'BROWSER-EXTENSION/prototype/login-target.js'
    $loginModule = [Convert]::ToBase64String([IO.File]::ReadAllBytes($loginPath))
    $lookupPath = Join-Path $repo 'BROWSER-EXTENSION/prototype/login-lookup-wire.js'
    $lookupModule = [Convert]::ToBase64String([IO.File]::ReadAllBytes($lookupPath))
    $commandPath = Join-Path $repo 'BROWSER-EXTENSION/prototype/phase3-wire.js'
    $commandModule = [Convert]::ToBase64String([IO.File]::ReadAllBytes($commandPath))
    [IO.File]::AppendAllText((Join-Path $testRoot 'fixture.js'),
        "`nglobalThis.originVectors = $vectors;`nglobalThis.originModule = 'data:text/javascript;base64,$originModule';`nglobalThis.loginModule = 'data:text/javascript;base64,$loginModule';`nglobalThis.lookupModule = 'data:text/javascript;base64,$lookupModule';`nglobalThis.commandModule = 'data:text/javascript;base64,$commandModule';")

    $page = [Uri]::new((Join-Path $testRoot 'status-webcrypto.html')).AbsoluteUri
    $profile = Join-Path $testRoot 'profile'
    $browserArgs = @('--headless=new', '--disable-background-networking', '--no-first-run', '--no-default-browser-check',
        '--dump-dom', '--virtual-time-budget=10000', "--user-data-dir=`"$profile`"", $page)
    $startInfo = [Diagnostics.ProcessStartInfo]::new($browser, ($browserArgs -join ' '))
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($startInfo)
    try {
        $standardOutput = $process.StandardOutput.ReadToEndAsync()
        $standardError = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            $process.Kill()
            $process.WaitForExit()
            throw 'Browser test timed out.'
        }
        if (-not $standardOutput.Wait(5000) -or -not $standardError.Wait(5000)) {
            throw 'Browser test output did not close.'
        }
        $dom = $standardOutput.Result
        $result = [regex]::Match($dom, '<output id="result"[^>]*>([A-Z]+)</output>').Groups[1].Value
        if ($process.ExitCode -ne 0 -or $result -ne 'PASS') {
            $reason = [regex]::Match($dom, 'data-reason="([^"]{1,120})"').Groups[1].Value
            throw "Browser fixture exit $($process.ExitCode), result '$result', reason '$reason', DOM length $($dom.Length)."
        }
    }
    finally { $process.Dispose() }
    $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($browser).ProductVersion
    Write-Output "PASS $([IO.Path]::GetFileName($browser)) $version with $Target protocol, origin, and form fixtures"
}
finally {
    $resolved = (Resolve-Path -LiteralPath $testRoot).ProviderPath
    if ([IO.Path]::GetDirectoryName($resolved) -ne $tempBase.TrimEnd('\') -or
        [IO.Path]::GetFileName($resolved) -ne $tempName -or
        ((Get-Item -LiteralPath $resolved).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected test directory. Cleanup aborted.'
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
