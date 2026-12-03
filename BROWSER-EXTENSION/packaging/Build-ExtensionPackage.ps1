param(
    [Parameter(Mandatory)] [ValidateSet('chrome', 'edge')] [string] $Browser,
    [Parameter(Mandatory)] [string] $OutDir,
    [string] $Name = 'Vaultee',
    [string] $Description = 'Fill logins from your local Vaultee vault. No accounts, no telemetry.',
    [string] $Version = ''
)

# Reproducible, local-source extension packaging. Vanilla JS + Web Crypto
# only: no build step, no npm, no remote content. Firefox is intentionally
# unsupported (its native-messaging ID encoding needs a reviewed decision).
# Store submission itself is a separate explicitly authorized release action.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).ProviderPath
$source = Join-Path $repo 'BROWSER-EXTENSION/prototype'

$manifest = Get-Content -LiteralPath (Join-Path $source 'manifest.json') -Raw | ConvertFrom-Json
if ($manifest.manifest_version -ne 3) { throw 'Extension must be Manifest V3.' }
$allowedPermissions = @('nativeMessaging', 'activeTab', 'scripting', 'contextMenus')
foreach ($permission in $manifest.permissions) {
    if ($permission -notin $allowedPermissions) { throw "Unexpected permission: $permission." }
}
$expectedCsp = "script-src 'self'; object-src 'none'"
if ($manifest.content_security_policy.extension_pages -cne $expectedCsp) { throw 'Content security policy weakened.' }
if ($manifest.incognito -cne 'not_allowed') { throw 'Incognito behavior changed.' }

$patterns = @('\beval\s*\(', 'new\s+Function\s*\(', '\bfetch\s*\(', 'XMLHttpRequest', '"[^"]*//[a-z][^"]*"', 'https?://[a-z0-9]')
foreach ($file in Get-ChildItem -LiteralPath $source -Filter '*.js' -File) {
    $lines = [IO.File]::ReadAllLines($file.FullName) | Where-Object { $_ -notmatch '^\s*//' }
    foreach ($line in $lines) {
        foreach ($pattern in $patterns) {
            if ($line -match $pattern) { throw "$($file.Name) may contain remote or dynamic code ($pattern): $line" }
        }
    }
}
# The single https:// string constructor in browser-origin.js is the scheme
# label for canonical origins, not a remote reference; allow exactly it.
$originText = [IO.File]::ReadAllText((Join-Path $source 'browser-origin.js'))
if (([regex]::Matches($originText, 'https?://')).Count -ne 1 -or $originText -notmatch '"https://"\s*\+') {
    throw 'Unexpected remote reference in browser-origin.js.'
}

if ($Version -eq '') { $Version = $manifest.version }
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Version must be major.minor.patch: $Version." }

$stage = Join-Path ([IO.Path]::GetTempPath()) ('vaultee-ext-' + [Guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $stage | Out-Null
    Copy-Item -Path (Join-Path $source '*') -Destination $stage -Recurse -Exclude @('New-StatusLabManifest.ps1')
    $staged = Get-Content -LiteralPath (Join-Path $stage 'manifest.json') -Raw | ConvertFrom-Json
    $staged.name = $Name
    $staged.description = $Description
    $staged.version = $Version
    Set-Content -LiteralPath (Join-Path $stage 'manifest.json') -Value ($staged | ConvertTo-Json -Depth 10) -NoNewline
    if (!(Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
    $zip = Join-Path $OutDir "Vaultee-$Browser-$Version.zip"
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath "$zip.sha256" -Value "$hash  $([IO.Path]::GetFileName($zip))" -NoNewline
    Write-Output "PACKAGED $zip"
    Write-Output "SHA256 $hash"
} finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
