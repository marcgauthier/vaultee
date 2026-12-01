[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CertificateThumbprint,
    [Parameter(Mandatory)][uri]$TimestampServer,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '../dist'),
    [ValidateSet('win-x64','win-arm64')][string]$Runtime = 'win-x64'
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Signing must run on Windows.' }
$certificate = Get-Item -LiteralPath "Cert:\CurrentUser\My\$CertificateThumbprint"
if (-not $certificate.HasPrivateKey -or $certificate.NotAfter -lt (Get-Date) -or $certificate.NotBefore -gt (Get-Date)) { throw 'A currently valid code-signing certificate with accessible private key is required.' }
if (-not ($certificate.EnhancedKeyUsageList.ObjectId.Value -contains '1.3.6.1.5.5.7.3.3')) { throw 'Certificate must permit Code Signing.' }
if ($TimestampServer.Scheme -notin @('http','https')) { throw 'Timestamp server must use HTTP(S).' }
$project = Join-Path $PSScriptRoot '../src/Vaultee/Vaultee.csproj'
$destination = [System.IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $destination) { throw 'Choose a new output directory; existing releases are never overwritten.' }
$parent = Split-Path -Parent $destination
[System.IO.Directory]::CreateDirectory($parent) | Out-Null
$releaseStaging = Join-Path $parent ('.vaultee-sign-' + [guid]::NewGuid().ToString('N'))
[System.IO.Directory]::CreateDirectory($releaseStaging) | Out-Null
try {
    dotnet publish $project -c Release -r $Runtime --self-contained false -p:PublishSingleFile=true -p:CopyOutputSymbolsToPublishDirectory=false -p:DebugType=none -o $releaseStaging
    if ($LASTEXITCODE -ne 0) { throw 'Publish failed.' }
    $unexpectedDlls = @(Get-ChildItem -LiteralPath $releaseStaging -File -Recurse -Filter '*.dll')
    if ($unexpectedDlls.Count -gt 0) { throw 'Single-file publish must not emit loose DLL files.' }
    $files = @(Get-ChildItem -LiteralPath $releaseStaging -File -Recurse | Where-Object { $_.Extension -in @('.exe','.dll') })
    if ($files.Count -eq 0) { throw 'No binaries to sign.' }
    foreach ($file in $files) {
        $result = Set-AuthenticodeSignature -FilePath $file.FullName -Certificate $certificate -HashAlgorithm SHA256 -TimestampServer $TimestampServer.AbsoluteUri
        if ($result.Status -ne 'Valid' -or $null -eq $result.TimeStamperCertificate) { throw "Signing/timestamp failed: $($file.Name)" }
    }
    foreach ($file in $files) {
        $signature = Get-AuthenticodeSignature -FilePath $file.FullName
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint -or $null -eq $signature.TimeStamperCertificate) { throw "Verification failed: $($file.Name)" }
    }
    Move-Item -LiteralPath $releaseStaging -Destination $destination
    Write-Output 'Publish, signing and timestamp verification succeeded. Distribute only this completed output.'
}
finally {
    if (Test-Path -LiteralPath $releaseStaging) { Remove-Item -LiteralPath $releaseStaging -Recurse -Force }
}
