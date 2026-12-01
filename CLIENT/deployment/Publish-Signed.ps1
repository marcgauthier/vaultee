[CmdletBinding(DefaultParameterSetName = 'PublishAndSign')]
param(
    [Parameter(ParameterSetName = 'SignExisting', Mandatory)]
    [string]$ExecutablePath,

    [Parameter(ParameterSetName = 'PublishAndSign')]
    [string]$OutputDirectory = '',

    [Parameter(ParameterSetName = 'PublishAndSign')]
    [ValidateSet('win-x64', 'win-arm64')]
    [string]$Runtime = 'win-x64',

    [Parameter(ParameterSetName = 'PublishAndSign')]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$ExpectedVersion = '1.0.0',

    [Parameter(ParameterSetName = 'PublishAndSign')]
    [ValidateSet('net8.0', 'net10.0')]
    [string]$TargetFramework = 'net8.0',

    [string]$MetadataPath = $env:VAULTEE_AZURE_SIGNING_METADATA,
    [string]$DlibPath = $env:VAULTEE_AZURE_SIGNING_DLIB,
    [string]$SignToolPath = $env:VAULTEE_SIGNTOOL_PATH,
    [uri]$TimestampServer = [uri]'http://timestamp.acs.microsoft.com'
)

$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT') {
    throw 'Azure Artifact Signing must run on Windows.'
}
if ($TimestampServer.Scheme -notin @('http', 'https')) {
    throw 'Timestamp server must use HTTP or HTTPS.'
}

function Resolve-SignToolPath {
    param([string]$Explicit)
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) {
        $resolved = [System.IO.Path]::GetFullPath($Explicit)
        if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
            throw "signtool.exe not found at '$resolved'."
        }
        return $resolved
    }
    $onPath = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }

    $kitPattern = 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe'
    $kits = Get-ChildItem -Path $kitPattern -ErrorAction SilentlyContinue | Sort-Object FullName -Descending
    if ($kits) { return $kits[0].FullName }

    throw 'signtool.exe not found. Install the Windows 10/11 SDK or set -SignToolPath / VAULTEE_SIGNTOOL_PATH.'
}

function Resolve-DlibPath {
    param([string]$Explicit)
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) {
        $resolved = [System.IO.Path]::GetFullPath($Explicit)
        if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
            throw "Azure.CodeSigning.Dlib.dll not found at '$resolved'."
        }
        return $resolved
    }

    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'Microsoft\TrustedSigning\Azure.CodeSigning.Dlib.dll'),
        (Join-Path $env:USERPROFILE '.nuget\packages\microsoft.trusted.signing.client\*\bin\x64\Azure.CodeSigning.Dlib.dll')
    )
    foreach ($pattern in $candidates) {
        $found = Get-ChildItem -Path $pattern -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
        if ($found) { return $found.FullName }
    }

    throw 'Azure.CodeSigning.Dlib.dll not found. Set -DlibPath or VAULTEE_AZURE_SIGNING_DLIB to the Microsoft Trusted Signing Client x64 Azure.CodeSigning.Dlib.dll path.'
}

function Resolve-MetadataPath {
    param([string]$Explicit)
    if ([string]::IsNullOrWhiteSpace($Explicit)) {
        throw 'Azure Artifact Signing metadata JSON path is required. Pass -MetadataPath or set VAULTEE_AZURE_SIGNING_METADATA.'
    }
    $resolved = [System.IO.Path]::GetFullPath($Explicit)
    if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
        throw "Azure Artifact Signing metadata file not found at '$resolved'."
    }
    $meta = Get-Content -LiteralPath $resolved -Raw | ConvertFrom-Json
    if ([string]::IsNullOrWhiteSpace($meta.Endpoint) -or
        [string]::IsNullOrWhiteSpace($meta.CodeSigningAccountName) -or
        [string]::IsNullOrWhiteSpace($meta.CertificateProfileName)) {
        throw "Metadata file '$resolved' must specify Endpoint, CodeSigningAccountName, and CertificateProfileName."
    }
    $endpointUri = [uri]$meta.Endpoint
    if ($endpointUri.Scheme -ne 'https') {
        throw 'Azure Artifact Signing Endpoint must use HTTPS.'
    }
    return $resolved
}

function Invoke-AzureSignAndVerify {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$SignTool,
        [Parameter(Mandatory)][string]$Dlib,
        [Parameter(Mandatory)][string]$Metadata,
        [Parameter(Mandatory)][uri]$Timestamp
    )
    $item = Get-Item -LiteralPath $FilePath -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing to sign non-regular file '$FilePath'."
    }

    & $SignTool sign /v /fd SHA256 /tr $Timestamp.AbsoluteUri /td SHA256 /dlib $Dlib /dmdf $Metadata $item.FullName
    if ($LASTEXITCODE -ne 0) {
        throw "Azure Artifact Signing failed for '$($item.FullName)' (signtool exit code $LASTEXITCODE)."
    }

    $signature = Get-AuthenticodeSignature -LiteralPath $item.FullName
    if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or $null -eq $signature.TimeStamperCertificate) {
        throw "Signature or timestamp verification failed for '$($item.FullName)' (Status=$($signature.Status))."
    }

    $hash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
    $productVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($item.FullName).ProductVersion
    return [pscustomobject]@{
        Executable     = $item.FullName
        ProductVersion = $productVersion
        Signer         = $signature.SignerCertificate.Subject
        Thumbprint     = $signature.SignerCertificate.Thumbprint
        TimeStamper    = $signature.TimeStamperCertificate.Subject
        SHA256         = $hash
    }
}

$resolvedSignTool = Resolve-SignToolPath -Explicit $SignToolPath
$resolvedDlib = Resolve-DlibPath -Explicit $DlibPath
$resolvedMetadata = Resolve-MetadataPath -Explicit $MetadataPath

if ($PSCmdlet.ParameterSetName -eq 'SignExisting') {
    $targetExe = [System.IO.Path]::GetFullPath($ExecutablePath)
    if (-not (Test-Path -LiteralPath $targetExe -PathType Leaf)) {
        throw "Executable not found at '$targetExe'."
    }
    return Invoke-AzureSignAndVerify -FilePath $targetExe -SignTool $resolvedSignTool -Dlib $resolvedDlib -Metadata $resolvedMetadata -Timestamp $TimestampServer
}

$project = Join-Path $PSScriptRoot '../src/Vaultee/Vaultee.csproj'
$artifacts = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "../../obj/vaultee-signed-publish/$TargetFramework/$Runtime"))
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $PSScriptRoot '../dist'
}
$destination = [System.IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $destination) {
    throw 'Choose a new output directory; existing releases are never overwritten.'
}
$parent = Split-Path -Parent $destination
[System.IO.Directory]::CreateDirectory($parent) | Out-Null
$releaseStaging = [System.IO.Path]::GetFullPath((Join-Path $parent ('.vaultee-sign-' + [guid]::NewGuid().ToString('N'))))
[System.IO.Directory]::CreateDirectory($releaseStaging) | Out-Null

try {
    dotnet publish $project -c Release -r $Runtime --self-contained false --artifacts-path $artifacts "-p:VaulteeTargetFramework=$TargetFramework" -p:PublishSingleFile=true -p:CopyOutputSymbolsToPublishDirectory=false -p:DebugType=none -o $releaseStaging
    if ($LASTEXITCODE -ne 0) { throw 'Publish failed.' }

    $entries = @(Get-ChildItem -LiteralPath $releaseStaging -Force)
    if ($entries.Count -ne 1 -or $entries[0].PSIsContainer -or
        $entries[0].Name -cne 'Vaultee.exe' -or ($entries[0].Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected exactly one regular file named Vaultee.exe in the release.'
    }

    $exe = $entries[0].FullName
    $productVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($exe).ProductVersion
    if (($productVersion -split '\+', 2)[0] -ne $ExpectedVersion) {
        throw "Expected Vaultee product version $ExpectedVersion (found $productVersion)."
    }

    $signed = Invoke-AzureSignAndVerify -FilePath $exe -SignTool $resolvedSignTool -Dlib $resolvedDlib -Metadata $resolvedMetadata -Timestamp $TimestampServer
    [System.IO.Directory]::Move($releaseStaging, $destination)
    [pscustomobject]@{
        Executable      = Join-Path $destination 'Vaultee.exe'
        ProductVersion  = $signed.ProductVersion
        Runtime         = $Runtime
        TargetFramework = "$TargetFramework-windows"
        Signer          = $signed.Signer
        Thumbprint      = $signed.Thumbprint
        TimeStamper     = $signed.TimeStamper
        SHA256          = $signed.SHA256
    }
}
finally {
    if (Test-Path -LiteralPath $releaseStaging) {
        $stagingItem = Get-Item -LiteralPath $releaseStaging -Force
        if ($stagingItem.FullName -eq $releaseStaging -and $stagingItem.PSIsContainer -and
            -not ($stagingItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Remove-Item -LiteralPath $releaseStaging -Recurse -Force
        }
    }
}
