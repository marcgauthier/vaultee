param(
    [Parameter(Mandatory)] [ValidatePattern('^[a-p]{32}$')] [string] $ExtensionId,
    [Parameter(Mandatory)] [string] $HostPath,
    [Parameter(Mandatory)] [string] $ManifestPath
)

$ErrorActionPreference = 'Stop'
$hostFile = Get-Item -LiteralPath $HostPath
if ($hostFile.PSIsContainer -or $hostFile.Name -ne 'Vaultee.BrowserHost.exe' -or
    $hostFile.FullName -notmatch '^[a-zA-Z]:\\' -or ($hostFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Select a local Vaultee.BrowserHost.exe development build.'
}

$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ManifestPath)
$manifest = [ordered]@{
    name = 'com.vaultee.browser_dev'
    description = 'Vaultee synthetic status lab relay'
    path = $hostFile.FullName
    type = 'stdio'
    allowed_origins = @("chrome-extension://$ExtensionId/")
} | ConvertTo-Json

# Create only. Avoid replacing an existing development or production manifest.
$file = [IO.File]::Open($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try {
    $content = [Text.UTF8Encoding]::new($false).GetBytes($manifest)
    $file.Write($content, 0, $content.Length)
}
finally { $file.Dispose() }
