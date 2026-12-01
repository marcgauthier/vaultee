# Build a narrowly scoped supplemental audit policy from reviewed binaries.
# This script generates policy only. It NEVER installs or activates it.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ReviewedReleaseDirectory,
    [Parameter(Mandatory)][string]$OutputPolicy,
    [Parameter(Mandatory)][guid]$BasePolicyId
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows administrator policy-authoring workstation required.' }
Import-Module ConfigCI
$items = @(Get-ChildItem -LiteralPath $ReviewedReleaseDirectory -File | Where-Object { $_.Extension -in @('.exe','.dll') })
if ($items.Count -eq 0) { throw 'No reviewed binaries found.' }
foreach ($item in $items) { if ((Get-AuthenticodeSignature $item.FullName).Status -ne 'Valid') { throw "Unsigned/untrusted binary: $($item.Name)" } }
# The input directory must contain only the reviewed signed release.
New-CIPolicy -FilePath $OutputPolicy -ScanPath $ReviewedReleaseDirectory -Level FilePublisher -Fallback Hash -UserPEs
Set-CIPolicyIdInfo -FilePath $OutputPolicy -PolicyName 'Vaultee reviewed release supplement' -SupplementsBasePolicyID $BasePolicyId
Write-Output 'Policy generated only. Validate against the organization audit base policy before deployment.'
