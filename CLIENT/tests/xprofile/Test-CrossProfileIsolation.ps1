#Requires -RunAsAdministrator
# Native cross-profile DPAPI isolation test: user A enrolls a real TPM
# vault, user B must fail to open a copy of it (DPAPI refusal) yet still
# import an authorized portable export. Requires a TPM 2.0 host.
#   powershell -ExecutionPolicy Bypass -File Test-CrossProfileIsolation.ps1
param([switch]$KeepUsers, [switch]$KeepArtifacts, [string]$TestExe = '')

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\RunAs.ps1"
$repo = Split-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) -Parent
$buildOutDir = ''
if ($TestExe -eq '') {
    $buildOutDir = Join-Path 'C:\temp' ('xprofile-bin-' + [Guid]::NewGuid().ToString('N'))
}
$tpm = Get-Tpm
if (-not ($tpm.TpmPresent -and $tpm.TpmReady)) { throw 'Host TPM 2.0 is not present and ready.' }

$userA = 'vaulteeA-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$userB = 'vaulteeB-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$users = @($userA, $userB)
$creds = @{}
try {
    Remove-XProfileUser 'vaulteeA-'
    Remove-XProfileUser 'vaulteeB-'
    Get-ChildItem C:\temp -Directory | Where-Object { $_.Name -like 'xprofile-*' } | ForEach-Object { Remove-Item $_.FullName -Recurse -Force }
    if ($buildOutDir -ne '') {
        Write-Host 'Building Windows tests...'
        dotnet build "$repo\CLIENT\tests\Vaultee.Windows.Tests\Vaultee.Windows.Tests.csproj" -c Release --nologo -v q -o $buildOutDir
        if (-not $?) { throw 'Test build failed.' }
        $TestExe = Join-Path $buildOutDir 'Vaultee.Windows.Tests.exe'
        & icacls $buildOutDir /grant 'Users:(OI)(CI)RX' /q | Out-Null
    }
    foreach ($u in $users) {
        $pw = New-XProfilePassword
        $creds[$u] = $pw
        New-XProfileUser -User $u -Password $pw
    }

    $stage = Join-Path 'C:\temp' ('xprofile-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory $stage | Out-Null
    & icacls $stage /grant 'Users:(OI)(CI)F' /q | Out-Null
    $dirA = "C:\Users\$userA\AppData\Local\Vaultee"
    $dirB = "C:\Users\$userB\AppData\Local\Vaultee"

    function Invoke-Probe([string]$user, [string]$filter, [hashtable]$env, [string]$label, [string]$marker, [switch]$ShowContent) {
        $fullEnv = @{ VAULTEE_TEST_FILTER = $filter } + $env
        $code = Invoke-AsUser -User $user -Password $creds[$user] -ExePath $TestExe -WorkDir $stage -Env $fullEnv
        if ($code -ne 0) {
            $err = Join-Path $stage ($label + '.error')
            if (Test-Path $err) { Write-Host "--- $label error:"; Get-Content $err | Select-Object -First 12 | ForEach-Object { Write-Host $_ } }
            throw "$label failed (exit $code)."
        }
        $markerPath = Join-Path $stage $marker
        if (-not (Test-Path $markerPath)) { throw "$label exited 0 but left no $marker." }
        if ($ShowContent) { Write-Host "--- ${label}: $((Get-Content $markerPath -Raw).Trim())" }
        else { Write-Host "--- ${label}: marker $marker present." }
    }

    Write-Host '=== Phase 1: setup vault as A ==='
    Invoke-Probe $userA 'xprofile/setup-vault' @{ VAULTEE_XPROFILE_ROLE = 'A'; VAULTEE_XPROFILE_DIR = $dirA; VAULTEE_XPROFILE_STAGE = $stage } 'setup-A' 'secrets.json'
    foreach ($need in @('profile-a.vaultee', 'signer.cer')) {
        if (-not (Test-Path (Join-Path $stage $need))) { throw "Setup did not stage $need." }
    }

    Write-Host '=== Phase 2: B must fail to open the copy (DPAPI) ==='
    if (Test-Path $dirB) { Remove-Item $dirB -Recurse -Force }
    Copy-Item $dirA $dirB -Recurse
    Invoke-Probe $userB 'xprofile/negative-open' @{ VAULTEE_XPROFILE_ROLE = 'B'; VAULTEE_XPROFILE_DIR = $dirB; VAULTEE_XPROFILE_STAGE = $stage } 'negative-B' 'negative-B.done' -ShowContent

    Write-Host '=== Phase 3: B imports the authorized export (positive control) ==='
    Remove-Item $dirB -Recurse -Force
    Invoke-Probe $userB 'xprofile/positive-import' @{ VAULTEE_XPROFILE_ROLE = 'B'; VAULTEE_XPROFILE_DIR = $dirB; VAULTEE_XPROFILE_STAGE = $stage } 'positive-B' 'positive-B.done'

    Write-Host ''
    Write-Host 'VERDICT: cross-profile isolation holds (B refused on the copy, B recovered via export).'
} finally {
    if ($KeepUsers -or $KeepArtifacts) {
        Write-Host "VAULTDIR:$dirA"
        Write-Host "STAGE:$stage"
        Write-Host "Kept users $userA/$userB and stage $stage for inspection (stage holds test secrets; delete it)."
    } else {
        Remove-XProfileUser 'vaulteeA-'
        Remove-XProfileUser 'vaulteeB-'
        if ($stage -and (Test-Path $stage)) { Remove-Item $stage -Recurse -Force }
        if ($buildOutDir -and (Test-Path $buildOutDir)) { Remove-Item $buildOutDir -Recurse -Force }
    }
}
