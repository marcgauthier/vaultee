#Requires -RunAsAdministrator
# QEMU cross-profile DPAPI isolation test: brings up the Windows 11 guest,
# stages a host-produced vault, and proves guest profiles cannot open it.
# Reuses the native driver for host-side vault production, then drives the
# guest over a host-only HTTP channel (guest polls 10.0.2.2).
#   powershell -ExecutionPolicy Bypass -File Start-VmCrossProfileTest.ps1
param(
    [string]$VmDir = 'C:\temp\vaultee-vm',
    [int]$Port = 48123,
    [int]$InstallTimeoutMin = 90,
    [int]$TaskTimeoutMin = 15
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) -Parent
. "$PSScriptRoot\RunAs.ps1"
$hostStage = ''
$hostUsersKept = $false

if (-not (Test-Path "$VmDir\scripts\Start-VaulteeVm.ps1")) { throw "VM scaffold missing at $VmDir." }
$iso = @(Get-ChildItem "$VmDir\iso\*.iso", 'C:\temp\*.iso' -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch 'virtio' })
$installedMarker = Join-Path $VmDir 'images\.installed'
$needInstall = -not (Test-Path $installedMarker)
if ($needInstall -and $iso.Count -eq 0) { throw 'Put the Windows 11 ISO in C:\temp\vaultee-vm\iso first.' }

$shared = [hashtable]::Synchronized(@{
    Queue = New-Object System.Collections.Queue
    Results = @{}
    Beacon = $null
    Running = $true
})

$listenerScript = {
    param($shared, $prefix)
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add($prefix)
    $listener.Start()
    try {
        while ($shared.Running) {
            try { $ctx = $listener.GetContext() }
            catch { break }
            try {
                $shared.Beacon = Get-Date
                $response = @{ action = 'wait' }
                if ($ctx.Request.Url.AbsolutePath -eq '/next') {
                    if ($shared.Queue.Count -gt 0) {
                        $job = $null
                        [System.Threading.Monitor]::Enter($shared.Queue)
                        try { if ($shared.Queue.Count -gt 0) { $job = $shared.Queue.Dequeue() } } finally { [System.Threading.Monitor]::Exit($shared.Queue) }
                        if ($job) { $response = $job }
                    }
                } elseif ($ctx.Request.Url.AbsolutePath -eq '/result' -and $ctx.Request.HttpMethod -eq 'POST') {
                    $reader = New-Object System.IO.StreamReader($ctx.Request.InputStream)
                    $body = $reader.ReadToEnd() | ConvertFrom-Json
                    $shared.Results[$body.id] = $body
                    $response = @{ accepted = $true }
                }
                $bytes = [Text.Encoding]::UTF8.GetBytes(($response | ConvertTo-Json -Compress -Depth 8))
                $ctx.Response.ContentType = 'application/json'
                $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
            } finally {
                $ctx.Response.Close()
            }
        }
    } finally {
        $listener.Stop()
    }
}

$jobId = 0
$qemuJob = $null
try {
    Write-Host '=== Stage 0: host vault production (native driver, artifacts kept) ==='
    $nativeOut = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\Test-CrossProfileIsolation.ps1" -KeepArtifacts 2>&1 | Out-String
    $nativeCode = $LASTEXITCODE
    Write-Host ($nativeOut | Select-Object -Last 12)
    if ($nativeCode -ne 0) { throw "Native leg failed (exit $nativeCode); aborting VM leg." }
    $vaultDir = ([regex]::Match($nativeOut, '(?m)^VAULTDIR:(.*)$').Groups[1].Value).Trim()
    $stage = ([regex]::Match($nativeOut, '(?m)^STAGE:(.*)$').Groups[1].Value).Trim()
    if (-not $vaultDir -or -not (Test-Path $vaultDir)) { throw 'Native leg did not report a vault dir.' }
    $hostStage = $stage
    $hostUsersKept = $true

    Write-Host '=== Stage 1: stage guest share ==='
    $gx = Join-Path $VmDir 'share\xprofile'
    New-Item -ItemType Directory "$gx\bin", "$gx\incoming" -Force | Out-Null
    Copy-Item "$PSScriptRoot\RunAs.ps1", "$PSScriptRoot\GuestTask.ps1", "$PSScriptRoot\VmAgent.ps1" $gx -Force
    New-Item -ItemType Directory "$gx\incoming\vault-A" -Force | Out-Null
    Copy-Item (Join-Path $vaultDir '*') "$gx\incoming\vault-A" -Recurse -Force
    Copy-Item "$repo\CLIENT\deployment\Test-CurrentUserDpapi.ps1" $gx -Force
    $built = Get-ChildItem "$repo\CLIENT\tests\Vaultee.Windows.Tests\bin\Release\net8.0-windows\Vaultee.Windows.Tests.exe" | Select-Object -ExpandProperty DirectoryName
    Copy-Item "$built\*" "$gx\bin" -Recurse -Force
    New-Item -ItemType Directory "$gx\incoming\vault-A" -Force | Out-Null
    Copy-Item (Join-Path $vaultDir '*') "$gx\incoming\vault-A" -Recurse -Force

    Write-Host '=== Stage 2: start HTTP channel ==='
    $rs = [powershell]::Create().AddScript($listenerScript).AddArgument($shared).AddArgument("http://127.0.0.1:$Port/")
    $async = $rs.BeginInvoke()
    function Wait-Beacon([int]$minutes, [string]$why) {
        $deadline = (Get-Date).AddMinutes($minutes)
        while (-not $shared.Beacon) {
            if ((Get-Date) -gt $deadline) { throw "Timed out waiting for guest agent ($why)." }
            Start-Sleep -Seconds 10
        }
        Write-Host "Guest agent beacon heard ($why)."
    }
    function Invoke-GuestTask([string]$task, [hashtable]$args, [string]$label) {
        $script:jobId++
        $id = "job$script:jobId"
        $job = @{ action = 'run-task'; id = $id; task = $task; args = $args }
        [System.Threading.Monitor]::Enter($shared.Queue)
        try { $shared.Queue.Enqueue($job) } finally { [System.Threading.Monitor]::Exit($shared.Queue) }
        $deadline = (Get-Date).AddMinutes($TaskTimeoutMin)
        while (-not $shared.Results.ContainsKey($id)) {
            if ((Get-Date) -gt $deadline) { throw "Timed out waiting for guest task $label." }
            Start-Sleep -Seconds 5
        }
        $result = $shared.Results[$id]
        Write-Host "--- $label : ok=$($result.ok)"
        Write-Host ($result.output | Out-String)
        if (-not $result.ok) { throw "Guest task $label failed: $($result.detail)" }
        return $result.output | ConvertFrom-Json
    }

    Write-Host '=== Stage 3: ensure guest running ==='
    $qemuJob = Start-Job -ScriptBlock {
        param($VmDir, $DoInstall)
        if ($DoInstall) { & "$VmDir\scripts\Start-VaulteeVm.ps1" -Headless -Install }
        else { & "$VmDir\scripts\Start-VaulteeVm.ps1" -Headless }
    } -ArgumentList $VmDir, $needInstall
    if ($needInstall) {
        # The install DVD shows a "press any key" prompt on every boot cycle
        # and continues past it without input, so hammer Enter over QMP until
        # Setup starts writing the disk, then stop before Setup needs input.
        Write-Host 'Answering the DVD boot prompt until Setup starts...'
        $bootDeadline = (Get-Date).AddMinutes(25)
        $disk = Join-Path $VmDir 'images\win11.qcow2'
        while ((Get-Item $disk).Length -lt 1GB) {
            if ((Get-Date) -gt $bootDeadline) { throw 'Timed out waiting for Setup to start writing the disk.' }
            try {
                $qc = New-Object Net.Sockets.TcpClient('127.0.0.1', 44440)
                $qs = $qc.GetStream()
                $qr = New-Object IO.StreamReader($qs)
                $qw = New-Object IO.StreamWriter($qs)
                $qw.AutoFlush = $true
                $qr.ReadLine() | Out-Null
                $qw.WriteLine('{"execute":"qmp_capabilities"}')
                $qr.ReadLine() | Out-Null
                $qw.WriteLine('{"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":"ret"}]}}')
                $qr.ReadLine() | Out-Null
                $qc.Close()
            } catch { }
            Start-Sleep -Seconds 2
        }
        Write-Host 'Setup is writing the disk.'
    }
    $waitMin = if ($needInstall) { $InstallTimeoutMin } else { 10 }
    $waitWhy = if ($needInstall) { 'install + first boot' } else { 'boot' }
    Wait-Beacon -minutes $waitMin -why $waitWhy
    if ($needInstall) { Set-Content (Join-Path $VmDir 'images\.installed') -Value (Get-Date -Format o) }

    Write-Host '=== Stage 4: guest cross-profile checks ==='
    Invoke-GuestTask 'install-runtime' @{} 'install-runtime' | Out-Null
    $users = Invoke-GuestTask 'setup-users' @{} 'setup-users'
    Invoke-GuestTask 'stage-files' @{} 'stage-files' | Out-Null
    Invoke-GuestTask 'dpapi-probe' @{ user = $users.userA; password = $users.passA } 'dpapi-probe-A' | Out-Null
    $negA = Invoke-GuestTask 'negative-as' @{ user = $users.userA; password = $users.passA } 'negative-A'
    $negB = Invoke-GuestTask 'negative-as' @{ user = $users.userB; password = $users.passB } 'negative-B'
    foreach ($neg in @($negA, $negB)) {
        if ($neg.refusal -notmatch 'DPAPI unprotection failed') { throw "Guest refusal text unexpected: $($neg.refusal)" }
    }
    Invoke-GuestTask 'tpm-absent' @{} 'tpm-absent' | Out-Null

    Write-Host ''
    Write-Host 'VERDICT: QEMU guest profiles cannot open the host vault copy (DPAPI refusal on both).'
    Write-Host "  guestA: $($negA.refusal)"
    Write-Host "  guestB: $($negB.refusal)"
} finally {
    try {
        if ($shared.Beacon) {
            $script:jobId++
            [System.Threading.Monitor]::Enter($shared.Queue)
            try { $shared.Queue.Enqueue(@{ action = 'run-task'; id = "job$script:jobId"; task = 'shutdown'; args = @{} }) } finally { [System.Threading.Monitor]::Exit($shared.Queue) }
            Start-Sleep -Seconds 45
        }
    } catch { }
    $shared.Running = $false
    if ($rs) { try { $rs.Stop() } catch { }; $rs.Dispose() }
    if ($qemuJob) {
        if ($qemuJob.State -eq 'Running') { Stop-Job $qemuJob -ErrorAction SilentlyContinue }
        Receive-Job $qemuJob -ErrorAction SilentlyContinue | Out-Null
        Remove-Job $qemuJob -Force -ErrorAction SilentlyContinue
        Get-Process qemu-system-x86_64 -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    }
    if ($hostUsersKept) {
        Remove-XProfileUser 'vaulteeA-'
        Remove-XProfileUser 'vaulteeB-'
    }
    if ($hostStage -and (Test-Path $hostStage)) { Remove-Item $hostStage -Recurse -Force }
    Get-ChildItem C:\temp -Directory | Where-Object { $_.Name -like 'xprofile-bin-*' } | ForEach-Object { Remove-Item $_.FullName -Recurse -Force }
}
