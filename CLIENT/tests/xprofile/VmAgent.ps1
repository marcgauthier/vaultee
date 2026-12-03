# Guest agent for QEMU-based Vaultee tests. Runs in the guest as an admin
# user (launched at logon via the Run key). Polls the host orchestrator
# for tasks, executes GuestTask.ps1 from the host SMB share, and posts
# results back. Host-only channel: the guest reaches the host at 10.0.2.2
# over QEMU user-mode NAT; nothing here is reachable from outside the host.
param(
    [string]$Server = 'http://10.0.2.2:48123',
    [string]$Share = '\\10.0.2.4\qemu\xprofile',
    [int]$IdleExitMinutes = 240
)
$ErrorActionPreference = 'Continue'
$agent = $env:COMPUTERNAME + '/' + $env:USERNAME
$idleSince = Get-Date
while ($true) {
    Start-Sleep -Seconds 5
    try {
        $job = Invoke-RestMethod "$Server/next?agent=$agent" -TimeoutSec 25
    } catch {
        if (((Get-Date) - $idleSince).TotalMinutes -gt $IdleExitMinutes) { exit 0 }
        continue
    }
    $idleSince = Get-Date
    if ($job.action -eq 'wait') { continue }
    if ($job.action -eq 'stop') { exit 0 }
    if ($job.action -ne 'run-task') { continue }
    $result = @{ id = $job.id; ok = $false; output = ''; detail = '' }
    try {
        $taskScript = Join-Path $Share 'GuestTask.ps1'
        $argsJson = ($job.args | ConvertTo-Json -Compress -Depth 6)
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $taskScript -Task $job.task -ArgsJson $argsJson -Share $Share 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw "task exited $LASTEXITCODE" }
        $result.ok = $true
        $result.output = $out.Trim()
    } catch {
        $result.ok = $false
        $result.output = ($out | Out-String).Trim()
        $result.detail = $_.Exception.Message
    }
    try {
        Invoke-RestMethod "$Server/result" -Method Post -Body ($result | ConvertTo-Json -Depth 6) -ContentType 'application/json' -TimeoutSec 60 | Out-Null
    } catch {
        Start-Sleep -Seconds 5
        try { Invoke-RestMethod "$Server/result" -Method Post -Body ($result | ConvertTo-Json -Depth 6) -ContentType 'application/json' -TimeoutSec 60 | Out-Null } catch { }
    }
}
