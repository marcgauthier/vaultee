# Guest-side cross-profile tasks for the QEMU leg. Runs in the guest as the
# admin user (tester), invoked by VmAgent.ps1. Dot-sources RunAs.ps1 from
# the host SMB share. Each task prints one JSON object to stdout.
param(
    [Parameter(Mandatory)] [string]$Task,
    [string]$ArgsJson = '{}',
    [string]$Share = '\\10.0.2.4\qemu\xprofile',
    [string]$Work = 'C:\Windows\Temp\xprofile-guest'
)
$ErrorActionPreference = 'Stop'
. "$Share\RunAs.ps1"
$args = $ArgsJson | ConvertFrom-Json

function Out-Result($obj) { $obj | ConvertTo-Json -Compress -Depth 6 }

switch ($Task) {
    'install-runtime' {
        $dotnet = 'C:\Program Files\dotnet\dotnet.exe'
        if (Test-Path $dotnet) { Out-Result @{ installed = $false; reason = 'already present' }; break }
        $installer = Get-ChildItem "$Share\..\windowsdesktop-runtime-win-x64.exe" | Select-Object -ExpandProperty FullName
        $p = Start-Process $installer -ArgumentList '/install', '/quiet', '/norestart' -Wait -PassThru
        if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 1638 -and $p.ExitCode -ne 3010) { throw "Runtime installer failed: $($p.ExitCode)." }
        if (-not (Test-Path $dotnet)) { throw 'Runtime install reported success but dotnet.exe is missing.' }
        Out-Result @{ installed = $true }
    }
    'setup-users' {
        Remove-XProfileUser 'guestA-'
        Remove-XProfileUser 'guestB-'
        $suffix = [Guid]::NewGuid().ToString('N').Substring(0, 8)
        $a = "guestA-$suffix"
        $b = "guestB-$suffix"
        $pwA = New-XProfilePassword
        $pwB = New-XProfilePassword
        New-XProfileUser -User $a -Password $pwA
        New-XProfileUser -User $b -Password $pwB
        Out-Result @{ userA = $a; passA = $pwA; userB = $b; passB = $pwB }
    }
    'stage-files' {
        New-Item -ItemType Directory "$Work\bin" -Force | Out-Null
        New-Item -ItemType Directory "$Work\incoming" -Force | Out-Null
        New-Item -ItemType Directory "$Work\stage" -Force | Out-Null
        Copy-Item "$Share\bin\*" "$Work\bin" -Recurse -Force
        Copy-Item "$Share\incoming\*" "$Work\incoming" -Force
        Copy-Item "$Share\Test-CurrentUserDpapi.ps1" "$Work\stage" -Force
        & icacls $Work /grant 'Users:(OI)(CI)F' /q | Out-Null
        Out-Result @{ binExe = (Test-Path "$Work\bin\Vaultee.Windows.Tests.exe"); files = (Get-ChildItem "$Work\incoming" | Select-Object -ExpandProperty Name) }
    }
    'dpapi-probe' {
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $code = Invoke-AsUser -User $args.user -Password $args.password -ExePath $ps -WorkDir $Work `
            -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$Work\stage\Test-CurrentUserDpapi.ps1") -TimeoutSec 300
        if ($code -ne 0) { throw "DPAPI probe failed for $($args.user) (exit $code)." }
        Out-Result @{ user = $args.user; roundTrip = 'Passed' }
    }
    'negative-as' {
        $dir = "C:\Users\$($args.user)\AppData\Local\Vaultee"
        if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
        Copy-Item "$Work\incoming\vault-A" $dir -Recurse
        $exe = "$Work\bin\Vaultee.Windows.Tests.exe"
        $env = @{ VAULTEE_TEST_FILTER = 'xprofile/negative-open'; VAULTEE_XPROFILE_ROLE = 'B'; VAULTEE_XPROFILE_DIR = $dir; VAULTEE_XPROFILE_STAGE = "$Work\stage" }
        $code = Invoke-AsUser -User $args.user -Password $args.password -ExePath $exe -WorkDir "$Work\stage" -Env $env -TimeoutSec 600
        if ($code -ne 0) { throw "Negative probe failed for $($args.user) (exit $code)." }
        $marker = Get-Content "$Work\stage\negative-B.done" -Raw
        Out-Result @{ user = $args.user; refusal = $marker.Trim() }
    }
    'tpm-absent' {
        $present = $false
        try { $present = [bool](Get-Tpm -ErrorAction Stop).TpmPresent } catch { $present = $false }
        if ($present) { throw 'Guest unexpectedly has a TPM; phase-1 expectations do not apply.' }
        Out-Result @{ tpmPresent = $false }
    }
    'shutdown' {
        Out-Result @{ shuttingDown = $true }
        Stop-Computer -Force
    }
    default { throw "Unknown guest task: $Task" }
}
