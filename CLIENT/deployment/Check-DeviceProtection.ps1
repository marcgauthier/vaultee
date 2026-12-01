# Read-only status. Does not configure policy or gate application startup.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows required.' }
$guard = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
[pscustomobject]@{
    VirtualizationBasedSecurityStatus = $guard.VirtualizationBasedSecurityStatus
    MemoryIntegrityRunning = ($guard.SecurityServicesRunning -contains 2)
    UserModeCodeIntegrityPolicyEnforcementStatus = $guard.UsermodeCodeIntegrityPolicyEnforcementStatus
    KernelCodeIntegrityPolicyEnforcementStatus = $guard.CodeIntegrityPolicyEnforcementStatus
}
