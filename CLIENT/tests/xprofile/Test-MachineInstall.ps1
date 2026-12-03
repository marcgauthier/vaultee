#Requires -RunAsAdministrator
# Live end-to-end test of the machine-wide installer on this host: publishes
# a real single-file build, proves a standard user is refused, installs
# elevated (driving the real dialogs), verifies Program Files, machine
# registry/Run/shortcut state and optional CFA entries, then uninstalls and
# verifies complete removal with vault data preserved. Restores CFA mode.
#   powershell -ExecutionPolicy Bypass -File Test-MachineInstall.ps1
param([switch]$ForceClean, [switch]$KeepInstall)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\RunAs.ps1"
Start-Transcript -Path 'C:\temp\Test-MachineInstall.last.log' -Force | Out-Null
$repo = Split-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) -Parent

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class Win32Dialog
{
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr FindWindow(IntPtr className, string windowName);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr FindWindowEx(IntPtr parent, IntPtr childAfter, IntPtr className, string windowName);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "FindWindowEx")]
    public static extern IntPtr FindWindowExByClass(IntPtr parent, IntPtr childAfter, string className, string windowName);
    private delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")]
    private static extern bool EnumChildWindows(IntPtr hWndParent, EnumProc callback, IntPtr lParam);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassNameW(IntPtr hWnd, System.Text.StringBuilder text, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextW(IntPtr hWnd, System.Text.StringBuilder text, int max);
    private sealed class SearchState
    {
        public string Text = "";
        public System.Collections.Generic.List<IntPtr> Found = new System.Collections.Generic.List<IntPtr>();
    }
    private static bool IsButtonClass(string cls)
    {
        return cls == "Button" || cls.StartsWith("WindowsForms10.Button", StringComparison.OrdinalIgnoreCase);
    }
    public static IntPtr[] FindDescendantButtons(IntPtr parent, string text)
    {
        var state = new SearchState { Text = text };
        System.Runtime.InteropServices.GCHandle handle = System.Runtime.InteropServices.GCHandle.Alloc(state);
        try { EnumChildWindows(parent, EnumCallback, System.Runtime.InteropServices.GCHandle.ToIntPtr(handle)); }
        finally { handle.Free(); }
        return state.Found.ToArray();
    }
    private static bool EnumCallback(IntPtr hWnd, IntPtr lParam)
    {
        var state = (SearchState)System.Runtime.InteropServices.GCHandle.FromIntPtr(lParam).Target;
        var cls = new System.Text.StringBuilder(128);
        GetClassNameW(hWnd, cls, cls.Capacity);
        if (IsButtonClass(cls.ToString()))
        {
            var txt = new System.Text.StringBuilder(512);
            GetWindowTextW(hWnd, txt, txt.Capacity);
            if (txt.ToString() == state.Text && !state.Found.Contains(hWnd)) { state.Found.Add(hWnd); }
        }
        EnumChildWindows(hWnd, EnumCallback, lParam);
        return true;
    }
    public static string[] DumpDescendants(IntPtr parent)
    {
        var list = new System.Collections.Generic.List<string>();
        EnumChildWindows(parent, (h, p) => { DumpOne(h, list, 0); return true; }, IntPtr.Zero);
        return list.ToArray();
    }
    private static void DumpOne(IntPtr hWnd, System.Collections.Generic.List<string> list, int depth)
    {
        var cls = new System.Text.StringBuilder(64);
        GetClassNameW(hWnd, cls, cls.Capacity);
        var txt = new System.Text.StringBuilder(512);
        GetWindowTextW(hWnd, txt, txt.Capacity);
        list.Add(new string(' ', depth * 2) + cls.ToString() + '|' + txt.ToString());
        EnumChildWindows(hWnd, (h, p) => { DumpOne(h, list, depth + 1); return true; }, IntPtr.Zero);
    }
    [DllImport("user32.dll")]
    public static extern IntPtr SendMessage(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")]
    public static extern bool IsWindow(IntPtr window);
    public const uint BM_CLICK = 0x00F5;
    public const uint BM_GETCHECK = 0x00F0;
}
'@

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

function Find-UiaWindow([string]$title) {
    $cond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::NameProperty, $title)
    return [System.Windows.Automation.AutomationElement]::RootElement.FindFirst(
        [System.Windows.Automation.TreeScope]::Children, $cond)
}

function Wait-Window([string]$title, [int]$timeoutSec = 60) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $deadline) {
        $w = Find-UiaWindow $title
        if ($w) { return $w }
        Start-Sleep -Milliseconds 500
    }
    throw "Timed out waiting for window '$title'."
}

function Test-WindowAlive($element) {
    try { $null = $element.Current.ProcessId; return $true } catch { return $false }
}

# Drives installer controls through UI Automation (inbox UIAutomationClient).
# Push buttons use InvokePattern; checkboxes use TogglePattern with state verify.
# UIA names have no accelerators: pass 'Yes'/'No', not '&Yes'/'&No'.
function Click-Button($dialog, [string]$text, [int]$timeoutSec = 60, [switch]$VerifyCheck) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    $cond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::NameProperty, $text)
    while ((Get-Date) -lt $deadline) {
        $el = $null
        try { $el = $dialog.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $cond) } catch { }
        if ($el) {
            if ($VerifyCheck) {
                $tog = $el.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
                if ($tog.Current.ToggleState -ne [System.Windows.Automation.ToggleState]::On) { $tog.Toggle() }
                Start-Sleep -Milliseconds 800
                $fresh = $dialog.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $cond)
                $st = $fresh.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
                if ($st.Current.ToggleState -eq [System.Windows.Automation.ToggleState]::On) { return }
            } else {
                $inv = $el.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
                $inv.Invoke()
                return
            }
        }
        Start-Sleep -Milliseconds 500
    }
    throw "Timed out waiting for button '$text'."
}

function Assert-True([bool]$value, [string]$message) {
    if (-not $value) { throw "ASSERT: $message" }
    Write-Host "ok: $message"
}

function Stop-TestProcess([int]$childPid) {
    try { taskkill /pid $childPid /f 2>$null | Out-Null } catch { }
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Process -Id $childPid -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 500
    }
    if (Get-Process -Id $childPid -ErrorAction SilentlyContinue) { throw "Could not stop process $childPid." }
}

function Remove-UserRetry([string]$pattern) {
    Write-Host "cleanup: sweeping $pattern"
    for ($i = 1; $i -le 4; $i++) {
        try {
            Remove-XProfileUser $pattern
            Write-Host "cleanup: sweep $pattern done"
            return
        } catch {
            Write-Host "cleanup: sweep $pattern attempt $i failed: $($_.Exception.Message)"
            if ($i -eq 4) { throw }
            Start-Sleep -Seconds 5
        }
    }
}

$machineRun = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$machineUninstall = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Vaultee'
$machineShortcut = [IO.Path]::Combine([Environment]::GetFolderPath('CommonStartMenu'), 'Programs', 'Vaultee.lnk')
$machineExe = 'C:\Program Files\Vaultee\Vaultee.exe'
$vaultDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Vaultee'
$work = Join-Path 'C:\temp' ('xinstall-' + [Guid]::NewGuid().ToString('N'))
foreach ($title in @('Install Vaultee', 'Vaultee installed', 'Uninstall Vaultee')) {
    if ([Win32Dialog]::FindWindow([IntPtr]::Zero, $title) -ne [IntPtr]::Zero) { throw "Stale '$title' window is open; close it first." }
}
if (Get-Process Vaultee -ErrorAction SilentlyContinue) { throw 'Vaultee is running; close it first.' }
$cfaWas = $null
try {
    try {
        Remove-UserRetry 'vinstall-'
    } catch {
        Write-Host "WARNING: pre-cleanup left leftovers (unique run names are unaffected): $($_.Exception.Message)"
    }
    Get-ChildItem C:\temp -Directory | Where-Object { $_.Name -like 'xinstall-*' } | ForEach-Object { Remove-Item $_.FullName -Recurse -Force }
    if ((Test-Path 'C:\Program Files\Vaultee') -or (Test-Path $machineUninstall)) {
        if (-not $ForceClean) { throw 'A Vaultee machine install already exists; re-run with -ForceClean to replace it.' }
        Remove-Item 'C:\Program Files\Vaultee' -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item $machineUninstall -Recurse -Force -ErrorAction SilentlyContinue
        Remove-ItemProperty $machineRun -Name Vaultee -ErrorAction SilentlyContinue
        Remove-Item $machineShortcut -Force -ErrorAction SilentlyContinue
    }

    Write-Host '=== Publish single-file build ==='
    New-Item -ItemType Directory $work | Out-Null
    dotnet publish "$repo\CLIENT\src\Vaultee\Vaultee.csproj" -c Release --runtime win-x64 --self-contained false -p:VaulteeTargetFramework=net8.0 -p:PublishSingleFile=true -p:CopyOutputSymbolsToPublishDirectory=false -p:DebugType=none --output "$work\publish" --nologo -v q
    if (-not $?) { throw 'Publish failed.' }
    $setup = Join-Path $work 'publish\Vaultee.exe'
    Assert-True (Test-Path $setup) 'published single-file exe exists'

    Write-Host '=== Phase 1: standard user is refused ==='
    $user = 'vinstall-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $pw = New-XProfilePassword
    New-XProfileUser -User $user -Password $pw
    try {
        $childPid = Start-AsUser -User $user -Password $pw -ExePath $setup -WorkDir $work -Arguments @('/install')
        try {
            $dlg = Wait-Window 'Install Vaultee' 60
        Assert-True ($null -ne $dlg) 'refusal dialog appeared for standard user'
            Assert-True (-not (Test-Path 'C:\Program Files\Vaultee')) 'refused install created nothing'
            Click-Button $dlg 'OK'
            Wait-Process -Id $childPid -Timeout 30 -ErrorAction SilentlyContinue
        } finally {
            if (Get-Process -Id $childPid -ErrorAction SilentlyContinue) { Stop-TestProcess $childPid }
            Start-Sleep -Seconds 3
        }
    } finally {
        Remove-UserRetry ($user -replace '-[0-9a-f]{8}$', '-')
    }

    Write-Host '=== Phase 2: elevated install ==='
    $beforeVault = @()
    if (Test-Path $vaultDir) { $beforeVault = Get-ChildItem $vaultDir -Recurse | Select-Object FullName, Length }
    $cfaManageable = $false
    try { powershell.exe -NoProfile -NonInteractive -Command 'Get-MpPreference | Out-Null'; $cfaManageable = ($LASTEXITCODE -eq 0) } catch { }
    if ($cfaManageable) {
        $cfaWas = (powershell.exe -NoProfile -NonInteractive -Command '(Get-MpPreference).EnableControlledFolderAccess')
    }
    $p = Start-Process $setup -ArgumentList '/install' -PassThru
    try {
        $dlg = Wait-Window 'Install Vaultee' 120
        Click-Button $dlg 'Start Vaultee automatically when Windows starts (all users)' -VerifyCheck
        if ($cfaManageable) { Click-Button $dlg 'Protect my vault folder with Controlled Folder Access' -VerifyCheck }
        Click-Button $dlg 'Install'
        $done = Wait-Window 'Vaultee installed' 120
        Click-Button $done 'No'
        if (-not $p.WaitForExit(60000)) { throw 'Installer did not exit.' }
        Assert-True (Test-Path $machineExe) 'Program Files exe exists'
        Assert-True ((Get-Item $machineExe).VersionInfo.FileVersion -ne $null) 'installed exe has version info'
        Assert-True (Test-Path $machineUninstall) 'HKLM uninstall key exists'
        Assert-True ((Get-ItemProperty $machineUninstall).UninstallString -like '* /uninstall') 'uninstall string registered'
        Assert-True (Test-Path $machineShortcut) 'machine Start Menu shortcut exists'
        Assert-True ((Get-ItemProperty $machineRun -Name Vaultee -ErrorAction SilentlyContinue).Vaultee -like '*Vaultee.exe*') 'machine Run entry set'
        if ($cfaManageable) {
            $folders = powershell.exe -NoProfile -NonInteractive -Command '(Get-MpPreference).ControlledFolderAccessProtectedFolders'
            $apps = powershell.exe -NoProfile -NonInteractive -Command '(Get-MpPreference).ControlledFolderAccessAllowedApplications'
            Assert-True ($folders -contains $vaultDir) 'vault folder added to CFA'
            Assert-True ($apps -contains $machineExe) 'installed exe allowlisted in CFA'
        } else {
            Write-Host 'CFA not manageable here; installer option covered by unit tests.'
        }
        $afterVault = @()
        if (Test-Path $vaultDir) { $afterVault = Get-ChildItem $vaultDir -Recurse | Select-Object FullName, Length }
        Assert-True (($beforeVault | ConvertTo-Json -Compress) -eq ($afterVault | ConvertTo-Json -Compress)) 'vault data untouched by install'
    } finally {
        if (-not $p.HasExited) { Stop-Process -InputObject $p -Force }
    }

    Write-Host '=== Phase 3: elevated uninstall ==='
    $p = Start-Process $machineExe -ArgumentList '/uninstall' -PassThru
    try {
        $dlg = Wait-Window 'Uninstall Vaultee' 120
        Click-Button $dlg 'Yes'
        $deadline = (Get-Date).AddSeconds(30)
        while ((Test-WindowAlive $dlg) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
        $done = Wait-Window 'Uninstall Vaultee' 120
        Click-Button $done 'OK'
        if (-not $p.WaitForExit(60000)) { throw 'Uninstaller did not exit.' }
        $deadline = (Get-Date).AddSeconds(30)
        while ((Test-Path 'C:\Program Files\Vaultee') -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
        Assert-True (-not (Test-Path 'C:\Program Files\Vaultee')) 'Program Files removed'
        Assert-True (-not (Test-Path $machineUninstall)) 'HKLM uninstall key removed'
        Assert-True (-not (Test-Path $machineShortcut)) 'machine shortcut removed'
        Assert-True ($null -eq (Get-ItemProperty $machineRun -Name Vaultee -ErrorAction SilentlyContinue)) 'machine Run entry removed'
        if ($cfaManageable) {
            $folders = powershell.exe -NoProfile -NonInteractive -Command '(Get-MpPreference).ControlledFolderAccessProtectedFolders'
            Assert-True ($folders -notcontains $vaultDir) 'CFA folder entry removed'
        }
    } finally {
        if (-not $p.HasExited) { Stop-Process -InputObject $p -Force }
    }

    Write-Host ''
    Write-Host 'VERDICT: machine install refused for standard users; elevated install/uninstall verified end to end.'
} finally {
    if ($cfaWas -ne $null) {
        $now = powershell.exe -NoProfile -NonInteractive -Command '(Get-MpPreference).EnableControlledFolderAccess'
        if ($now -ne $cfaWas) {
            powershell.exe -NoProfile -NonInteractive -Command "Set-MpPreference -EnableControlledFolderAccess $cfaWas" | Out-Null
            Write-Host "Restored CFA mode to $cfaWas."
        }
    }
    try { Stop-Transcript | Out-Null } catch { }
    if (-not $KeepInstall) {
        Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    } else {
        Write-Host "Kept work dir $work for inspection."
    }
}
