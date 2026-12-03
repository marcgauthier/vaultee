# Runs a command as another local Windows user with a loaded profile, so
# current-user DPAPI behaves exactly as in an interactive logon. Dot-source
# this file, then call Invoke-AsUser. Requires elevation to call (the caller
# holds admin rights; the child receives only the target user's token).
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class XProfileRunAsNative
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize;
        public int dwXCountChars; public int dwYCountChars; public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow; public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessWithLogonW(
        string userName, string domain, string password, uint logonFlags,
        string applicationName, string commandLine, uint creationFlags,
        IntPtr environment, string currentDirectory,
        ref STARTUPINFO startupInfo, out PROCESS_INFORMATION processInfo);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr handle, out uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr handle, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int GetProcessId(IntPtr handle);

    private const uint LOGON_WITH_PROFILE = 0x1;
    private const uint CREATE_UNICODE_ENVIRONMENT = 0x400;
    private const uint CREATE_NO_WINDOW = 0x08000000;
    private const uint WAIT_OBJECT_0 = 0;
    private const uint WAIT_TIMEOUT = 0x102;

    // Runs an executable with the child's console detached. Callers judge
    // results from exit codes and result files. Arguments arrive
    // pre-quoted from PowerShell (simple values only, validated there).
    public static int RunWithArgs(string user, string password, string exePath, string commandLine, string workDir,
        IDictionary<string, string> extraEnv, int timeoutMs)
    {
        IntPtr envPtr = BuildEnvironment(extraEnv);
        try
        {
            PROCESS_INFORMATION pi = Launch(user, password, exePath, commandLine, workDir, envPtr);
            try
            {
                uint waited = WaitForSingleObject(pi.hProcess, (uint)timeoutMs);
                if (waited == WAIT_TIMEOUT)
                {
                    TerminateProcess(pi.hProcess, 99);
                    throw new TimeoutException("Timed out waiting for process as " + user + ".");
                }
                if (waited != WAIT_OBJECT_0)
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Wait failed.");
                uint code;
                if (!GetExitCodeProcess(pi.hProcess, out code))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Exit code failed.");
                return unchecked((int)code);
            }
            finally
            {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
        finally
        {
            FreeEnvironment(envPtr);
        }
    }

    // Starts without waiting; returns the child PID for later signaling.
    public static int StartProcess(string user, string password, string exePath, string commandLine, string workDir,
        IDictionary<string, string> extraEnv)
    {
        IntPtr envPtr = BuildEnvironment(extraEnv);
        try
        {
            PROCESS_INFORMATION pi = Launch(user, password, exePath, commandLine, workDir, envPtr);
            try
            {
                return GetProcessId(pi.hProcess);
            }
            finally
            {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
        finally
        {
            FreeEnvironment(envPtr);
        }
    }

    private static IntPtr BuildEnvironment(IDictionary<string, string> extraEnv)
    {
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
            env[(string)entry.Key] = (string)entry.Value;
        foreach (var pair in extraEnv)
            env[pair.Key] = pair.Value;
        var block = new StringBuilder();
        foreach (var pair in env)
        {
            block.Append(pair.Key).Append('=').Append(pair.Value).Append('\0');
        }
        block.Append('\0');
        byte[] bytes = Encoding.Unicode.GetBytes(block.ToString());
        IntPtr envPtr = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, envPtr, bytes.Length);
        for (int i = 0; i < bytes.Length; i++) bytes[i] = 0;
        return envPtr;
    }

    private static void FreeEnvironment(IntPtr envPtr)
    {
        Marshal.FreeHGlobal(envPtr);
    }

    private static PROCESS_INFORMATION Launch(string user, string password, string exePath, string commandLine,
        string workDir, IntPtr envPtr)
    {
        var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>() };
        PROCESS_INFORMATION pi;
        if (!CreateProcessWithLogonW(user, null, password, LOGON_WITH_PROFILE, exePath,
            commandLine, CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            envPtr, workDir, ref si, out pi))
        {
            int err = Marshal.GetLastWin32Error();
            throw new System.ComponentModel.Win32Exception(err,
                "CreateProcessWithLogonW failed for " + user + " (Win32 " + err + ").");
        }
        return pi;
    }
}
'@

function Invoke-AsUser {
    param(
        [Parameter(Mandatory)] [string]$User,
        [Parameter(Mandatory)] [string]$Password,
        [Parameter(Mandatory)] [string]$ExePath,
        [Parameter(Mandatory)] [string]$WorkDir,
        [string[]]$Arguments = @(),
        [hashtable]$Env = @{},
        [int]$TimeoutSec = 900
    )
    $profile = "C:\Users\$User"
    $full = @{
        USERNAME = $User
        USERPROFILE = $profile
        HOMEDRIVE = 'C:'
        HOMEPATH = "\Users\$User"
        APPDATA = "$profile\AppData\Roaming"
        LOCALAPPDATA = "$profile\AppData\Local"
        TEMP = "$profile\AppData\Local\Temp"
        TMP = "$profile\AppData\Local\Temp"
    }
    foreach ($key in $Env.Keys) { $full[$key] = $Env[$key] }
    $typed = New-Object 'System.Collections.Generic.Dictionary[string,string]'
    foreach ($key in $full.Keys) { $typed[$key] = [string]$full[$key] }
    if (-not [System.IO.Path]::IsPathRooted($ExePath)) { throw 'Invoke-AsUser needs an absolute exe path.' }
    foreach ($a in $Arguments) {
        if ($a.Contains('"') -or $a.EndsWith('\')) { throw 'Invoke-AsUser arguments must not contain quotes or end in a backslash.' }
    }
    $quoted = '"' + $ExePath + '"'
    foreach ($a in $Arguments) { $quoted += ' "' + $a + '"' }
    return [XProfileRunAsNative]::RunWithArgs($User, $Password, $ExePath, $quoted, $WorkDir, $typed, $TimeoutSec * 1000)
}

function Start-AsUser {
    param(
        [Parameter(Mandatory)] [string]$User,
        [Parameter(Mandatory)] [string]$Password,
        [Parameter(Mandatory)] [string]$ExePath,
        [Parameter(Mandatory)] [string]$WorkDir,
        [string[]]$Arguments = @(),
        [hashtable]$Env = @{}
    )
    $typed = New-Object 'System.Collections.Generic.Dictionary[string,string]'
    $profile = "C:\Users\$User"
    $full = @{
        USERNAME = $User
        USERPROFILE = $profile
        HOMEDRIVE = 'C:'
        HOMEPATH = "\Users\$User"
        APPDATA = "$profile\AppData\Roaming"
        LOCALAPPDATA = "$profile\AppData\Local"
        TEMP = "$profile\AppData\Local\Temp"
        TMP = "$profile\AppData\Local\Temp"
    }
    foreach ($key in $Env.Keys) { $full[$key] = $Env[$key] }
    foreach ($key in $full.Keys) { $typed[$key] = [string]$full[$key] }
    if (-not [System.IO.Path]::IsPathRooted($ExePath)) { throw 'Start-AsUser needs an absolute exe path.' }
    foreach ($a in $Arguments) {
        if ($a.Contains('"') -or $a.EndsWith('\')) { throw 'Start-AsUser arguments must not contain quotes or end in a backslash.' }
    }
    $quoted = '"' + $ExePath + '"'
    foreach ($a in $Arguments) { $quoted += ' "' + $a + '"' }
    return [XProfileRunAsNative]::StartProcess($User, $Password, $ExePath, $quoted, $WorkDir, $typed)
}

function New-XProfilePassword {
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#-_.'
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] 20
        $rng.GetBytes($bytes)
        return -join ($bytes | ForEach-Object { $alphabet[$_ % $alphabet.Length] })
    } finally { $rng.Dispose() }
}

function New-XProfileUser {
    param([Parameter(Mandatory)] [string]$User, [Parameter(Mandatory)] [string]$Password)
    $sec = ConvertTo-SecureString $Password -AsPlainText -Force
    New-LocalUser -Name $User -Password $sec -PasswordNeverExpires -ErrorAction Stop | Out-Null
    $code = Invoke-AsUser -User $User -Password $Password -ExePath (Join-Path $env:SystemRoot 'System32\whoami.exe') -WorkDir 'C:\Windows\Temp' -TimeoutSec 120
    if ($code -ne 0) { throw "Warmup logon failed for $User (exit $code)." }
    if (-not (Test-Path "C:\Users\$User")) { throw "Profile directory missing for $User." }
    New-Item -ItemType Directory "C:\Users\$User\AppData\Local\Temp" -Force | Out-Null
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class XProfileMoveFile
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileEx(string existing, string replacement, uint flags);
    private const uint DELAY_UNTIL_REBOOT = 0x4;
    public static void DeleteOnReboot(string path)
    {
        if (!MoveFileEx(path, null, DELAY_UNTIL_REBOOT))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "MoveFileEx failed for " + path + ".");
    }
}
'@

function Remove-XProfileUser {
    param([Parameter(Mandatory)] [string]$Pattern)
    Get-LocalUser "$Pattern*" -ErrorAction SilentlyContinue | ForEach-Object { Remove-LocalUser -Name $_.Name -ErrorAction SilentlyContinue }
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' | ForEach-Object {
        $p = Get-ItemProperty $_.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue
        if ($p.ProfileImagePath -like "*\Users\$Pattern*") {
            Remove-Item $_.PSPath -Recurse -Force
        }
    }
    $empty = Join-Path 'C:\Windows\Temp' 'xprofile-empty'
    New-Item -ItemType Directory $empty -Force | Out-Null
    Get-ChildItem C:\Users -Directory | Where-Object { $_.Name -like "$Pattern*" } | ForEach-Object {
        try { takeown /f $_.FullName /r /d y 2>&1 | Out-Null } catch { }
        try { robocopy $empty $_.FullName /MIR /XJ /R:1 /W:1 /NFL /NDL /NJH /NJS 2>&1 | Out-Null } catch { }
        Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path $_.FullName) {
            # Hive files can stay kernel-locked after the logon session ends
            # with no visible holder; unique run names make leftovers harmless,
            # and a reboot-pending delete guarantees eventual cleanup.
            [XProfileMoveFile]::DeleteOnReboot($_.FullName)
            Write-Warning "Profile $($_.FullName) is locked; scheduled for removal on reboot."
        }
    }
}