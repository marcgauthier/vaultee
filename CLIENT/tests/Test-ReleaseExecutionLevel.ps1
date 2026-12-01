[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $ArtifactDirectory
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'Windows is required to read executable resources.'
}

$directory = Get-Item -LiteralPath $ArtifactDirectory
if (!$directory.PSIsContainer -or $directory.PSProvider.Name -ne 'FileSystem') {
    throw "ArtifactDirectory must be a filesystem directory: $ArtifactDirectory"
}

if (-not ('Vaultee.Tests.ManifestResource' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

namespace Vaultee.Tests
{
    public static class ManifestResource
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr LoadLibraryEx(string path, IntPtr file, uint flags);

        [DllImport("kernel32.dll")]
        private static extern bool FreeLibrary(IntPtr module);

        [DllImport("kernel32.dll", EntryPoint = "FindResourceW", ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr FindResource(IntPtr module, IntPtr name, IntPtr type);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint SizeofResource(IntPtr module, IntPtr resource);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LoadResource(IntPtr module, IntPtr resource);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LockResource(IntPtr resource);

        public static byte[] Read(string path)
        {
            const uint loadAsDataFile = 0x02;
            const uint loadAsImageResource = 0x20;
            IntPtr module = LoadLibraryEx(path, IntPtr.Zero, loadAsDataFile | loadAsImageResource);
            if (module == IntPtr.Zero)
                throw new Win32Exception();

            try
            {
                // RT_MANIFEST (24), process manifest resource ID (1).
                IntPtr resource = FindResource(module, new IntPtr(1), new IntPtr(24));
                if (resource == IntPtr.Zero)
                    throw new Win32Exception();

                int length = checked((int)SizeofResource(module, resource));
                IntPtr loaded = LoadResource(module, resource);
                if (loaded == IntPtr.Zero)
                    throw new Win32Exception();
                IntPtr address = LockResource(loaded);
                if (length == 0 || address == IntPtr.Zero)
                    throw new InvalidDataException("The executable manifest resource is empty or unreadable.");

                byte[] bytes = new byte[length];
                Marshal.Copy(address, bytes, 0, bytes.Length);
                return bytes;
            }
            finally
            {
                FreeLibrary(module);
            }
        }
    }
}
'@
}

$executables = @(
    'Vaultee-net8-win-x64.exe'
    'Vaultee-net8-win-arm64.exe'
    'Vaultee-net10-win-x64.exe'
    'Vaultee-net10-win-arm64.exe'
)
$failures = @()
$xmlSettings = [System.Xml.XmlReaderSettings]::new()
$xmlSettings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
$xmlSettings.XmlResolver = $null

foreach ($name in $executables) {
    $path = Join-Path $directory.FullName $name
    try {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw 'Expected executable is missing.'
        }

        $stream = [IO.MemoryStream]::new([Vaultee.Tests.ManifestResource]::Read($path))
        try {
            $reader = [System.Xml.XmlReader]::Create($stream, $xmlSettings)
            try {
                $manifest = [System.Xml.XmlDocument]::new()
                $manifest.XmlResolver = $null
                $manifest.Load($reader)
            }
            finally { $reader.Dispose() }
        }
        finally { $stream.Dispose() }

        $ns = [System.Xml.XmlNamespaceManager]::new($manifest.NameTable)
        $ns.AddNamespace('v1', 'urn:schemas-microsoft-com:asm.v1')
        $ns.AddNamespace('v2', 'urn:schemas-microsoft-com:asm.v2')
        $ns.AddNamespace('v3', 'urn:schemas-microsoft-com:asm.v3')
        $levels = $manifest.SelectNodes(
            '/v1:assembly/v2:trustInfo/v2:security/v3:requestedPrivileges/v3:requestedExecutionLevel | ' +
            '/v1:assembly/v3:trustInfo/v3:security/v3:requestedPrivileges/v3:requestedExecutionLevel', $ns)
        if ($levels.Count -ne 1) {
            throw "Expected one requestedExecutionLevel element, found $($levels.Count)."
        }

        $level = $levels[0].GetAttribute('level')
        $uiAccess = $levels[0].GetAttribute('uiAccess')
        if ($level -cne 'asInvoker' -or $uiAccess -cne 'false') {
            throw "Expected level=asInvoker and uiAccess=false. Found level='$level' and uiAccess='$uiAccess'."
        }
        Write-Output "PASS $name level=$level uiAccess=$uiAccess"
    }
    catch {
        $failures += "${name}: $($_.Exception.GetBaseException().Message)"
    }
}

if ($failures.Count -gt 0) {
    throw ("Release execution-level check failed:" + [Environment]::NewLine + ($failures -join [Environment]::NewLine))
}
