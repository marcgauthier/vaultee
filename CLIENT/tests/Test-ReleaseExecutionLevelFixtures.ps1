[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Run this fixture test in Windows PowerShell (powershell.exe).'
}

if (-not ('Vaultee.Tests.ManifestFixtureWriter' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Vaultee.Tests
{
    public static class ManifestFixtureWriter
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr BeginUpdateResource(string path, bool deleteExistingResources);

        [DllImport("kernel32.dll", EntryPoint = "UpdateResourceW", ExactSpelling = true, SetLastError = true)]
        private static extern bool UpdateResource(IntPtr update, IntPtr type, IntPtr name,
            ushort language, byte[] data, uint length);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool EndUpdateResource(IntPtr update, bool discard);

        public static void Write(string path, byte[] manifest)
        {
            IntPtr update = BeginUpdateResource(path, true);
            if (update == IntPtr.Zero)
                throw new Win32Exception();

            // RT_MANIFEST (24), process manifest resource ID (1), neutral language.
            if (!UpdateResource(update, new IntPtr(24), new IntPtr(1), 0, manifest, (uint)manifest.Length))
            {
                var error = new Win32Exception();
                EndUpdateResource(update, true);
                throw error;
            }
            if (!EndUpdateResource(update, false))
                throw new Win32Exception();
        }
    }
}
'@
}

function Set-FixtureManifest {
    param([string] $Path, [string] $Level, [string] $UiAccess)

    $manifest = @"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="$Level" uiAccess="$UiAccess" />
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
"@
    [Vaultee.Tests.ManifestFixtureWriter]::Write($Path, [Text.Encoding]::UTF8.GetBytes($manifest))
}

$checker = Join-Path $PSScriptRoot 'Test-ReleaseExecutionLevel.ps1'
$fixtureDirectory = Join-Path ([IO.Path]::GetTempPath()) ('vaultee-manifest-fixtures-' + [Guid]::NewGuid().ToString('N'))
$names = @(
    'Vaultee-net8-win-x64.exe'
    'Vaultee-net8-win-arm64.exe'
    'Vaultee-net10-win-x64.exe'
    'Vaultee-net10-win-arm64.exe'
)
$source = Join-Path $fixtureDirectory 'fixture.exe'
[void](New-Item -ItemType Directory -Path $fixtureDirectory)
try {
    $compiler = New-Object Microsoft.CSharp.CSharpCodeProvider
    try {
        $options = New-Object System.CodeDom.Compiler.CompilerParameters
        $options.GenerateExecutable = $true
        $options.OutputAssembly = $source
        $result = $compiler.CompileAssemblyFromSource($options, 'internal static class Fixture { private static void Main() { } }')
        if ($result.Errors.HasErrors) {
            throw ($result.Errors -join [Environment]::NewLine)
        }
    }
    finally { $compiler.Dispose() }

    foreach ($name in $names) {
        $path = Join-Path $fixtureDirectory $name
        Copy-Item -LiteralPath $source -Destination $path
        Set-FixtureManifest -Path $path -Level asInvoker -UiAccess 'false'
    }
    $validResults = @(& $checker -ArtifactDirectory $fixtureDirectory)
    if ($validResults.Count -ne $names.Count) {
        throw 'The checker did not accept all four valid fixtures.'
    }
    Write-Output 'PASS asInvoker and uiAccess=false fixtures'

    # The release filenames satisfy the checker's interface. The fixtures are never executed.
    $changedName = $names[0]
    $changedPath = Join-Path $fixtureDirectory $changedName
    foreach ($case in @(
        @{ Level = 'requireAdministrator'; UiAccess = 'false' }
        @{ Level = 'asInvoker'; UiAccess = 'true' }
    )) {
        Set-FixtureManifest -Path $changedPath -Level $case.Level -UiAccess $case.UiAccess
        try {
            & $checker -ArtifactDirectory $fixtureDirectory | Out-Null
            throw 'The checker accepted a fixture requesting elevated settings.'
        }
        catch {
            $diagnostic = "${changedName}: Expected level=asInvoker and uiAccess=false. Found level='$($case.Level)' and uiAccess='$($case.UiAccess)'."
            if (-not $_.Exception.Message.Contains($diagnostic)) {
                throw
            }
        }
        Write-Output "PASS rejected level=$($case.Level) uiAccess=$($case.UiAccess)"
    }
}
finally {
    foreach ($name in $names + 'fixture.exe') {
        $path = Join-Path $fixtureDirectory $name
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path
        }
    }
    Remove-Item -LiteralPath $fixtureDirectory
}
