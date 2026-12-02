using Vaultee.Core.Tests;

if (!OperatingSystem.IsWindows())
    Vaultee.Core.Crypto.SecretBuffer.UnlockedTestAllocator = true;
HardeningTests.Register();
CryptoTests.Register();
GeneratorTests.Register();
CertTests.Register();
Pwv2LeaseTests.Register();
PinTests.Register();
MnemonicTests.Register();
QrTests.Register();
LocalVaultTests.Register();
MalformedArchiveTests.Register();
PortableExportTests.Register();
OwnershipTests.Register();
PasswordAgeReportTests.Register();
PinLockoutTests.Register();
PqTests.Register();
TagNamesTests.Register();
return await TestRunner.RunAsync();
