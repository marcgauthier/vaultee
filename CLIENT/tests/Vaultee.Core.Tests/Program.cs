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
RandomizedValidationTests.Register();
OwnershipTests.Register();
PasswordAgeReportTests.Register();
PasswordHealthTests.Register();
PasswordReuseReportTests.Register();
VaultMergeTests.Register();
CsvImportTests.Register();
PinLockoutTests.Register();
PqTests.Register();
TagNamesTests.Register();
PolicyTests.Register();
return await TestRunner.RunAsync();
