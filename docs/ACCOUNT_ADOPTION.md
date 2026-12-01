# Importing a vault on another computer

Remote account adoption has been removed. Install the Windows client, select the source's trusted signing certificate and matching encryption/recovery card, then import its encrypted .vaultee export and enter the source recovery phrase.

Trust comes from the independently selected Windows certificate, never from public keys embedded in an untrusted archive. Import replaces an existing vault only after confirmation and an encrypted local backup. Record PINs are still required when opening records.
