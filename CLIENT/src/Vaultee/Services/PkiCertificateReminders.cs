using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Vaultee.Core.Certificates;
using Vaultee.Core.Storage;

namespace Vaultee.Services;

internal sealed record PkiCertificateNotice(string Role, DateTimeOffset ExpiresUtc, int DaysRemaining);

internal sealed class PkiCertificateExpiredException(IReadOnlyList<PkiCertificateNotice> certificates)
    : InvalidOperationException(
        string.Join(Environment.NewLine, certificates.Select(c =>
            $"{c.Role} certificate expired on {c.ExpiresUtc.ToLocalTime():d}.")) +
        Environment.NewLine + Environment.NewLine +
        "To recover, enroll new hardware in a new vault and restore an existing encrypted export. " +
        "You will need the trusted source signing certificate, a matching decryption key, the recovery phrase, and record PINs.");

internal sealed class PkiCertificateReminders
{
    private sealed record ReminderState(DateTimeOffset ExpiresUtc, int? LastMilestone);
    private readonly string path;
    private readonly Dictionary<string, ReminderState> states;
    private bool dirty;

    internal PkiCertificateReminders(string directory)
    {
        path = Path.Combine(directory, "pki-certificate-reminders.json");
        states = Load(path);
    }

    internal void Observe(VaultHardwareBinding? binding, X509Certificate2Collection certificates)
    {
        var enrolled = EnrolledCertificates(binding);
        foreach (string thumbprint in states.Keys.Except(enrolled.Select(c => c.Thumbprint)).ToArray())
            dirty |= states.Remove(thumbprint);

        foreach (var (thumbprint, _) in enrolled)
        {
            var certificate = CertificateSelector.FindByThumbprint(certificates, thumbprint);
            if (certificate is null)
                continue;
            var expires = new DateTimeOffset(certificate.NotAfter.ToUniversalTime());
            if (!states.TryGetValue(thumbprint, out var state) || state.ExpiresUtc != expires)
            {
                states[thumbprint] = new(expires, null);
                dirty = true;
            }
        }
    }

    internal void Check(VaultHardwareBinding? binding, DateTimeOffset now, Action<IReadOnlyList<PkiCertificateNotice>> notify)
    {
        var due = new List<(string Thumbprint, int Milestone, PkiCertificateNotice Notice)>();
        foreach (var (thumbprint, role) in EnrolledCertificates(binding))
        {
            if (!states.TryGetValue(thumbprint, out var state) || state.ExpiresUtc <= now)
                continue;
            int days = (int)Math.Ceiling((state.ExpiresUtc - now).TotalDays);
            int milestone = days <= 7 ? days : days <= 14 ? 14 : 30;
            if (days <= 30 && (state.LastMilestone is null || state.LastMilestone > milestone))
                due.Add((thumbprint, milestone, new(role, state.ExpiresUtc, days)));
        }

        if (due.Count != 0)
        {
            notify(due.Select(item => item.Notice).ToArray());
            foreach (var item in due)
                states[item.Thumbprint] = states[item.Thumbprint] with { LastMilestone = item.Milestone };
            dirty = true;
        }
        Save();
    }

    internal IReadOnlyList<PkiCertificateNotice> Expired(VaultHardwareBinding? binding, DateTimeOffset now)
    {
        var expired = new List<PkiCertificateNotice>();
        foreach (var (thumbprint, role) in EnrolledCertificates(binding))
        {
            if (states.TryGetValue(thumbprint, out var state) && state.ExpiresUtc < now)
                expired.Add(new(role, state.ExpiresUtc, 0));
        }
        return expired;
    }

    private static (string Thumbprint, string Role)[] EnrolledCertificates(VaultHardwareBinding? binding)
    {
        if (binding?.Mode != VaultHardwareBinding.Card)
            return [];
        string encryption = CertificateSelector.NormalizeThumbprint(binding.Encryption);
        string signing = CertificateSelector.NormalizeThumbprint(binding.Signing);
        return encryption == signing
            ? [(encryption, "Encryption and signing")]
            : [(encryption, "Encryption"), (signing, "Signing")];
    }

    private static Dictionary<string, ReminderState> Load(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            if (stream.Length <= 16 * 1024 &&
                JsonSerializer.Deserialize<Dictionary<string, ReminderState>>(stream) is { } loaded &&
                loaded.Values.All(state => state is not null && state.ExpiresUtc != default &&
                    state.LastMilestone is null or 30 or 14 or (>= 1 and <= 7)))
                return loaded;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // Reminder history is optional.
        }
        return new();
    }

    private void Save()
    {
        if (!dirty)
            return;
        try
        {
            LocalVaultStore.Publish(path, JsonSerializer.SerializeToUtf8Bytes(states));
            dirty = false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Keep the reminder history in memory and retry on the next check.
        }
    }
}
