using EasyCert.Core.Data;

namespace EasyCert.Core.Services;

public static class RenewalPolicy
{
    /// <summary>The moment a certificate version should be renewed.</summary>
    public static DateTimeOffset RenewAt(CertificateVersion version, int renewBeforeDays)
    {
        if (renewBeforeDays > 0)
        {
            return version.NotAfter.AddDays(-renewBeforeDays);
        }

        // Automatic: renew when one third of the lifetime is left (60 days into a 90 day certificate,
        // ~4 days into a 6 day short-lived certificate).
        var lifetime = version.NotAfter - version.NotBefore;
        return version.NotAfter - (lifetime / 3);
    }

    public static bool IsDue(ManagedCertificate cert, DateTimeOffset now)
    {
        // Uploaded certificates are renewed by uploading the next version.
        if (!cert.Enabled || cert.Source != CertificateSource.Acme)
        {
            return false;
        }

        if (cert.ForceRenewal || cert.CurrentVersion is null)
        {
            return cert.NextAttemptAt is null || cert.NextAttemptAt <= now || cert.ForceRenewal;
        }

        return RenewAt(cert.CurrentVersion, cert.RenewBeforeDays) <= now && (cert.NextAttemptAt is null || cert.NextAttemptAt <= now);
    }

    /// <summary>Exponential back-off: 5 min, 10, 20, 40 ... capped at <paramref name="maxHours"/>.</summary>
    public static TimeSpan Backoff(int consecutiveFailures, int maxHours)
    {
        var minutes = 5 * Math.Pow(2, Math.Clamp(consecutiveFailures - 1, 0, 16));
        return TimeSpan.FromMinutes(Math.Min(minutes, maxHours * 60));
    }
}
