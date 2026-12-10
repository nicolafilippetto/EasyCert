using EasyCert.Core.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace EasyCert.Core.Services;

/// <summary>Renews one certificate and records the outcome (used by the worker and by "Renew now").</summary>
public sealed class CertificateRenewer(CoreDbContext db, AcmeService acme, AlertService alerts, Audit audit, IOptions<CoreOptions> options, ILogger<CertificateRenewer> logger)
{
    private static readonly SemaphoreSlim Gate = new(1, 1);

    public async Task<bool> RenewAsync(Guid certificateId, string actor, CancellationToken ct)
    {
        // One order at a time keeps acme-dns (two TXT slots per name) and CA rate limits happy.
        await Gate.WaitAsync(ct);
        try
        {
            var cert = await db.Certificates.Include(c => c.CaAccount).Include(c => c.CurrentVersion).FirstAsync(c => c.Id == certificateId, ct);
            var now = DateTimeOffset.UtcNow;
            cert.LastAttemptAt = now;
            try
            {
                var version = await acme.IssueAsync(cert, cert.CaAccount!, ct);
                db.CertificateVersions.Add(version);
                cert.CurrentVersionId = version.Id;
                cert.CurrentVersion = version;
                cert.Status = CertificateStatus.Valid;
                cert.LastError = null;
                cert.ConsecutiveFailures = 0;
                cert.ForceRenewal = false;
                cert.NextAttemptAt = null;
                audit.Record(actor, "certificate.issued", cert.Name, $"thumbprint {version.Thumbprint}, expires {version.NotAfter:yyyy-MM-dd}");
                await db.SaveChangesAsync(ct);
                await alerts.ClearAsync($"renewal-failed:{cert.Id}", ct);
                return true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                logger.LogError(ex, "Renewal of {Certificate} failed", cert.Name);
                cert.ConsecutiveFailures++;
                cert.ForceRenewal = false;
                cert.Status = cert.CurrentVersion is not null && cert.CurrentVersion.NotAfter > now ? CertificateStatus.Valid : CertificateStatus.Error;
                cert.LastError = Truncate(ex.Message, 2000);
                cert.NextAttemptAt = now + RenewalPolicy.Backoff(cert.ConsecutiveFailures, options.Value.Renewal.MaxRetryHours);
                audit.Record(actor, "certificate.renewal-failed", cert.Name, Truncate(ex.Message, 500));
                await db.SaveChangesAsync(ct);

                var expires = cert.CurrentVersion is null ? "it has never been issued" : $"the current certificate expires on {cert.CurrentVersion.NotAfter:yyyy-MM-dd HH:mm} UTC";
                await alerts.RaiseAsync(
                    $"renewal-failed:{cert.Id}",
                    $"Renewal failed: {cert.Name}",
                    $"EasyCert could not renew \"{cert.Name}\" ({string.Join(", ", cert.DnsNames)}); {expires}.\n\nError: {ex.Message}\n\nNext attempt: {cert.NextAttemptAt:yyyy-MM-dd HH:mm} UTC (attempt {cert.ConsecutiveFailures}).",
                    TimeSpan.FromHours(12),
                    ct);
                return false;
            }
        }
        finally
        {
            Gate.Release();
        }
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max];
}
