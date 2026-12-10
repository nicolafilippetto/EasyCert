using EasyCert.Core.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace EasyCert.Core.Services;

/// <summary>Sends centralized email alerts, at most once per <c>key</c> within <c>quietPeriod</c>.</summary>
public sealed class AlertService(CoreDbContext db, IEmailSender email, IOptionsMonitor<CoreOptions> options, ILogger<AlertService> logger)
{
    public async Task RaiseAsync(string key, string subject, string body, TimeSpan quietPeriod, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var record = await db.AlertRecords.FirstOrDefaultAsync(r => r.Key == key, ct);
        if (record is not null && now - record.SentAt < quietPeriod)
        {
            return;
        }

        logger.LogWarning("ALERT {Subject}", subject);
        try
        {
            await email.SendAsync(options.CurrentValue.Alerts.EffectiveRecipients, "[EasyCert] " + subject, body + "\n\n-- \nEasyCert", ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Do not record the alert as sent, so it is retried on the next pass.
            logger.LogError(ex, "Could not send alert email {Subject}", subject);
            return;
        }

        if (record is null)
        {
            db.AlertRecords.Add(new AlertRecord { Key = key, SentAt = now });
        }
        else
        {
            record.SentAt = now;
        }

        await db.SaveChangesAsync(ct);
    }

    public async Task ClearAsync(string key, CancellationToken ct)
    {
        await db.AlertRecords.Where(r => r.Key == key).ExecuteDeleteAsync(ct);
    }
}
