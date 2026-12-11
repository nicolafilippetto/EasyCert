using EasyCert.Contracts;
using EasyCert.Core.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace EasyCert.Core.Services;

/// <summary>Periodically renews certificates that are due.</summary>
public sealed class RenewalWorker(IServiceScopeFactory scopes, IOptionsMonitor<CoreOptions> options, ILogger<RenewalWorker> logger) : BackgroundService
{
    private readonly SemaphoreSlim _wake = new(0, 1);

    /// <summary>Asks the worker to run now (e.g. after a certificate was created).</summary>
    public void Wake()
    {
        if (_wake.CurrentCount == 0)
        {
            _wake.Release();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Renewal pass failed");
            }

            await _wake.WaitAsync(TimeSpan.FromMinutes(options.CurrentValue.Renewal.CheckIntervalMinutes), stoppingToken);
        }
    }

    public async Task RunOnceAsync(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<CoreDbContext>();
        var now = DateTimeOffset.UtcNow;
        var candidates = await db.Certificates.Include(c => c.CurrentVersion).Where(c => c.Enabled && c.Source == CertificateSource.Acme).AsNoTracking().ToListAsync(ct);
        foreach (var cert in candidates.Where(c => RenewalPolicy.IsDue(c, now)))
        {
            using var inner = scopes.CreateScope();
            await inner.ServiceProvider.GetRequiredService<CertificateRenewer>().RenewAsync(cert.Id, "system", ct);
        }
    }
}

/// <summary>Checks expirations, offline agents and failed deployments and sends email alerts.</summary>
public sealed class AlertWorker(IServiceScopeFactory scopes, ILogger<AlertWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(5));
        do
        {
            try
            {
                await RunOnceAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Alert pass failed");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    public async Task RunOnceAsync(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<CoreDbContext>();
        var alerts = scope.ServiceProvider.GetRequiredService<AlertService>();
        var opts = await scope.ServiceProvider.GetRequiredService<NotificationSettingsStore>().GetAsync(ct);
        var now = DateTimeOffset.UtcNow;

        // 1. Certificates getting close to expiry (renewal should have happened long before).
        var certs = await db.Certificates.Include(c => c.CurrentVersion).Where(c => c.Enabled && c.CurrentVersion != null).ToListAsync(ct);
        foreach (var cert in certs)
        {
            var left = cert.CurrentVersion!.NotAfter - now;
            var threshold = opts.ExpiryWarningDays.Where(d => left.TotalDays <= d).DefaultIfEmpty(-1).Min();
            if (threshold < 0)
            {
                continue;
            }

            var subject = left <= TimeSpan.Zero ? $"EXPIRED: {cert.Name}" : $"Expires in {Math.Max(0, (int)left.TotalDays)} days: {cert.Name}";
            await alerts.RaiseAsync(
                $"expiry:{cert.CurrentVersionId}:{threshold}",
                subject,
                cert.Source == CertificateSource.Manual
                    ? $"Certificate \"{cert.Name}\" ({string.Join(", ", cert.DnsNames)}) expires on {cert.CurrentVersion.NotAfter:yyyy-MM-dd HH:mm} UTC.\nIt was uploaded, so EasyCert cannot renew it: get the new certificate from its CA ({cert.CurrentVersion.Issuer}) and upload it with Replace on the certificate's page. Every server it is granted to will install it."
                    : $"Certificate \"{cert.Name}\" ({string.Join(", ", cert.DnsNames)}) expires on {cert.CurrentVersion.NotAfter:yyyy-MM-dd HH:mm} UTC.\nStatus: {cert.Status}. Last error: {cert.LastError ?? "none"}.",
                TimeSpan.FromDays(365),
                ct);
        }

        // 2. Agents that stopped reporting.
        var offlineAfter = TimeSpan.FromMinutes(opts.AgentOfflineMinutes);
        var agents = await db.Agents.Where(a => a.State == AgentState.Approved).ToListAsync(ct);
        foreach (var agent in agents)
        {
            var offline = agent.LastSeenAt is null || now - agent.LastSeenAt > offlineAfter;
            if (offline && !agent.OfflineAlertSent)
            {
                await alerts.RaiseAsync(
                    $"agent-offline:{agent.Id}:{agent.LastSeenAt?.ToUnixTimeSeconds()}",
                    $"Agent offline: {agent.Name}",
                    $"Agent \"{agent.Name}\" ({agent.Hostname}) has not contacted EasyCert since {agent.LastSeenAt:yyyy-MM-dd HH:mm} UTC.",
                    TimeSpan.FromDays(365),
                    ct);
                agent.OfflineAlertSent = true;
            }
        }

        await db.SaveChangesAsync(ct);

        // 3. Deployments the agent reported as failed.
        var failed = await db.Deployments.Include(d => d.Agent).Include(d => d.Certificate)
            .Where(d => d.LastSuccess == false && d.LastReportedThumbprint != d.FailureAlertedThumbprint)
            .ToListAsync(ct);
        foreach (var d in failed)
        {
            await alerts.RaiseAsync(
                $"deploy-failed:{d.Id}:{d.LastReportedThumbprint}",
                $"Installation failed: {d.Certificate!.Name} on {d.Agent!.Name}",
                $"The server \"{d.Agent.Name}\" could not install \"{d.Certificate.Name}\".\n\n{d.LastMessage}",
                TimeSpan.FromDays(365),
                ct);
            d.FailureAlertedThumbprint = d.LastReportedThumbprint;
        }

        await db.SaveChangesAsync(ct);
    }
}
