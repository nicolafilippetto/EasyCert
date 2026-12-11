using System.Text.Json;
using EasyCert.Contracts;
using EasyCert.Core.Data;

namespace EasyCert.Core.Endpoints;

internal static class Mapping
{
    public static bool IsOnline(Agent a, DateTimeOffset now, int pollSeconds)
        => a.LastSeenAt is not null && now - a.LastSeenAt < TimeSpan.FromSeconds(Math.Max(pollSeconds * 3, 180));

    public static IReadOnlyList<ConfiguredCertificate> Configured(Agent a)
        => JsonSerializer.Deserialize<List<ConfiguredCertificate>>(a.ConfiguredJson, AgentApi.Json) ?? [];

    public static AgentDto ToDto(this Agent a, DateTimeOffset now, int pollSeconds) => new(
        a.Id, a.Name, a.Hostname, a.Os, a.Version, a.State.ToString(), IsOnline(a, now, pollSeconds),
        a.EnrolledAt, a.ApprovedAt, a.ApprovedBy, a.LastSeenAt, Configured(a),
        a.Deployments.Count, a.Deployments.Count(d => d.LastSuccess == false),
        a.Deployments.Where(d => d.Certificate is not null).OrderBy(d => d.Certificate!.Name, StringComparer.OrdinalIgnoreCase).Select(d => d.ToDto()).ToList());

    public static CertificateDto ToDto(this ManagedCertificate c) => new(
        c.Id, c.Name, c.DnsNames, c.CaAccountId, c.CaAccount?.Name ?? "", c.KeyAlgorithm, c.RenewBeforeDays, c.Enabled,
        c.Enabled ? c.Status.ToString() : nameof(CertificateStatus.Disabled), c.LastError, c.LastAttemptAt, c.NextAttemptAt,
        c.CurrentVersion?.NotAfter, c.CurrentVersion?.Thumbprint, c.Deployments.Count, c.Source.ToString(), c.CurrentVersion?.Issuer);

    public static CertificateVersionDto ToDto(this CertificateVersion v)
        => new(v.Id, v.Thumbprint, v.Serial, v.NotBefore, v.NotAfter, v.Issuer, v.CreatedAt, v.Source.ToString(), v.UploadedBy);

    /// <summary>Needs <see cref="Deployment.Agent"/> and the certificate with its current version loaded.</summary>
    public static DeploymentDto ToDto(this Deployment d)
    {
        var configured = d.Agent is null || d.Certificate is null
            ? null
            : Configured(d.Agent).FirstOrDefault(c => string.Equals(c.CertificateName, d.Certificate.Name, StringComparison.OrdinalIgnoreCase));
        var targets = configured?.Targets;
        var current = d.Certificate?.CurrentVersion?.Thumbprint;
        var upToDate = current is not null && string.Equals(current, d.InstalledThumbprint, StringComparison.OrdinalIgnoreCase);
        return new(
            d.Id, d.AgentId, d.Agent?.Name ?? "", d.CertificateId, d.Certificate?.Name ?? "", targets is { Count: > 0 }, targets ?? [],
            d.InstalledThumbprint, d.LastSuccess, d.LastMessage, d.LastResultAt, upToDate,
            configured?.InstallWindow,
            !upToDate && current is not null && string.Equals(current, d.PendingThumbprint, StringComparison.OrdinalIgnoreCase) ? d.ScheduledAt : null,
            upToDate ? null : d.InstallNowRequestedAt);
    }

    public static DomainDto ToDto(this Domain d) => new(
        d.Id, d.Name, "_acme-challenge." + d.Name, d.AcmeDnsFullDomain, d.Delegation.ToString(), d.DelegationMessage, d.LastCheckedAt, d.CreatedAt);

    public static CaAccountDto ToDto(this CaAccount a, int certificateCount) => new(
        a.Id, a.Name, a.DirectoryUrl, a.Email, a.EabKeyId is not null, a.KeyAlgorithm, a.AccountUrl, a.CreatedAt, certificateCount);

    public static AuditEventDto ToDto(this AuditEvent e) => new(e.Id, e.At, e.Actor, e.Action, e.Target, e.Details);

    public static EnrollmentTokenDto ToDto(this EnrollmentToken t) => new(t.Id, t.Description, t.CreatedAt, t.ExpiresAt, t.UsedAt, t.CreatedBy);
}
