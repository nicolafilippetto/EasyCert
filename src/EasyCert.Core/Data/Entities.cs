namespace EasyCert.Core.Data;

public sealed class CaAccount
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public string Name { get; set; } = "";
    public string DirectoryUrl { get; set; } = "";
    public string? Email { get; set; }
    public string? EabKeyId { get; set; }

    /// <summary>EAB HMAC key, encrypted with ASP.NET Data Protection.</summary>
    public string? EabHmacKeyProtected { get; set; }
    public string KeyAlgorithm { get; set; } = "";

    /// <summary>Account private key (PKCS#8 PEM), encrypted.</summary>
    public string AccountKeyProtected { get; set; } = "";
    public string? AccountUrl { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public enum DelegationState
{
    Unchecked,
    Ok,
    Missing,
    WrongTarget,
    Error,
}

/// <summary>A DNS name whose _acme-challenge record is delegated (CNAME) to acme-dns.</summary>
public sealed class Domain
{
    public Guid Id { get; set; } = Guid.CreateVersion7();

    /// <summary>The DNS name without wildcard, lower case (covers the name and *.name).</summary>
    public string Name { get; set; } = "";
    public string AcmeDnsSubdomain { get; set; } = "";
    public string AcmeDnsUsername { get; set; } = "";
    public string AcmeDnsPasswordProtected { get; set; } = "";
    public string AcmeDnsFullDomain { get; set; } = "";
    public DelegationState Delegation { get; set; }
    public string? DelegationMessage { get; set; }
    public DateTimeOffset? LastCheckedAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public enum CertificateStatus
{
    Pending,
    Valid,
    Error,
    Disabled,
}

/// <summary>Where a certificate's versions come from.</summary>
public enum CertificateSource
{
    /// <summary>Issued and renewed automatically through ACME.</summary>
    Acme,

    /// <summary>Obtained elsewhere (commercial CA, internal PKI) and uploaded; replaced by uploading the next one.</summary>
    Manual,
}

public sealed class ManagedCertificate
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public string Name { get; set; } = "";
    public List<string> DnsNames { get; set; } = [];
    public CertificateSource Source { get; set; }

    /// <summary>The ACME account; kept for uploaded certificates that were issued through ACME before.</summary>
    public Guid? CaAccountId { get; set; }
    public CaAccount? CaAccount { get; set; }
    public string KeyAlgorithm { get; set; } = "";

    /// <summary>Renew when fewer than this many days remain. 0 = automatic (one third of the lifetime).</summary>
    public int RenewBeforeDays { get; set; }
    public bool Enabled { get; set; } = true;
    public CertificateStatus Status { get; set; }
    public string? LastError { get; set; }
    public DateTimeOffset? LastAttemptAt { get; set; }
    public DateTimeOffset? NextAttemptAt { get; set; }
    public int ConsecutiveFailures { get; set; }
    public bool ForceRenewal { get; set; }
    public Guid? CurrentVersionId { get; set; }
    public CertificateVersion? CurrentVersion { get; set; }
    public List<CertificateVersion> Versions { get; set; } = [];
    public List<Deployment> Deployments { get; set; } = [];
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class CertificateVersion
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public Guid CertificateId { get; set; }
    public ManagedCertificate? Certificate { get; set; }

    /// <summary>SHA-1 thumbprint (hex, upper case): what Windows/IIS use to identify a certificate.</summary>
    public string Thumbprint { get; set; } = "";
    public string Serial { get; set; } = "";
    public string Issuer { get; set; } = "";
    public DateTimeOffset NotBefore { get; set; }
    public DateTimeOffset NotAfter { get; set; }
    public string FullChainPem { get; set; } = "";
    public string PrivateKeyProtected { get; set; } = "";
    public CertificateSource Source { get; set; }

    /// <summary>Who uploaded this version (uploaded certificates only).</summary>
    public string? UploadedBy { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class Agent
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public string Name { get; set; } = "";
    public string Hostname { get; set; } = "";
    public string Os { get; set; } = "";
    public string Version { get; set; } = "";
    public Contracts.AgentState State { get; set; }
    public string ClientCertThumbprint { get; set; } = "";

    /// <summary>The certificate before the last renewal, accepted until the agent uses the new one.</summary>
    public string? PreviousClientCertThumbprint { get; set; }

    public DateTimeOffset ClientCertNotAfter { get; set; }
    public DateTimeOffset EnrolledAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ApprovedAt { get; set; }
    public string? ApprovedBy { get; set; }
    public DateTimeOffset? LastSeenAt { get; set; }
    public string? LastSeenIp { get; set; }

    /// <summary>JSON list of <see cref="Contracts.ConfiguredCertificate"/> reported by the agent: where it installs what.</summary>
    public string ConfiguredJson { get; set; } = "[]";
    public bool OfflineAlertSent { get; set; }
    public List<Deployment> Deployments { get; set; } = [];
}

public sealed class EnrollmentToken
{
    public Guid Id { get; set; } = Guid.CreateVersion7();

    /// <summary>SHA-256 of the secret; the secret itself is never stored.</summary>
    public string TokenHash { get; set; } = "";
    public string Description { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? UsedAt { get; set; }
    public Guid? UsedByAgentId { get; set; }
    public string? CreatedBy { get; set; }
}

/// <summary>
/// "Server Y may receive certificate X" (a grant). Where and how Y installs it is decided on the server,
/// in the agent's local configuration; the agent reports the result here.
/// </summary>
public sealed class Deployment
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public Guid AgentId { get; set; }
    public Agent? Agent { get; set; }
    public Guid CertificateId { get; set; }
    public ManagedCertificate? Certificate { get; set; }
    public string? InstalledThumbprint { get; set; }
    public string? LastReportedThumbprint { get; set; }
    public bool? LastSuccess { get; set; }
    public string? LastMessage { get; set; }
    public DateTimeOffset? LastResultAt { get; set; }
    public string? FailureAlertedThumbprint { get; set; }

    /// <summary>"Install now" from the portal: the agent installs at once, outside its installation window.</summary>
    public DateTimeOffset? InstallNowRequestedAt { get; set; }
    public string? InstallNowRequestedBy { get; set; }

    /// <summary>A newer version the agent has received and will install in its window, and when.</summary>
    public string? PendingThumbprint { get; set; }
    public DateTimeOffset? ScheduledAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class AuditEvent
{
    public long Id { get; set; }
    public DateTimeOffset At { get; set; } = DateTimeOffset.UtcNow;
    public string Actor { get; set; } = "";
    public string Action { get; set; } = "";
    public string Target { get; set; } = "";
    public string? Details { get; set; }
}

/// <summary>Remembers which alerts were sent, so the same problem is not mailed again and again.</summary>
public sealed class AlertRecord
{
    public string Key { get; set; } = "";
    public DateTimeOffset SentAt { get; set; }
}

/// <summary>
/// E-mail alert settings edited in the portal (a single row, Id 1). Until they are saved there, the
/// values from the configuration (EasyCert__Alerts__*) apply.
/// </summary>
public sealed class NotificationSettings
{
    /// <summary>There is a single row, with this id.</summary>
    public const int SingletonId = 1;

    public int Id { get; set; } = SingletonId;
    public List<string> Recipients { get; set; } = [];
    public string ExpiryWarningDays { get; set; } = "";
    public int AgentOfflineMinutes { get; set; }
    public string? SmtpHost { get; set; }
    public int SmtpPort { get; set; }
    public string SmtpSecurity { get; set; } = "";
    public string? SmtpUsername { get; set; }

    /// <summary>Protected with the data protection key ring.</summary>
    public string? SmtpPasswordProtected { get; set; }
    public string SmtpFrom { get; set; } = "";
    public DateTimeOffset UpdatedAt { get; set; }
    public string UpdatedBy { get; set; } = "";
}
