namespace EasyCert.Contracts;

// Models exchanged between the portal (web) and the core admin API.

public sealed record CaPreset(string Name, string DirectoryUrl, bool RequiresEab, string? Notes);

public sealed record KeyAlgorithmInfo(string Id, string DisplayName, bool IsDefault);

public sealed record MetaInfo(
    IReadOnlyList<KeyAlgorithmInfo> KeyAlgorithms,
    IReadOnlyList<CaPreset> CaPresets,
    string AgentEndpoint,
    string AgentCaFingerprint,
    string AcmeDnsZone);

public sealed record CaAccountDto(Guid Id, string Name, string DirectoryUrl, string? Email, bool UsesEab, string KeyAlgorithm, string? AccountUrl, DateTimeOffset CreatedAt, int CertificateCount);

public sealed record CreateCaAccountRequest(string Name, string DirectoryUrl, string? Email, string? EabKeyId, string? EabHmacKey, string? KeyAlgorithm, bool AgreeTermsOfService);

public sealed record DomainDto(Guid Id, string Name, string CnameName, string CnameTarget, string DelegationStatus, string? DelegationMessage, DateTimeOffset? LastCheckedAt, DateTimeOffset CreatedAt);

public sealed record CreateDomainRequest(string Name);

public sealed record CertificateVersionDto(Guid Id, string Thumbprint, string Serial, DateTimeOffset NotBefore, DateTimeOffset NotAfter, string Issuer, DateTimeOffset CreatedAt);

/// <summary>A certificate granted to a server, with where the server installs it (from its local configuration).</summary>
/// <param name="Configured">The server has at least one local target for this certificate.</param>
/// <param name="Targets">Descriptions of the local targets, e.g. "IIS: Default Web Site".</param>
public sealed record DeploymentDto(
    Guid Id,
    Guid AgentId,
    string AgentName,
    Guid CertificateId,
    string CertificateName,
    bool Configured,
    IReadOnlyList<string> Targets,
    string? InstalledThumbprint,
    bool? LastSuccess,
    string? LastMessage,
    DateTimeOffset? LastResultAt,
    bool UpToDate);

public sealed record CertificateDto(
    Guid Id,
    string Name,
    IReadOnlyList<string> DnsNames,
    Guid CaAccountId,
    string CaAccountName,
    string KeyAlgorithm,
    int RenewBeforeDays,
    bool Enabled,
    string Status,
    string? LastError,
    DateTimeOffset? LastAttemptAt,
    DateTimeOffset? NextAttemptAt,
    DateTimeOffset? NotAfter,
    string? Thumbprint,
    int DeploymentCount);

public sealed record CertificateDetailDto(CertificateDto Certificate, IReadOnlyList<CertificateVersionDto> Versions, IReadOnlyList<DeploymentDto> Deployments);

public sealed record CreateCertificateRequest(string Name, IReadOnlyList<string> DnsNames, Guid CaAccountId, string? KeyAlgorithm, int? RenewBeforeDays);

public sealed record UpdateCertificateRequest(bool? Enabled, int? RenewBeforeDays);

public sealed record AgentDto(
    Guid Id,
    string Name,
    string Hostname,
    string Os,
    string Version,
    string State,
    bool Online,
    DateTimeOffset EnrolledAt,
    DateTimeOffset? ApprovedAt,
    string? ApprovedBy,
    DateTimeOffset? LastSeenAt,
    IReadOnlyList<ConfiguredCertificate> Configured,
    int DeploymentCount,
    int FailedDeployments,
    IReadOnlyList<DeploymentDto> Grants);

public sealed record RenameAgentRequest(string Name);

public sealed record EnrollmentTokenDto(Guid Id, string Description, DateTimeOffset CreatedAt, DateTimeOffset ExpiresAt, DateTimeOffset? UsedAt, string? CreatedBy);

public sealed record CreateEnrollmentTokenRequest(string Description, int ValidHours);

/// <summary>Returned once at creation: the association code is never stored or shown again.</summary>
/// <param name="AssociationCode">What the Windows installer (or "easycert-agent install") asks for, with the server address.</param>
/// <param name="ServerAddress">Address of the agent endpoint, as agents should use it.</param>
/// <param name="LinuxCommand">One-line Linux installation (valid as long as the token).</param>
public sealed record CreatedEnrollmentToken(
    EnrollmentTokenDto Token,
    string AssociationCode,
    string ServerAddress,
    string CaFingerprint,
    string LinuxCommand);

/// <summary>Allows a server to receive a certificate.</summary>
public sealed record CreateDeploymentRequest(Guid AgentId, Guid CertificateId);

/// <summary>An agent package the core can hand out (Windows installer, Linux binary).</summary>
public sealed record AgentPackageDto(string FileName, string Runtime, long Size, string Sha256, string? Version);

public sealed record AuditEventDto(long Id, DateTimeOffset At, string Actor, string Action, string Target, string? Details);

public sealed record ExpiryBucket(string Label, int Count);

public sealed record DashboardDto(
    int Certificates,
    int Valid,
    int ExpiringSoon,
    int Expired,
    int Errors,
    int AgentsOnline,
    int AgentsOffline,
    int AgentsPending,
    int DeploymentsOk,
    int DeploymentsFailed,
    int DeploymentsPending,
    IReadOnlyList<ExpiryBucket> ExpiryTimeline,
    IReadOnlyList<CertificateDto> NextExpiring,
    IReadOnlyList<AuditEventDto> RecentEvents,
    IReadOnlyList<RenewalPoint> RenewalHistory,
    GettingStarted GettingStarted);

/// <summary>Which first steps are done: the dashboard shows a checklist until all are.</summary>
public sealed record GettingStarted(bool CaAccount, bool Domain, bool Certificate, bool Server, bool Installation, bool EmailAlerts)
{
    public bool Done => CaAccount && Domain && Certificate && Server && Installation && EmailAlerts;
}

public sealed record RenewalPoint(DateOnly Day, int Succeeded, int Failed);

public sealed record SecurityEventRequest(string Kind, string Actor, string? RemoteIp, string? Details);

public sealed record ApiError(string Error);

/// <summary>E-mail alert settings. The SMTP password is never returned, only whether one is set.</summary>
public sealed record NotificationSettingsDto(
    IReadOnlyList<string> Recipients,
    IReadOnlyList<int> ExpiryWarningDays,
    int AgentOfflineMinutes,
    string? SmtpHost,
    int SmtpPort,
    string SmtpSecurity,
    string? SmtpUsername,
    bool SmtpPasswordSet,
    string SmtpFrom,
    DateTimeOffset? UpdatedAt,
    string? UpdatedBy);

/// <summary>
/// New alert settings. <see cref="SmtpPassword"/>: null keeps the stored password, unless
/// <see cref="ClearSmtpPassword"/> is set.
/// </summary>
public sealed record UpdateNotificationSettingsRequest(
    IReadOnlyList<string> Recipients,
    IReadOnlyList<int> ExpiryWarningDays,
    int AgentOfflineMinutes,
    string? SmtpHost,
    int SmtpPort,
    string SmtpSecurity,
    string? SmtpUsername,
    string? SmtpPassword,
    bool ClearSmtpPassword,
    string SmtpFrom);

/// <summary>Sends a test message with the given (possibly unsaved) settings.</summary>
public sealed record TestEmailRequest(UpdateNotificationSettingsRequest Settings, string To);

public sealed record TestEmailResult(bool Success, string Message);
