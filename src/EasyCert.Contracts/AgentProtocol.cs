using System.Text.Json;
using System.Text.Json.Serialization;

namespace EasyCert.Contracts;

/// <summary>
/// Agent protocol, version 1. The agent always initiates the connection (outbound only) and,
/// after enrollment, authenticates with a client certificate issued by the EasyCert agent CA.
///
/// The server never sends commands, paths or scripts: it only says which certificates this server
/// may receive. Where and how each one is installed (IIS sites, folders, formats, commands) is
/// decided exclusively in the agent's local configuration, on the server itself.
/// </summary>
public static class AgentApi
{
    public const string Prefix = "/api/agent/v1";
    public const string Enroll = Prefix + "/enroll";

    /// <summary>The agent CA certificate (PEM); public, the agent checks it against its pinned fingerprint.</summary>
    public const string CaCertificate = Prefix + "/ca.pem";
    public const string Heartbeat = Prefix + "/heartbeat";
    public const string Material = Prefix + "/grants/{0}/material";
    public const string RenewIdentity = Prefix + "/identity/renew";
    public const string UpdateManifest = Prefix + "/update/manifest";
    public const string UpdatePackage = Prefix + "/update/package/{0}";

    /// <summary>One-line Linux installation: a shell script with the server address and association code inside.</summary>
    public const string InstallScript = Prefix + "/install/{0}";

    /// <summary>Agent packages (public: the same files as the release).</summary>
    public const string Download = Prefix + "/download/{0}";

    /// <summary>Default port of the agent endpoint.</summary>
    public const int DefaultPort = 8443;

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
    };
}

public enum AgentState
{
    Pending,
    Approved,
    Disabled,
}

/// <param name="Token">Single-use enrollment token created in the portal.</param>
/// <param name="CsrPem">PKCS#10 request for the agent identity; the private key never leaves the server.</param>
public sealed record EnrollRequest(string Token, string CsrPem, string Hostname, string OsDescription, string AgentVersion);

public sealed record EnrollResponse(Guid AgentId, string ClientCertificatePem, string CaCertificatePem, AgentState State);

/// <summary>
/// A certificate the server is configured to install, with a short description of each local target
/// (e.g. "IIS: Default Web Site"). Informational only: shown in the portal.
/// </summary>
/// <param name="InstallWindow">When new versions are installed, e.g. "Mon-Fri 03:00-05:00"; null = as soon as received.</param>
public sealed record ConfiguredCertificate(string CertificateName, IReadOnlyList<string> Targets, string? InstallWindow = null);

/// <summary>A version the agent has received and will install in its installation window.</summary>
public sealed record ScheduledInstall(Guid GrantId, string Thumbprint, DateTimeOffset At);

/// <param name="InstallNowRequestedAt">The "install now" request this attempt answered, if any (echoed from the grant).</param>
public sealed record DeploymentReport(Guid GrantId, string Thumbprint, bool Success, string Message, DateTimeOffset At, DateTimeOffset? InstallNowRequestedAt = null);

public sealed record HeartbeatRequest(
    string AgentVersion,
    string Hostname,
    string OsDescription,
    IReadOnlyList<ConfiguredCertificate> Configured,
    IReadOnlyList<DeploymentReport> Reports,
    IReadOnlyList<ScheduledInstall>? Scheduled = null);

/// <summary>A certificate this server may receive (granted in the portal), with its current version.</summary>
/// <param name="InstallNowRequestedAt">"Install now" from the portal: install the current version at once, outside the installation window.</param>
public sealed record CertificateGrant(
    Guid GrantId,
    Guid CertificateId,
    string CertificateName,
    string Thumbprint,
    IReadOnlyList<string> DnsNames,
    DateTimeOffset NotAfter,
    DateTimeOffset? InstallNowRequestedAt = null);

public sealed record HeartbeatResponse(
    AgentState State,
    IReadOnlyList<CertificateGrant> Grants,
    int PollSeconds,
    AgentUpdateInfo? Update);

public sealed record CertificateMaterial(
    Guid GrantId,
    Guid CertificateId,
    string Thumbprint,
    string FullChainPem,
    string PrivateKeyPem,
    IReadOnlyList<string> DnsNames,
    DateTimeOffset NotAfter);

public sealed record RenewIdentityRequest(string CsrPem);

public sealed record RenewIdentityResponse(string ClientCertificatePem);

/// <summary>Tells the agent that a newer, signed package is available.</summary>
public sealed record AgentUpdateInfo(string Version);

/// <summary>
/// Agent update manifest. It is produced and signed by the release pipeline; the core only relays it,
/// and the agent verifies <see cref="AgentUpdateManifestEnvelope.Signature"/> with a public key
/// compiled into the agent, so a compromised core cannot push its own binaries.
/// </summary>
public sealed record AgentUpdateManifest(string Version, IReadOnlyList<AgentUpdatePackage> Packages, DateTimeOffset Published);

public sealed record AgentUpdatePackage(string Runtime, string FileName, string Sha256, long Size);

/// <param name="Manifest">The manifest JSON, exactly as signed (UTF-8, base64 encoded).</param>
/// <param name="Signature">ECDSA P-384 / SHA-384 signature over the manifest bytes, base64 encoded.</param>
public sealed record AgentUpdateManifestEnvelope(string Manifest, string Signature, string KeyId);
