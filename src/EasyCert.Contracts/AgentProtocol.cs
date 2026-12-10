using System.Text.Json;
using System.Text.Json.Serialization;

namespace EasyCert.Contracts;

/// <summary>
/// Agent protocol, version 1. The agent always initiates the connection (outbound only) and,
/// after enrollment, authenticates with a client certificate issued by the EasyCert agent CA.
///
/// The server never sends commands, paths or scripts: it only says "certificate X should be
/// installed with the action named Y". What action Y does is defined exclusively in the agent's
/// local configuration file.
/// </summary>
public static class AgentApi
{
    public const string Prefix = "/api/agent/v1";
    public const string Enroll = Prefix + "/enroll";

    /// <summary>The agent CA certificate (PEM); public, the agent checks it against its pinned fingerprint.</summary>
    public const string CaCertificate = Prefix + "/ca.pem";
    public const string Heartbeat = Prefix + "/heartbeat";
    public const string Material = Prefix + "/deployments/{0}/material";
    public const string RenewIdentity = Prefix + "/identity/renew";
    public const string UpdateManifest = Prefix + "/update/manifest";
    public const string UpdatePackage = Prefix + "/update/package/{0}";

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

/// <summary>An installation action the agent has configured locally (name and type only, never its details).</summary>
public sealed record AgentActionInfo(string Name, string Type, string? Description);

public sealed record DeploymentReport(Guid DeploymentId, string Thumbprint, bool Success, string Message, DateTimeOffset At);

public sealed record HeartbeatRequest(
    string AgentVersion,
    string Hostname,
    string OsDescription,
    IReadOnlyList<AgentActionInfo> Actions,
    IReadOnlyList<DeploymentReport> Reports);

/// <summary>Desired state: certificate <paramref name="Thumbprint"/> installed through local action <paramref name="Action"/>.</summary>
public sealed record DeploymentAssignment(Guid DeploymentId, Guid CertificateId, string CertificateName, string Thumbprint, string Action);

public sealed record HeartbeatResponse(
    AgentState State,
    IReadOnlyList<DeploymentAssignment> Deployments,
    int PollSeconds,
    AgentUpdateInfo? Update);

public sealed record CertificateMaterial(
    Guid DeploymentId,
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
