using System.Globalization;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using EasyCert.Contracts;
using EasyCert.Core.Security;

namespace EasyCert.Core.Agents;

/// <summary>Builds the Linux installation commands and the script the quick one downloads from this server.</summary>
public static partial class InstallScript
{
    private static readonly Lazy<string> Template = new(() =>
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("install-agent.sh")
            ?? throw new InvalidOperationException("install-agent.sh is not embedded.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    });

    [GeneratedRegex(@"^https://[A-Za-z0-9.\-]+(:\d{1,5})?$|^https://\[[0-9A-Fa-f:.]+\](:\d{1,5})?$")]
    private static partial Regex SafeServerUrl();

    /// <summary>curl's public key pin of the agent endpoint ("sha256//" + base64 of the SPKI hash).</summary>
    public static string Pin(AgentCa ca) => "sha256//" + Convert.ToBase64String(SHA256.HashData(ca.ServerCertificate.PublicKey.ExportSubjectPublicKeyInfo()));

    public static bool IsSafeServerUrl(string url) => SafeServerUrl().IsMatch(url);

    /// <summary>
    /// The quick command shown in the portal. -k is safe: --pinnedpubkey still authenticates the server. The URL
    /// holds the single-use code: curl reads it from its standard input (echo is part of the shell), so the other
    /// users of the machine do not see it in the list of processes.
    /// </summary>
    public static string Command(string serverUrl, string secret, AgentCa ca)
        => $"echo 'url=\"{serverUrl.TrimEnd('/')}{string.Format(CultureInfo.InvariantCulture, AgentApi.InstallScript, secret)}\"' | curl -fsSk --pinnedpubkey '{Pin(ca)}' -K - | sudo sh";

    /// <summary>The first release that publishes install-agent.sh on GitHub.</summary>
    private static readonly Version FirstWithReleaseScript = new(0, 4, 4);

    /// <summary>
    /// The command that takes the script and the agent from the GitHub release instead of from this server, and
    /// asks for the association code. Null when this build is not a release that has them.
    /// </summary>
    public static string? VerifiedCommand(string serverUrl, string? version = null)
    {
        version ??= typeof(InstallScript).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        return IsSafeServerUrl(serverUrl.TrimEnd('/')) && Version.TryParse(version?.Split('+')[0], out var v) && v >= FirstWithReleaseScript
            ? $"curl -fsSL https://github.com/nicolafilippetto/EasyCert/releases/download/v{v}/install-agent.sh | sudo sh -s -- --server {serverUrl.TrimEnd('/')}"
            : null;
    }

    public static string Build(string serverUrl, string secret, AgentCa ca, IReadOnlyList<AgentPackageDto> packages)
    {
        if (!IsSafeServerUrl(serverUrl))
        {
            throw new ArgumentException("Invalid server URL.", nameof(serverUrl));
        }

        string Sha(string runtime) => packages.FirstOrDefault(p => p.Runtime == runtime)?.Sha256 ?? "";
        return Template.Value
            .Replace("__SERVER__", serverUrl.TrimEnd('/'), StringComparison.Ordinal)
            .Replace("__CODE__", AssociationCode.Create(secret, ca.Fingerprint), StringComparison.Ordinal)
            .Replace("__PIN__", Pin(ca), StringComparison.Ordinal)
            .Replace("__SHA_LINUX_X64__", Sha("linux-x64"), StringComparison.Ordinal)
            .Replace("__SHA_LINUX_ARM64__", Sha("linux-arm64"), StringComparison.Ordinal);
    }
}
