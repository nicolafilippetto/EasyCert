using System.Reflection;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using EasyCert.Contracts;
using EasyCert.Core.Security;

namespace EasyCert.Core.Agents;

/// <summary>Builds the one-line Linux installation command and the script it downloads.</summary>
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

    /// <summary>The command shown in the portal. -k is safe: --pinnedpubkey still authenticates the server.</summary>
    public static string Command(string serverUrl, string secret, AgentCa ca)
        => $"curl -fsSk --pinnedpubkey '{Pin(ca)}' {serverUrl.TrimEnd('/')}{string.Format(System.Globalization.CultureInfo.InvariantCulture, AgentApi.InstallScript, secret)} | sudo sh";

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
