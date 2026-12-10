using System.Text.RegularExpressions;

namespace EasyCert.Core.Services;

public static partial class Names
{
    [GeneratedRegex(@"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")]
    private static partial Regex DnsNameRegex();

    /// <summary>Lower-cases and validates a DNS name (wildcards allowed when <paramref name="allowWildcard"/>).</summary>
    public static string NormalizeDnsName(string name, bool allowWildcard)
    {
        var n = name.Trim().TrimEnd('.').ToLowerInvariant();
        if (n.Length > 253 || !DnsNameRegex().IsMatch(n) || (!allowWildcard && n.StartsWith("*.", StringComparison.Ordinal)))
        {
            throw new ArgumentException($"\"{name}\" is not a valid DNS name.");
        }

        return n;
    }

    /// <summary>The domain record that must exist (delegated) to validate a certificate name.</summary>
    public static string BaseName(string dnsName) => dnsName.StartsWith("*.", StringComparison.Ordinal) ? dnsName[2..] : dnsName;
}
