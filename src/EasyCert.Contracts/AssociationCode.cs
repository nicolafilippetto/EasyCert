using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;

namespace EasyCert.Contracts;

/// <summary>
/// The code a server is associated with: "EC1.&lt;secret&gt;.&lt;fingerprint&gt;". It carries both the
/// single-use enrollment secret and the SHA-256 fingerprint of the EasyCert agent CA, so that whoever
/// installs an agent only types the server address and this code, and the agent can still verify that
/// it talks to the right EasyCert before sending anything.
/// </summary>
public static class AssociationCode
{
    private const string Prefix = "EC1";

    public static string Create(string secret, string caFingerprint)
        => $"{Prefix}.{secret}.{Base64Url.EncodeToString(Convert.FromHexString(NormalizeFingerprint(caFingerprint)))}";

    /// <summary>A new random secret (192 bits, base64url).</summary>
    public static string NewSecret() => Base64Url.EncodeToString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24));

    /// <summary>Splits a code into the enrollment secret and the CA fingerprint ("sha256:" + hex).</summary>
    public static bool TryParse(string? code, [NotNullWhen(true)] out string? secret, [NotNullWhen(true)] out string? caFingerprint)
    {
        secret = null;
        caFingerprint = null;
        var parts = (code ?? "").Trim().Split('.');
        if (parts.Length != 3 || parts[0] != Prefix || parts[1].Length is < 16 or > 128 || !IsBase64Url(parts[1]))
        {
            return false;
        }

        try
        {
            var fingerprint = Base64Url.DecodeFromChars(parts[2]);
            if (fingerprint.Length != 32)
            {
                return false;
            }

            secret = parts[1];
            caFingerprint = "sha256:" + Convert.ToHexStringLower(fingerprint);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>"sha256:AB:CD..." or "abcd..." to lower-case hex.</summary>
    public static string NormalizeFingerprint(string fingerprint)
    {
        var s = fingerprint.Trim();
        if (s.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
        {
            s = s[7..];
        }

        return s.Replace(":", "", StringComparison.Ordinal).ToLowerInvariant();
    }

    private static bool IsBase64Url(string s) => s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
}
