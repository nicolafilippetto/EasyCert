using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EasyCert.Contracts;

namespace EasyCert.Agent;

/// <summary>
/// HTTPS client towards the core. The server certificate must chain to the agent CA whose SHA-256
/// fingerprint is configured locally (pinning) and carry the server authentication usage.
/// </summary>
public sealed class ServerConnection : IDisposable
{
    /// <summary>Largest CA certificate accepted while the server is not authenticated yet.</summary>
    internal const int MaxCaBytes = 64 * 1024;

    private readonly HttpClient _http;

    /// <param name="trustedCa">The pinned agent CA: the only root accepted for the server certificate.</param>
    public ServerConnection(AgentOptions options, X509Certificate2 trustedCa, X509Certificate2? clientCertificate)
    {
        var baseUri = ParseServerUrl(options);
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, cert, _, errors) => ValidateServer(cert, errors, trustedCa),
                ClientCertificates = clientCertificate is null ? null : [clientCertificate],
                LocalCertificateSelectionCallback = clientCertificate is null ? null : (_, _, _, _, _) => clientCertificate,
            },
        };
        _http = new HttpClient(handler) { BaseAddress = baseUri, Timeout = TimeSpan.FromSeconds(60) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd($"EasyCert-Agent/{AgentInfo.Version}");
    }

    private static Uri ParseServerUrl(AgentOptions options)
        => Uri.TryCreate(options.ServerUrl, UriKind.Absolute, out var baseUri) && baseUri.Scheme == Uri.UriSchemeHttps
            ? baseUri
            : throw new InvalidOperationException("Agent:ServerUrl must be an https URL.");

    /// <summary>
    /// Downloads the agent CA and accepts it only if its SHA-256 matches the configured fingerprint.
    /// The download itself needs no trust: the fingerprint check authenticates the content.
    /// </summary>
    public static async Task<X509Certificate2> FetchPinnedCaAsync(AgentOptions options, CancellationToken ct)
    {
        var expected = NormalizeFingerprint(options.CaFingerprint);
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                // Bootstrap only: the response is verified against the pinned fingerprint below.
#pragma warning disable CA5359
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
#pragma warning restore CA5359
            },
        };
        using var http = new HttpClient(handler) { BaseAddress = ParseServerUrl(options), Timeout = TimeSpan.FromSeconds(30), MaxResponseContentBufferSize = MaxCaBytes };
        var pem = await http.GetStringAsync(AgentApi.CaCertificate.TrimStart('/'), ct);
        var ca = X509Certificate2.CreateFromPem(pem);
        if (Convert.ToHexStringLower(SHA256.HashData(ca.RawData)) != expected)
        {
            ca.Dispose();
            throw new CryptographicException("This is not the EasyCert server of the association code (its agent CA has a different fingerprint). Check the address and the code.");
        }

        return ca;
    }

    /// <summary>
    /// "easycert.example.internal", "10.0.0.5:9443" or a full URL to the agent endpoint URL; a bare host
    /// gets https and the default agent port. Returns null when the address is not usable.
    /// </summary>
    public static string? NormalizeServerUrl(string? address)
    {
        var a = (address ?? "").Trim().TrimEnd('/');
        if (a.Length == 0 || a.Any(char.IsWhiteSpace))
        {
            return null;
        }

        if (!a.Contains("://", StringComparison.Ordinal))
        {
            var hasPort = a.StartsWith('[') ? a.Contains("]:", StringComparison.Ordinal) : a.Count(c => c == ':') == 1;
            a = "https://" + (hasPort ? a : a.Contains(':', StringComparison.Ordinal) && !a.StartsWith('[') ? $"[{a}]:{AgentApi.DefaultPort}" : $"{a}:{AgentApi.DefaultPort}");
        }

        return Uri.TryCreate(a, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.AbsolutePath == "/"
            && string.IsNullOrEmpty(uri.Query) && string.IsNullOrEmpty(uri.UserInfo)
            ? uri.GetLeftPart(UriPartial.Authority)
            : null;
    }

    public static string NormalizeFingerprint(string fingerprint)
    {
        var f = fingerprint.Trim().ToLowerInvariant();
        f = f.StartsWith("sha256:", StringComparison.Ordinal) ? f[7..] : f;
        f = f.Replace(":", "", StringComparison.Ordinal);
        if (f.Length != 64 || !f.All(Uri.IsHexDigit))
        {
            throw new InvalidOperationException("Agent:CaFingerprint must be a sha256 fingerprint.");
        }

        return f;
    }

    internal static bool ValidateServer(X509Certificate? cert, SslPolicyErrors errors, X509Certificate2 trustedCa)
    {
        // The host name is not checked: whoever installs the agent may type an IP address or another
        // name. Trust comes from the pinned EasyCert agent CA alone, which issues the ServerAuth usage
        // only to the EasyCert server itself (agents get ClientAuth only).
        if (cert is null || (errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
        {
            return false;
        }

        using var leaf = X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(trustedCa);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        return chain.Build(leaf);
    }

    public async Task<T> PostAsync<T>(string path, object body, CancellationToken ct)
    {
        using var response = await _http.PostAsJsonAsync(path.TrimStart('/'), body, AgentApi.Json, ct);
        await EnsureAsync(response, ct);
        return (await response.Content.ReadFromJsonAsync<T>(AgentApi.Json, ct))!;
    }

    public async Task<T> GetAsync<T>(string path, CancellationToken ct)
    {
        using var response = await _http.GetAsync(path.TrimStart('/'), ct);
        await EnsureAsync(response, ct);
        return (await response.Content.ReadFromJsonAsync<T>(AgentApi.Json, ct))!;
    }

    public async Task<byte[]> GetBytesAsync(string path, CancellationToken ct)
    {
        using var response = await _http.GetAsync(path.TrimStart('/'), ct);
        await EnsureAsync(response, ct);
        return await response.Content.ReadAsByteArrayAsync(ct);
    }

    private static async Task EnsureAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (!response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadAsStringAsync(ct);
            throw new ServerException((int)response.StatusCode, $"Server returned HTTP {(int)response.StatusCode}: {(body.Length > 500 ? body[..500] : body)}");
        }
    }

    public void Dispose() => _http.Dispose();
}

public sealed class ServerException(int status, string message) : Exception(message)
{
    public int Status { get; } = status;
}

public static class AgentInfo
{
    public static string Version { get; } = typeof(AgentInfo).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    public static string RuntimeId => System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier;
}
