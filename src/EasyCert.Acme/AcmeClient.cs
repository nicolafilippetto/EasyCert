using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace EasyCert.Acme;

/// <summary>
/// Small, dependency-free ACME (RFC 8555) client. It implements exactly what EasyCert needs:
/// account registration (optionally with External Account Binding), orders, dns-01 challenges,
/// finalization and certificate download. Every request is a JWS-signed POST; reads use POST-as-GET.
/// </summary>
public sealed class AcmeClient
{
    private const int MaxBadNonceRetries = 5;

    /// <summary>
    /// The host of the CA's directory, set on every request: the HTTP handler can then refuse internal
    /// addresses for the other hosts the CA's answers may name.
    /// </summary>
    public static readonly HttpRequestOptionsKey<string> DirectoryHost = new("EasyCert.Acme.DirectoryHost");

    private static readonly MediaTypeHeaderValue JoseJson = new("application/jose+json");

    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>RFC 8555 section 6.1: every request must carry a User-Agent.</summary>
    public static readonly string UserAgent = $"EasyCert/{typeof(AcmeClient).Assembly.GetName().Version?.ToString(3) ?? "0.0.0"}";

    private readonly HttpClient _http;
    private readonly Uri _directoryUrl;
    private readonly ILogger _logger;
    private AcmeDirectory? _directory;
    private string? _nonce;

    public AcmeClient(HttpClient http, Uri directoryUrl, AccountKey accountKey, Uri? accountUrl = null, ILogger? logger = null)
    {
        _http = http;
        _directoryUrl = RequireHttps(directoryUrl);
        AccountKey = accountKey;
        AccountUrl = accountUrl;
        _logger = logger ?? NullLogger.Instance;
    }

    public AccountKey AccountKey { get; }

    /// <summary>The account URL ("kid"), known after <see cref="RegisterAccountAsync"/>.</summary>
    public Uri? AccountUrl { get; private set; }

    /// <summary>Polling interval used while waiting for authorizations and orders.</summary>
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(2);

    public TimeSpan PollTimeout { get; set; } = TimeSpan.FromMinutes(5);

    public async Task<AcmeDirectory> GetDirectoryAsync(CancellationToken ct = default)
    {
        if (_directory is not null)
        {
            return _directory;
        }

        using var dirRequest = new HttpRequestMessage(HttpMethod.Get, RequireHttps(_directoryUrl));
        Prepare(dirRequest);
        using var response = await _http.SendAsync(dirRequest, ct);
        await EnsureSuccessAsync(response, "fetching the ACME directory", ct);
        _directory = await response.Content.ReadFromJsonAsync<AcmeDirectory>(Json, ct)
            ?? throw new AcmeException("Empty ACME directory.");
        return _directory;
    }

    /// <summary>Creates the account, or finds the existing one for this key.</summary>
    public async Task<Uri> RegisterAccountAsync(IEnumerable<string> contactEmails, bool termsOfServiceAgreed, ExternalAccountBinding? eab = null, CancellationToken ct = default)
    {
        var dir = await GetDirectoryAsync(ct);
        if (dir.Meta?.ExternalAccountRequired == true && eab is null)
        {
            throw new AcmeException("This CA requires External Account Binding (EAB) credentials.");
        }

        var payload = new JsonObject
        {
            ["termsOfServiceAgreed"] = termsOfServiceAgreed,
        };
        var contacts = contactEmails.Where(e => !string.IsNullOrWhiteSpace(e)).Select(e => (JsonNode)$"mailto:{e.Trim()}").ToArray();
        if (contacts.Length > 0)
        {
            payload["contact"] = new JsonArray(contacts);
        }

        if (eab is not null)
        {
            payload["externalAccountBinding"] = BuildEab(eab, dir.NewAccount);
        }

        using var response = await PostAsync(dir.NewAccount, payload.ToJsonString(), useJwk: true, ct);
        var location = response.Headers.Location ?? throw new AcmeException("The CA did not return an account URL.");
        AccountUrl = location;
        _logger.LogInformation("ACME account ready at {AccountUrl}", location);
        return location;
    }

    /// <summary>Replaces the account's contact addresses (RFC 8555 section 7.3.2); none removes them.</summary>
    public async Task UpdateContactAsync(IEnumerable<string> contactEmails, CancellationToken ct = default)
    {
        var accountUrl = AccountUrl ?? throw new AcmeException("The account URL is not known yet.");
        var contacts = contactEmails.Where(e => !string.IsNullOrWhiteSpace(e)).Select(e => (JsonNode)$"mailto:{e.Trim()}").ToArray();
        var payload = new JsonObject { ["contact"] = new JsonArray(contacts) };
        using var response = await PostAsync(accountUrl, payload.ToJsonString(), useJwk: false, ct);
        _logger.LogInformation("ACME account {AccountUrl} contact updated", accountUrl);
    }

    public async Task<AcmeOrder> NewOrderAsync(IEnumerable<string> dnsNames, CancellationToken ct = default)
    {
        var dir = await GetDirectoryAsync(ct);
        var payload = new
        {
            identifiers = dnsNames.Select(n => new AcmeIdentifier { Type = "dns", Value = n }).ToArray(),
        };
        using var response = await PostAsync(dir.NewOrder, JsonSerializer.Serialize(payload, Json), useJwk: false, ct);
        var order = await ReadAsync<AcmeOrder>(response, ct);
        order.Location = response.Headers.Location ?? throw new AcmeException("The CA did not return an order URL.");
        return order;
    }

    public async Task<AcmeOrder> GetOrderAsync(Uri orderUrl, CancellationToken ct = default)
    {
        using var response = await PostAsync(orderUrl, null, useJwk: false, ct);
        var order = await ReadAsync<AcmeOrder>(response, ct);
        order.Location = orderUrl;
        return order;
    }

    public async Task<AcmeAuthorization> GetAuthorizationAsync(Uri url, CancellationToken ct = default)
    {
        using var response = await PostAsync(url, null, useJwk: false, ct);
        return await ReadAsync<AcmeAuthorization>(response, ct);
    }

    /// <summary>Tells the CA the challenge is ready to be validated.</summary>
    public async Task<AcmeChallenge> AnswerChallengeAsync(Uri challengeUrl, CancellationToken ct = default)
    {
        using var response = await PostAsync(challengeUrl, "{}", useJwk: false, ct);
        return await ReadAsync<AcmeChallenge>(response, ct);
    }

    public async Task<AcmeAuthorization> WaitForAuthorizationAsync(Uri url, CancellationToken ct = default)
    {
        var deadline = DateTimeOffset.UtcNow + PollTimeout;
        while (true)
        {
            var authz = await GetAuthorizationAsync(url, ct);
            switch (authz.Status)
            {
                case "valid":
                    return authz;
                case "pending" or "processing":
                    break;
                default:
                    var problem = authz.Challenges.FirstOrDefault(c => c.Error is not null)?.Error;
                    throw new AcmeException($"Authorization for {authz.Identifier.Value} is {authz.Status}", problem);
            }

            if (DateTimeOffset.UtcNow > deadline)
            {
                throw new AcmeException($"Timed out waiting for authorization of {authz.Identifier.Value}.");
            }

            await Task.Delay(PollInterval, ct);
        }
    }

    public async Task<AcmeOrder> FinalizeAsync(AcmeOrder order, byte[] csrDer, CancellationToken ct = default)
    {
        var payload = JsonSerializer.Serialize(new { csr = Base64Url.EncodeToString(csrDer) }, Json);
        using (var response = await PostAsync(order.Finalize, payload, useJwk: false, ct))
        {
            await ReadAsync<AcmeOrder>(response, ct);
        }

        var deadline = DateTimeOffset.UtcNow + PollTimeout;
        while (true)
        {
            var current = await GetOrderAsync(order.Location, ct);
            switch (current.Status)
            {
                case "valid":
                    return current;
                case "processing" or "ready" or "pending":
                    break;
                default:
                    throw new AcmeException($"Order is {current.Status}", current.Error);
            }

            if (DateTimeOffset.UtcNow > deadline)
            {
                throw new AcmeException("Timed out waiting for the order to be issued.");
            }

            await Task.Delay(PollInterval, ct);
        }
    }

    /// <summary>Downloads the PEM chain (leaf first) of an issued order.</summary>
    public async Task<string> DownloadCertificateAsync(AcmeOrder order, CancellationToken ct = default)
    {
        var url = order.Certificate ?? throw new AcmeException("The order has no certificate URL.");
        using var response = await PostAsync(url, null, useJwk: false, ct, accept: "application/pem-certificate-chain");
        return await response.Content.ReadAsStringAsync(ct);
    }

    private JsonObject BuildEab(ExternalAccountBinding eab, Uri newAccountUrl)
    {
        var protectedHeader = new JsonObject
        {
            ["alg"] = "HS256",
            ["kid"] = eab.KeyId,
            ["url"] = newAccountUrl.ToString(),
        };
        var protectedB64 = B64(protectedHeader.ToJsonString());
        var payloadB64 = B64(JsonSerializer.Serialize(AccountKey.Jwk));
        byte[] hmacKey;
        try
        {
            hmacKey = Base64Url.DecodeFromChars(eab.HmacKey.Trim());
        }
        catch (FormatException ex)
        {
            throw new AcmeException("The EAB HMAC key is not valid base64url.", ex);
        }

        var signature = HMACSHA256.HashData(hmacKey, Encoding.ASCII.GetBytes($"{protectedB64}.{payloadB64}"));
        return new JsonObject
        {
            ["protected"] = protectedB64,
            ["payload"] = payloadB64,
            ["signature"] = Base64Url.EncodeToString(signature),
        };
    }

    /// <summary>
    /// Every URL the client calls, including those the CA returns (account, orders, challenges, certificate),
    /// must be absolute https: a CA answer cannot point the client at a plain-http or internal service.
    /// </summary>
    private static Uri RequireHttps(Uri url)
        => url.IsAbsoluteUri && url.Scheme == Uri.UriSchemeHttps
            ? url
            : throw new AcmeException($"The CA gave an URL that is not https: {url}");

    private async Task<HttpResponseMessage> PostAsync(Uri url, string? payloadJson, bool useJwk, CancellationToken ct, string? accept = null)
    {
        RequireHttps(url);
        for (var attempt = 0; ; attempt++)
        {
            var nonce = await GetNonceAsync(ct);
            var protectedHeader = new JsonObject
            {
                ["alg"] = AccountKey.Algorithm.JwsAlgorithm,
                ["nonce"] = nonce,
                ["url"] = url.ToString(),
            };
            if (useJwk || AccountUrl is null)
            {
                if (!useJwk)
                {
                    throw new AcmeException("The ACME account must be registered before this request.");
                }

                var jwk = new JsonObject();
                foreach (var (k, v) in AccountKey.Jwk)
                {
                    jwk[k] = v;
                }

                protectedHeader["jwk"] = jwk;
            }
            else
            {
                protectedHeader["kid"] = AccountUrl.ToString();
            }

            var protectedB64 = B64(protectedHeader.ToJsonString());
            var payloadB64 = payloadJson is null ? string.Empty : B64(payloadJson);
            var signature = AccountKey.Algorithm.SignJws(AccountKey.Key, Encoding.ASCII.GetBytes($"{protectedB64}.{payloadB64}"));
            var body = new JsonObject
            {
                ["protected"] = protectedB64,
                ["payload"] = payloadB64,
                ["signature"] = Base64Url.EncodeToString(signature),
            }.ToJsonString();

            using var request = new HttpRequestMessage(HttpMethod.Post, url)
            {
                Content = new StringContent(body, Encoding.UTF8),
            };
            request.Content.Headers.ContentType = JoseJson;
            Prepare(request);
            if (accept is not null)
            {
                request.Headers.Accept.ParseAdd(accept);
            }

            var response = await _http.SendAsync(request, ct);
            _nonce = response.Headers.TryGetValues("Replay-Nonce", out var values) ? values.FirstOrDefault() : null;

            if (response.IsSuccessStatusCode)
            {
                return response;
            }

            var problem = await TryReadProblemAsync(response, ct);
            response.Dispose();
            if (problem?.Type == "urn:ietf:params:acme:error:badNonce" && attempt < MaxBadNonceRetries)
            {
                _logger.LogDebug("ACME server rejected the nonce, retrying");
                continue;
            }

            throw new AcmeException($"ACME request to {url} failed with HTTP {(int)response.StatusCode}", problem);
        }
    }

    private async Task<string> GetNonceAsync(CancellationToken ct)
    {
        if (_nonce is { } cached)
        {
            _nonce = null;
            return cached;
        }

        var dir = await GetDirectoryAsync(ct);
        using var request = new HttpRequestMessage(HttpMethod.Head, RequireHttps(dir.NewNonce));
        Prepare(request);
        using var response = await _http.SendAsync(request, ct);
        if (response.StatusCode is not (HttpStatusCode.OK or HttpStatusCode.NoContent))
        {
            throw new AcmeException($"Could not get a nonce: HTTP {(int)response.StatusCode}");
        }

        return response.Headers.TryGetValues("Replay-Nonce", out var values)
            ? values.First()
            : throw new AcmeException("The CA did not return a Replay-Nonce header.");
    }

    private void Prepare(HttpRequestMessage request)
    {
        request.Headers.UserAgent.ParseAdd(UserAgent);
        request.Options.Set(DirectoryHost, _directoryUrl.IdnHost);
    }

    private static async Task<T> ReadAsync<T>(HttpResponseMessage response, CancellationToken ct)
        => await response.Content.ReadFromJsonAsync<T>(Json, ct)
           ?? throw new AcmeException($"Empty {typeof(T).Name} response.");

    private static async Task<AcmeProblem?> TryReadProblemAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            return await response.Content.ReadFromJsonAsync<AcmeProblem>(Json, ct);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static async Task EnsureSuccessAsync(HttpResponseMessage response, string what, CancellationToken ct)
    {
        if (!response.IsSuccessStatusCode)
        {
            var problem = await TryReadProblemAsync(response, ct);
            throw new AcmeException($"Failed {what}: HTTP {(int)response.StatusCode}", problem);
        }
    }

    private static string B64(string s) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(s));
}
