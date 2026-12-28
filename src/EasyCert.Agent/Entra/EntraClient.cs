using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace EasyCert.Agent.Entra;

/// <summary>An application published with Entra application proxy, as Microsoft Graph reports it.</summary>
public sealed record AppProxyApplication(string ObjectId, string DisplayName, string? ExternalUrl, string? Thumbprint, DateTimeOffset? Expires);

public sealed class EntraException(string message, HttpStatusCode? status = null) : Exception(message)
{
    public HttpStatusCode? Status { get; } = status;
}

/// <summary>
/// The few Microsoft Graph calls the agent makes, signed in as its own app registration with a certificate
/// (OAuth 2.0 client credentials with a JWT client assertion; no secret, no SDK). Application proxy is only
/// in the Graph beta endpoint: Microsoft may change it.
/// </summary>
public sealed class EntraClient : IDisposable
{
    public const string LoginHost = "login.microsoftonline.com";
    public const string GraphHost = "graph.microsoft.com";

    /// <summary>The audience of the proof of possession for addKey / removeKey (the Azure AD Graph application ID).</summary>
    private const string ProofAudience = "00000002-0000-0000-c000-000000000000";

    private static readonly string Select = "id,displayName,onPremisesPublishing";

    private readonly EntraOptions _options;
    private readonly X509Certificate2 _signIn;
    private readonly HttpClient _http;
    private readonly TimeProvider _time;
    private readonly bool _ownsCertificate;
    private string? _token;
    private DateTimeOffset _tokenExpires;

    /// <param name="handler">For tests; the default handler uses the system proxy settings.</param>
    /// <param name="ownsCertificate">Dispose <paramref name="signIn"/> with the client.</param>
    public EntraClient(EntraOptions options, X509Certificate2 signIn, HttpMessageHandler? handler = null, TimeProvider? time = null, bool ownsCertificate = false)
    {
        if (!options.IsConfigured)
        {
            throw new EntraException("The Microsoft Entra ID connection is not complete: tenant ID, client ID and object ID are required.");
        }

        _options = options;
        _signIn = signIn;
        _time = time ?? TimeProvider.System;
        _ownsCertificate = ownsCertificate;
        _http = handler is null ? new HttpClient() : new HttpClient(handler, disposeHandler: false);
        _http.Timeout = TimeSpan.FromSeconds(60);
        _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("EasyCertAgent", AgentInfo.Version));
    }

    // ---------------------------------------------------------------- sign-in

    /// <summary>An access token for Microsoft Graph (application permissions), cached until shortly before it expires.</summary>
    public async Task<string> GetTokenAsync(CancellationToken ct)
    {
        if (_token is not null && _time.GetUtcNow() < _tokenExpires)
        {
            return _token;
        }

        var tokenUrl = $"https://{LoginHost}/{_options.TenantId}/oauth2/v2.0/token";
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = _options.ClientId,
            ["scope"] = $"https://{GraphHost}/.default",
            ["grant_type"] = "client_credentials",
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = ClientAssertion(tokenUrl),
        });
        using var response = await _http.PostAsync(new Uri(tokenUrl), form, ct);
        var body = await ReadJsonAsync(response, ct);
        if (!response.IsSuccessStatusCode || body?["access_token"]?.GetValue<string>() is not { Length: > 0 } token)
        {
            var code = body?["error"]?.GetValue<string>() ?? ((int)response.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture);
            var description = FirstLine(body?["error_description"]?.GetValue<string>());
            throw new EntraException($"Sign-in to Microsoft Entra ID failed ({code}): {description}{SignInHint(description)}", response.StatusCode);
        }

        var lifetime = body["expires_in"]?.GetValue<int>() ?? 3600;
        _token = token;
        _tokenExpires = _time.GetUtcNow().AddSeconds(Math.Max(60, lifetime - 300));
        return token;
    }

    /// <summary>
    /// The client assertion: a JWT signed with the sign-in certificate (PS256, x5t#S256), as documented in
    /// "Microsoft identity platform application authentication certificate credentials".
    /// </summary>
    internal string ClientAssertion(string tokenUrl)
    {
        var now = _time.GetUtcNow().ToUnixTimeSeconds();
        var header = new JsonObject { ["alg"] = "PS256", ["typ"] = "JWT", ["x5t#S256"] = Base64Url(SHA256.HashData(_signIn.RawData)) };
        var claims = new JsonObject
        {
            ["aud"] = tokenUrl,
            ["iss"] = _options.ClientId,
            ["sub"] = _options.ClientId,
            ["jti"] = Guid.NewGuid().ToString(),
            ["nbf"] = now,
            ["iat"] = now,
            ["exp"] = now + 600,
        };
        return Sign(header, claims, RSASignaturePadding.Pss);
    }

    /// <summary>
    /// The proof of possession for addKey / removeKey: a JWT signed with a current sign-in certificate, as in
    /// "Generate proof-of-possession tokens for rolling keys" (RS256, issuer = object ID of the app).
    /// </summary>
    internal string ProofOfPossession()
    {
        var now = _time.GetUtcNow().ToUnixTimeSeconds();
        var header = new JsonObject
        {
            ["alg"] = "RS256",
            ["kid"] = _signIn.Thumbprint,
            ["x5t"] = Base64Url(_signIn.GetCertHash()),
            ["typ"] = "JWT",
        };
        var claims = new JsonObject { ["aud"] = ProofAudience, ["iss"] = _options.ObjectId, ["nbf"] = now, ["iat"] = now, ["exp"] = now + 600 };
        return Sign(header, claims, RSASignaturePadding.Pkcs1);
    }

    private string Sign(JsonObject header, JsonObject claims, RSASignaturePadding padding)
    {
        var data = Base64Url(Encoding.UTF8.GetBytes(header.ToJsonString())) + "." + Base64Url(Encoding.UTF8.GetBytes(claims.ToJsonString()));
        using var rsa = _signIn.GetRSAPrivateKey() ?? throw new EntraException("The sign-in certificate has no RSA private key.");
        return data + "." + Base64Url(rsa.SignData(Encoding.ASCII.GetBytes(data), HashAlgorithmName.SHA256, padding));
    }

    internal static string Base64Url(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    // ---------------------------------------------------------------- application proxy

    /// <summary>
    /// Reads an application proxy app by the Object ID of its app registration or, failing that, by its
    /// Application (client) ID.
    /// </summary>
    public async Task<AppProxyApplication> GetAppProxyApplicationAsync(string id, CancellationToken ct)
    {
        if (!Guid.TryParse(id, out var guid))
        {
            throw new EntraException($"\"{id}\" is not an ID: use the Object ID or the Application (client) ID of the app registration.");
        }

        var node = await GraphAsync(HttpMethod.Get, $"beta/applications/{guid}?$select={Select}", null, ct, notFoundIsNull: true)
            ?? await GraphAsync(HttpMethod.Get, $"beta/applications(appId='{guid}')?$select={Select}", null, ct, notFoundIsNull: true)
            ?? throw new EntraException(
                $"No app registration has the Object ID or Application (client) ID {guid}, or this agent cannot see it. Use the IDs shown in App registrations "
                + "(not the Object ID of the Enterprise application), and make the agent's app an owner of it.", HttpStatusCode.NotFound);

        var publishing = node["onPremisesPublishing"];
        var metadata = publishing?["verifiedCustomDomainCertificatesMetadata"];
        return new AppProxyApplication(
            node["id"]?.GetValue<string>() ?? guid.ToString(),
            node["displayName"]?.GetValue<string>() ?? "",
            publishing?["externalUrl"]?.GetValue<string>(),
            metadata?["thumbprint"]?.GetValue<string>(),
            DateTimeOffset.TryParse(metadata?["expiryDate"]?.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var e) ? e : null);
    }

    /// <summary>
    /// Replaces the custom domain certificate of an application proxy app: a PFX with its password, as in
    /// Microsoft's sample "replace the certificate of application proxy apps" (PATCH, beta endpoint).
    /// </summary>
    public async Task UploadAppProxyCertificateAsync(string objectId, byte[] pfx, string password, CancellationToken ct)
    {
        var body = new JsonObject
        {
            ["onPremisesPublishing"] = new JsonObject
            {
                ["verifiedCustomDomainKeyCredential"] = new JsonObject { ["type"] = "X509CertAndPassword", ["value"] = Convert.ToBase64String(pfx) },
                ["verifiedCustomDomainPasswordCredential"] = new JsonObject { ["value"] = password },
            },
        };
        await GraphAsync(HttpMethod.Patch, $"beta/applications/{Uri.EscapeDataString(objectId)}", body, ct);
    }

    // ---------------------------------------------------------------- renewal of the agent's own certificate

    /// <summary>Adds a certificate (public part only) to the agent's own app registration; returns its key ID.</summary>
    public async Task<Guid?> AddOwnKeyAsync(X509Certificate2 certificate, CancellationToken ct)
    {
        var body = new JsonObject
        {
            ["keyCredential"] = new JsonObject
            {
                ["type"] = "AsymmetricX509Cert",
                ["usage"] = "Verify",
                ["key"] = Convert.ToBase64String(EntraCredentialStore.PublicCertificate(certificate)),
                ["displayName"] = certificate.Subject,
            },
            ["passwordCredential"] = null,
            ["proof"] = ProofOfPossession(),
        };
        var result = await GraphAsync(HttpMethod.Post, $"v1.0/applications/{_options.ObjectId}/addKey", body, ct);
        return Guid.TryParse(result?["keyId"]?.GetValue<string>(), out var keyId) ? keyId : null;
    }

    /// <summary>
    /// The key ID of a certificate on the agent's own app registration, matched by thumbprint; null when it is
    /// not there or the agent may not read its own app registration.
    /// </summary>
    public async Task<Guid?> FindOwnKeyIdAsync(string thumbprint, CancellationToken ct)
    {
        foreach (var key in await OwnKeysAsync(ct) ?? [])
        {
            if (key?["customKeyIdentifier"]?.GetValue<string>() is { Length: > 0 } custom
                && string.Equals(HexFromBase64(custom), thumbprint, StringComparison.OrdinalIgnoreCase)
                && Guid.TryParse(key["keyId"]?.GetValue<string>(), out var keyId))
            {
                return keyId;
            }
        }

        return null;
    }

    /// <summary>Whether the agent's own app registration has this key; null when the agent may not read it.</summary>
    public async Task<bool?> HasOwnKeyAsync(Guid keyId, CancellationToken ct)
        => (await OwnKeysAsync(ct))?.Any(k => Guid.TryParse(k?["keyId"]?.GetValue<string>(), out var id) && id == keyId);

    private async Task<JsonArray?> OwnKeysAsync(CancellationToken ct)
    {
        try
        {
            var node = await GraphAsync(HttpMethod.Get, $"v1.0/applications/{_options.ObjectId}?$select=keyCredentials", null, ct, notFoundIsNull: true);
            return node?["keyCredentials"] as JsonArray;
        }
        catch (EntraException)
        {
            return null;
        }
    }

    private static string? HexFromBase64(string value)
    {
        var buffer = new byte[value.Length];
        return Convert.TryFromBase64String(value, buffer, out var length) ? Convert.ToHexString(buffer, 0, length) : null;
    }

    /// <summary>Removes a certificate from the agent's own app registration.</summary>
    public async Task RemoveOwnKeyAsync(Guid keyId, CancellationToken ct)
    {
        var body = new JsonObject { ["keyId"] = keyId.ToString(), ["proof"] = ProofOfPossession() };
        await GraphAsync(HttpMethod.Post, $"v1.0/applications/{_options.ObjectId}/removeKey", body, ct);
    }

    // ---------------------------------------------------------------- plumbing

    private async Task<JsonNode?> GraphAsync(HttpMethod method, string path, JsonNode? body, CancellationToken ct, bool notFoundIsNull = false)
    {
        using var request = new HttpRequestMessage(method, new Uri($"https://{GraphHost}/{path}"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await GetTokenAsync(ct));
        if (body is not null)
        {
            request.Content = JsonContent.Create(body);
        }

        using var response = await _http.SendAsync(request, ct);
        var json = await ReadJsonAsync(response, ct);
        if (response.IsSuccessStatusCode)
        {
            return json ?? new JsonObject();
        }

        if (notFoundIsNull && response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.BadRequest)
        {
            return null;
        }

        var code = json?["error"]?["code"]?.GetValue<string>() ?? ((int)response.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture);
        var message = FirstLine(json?["error"]?["message"]?.GetValue<string>());
        throw new EntraException($"Microsoft Graph refused the request ({code}): {message}{GraphHint(response.StatusCode)}", response.StatusCode);
    }

    private static async Task<JsonNode?> ReadJsonAsync(HttpResponseMessage response, CancellationToken ct)
    {
        var text = await response.Content.ReadAsStringAsync(ct);
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        try
        {
            return JsonNode.Parse(text);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string FirstLine(string? text)
    {
        var line = (text ?? "").Split('\n', 2)[0].Trim();
        return line.Length > 300 ? line[..300] : line;
    }

    private static string SignInHint(string description) => description switch
    {
        _ when description.Contains("AADSTS700027", StringComparison.Ordinal) || description.Contains("AADSTS700024", StringComparison.Ordinal)
            => " (upload the agent's sign-in certificate to the app registration, Certificates & secrets, and check the server clock)",
        _ when description.Contains("AADSTS700016", StringComparison.Ordinal) => " (check the Application (client) ID and the tenant ID)",
        _ when description.Contains("AADSTS90002", StringComparison.Ordinal) => " (check the tenant ID)",
        _ => "",
    };

    private static string GraphHint(HttpStatusCode status) => status switch
    {
        HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized
            => " (give the agent's app the Microsoft Graph application permission Application.ReadWrite.OwnedBy with admin consent, and make it an owner of the application proxy app)",
        _ => "",
    };

    /// <summary>The sign-in certificate this client uses.</summary>
    public X509Certificate2 SignInCertificate => _signIn;

    public void Dispose()
    {
        _http.Dispose();
        if (_ownsCertificate)
        {
            _signIn.Dispose();
        }
    }
}
