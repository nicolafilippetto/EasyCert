using System.Net.Http.Json;
using System.Text.Json.Serialization;

namespace EasyCert.Acme;

/// <summary>Registration returned by acme-dns for one delegated domain.</summary>
public sealed class AcmeDnsRegistration
{
    [JsonPropertyName("username")]
    public string Username { get; set; } = "";

    [JsonPropertyName("password")]
    public string Password { get; set; } = "";

    /// <summary>The CNAME target, e.g. <c>0f2a...e1.acme.example.net</c>.</summary>
    [JsonPropertyName("fulldomain")]
    public string FullDomain { get; set; } = "";

    [JsonPropertyName("subdomain")]
    public string Subdomain { get; set; } = "";
}

/// <summary>Client for the acme-dns HTTP API (register / update).</summary>
public sealed class AcmeDnsClient(HttpClient http, Uri baseUrl)
{
    public async Task<AcmeDnsRegistration> RegisterAsync(CancellationToken ct = default)
    {
        using var response = await http.PostAsync(new Uri(baseUrl, "register"), content: null, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw new AcmeException($"acme-dns registration failed: HTTP {(int)response.StatusCode}");
        }

        var reg = await response.Content.ReadFromJsonAsync<AcmeDnsRegistration>(ct);
        if (reg is null || string.IsNullOrEmpty(reg.FullDomain) || string.IsNullOrEmpty(reg.Username))
        {
            throw new AcmeException("acme-dns returned an incomplete registration.");
        }

        return reg;
    }

    public async Task UpdateTxtAsync(AcmeDnsRegistration registration, string txtValue, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(baseUrl, "update"))
        {
            Content = JsonContent.Create(new { subdomain = registration.Subdomain, txt = txtValue }),
        };
        request.Headers.Add("X-Api-User", registration.Username);
        request.Headers.Add("X-Api-Key", registration.Password);
        using var response = await http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw new AcmeException($"acme-dns update failed: HTTP {(int)response.StatusCode}");
        }
    }
}
