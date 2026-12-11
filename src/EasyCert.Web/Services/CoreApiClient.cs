using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using EasyCert.Contracts;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.Extensions.Options;

namespace EasyCert.Web.Services;

public sealed class CoreApiException(string message) : Exception(message);

/// <summary>Typed client for the core admin API. Every call carries the signed-in user for the audit log.</summary>
public sealed class CoreApiClient(HttpClient http, AuthenticationStateProvider auth, IOptions<WebOptions> options)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { Converters = { new JsonStringEnumConverter() } };

    private string? _token;

    public Task<MetaInfo> MetaAsync() => GetAsync<MetaInfo>("meta");
    public Task<DashboardDto> DashboardAsync() => GetAsync<DashboardDto>("dashboard");

    public Task<List<CaAccountDto>> CaAccountsAsync() => GetAsync<List<CaAccountDto>>("ca-accounts");
    public Task<CaAccountDto> CreateCaAccountAsync(CreateCaAccountRequest r) => SendAsync<CaAccountDto>(HttpMethod.Post, "ca-accounts", r);
    public Task<CaAccountDto> UpdateCaAccountAsync(Guid id, UpdateCaAccountRequest r) => SendAsync<CaAccountDto>(HttpMethod.Put, $"ca-accounts/{id}", r);
    public Task DeleteCaAccountAsync(Guid id, Guid? moveTo = null) => SendAsync(HttpMethod.Delete, moveTo is { } t ? $"ca-accounts/{id}?moveTo={t}" : $"ca-accounts/{id}");

    public Task<List<DomainDto>> DomainsAsync() => GetAsync<List<DomainDto>>("domains");
    public Task<DomainDto> CreateDomainAsync(string name) => SendAsync<DomainDto>(HttpMethod.Post, "domains", new CreateDomainRequest(name));
    public Task<DomainDto> CheckDomainAsync(Guid id) => SendAsync<DomainDto>(HttpMethod.Post, $"domains/{id}/check");
    public Task DeleteDomainAsync(Guid id) => SendAsync(HttpMethod.Delete, $"domains/{id}");

    public Task<List<CertificateDto>> CertificatesAsync() => GetAsync<List<CertificateDto>>("certificates");
    public Task<CertificateDetailDto> CertificateAsync(Guid id) => GetAsync<CertificateDetailDto>($"certificates/{id}");
    public Task<CertificateDto> CreateCertificateAsync(CreateCertificateRequest r) => SendAsync<CertificateDto>(HttpMethod.Post, "certificates", r);
    public Task<CertificateDto> UpdateCertificateAsync(Guid id, UpdateCertificateRequest r) => SendAsync<CertificateDto>(HttpMethod.Put, $"certificates/{id}", r);
    public Task RenewCertificateAsync(Guid id) => SendAsync(HttpMethod.Post, $"certificates/{id}/renew");
    public Task DeleteCertificateAsync(Guid id) => SendAsync(HttpMethod.Delete, $"certificates/{id}");
    public Task<UploadPreviewDto> PreviewUploadAsync(UploadCertificateRequest r, Guid? replacing)
        => SendAsync<UploadPreviewDto>(HttpMethod.Post, "certificates/upload/preview" + (replacing is { } id ? $"?replacing={id}" : ""), r);
    public Task<CertificateDto> UploadCertificateAsync(UploadCertificateRequest r) => SendAsync<CertificateDto>(HttpMethod.Post, "certificates/upload", r);
    public Task<CertificateDto> ReplaceCertificateAsync(Guid id, UploadCertificateRequest r) => SendAsync<CertificateDto>(HttpMethod.Post, $"certificates/{id}/replace", r);
    public Task<CertificateDto> UseAcmeAsync(Guid id, UseAcmeRequest r) => SendAsync<CertificateDto>(HttpMethod.Post, $"certificates/{id}/use-acme", r);
    public Task<ExportedFile> ExportCertificateAsync(Guid id, ExportCertificateRequest r) => SendAsync<ExportedFile>(HttpMethod.Post, $"certificates/{id}/export", r);
    public Task InstallNowAsync(Guid certificateId) => SendAsync(HttpMethod.Post, $"certificates/{certificateId}/install-now");
    public Task InstallNowOnServerAsync(Guid deploymentId) => SendAsync(HttpMethod.Post, $"deployments/{deploymentId}/install-now");

    public Task CreateDeploymentAsync(CreateDeploymentRequest r) => SendAsync(HttpMethod.Post, "deployments", r);
    public Task DeleteDeploymentAsync(Guid id) => SendAsync(HttpMethod.Delete, $"deployments/{id}");

    public Task<List<AgentDto>> AgentsAsync() => GetAsync<List<AgentDto>>("agents");
    public Task<List<AgentPackageDto>> AgentPackagesAsync() => GetAsync<List<AgentPackageDto>>("agent-packages");

    /// <summary>Streams an agent package from the core; the caller disposes the response.</summary>
    public async Task<HttpResponseMessage> DownloadAgentPackageAsync(string fileName, string actor, CancellationToken ct)
    {
        _token ??= (await File.ReadAllTextAsync(options.Value.CoreApiTokenFile, ct)).Trim();
        using var request = new HttpRequestMessage(HttpMethod.Get, "api/admin/agent-packages/" + Uri.EscapeDataString(fileName));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        request.Headers.Add("X-EasyCert-Actor", actor);
        return await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
    }
    public Task<List<DeploymentDto>> AgentDeploymentsAsync(Guid id) => GetAsync<List<DeploymentDto>>($"agents/{id}/deployments");
    public Task ApproveAgentAsync(Guid id) => SendAsync(HttpMethod.Post, $"agents/{id}/approve");
    public Task DisableAgentAsync(Guid id) => SendAsync(HttpMethod.Post, $"agents/{id}/disable");
    public Task RenameAgentAsync(Guid id, string name) => SendAsync(HttpMethod.Put, $"agents/{id}/name", new RenameAgentRequest(name));
    public Task DeleteAgentAsync(Guid id) => SendAsync(HttpMethod.Delete, $"agents/{id}");

    public Task<List<EnrollmentTokenDto>> EnrollmentTokensAsync() => GetAsync<List<EnrollmentTokenDto>>("enrollment-tokens");
    public Task<CreatedEnrollmentToken> CreateEnrollmentTokenAsync(CreateEnrollmentTokenRequest r) => SendAsync<CreatedEnrollmentToken>(HttpMethod.Post, "enrollment-tokens", r);
    public Task DeleteEnrollmentTokenAsync(Guid id) => SendAsync(HttpMethod.Delete, $"enrollment-tokens/{id}");

    public Task<NotificationSettingsDto> NotificationSettingsAsync() => GetAsync<NotificationSettingsDto>("settings/notifications");
    public Task<NotificationSettingsDto> UpdateNotificationSettingsAsync(UpdateNotificationSettingsRequest r) => SendAsync<NotificationSettingsDto>(HttpMethod.Put, "settings/notifications", r);
    public Task<TestEmailResult> TestEmailAsync(TestEmailRequest r) => SendAsync<TestEmailResult>(HttpMethod.Post, "settings/notifications/test", r);

    public Task<List<AuditEventDto>> AuditAsync(int take = 300) => GetAsync<List<AuditEventDto>>($"audit?take={take}");

    /// <summary>Used outside a user circuit (sign-in pages): the actor is given explicitly.</summary>
    public Task SecurityEventAsync(SecurityEventRequest r) => SendAsync(HttpMethod.Post, "security-events", r, actorOverride: r.Actor);

    public Task<CertificateMaterial> PortalCertificateAsync(Guid id) => GetAsync<CertificateMaterial>($"certificates/{id}/material", actorOverride: "portal-tls");

    public Task<CertificateMaterial> PortalCertificateAsync(string name) => GetAsync<CertificateMaterial>($"certificates/by-name/{Uri.EscapeDataString(name)}/material", actorOverride: "portal-tls");

    private async Task<T> GetAsync<T>(string path, string? actorOverride = null)
    {
        using var response = await RawAsync(HttpMethod.Get, path, null, actorOverride);
        return (await response.Content.ReadFromJsonAsync<T>(Json))!;
    }

    private async Task<T> SendAsync<T>(HttpMethod method, string path, object? body = null)
    {
        using var response = await RawAsync(method, path, body, null);
        return (await response.Content.ReadFromJsonAsync<T>(Json))!;
    }

    private async Task SendAsync(HttpMethod method, string path, object? body = null, string? actorOverride = null)
    {
        using var response = await RawAsync(method, path, body, actorOverride);
    }

    private async Task<HttpResponseMessage> RawAsync(HttpMethod method, string path, object? body, string? actorOverride)
    {
        _token ??= (await File.ReadAllTextAsync(options.Value.CoreApiTokenFile)).Trim();
        using var request = new HttpRequestMessage(method, "api/admin/" + path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        request.Headers.Add("X-EasyCert-Actor", actorOverride ?? await ActorAsync());
        if (body is not null)
        {
            request.Content = JsonContent.Create(body, options: Json);
        }

        var response = await http.SendAsync(request);
        if (response.IsSuccessStatusCode)
        {
            return response;
        }

        string message;
        try
        {
            message = (await response.Content.ReadFromJsonAsync<ApiError>(Json))?.Error ?? response.ReasonPhrase ?? "Error";
        }
        catch (JsonException)
        {
            message = $"The core service answered HTTP {(int)response.StatusCode}.";
        }

        response.Dispose();
        throw new CoreApiException(message);
    }

    private async Task<string> ActorAsync()
    {
        try
        {
            // The actor is read at the moment of each call, so a stale state cannot be used.
#pragma warning disable BL0013
            var state = await auth.GetAuthenticationStateAsync();
#pragma warning restore BL0013
            return state.User.Identity?.Name ?? "anonymous";
        }
        catch (InvalidOperationException)
        {
            return "portal";
        }
    }
}
