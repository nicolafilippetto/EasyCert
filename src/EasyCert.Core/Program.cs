using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using EasyCert.Acme;
using EasyCert.Core;
using EasyCert.Core.Data;
using EasyCert.Core.Endpoints;
using EasyCert.Core.Security;
using EasyCert.Core.Services;
using EasyCert.Crypto;
using EasyCert.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

if (EasyCert.Contracts.HealthCheck.IsRequested(args))
{
    return await EasyCert.Contracts.HealthCheck.RunAsync(args, "http://127.0.0.1:8080/healthz");
}

var builder = WebApplication.CreateBuilder(args);
builder.Configuration.AddEnvironmentVariables("EASYCERT_");

var options = builder.Configuration.GetSection(CoreOptions.Section).Get<CoreOptions>() ?? new CoreOptions();
builder.Services.Configure<CoreOptions>(builder.Configuration.GetSection(CoreOptions.Section));
Directory.CreateDirectory(options.DataDirectory);

builder.Services.AddEasyCertDataProtection("EasyCert.Core", options.DataDirectory, options.MasterKeyFile);

builder.Services.AddDbContext<CoreDbContext>(o => o.UseSqlite($"Data Source={Path.Combine(options.DataDirectory, "easycert.db")}"));

builder.Services.AddSingleton(KeyAlgorithms.Default);
builder.Services.AddSingleton<SecretProtector>();
builder.Services.AddSingleton<ApiToken>();
builder.Services.AddSingleton<AgentCa>();
builder.Services.AddSingleton<EasyCert.Core.Agents.AgentPackages>();
builder.Services.AddSingleton<IEmailSender, SmtpEmailSender>();
builder.Services.AddScoped<Audit>();
builder.Services.AddScoped<AlertService>();
builder.Services.AddScoped<NotificationSettingsStore>();
builder.Services.AddScoped<AcmeDnsSolver>();
builder.Services.AddScoped<AcmeService>();
builder.Services.AddScoped<CertificateRenewer>();
builder.Services.AddSingleton<RenewalWorker>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<RenewalWorker>());
builder.Services.AddHostedService<AlertWorker>();
builder.Services.AddSingleton(_ => new DnsDelegationChecker(options.AcmeDns.CheckNameServers.Select(AdminEndpoints.ParseEndPoint)));

builder.Services.AddHttpClient(AcmeService.HttpClientName, c => c.Timeout = TimeSpan.FromSeconds(60))
    .ConfigurePrimaryHttpMessageHandler(() => CreateAcmeHandler(options.AcmeExtraTrustedRootsFile));
builder.Services.AddHttpClient<AcmeDnsClient>(c => c.Timeout = TimeSpan.FromSeconds(30))
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { UseProxy = false })
    .AddTypedClient((http, _) => new AcmeDnsClient(http, new Uri(options.AcmeDns.ApiUrl)));

builder.Services.AddRateLimiter(r =>
{
    r.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    r.AddPolicy(AgentEndpoints.EnrollRateLimitPolicy, ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(1) }));
});

builder.Services.AddProblemDetails();
builder.Services.ConfigureHttpJsonOptions(j =>
{
    j.SerializerOptions.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());
});

builder.WebHost.ConfigureKestrel(k =>
{
    k.AddServerHeader = false;

    // Nothing EasyCert receives comes close: refuse large bodies early.
    k.Limits.MaxRequestBodySize = 1024 * 1024;

    // Internal admin API for the portal (Docker network only).
    k.ListenAnyIP(options.AdminPort);

    // Agent endpoint: TLS 1.3 (hybrid post-quantum key exchange where OpenSSL/SChannel support it),
    // server certificate and client certificates from the EasyCert agent CA.
    k.ListenAnyIP(options.AgentEndpoint.Port, listen => listen.UseHttps(new TlsHandshakeCallbackOptions
    {
        OnConnection = _ =>
        {
            var ca = k.ApplicationServices.GetRequiredService<AgentCa>();
            return ValueTask.FromResult(new System.Net.Security.SslServerAuthenticationOptions
            {
                ServerCertificateContext = ca.ServerCertificateContext,
                EnabledSslProtocols = SslProtocols.Tls13 | SslProtocols.Tls12,
                // Ask for a client certificate but let connections without one through: enrollment and
                // the CA download happen before the agent has an identity. Every other agent endpoint
                // rejects requests without a valid agent certificate.
                ClientCertificateRequired = true,
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                    cert is null || ca.TryValidateAgentCertificate(cert as X509Certificate2 ?? X509CertificateLoader.LoadCertificate(cert.GetRawCertData()), out Guid _),
            });
        },
    }));
});

var app = builder.Build();
DataProtectionSetup.LogKeyRingProtection(app.Logger, options.DataDirectory, options.MasterKeyFile);

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<CoreDbContext>();
    await db.Database.MigrateAsync();
    _ = scope.ServiceProvider.GetRequiredService<AgentCa>();
    _ = scope.ServiceProvider.GetRequiredService<ApiToken>();
}

app.UseRateLimiter();
app.MapGet("/healthz", () => Results.Ok(new { status = "ok" }));
app.MapAdminEndpoints(options.AdminPort);
app.MapAgentEndpoints(options.AgentEndpoint.Port);

app.Logger.LogInformation("EasyCert core started. Agent endpoint {Url}, agent CA {Fingerprint}",
    options.AgentEndpoint.PublicUrl, app.Services.GetRequiredService<AgentCa>().Fingerprint);
await app.RunAsync();
return 0;

static SocketsHttpHandler CreateAcmeHandler(string? extraRootsFile)
{
    // ACME never needs redirects; not following them keeps every request on the CA's own https URLs.
    var handler = new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5), AllowAutoRedirect = false, ConnectCallback = AcmeConnection.ConnectAsync };
    if (!string.IsNullOrEmpty(extraRootsFile) && File.Exists(extraRootsFile))
    {
        var roots = new X509Certificate2Collection();
        roots.ImportFromPemFile(extraRootsFile);
        handler.SslOptions.RemoteCertificateValidationCallback = (_, cert, chain, errors) =>
        {
            if (errors == System.Net.Security.SslPolicyErrors.None)
            {
                return true;
            }

            if (cert is null || (errors & ~System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors) != 0)
            {
                return false;
            }

            using var custom = new X509Chain();
            custom.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            custom.ChainPolicy.CustomTrustStore.AddRange(roots);
            custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            return custom.Build(X509CertificateLoader.LoadCertificate(cert.GetRawCertData()));
        };
    }

    return handler;
}

/// <summary>Entry point marker for integration tests.</summary>
public partial class Program;
