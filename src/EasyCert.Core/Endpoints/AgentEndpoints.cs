using System.Text.Json;
using System.Text.RegularExpressions;
using EasyCert.Contracts;
using EasyCert.Core.Agents;
using EasyCert.Core.Data;
using EasyCert.Core.Security;
using EasyCert.Core.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace EasyCert.Core.Endpoints;

/// <summary>Agent API: served only on the mTLS agent port.</summary>
public static partial class AgentEndpoints
{
    public const string EnrollRateLimitPolicy = "enroll";
    private const string AgentKey = "easycert.agent";
    private const string PresentedThumbprintKey = "easycert.agent.thumbprint";

    [GeneratedRegex("^[A-Za-z0-9._-]{1,128}$")]
    private static partial Regex SafeFileName();

    public static void MapAgentEndpoints(this IEndpointRouteBuilder app, int agentPort)
    {
        var root = app.MapGroup(AgentApi.Prefix).AddEndpointFilter(async (ctx, next) =>
            ctx.HttpContext.Connection.LocalPort == agentPort ? await next(ctx) : Results.NotFound());

        root.MapPost("/enroll", Enroll).RequireRateLimiting(EnrollRateLimitPolicy);
        root.MapGet("/ca.pem", (AgentCa ca) => Results.Text(ca.CertificatePem, "application/x-pem-file"));
        root.MapGet("/install/{secret}", InstallScriptFor).RequireRateLimiting(EnrollRateLimitPolicy);
        root.MapGet("/download/{file}", (string file, AgentPackages packages) =>
            packages.Find(file) is { } path ? Results.File(path, "application/octet-stream", file) : Results.NotFound());

        // Everything else requires a valid client certificate from an enrolled agent.
        var authed = root.MapGroup("").AddEndpointFilter(async (ctx, next) =>
        {
            var http = ctx.HttpContext;
            var cert = await http.Connection.GetClientCertificateAsync(http.RequestAborted);
            var ca = http.RequestServices.GetRequiredService<AgentCa>();
            if (!ca.TryValidateAgentCertificate(cert, out var agentId))
            {
                return Results.Unauthorized();
            }

            var db = http.RequestServices.GetRequiredService<CoreDbContext>();
            var agent = await db.Agents.FirstOrDefaultAsync(a => a.Id == agentId, http.RequestAborted);
            var presented = cert!.Thumbprint;
            var isCurrent = agent is not null && string.Equals(agent.ClientCertThumbprint, presented, StringComparison.OrdinalIgnoreCase);
            var isPrevious = agent?.PreviousClientCertThumbprint is { } previous && string.Equals(previous, presented, StringComparison.OrdinalIgnoreCase);
            if (agent is null || !(isCurrent || isPrevious))
            {
                // Unknown agent, deleted agent, or an older (replaced) identity certificate.
                return Results.Unauthorized();
            }

            if (isCurrent && agent.PreviousClientCertThumbprint is not null)
            {
                // The agent uses its renewed certificate: the one before it stops working now.
                agent.PreviousClientCertThumbprint = null;
                await db.SaveChangesAsync(http.RequestAborted);
            }

            http.Items[AgentKey] = agent;
            http.Items[PresentedThumbprintKey] = presented;
            return await next(ctx);
        });

        authed.MapPost("/heartbeat", Heartbeat);
        authed.MapGet("/grants/{id:guid}/material", Material);
        authed.MapPost("/identity/renew", RenewIdentity);
        authed.MapGet("/update/manifest", UpdateManifest);
        authed.MapGet("/update/package/{file}", UpdatePackage);
    }

    private static Agent CurrentAgent(HttpContext http) => (Agent)http.Items[AgentKey]!;

    private static async Task<IResult> Enroll(EnrollRequest req, HttpContext http, CoreDbContext db, AgentCa ca, Audit audit, ILoggerFactory lf, CancellationToken ct)
    {
        var logger = lf.CreateLogger("EasyCert.Enroll");
        var now = DateTimeOffset.UtcNow;
        var token = await FindUsableTokenAsync(db, req.Token, now, ct);
        if (token is null)
        {
            logger.LogWarning("Rejected enrollment from {Ip}: invalid, used or expired token", http.Connection.RemoteIpAddress);
            return Results.Json(new ApiError("The enrollment token is invalid, expired or already used."), statusCode: StatusCodes.Status403Forbidden);
        }

        var agent = new Agent
        {
            Name = Clean(req.Hostname, 100),
            Hostname = Clean(req.Hostname, 255),
            Os = Clean(req.OsDescription, 255),
            Version = Clean(req.AgentVersion, 50),
            State = AgentState.Pending,
            LastSeenAt = now,
            LastSeenIp = http.Connection.RemoteIpAddress?.ToString(),
        };

        System.Security.Cryptography.X509Certificates.X509Certificate2 cert;
        try
        {
            cert = ca.SignAgentCsr(req.CsrPem ?? "", agent.Id);
        }
        catch (InvalidOperationException ex)
        {
            return Results.BadRequest(new ApiError(ex.Message));
        }

        using (cert)
        {
            // Spend the token atomically: of two simultaneous requests with the same code only one gets through.
            var spent = await db.EnrollmentTokens
                .Where(t => t.Id == token.Id && t.UsedAt == null)
                .ExecuteUpdateAsync(u => u.SetProperty(t => t.UsedAt, now).SetProperty(t => t.UsedByAgentId, agent.Id), ct);
            if (spent != 1)
            {
                logger.LogWarning("Rejected enrollment from {Ip}: the token was used at the same time by another request", http.Connection.RemoteIpAddress);
                return Results.Json(new ApiError("The enrollment token is invalid, expired or already used."), statusCode: StatusCodes.Status403Forbidden);
            }

            agent.ClientCertThumbprint = cert.Thumbprint;
            agent.ClientCertNotAfter = cert.NotAfter.ToUniversalTime();
            db.Agents.Add(agent);
            audit.Record("agent:" + agent.Hostname, "agent.enrolled", agent.Hostname, $"from {agent.LastSeenIp}, token \"{token.Description}\"; waiting for approval");
            await db.SaveChangesAsync(ct);
            return Results.Ok(new EnrollResponse(agent.Id, cert.ExportCertificatePem(), ca.CertificatePem, agent.State));
        }
    }

    private static async Task<IResult> Heartbeat(HeartbeatRequest req, HttpContext http, CoreDbContext db, IOptions<CoreOptions> options, CancellationToken ct)
    {
        var agent = CurrentAgent(http);
        var now = DateTimeOffset.UtcNow;
        agent.LastSeenAt = now;
        agent.LastSeenIp = http.Connection.RemoteIpAddress?.ToString();
        agent.OfflineAlertSent = false;
        agent.Version = Clean(req.AgentVersion, 50);
        agent.Hostname = Clean(req.Hostname, 255);
        agent.Os = Clean(req.OsDescription, 255);
        var configured = (req.Configured ?? []).Take(200)
            .Select(c => new ConfiguredCertificate(
                Clean(c.CertificateName, 100),
                (c.Targets ?? []).Take(20).Select(t => Clean(t, 300)).ToList(),
                c.InstallWindow is null ? null : Clean(c.InstallWindow, 100)))
            .ToList();
        agent.ConfiguredJson = JsonSerializer.Serialize(configured, AgentApi.Json);

        if (agent.State != AgentState.Approved)
        {
            await db.SaveChangesAsync(ct);
            return Results.Ok(new HeartbeatResponse(agent.State, [], options.Value.AgentEndpoint.PollSeconds, null));
        }

        var deployments = await db.Deployments.Include(d => d.Certificate).ThenInclude(c => c!.CurrentVersion)
            .Where(d => d.AgentId == agent.Id).ToListAsync(ct);
        foreach (var report in (req.Reports ?? []).Take(500))
        {
            var d = deployments.FirstOrDefault(x => x.Id == report.GrantId);
            if (d is null)
            {
                continue;
            }

            d.LastReportedThumbprint = Clean(report.Thumbprint, 64);
            d.LastSuccess = report.Success;
            d.LastMessage = Clean(report.Message, 2000);
            d.LastResultAt = now;
            if (report.Success)
            {
                d.InstalledThumbprint = d.LastReportedThumbprint;
                d.FailureAlertedThumbprint = null;
            }

            // "Install now" is done once the agent has answered it (installed, or failed and said why).
            if (d.InstallNowRequestedAt is not null && report.InstallNowRequestedAt == d.InstallNowRequestedAt)
            {
                d.InstallNowRequestedAt = null;
                d.InstallNowRequestedBy = null;
            }
        }

        // ... or when the current version is installed anyway.
        foreach (var d in deployments.Where(d => d.InstallNowRequestedAt is not null && d.Certificate?.CurrentVersion is { } v
            && string.Equals(v.Thumbprint, d.InstalledThumbprint, StringComparison.OrdinalIgnoreCase)))
        {
            d.InstallNowRequestedAt = null;
            d.InstallNowRequestedBy = null;
        }

        // What the agent will install in its window: the full list each time, so anything missing is no longer scheduled.
        var scheduled = (req.Scheduled ?? []).Take(500).ToList();
        foreach (var d in deployments)
        {
            var s = scheduled.FirstOrDefault(x => x.GrantId == d.Id);
            d.PendingThumbprint = s is null ? null : Clean(s.Thumbprint, 64);
            d.ScheduledAt = s?.At;
        }

        await db.SaveChangesAsync(ct);

        var grants = deployments
            .Where(d => d.Certificate?.CurrentVersion is not null && d.Certificate.Enabled)
            .Select(d => new CertificateGrant(
                d.Id, d.CertificateId, d.Certificate!.Name, d.Certificate.CurrentVersion!.Thumbprint, d.Certificate.DnsNames,
                d.Certificate.CurrentVersion.NotAfter, d.InstallNowRequestedAt))
            .ToList();
        return Results.Ok(new HeartbeatResponse(AgentState.Approved, grants, options.Value.AgentEndpoint.PollSeconds, FindUpdate(options.Value, agent.Version)));
    }

    private static async Task<IResult> Material(Guid id, HttpContext http, CoreDbContext db, SecretProtector protector, ILoggerFactory lf, CancellationToken ct)
    {
        var agent = CurrentAgent(http);
        if (agent.State != AgentState.Approved)
        {
            return Results.Forbid();
        }

        var d = await db.Deployments.Include(x => x.Certificate).ThenInclude(c => c!.CurrentVersion)
            .AsNoTracking().FirstOrDefaultAsync(x => x.Id == id && x.AgentId == agent.Id, ct);
        // A disabled certificate is not delivered, as in the heartbeat's list of grants.
        if (d?.Certificate is not { Enabled: true } || d.Certificate.CurrentVersion is not { } v)
        {
            return Results.NotFound();
        }

        lf.CreateLogger("EasyCert.Material").LogInformation("Delivering {Certificate} ({Thumbprint}) to agent {Agent}", d.Certificate.Name, v.Thumbprint, agent.Name);
        return Results.Ok(new CertificateMaterial(d.Id, d.CertificateId, v.Thumbprint, v.FullChainPem, protector.Unprotect(v.PrivateKeyProtected), d.Certificate.DnsNames, v.NotAfter));
    }

    /// <summary>
    /// The one-line Linux installation script for an enrollment token. Reading it does not use the token;
    /// it is served only while the token is valid. The server URL is the one the script was fetched from.
    /// </summary>
    private static async Task<IResult> InstallScriptFor(string secret, HttpContext http, CoreDbContext db, AgentCa ca, AgentPackages packages, CancellationToken ct)
    {
        if (await FindUsableTokenAsync(db, secret, DateTimeOffset.UtcNow, ct) is null)
        {
            return Results.Text("echo 'EasyCert: this installation link is invalid, expired or already used. Create a new one in the portal (Servers).' >&2; exit 1\n", "text/x-shellscript", statusCode: StatusCodes.Status404NotFound);
        }

        var serverUrl = $"https://{http.Request.Host.Value}";
        if (!InstallScript.IsSafeServerUrl(serverUrl))
        {
            return Results.BadRequest();
        }

        return Results.Text(InstallScript.Build(serverUrl, secret, ca, packages.List()), "text/x-shellscript");
    }

    private static async Task<EnrollmentToken?> FindUsableTokenAsync(CoreDbContext db, string? secret, DateTimeOffset now, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(secret) || secret.Length > 200)
        {
            return null;
        }

        // An association code may be pasted whole: only its secret part is the token.
        var plain = AssociationCode.TryParse(secret, out var fromCode, out _) ? fromCode : secret.Trim();
        var hash = AdminEndpoints.HashToken(plain);
        var token = await db.EnrollmentTokens.FirstOrDefaultAsync(t => t.TokenHash == hash, ct);
        return token is null || token.UsedAt is not null || token.ExpiresAt < now ? null : token;
    }

    private static async Task<IResult> RenewIdentity(RenewIdentityRequest req, HttpContext http, CoreDbContext db, AgentCa ca, Audit audit, CancellationToken ct)
    {
        var agent = CurrentAgent(http);
        if (agent.State == AgentState.Disabled)
        {
            return Results.Forbid();
        }

        try
        {
            using var cert = ca.SignAgentCsr(req.CsrPem ?? "", agent.Id);
            // Until the agent shows the new certificate, the one it used for this request keeps working:
            // if the answer is lost on the way, the agent is not locked out.
            var presented = (string)http.Items[PresentedThumbprintKey]!;
            agent.PreviousClientCertThumbprint = presented;
            agent.ClientCertThumbprint = cert.Thumbprint;
            agent.ClientCertNotAfter = cert.NotAfter.ToUniversalTime();
            audit.Record("agent:" + agent.Name, "agent.identity-renewed", agent.Name, $"valid until {agent.ClientCertNotAfter:u}");
            await db.SaveChangesAsync(ct);
            return Results.Ok(new RenewIdentityResponse(cert.ExportCertificatePem()));
        }
        catch (InvalidOperationException ex)
        {
            return Results.BadRequest(new ApiError(ex.Message));
        }
    }

    private static IResult UpdateManifest(IOptions<CoreOptions> options)
    {
        var dir = options.Value.AgentUpdatesDirectory;
        var path = dir is null ? null : Path.Combine(dir, "manifest.json");
        return path is not null && File.Exists(path) ? Results.File(path, "application/json") : Results.NotFound();
    }

    private static IResult UpdatePackage(string file, IOptions<CoreOptions> options)
    {
        var dir = options.Value.AgentUpdatesDirectory;
        if (dir is null || !SafeFileName().IsMatch(file) || file.StartsWith('.'))
        {
            return Results.NotFound();
        }

        var path = Path.Combine(dir, file);
        return File.Exists(path) ? Results.File(path, "application/octet-stream") : Results.NotFound();
    }

    /// <summary>Reads only the version from the (signed) manifest; the agent verifies the signature itself.</summary>
    private static AgentUpdateInfo? FindUpdate(CoreOptions options, string agentVersion)
    {
        var path = options.AgentUpdatesDirectory is null ? null : Path.Combine(options.AgentUpdatesDirectory, "manifest.json");
        if (path is null || !File.Exists(path))
        {
            return null;
        }

        try
        {
            var envelope = JsonSerializer.Deserialize<AgentUpdateManifestEnvelope>(File.ReadAllText(path), AgentApi.Json);
            var manifest = envelope is null ? null : JsonSerializer.Deserialize<AgentUpdateManifest>(Convert.FromBase64String(envelope.Manifest), AgentApi.Json);
            return manifest is not null && Version.TryParse(manifest.Version, out var latest) && Version.TryParse(agentVersion, out var current) && latest > current
                ? new AgentUpdateInfo(manifest.Version)
                : null;
        }
        catch (Exception ex) when (ex is JsonException or FormatException)
        {
            return null;
        }
    }

    private static string Clean(string? value, int max)
    {
        var s = new string((value ?? "").Where(c => !char.IsControl(c)).ToArray()).Trim();
        return s.Length <= max ? s : s[..max];
    }
}
