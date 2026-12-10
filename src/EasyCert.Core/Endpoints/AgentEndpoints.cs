using System.Text.Json;
using System.Text.RegularExpressions;
using EasyCert.Contracts;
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

    [GeneratedRegex("^[A-Za-z0-9._-]{1,128}$")]
    private static partial Regex SafeFileName();

    public static void MapAgentEndpoints(this IEndpointRouteBuilder app, int agentPort)
    {
        var root = app.MapGroup(AgentApi.Prefix).AddEndpointFilter(async (ctx, next) =>
            ctx.HttpContext.Connection.LocalPort == agentPort ? await next(ctx) : Results.NotFound());

        root.MapPost("/enroll", Enroll).RequireRateLimiting(EnrollRateLimitPolicy);
        root.MapGet("/ca.pem", (AgentCa ca) => Results.Text(ca.CertificatePem, "application/x-pem-file"));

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
            if (agent is null || !string.Equals(agent.ClientCertThumbprint, cert!.Thumbprint, StringComparison.OrdinalIgnoreCase))
            {
                // Unknown agent, deleted agent, or an older (replaced) identity certificate.
                return Results.Unauthorized();
            }

            http.Items[AgentKey] = agent;
            return await next(ctx);
        });

        authed.MapPost("/heartbeat", Heartbeat);
        authed.MapGet("/deployments/{id:guid}/material", Material);
        authed.MapPost("/identity/renew", RenewIdentity);
        authed.MapGet("/update/manifest", UpdateManifest);
        authed.MapGet("/update/package/{file}", UpdatePackage);
    }

    private static Agent CurrentAgent(HttpContext http) => (Agent)http.Items[AgentKey]!;

    private static async Task<IResult> Enroll(EnrollRequest req, HttpContext http, CoreDbContext db, AgentCa ca, Audit audit, ILoggerFactory lf, CancellationToken ct)
    {
        var logger = lf.CreateLogger("EasyCert.Enroll");
        var hash = AdminEndpoints.HashToken(req.Token ?? "");
        var now = DateTimeOffset.UtcNow;
        var token = await db.EnrollmentTokens.FirstOrDefaultAsync(t => t.TokenHash == hash, ct);
        if (token is null || token.UsedAt is not null || token.ExpiresAt < now)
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
            agent.ClientCertThumbprint = cert.Thumbprint;
            agent.ClientCertNotAfter = cert.NotAfter.ToUniversalTime();
            token.UsedAt = now;
            token.UsedByAgentId = agent.Id;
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
        var actions = (req.Actions ?? []).Take(100)
            .Select(a => new AgentActionInfo(Clean(a.Name, 100), Clean(a.Type, 50), a.Description is null ? null : Clean(a.Description, 300)))
            .ToList();
        agent.ActionsJson = JsonSerializer.Serialize(actions, AgentApi.Json);

        if (agent.State != AgentState.Approved)
        {
            await db.SaveChangesAsync(ct);
            return Results.Ok(new HeartbeatResponse(agent.State, [], options.Value.AgentEndpoint.PollSeconds, null));
        }

        var deployments = await db.Deployments.Include(d => d.Certificate).ThenInclude(c => c!.CurrentVersion)
            .Where(d => d.AgentId == agent.Id).ToListAsync(ct);
        foreach (var report in (req.Reports ?? []).Take(500))
        {
            var d = deployments.FirstOrDefault(x => x.Id == report.DeploymentId);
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
        }

        await db.SaveChangesAsync(ct);

        var assignments = deployments
            .Where(d => d.Certificate?.CurrentVersion is not null && d.Certificate.Enabled)
            .Select(d => new DeploymentAssignment(d.Id, d.CertificateId, d.Certificate!.Name, d.Certificate.CurrentVersion!.Thumbprint, d.Action))
            .ToList();
        return Results.Ok(new HeartbeatResponse(AgentState.Approved, assignments, options.Value.AgentEndpoint.PollSeconds, FindUpdate(options.Value, agent.Version)));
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
        if (d?.Certificate?.CurrentVersion is not { } v)
        {
            return Results.NotFound();
        }

        lf.CreateLogger("EasyCert.Material").LogInformation("Delivering {Certificate} ({Thumbprint}) to agent {Agent}", d.Certificate.Name, v.Thumbprint, agent.Name);
        return Results.Ok(new CertificateMaterial(d.Id, d.CertificateId, v.Thumbprint, v.FullChainPem, protector.Unprotect(v.PrivateKeyProtected), d.Certificate.DnsNames, v.NotAfter));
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
