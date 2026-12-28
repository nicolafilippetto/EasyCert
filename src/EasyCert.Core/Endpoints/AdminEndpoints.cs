using System.Net;
using System.Security.Cryptography;
using System.Text;
using EasyCert.Acme;
using EasyCert.Contracts;
using EasyCert.Core.Agents;
using EasyCert.Core.Data;
using EasyCert.Core.Security;
using EasyCert.Core.Services;
using EasyCert.Crypto;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace EasyCert.Core.Endpoints;

/// <summary>
/// Admin API used by the portal. It listens only on the internal admin port and requires the
/// shared bearer token; the portal passes the signed-in user in X-EasyCert-Actor for auditing.
/// </summary>
public static class AdminEndpoints
{
    public const string ActorHeader = "X-EasyCert-Actor";

    /// <summary>Failed break-glass sign-ins kept in the activity log per hour; more are counted but not stored.</summary>
    public const int MaxFailedSignInEventsPerHour = 200;

    public static readonly IReadOnlyList<CaPreset> CaPresets =
    [
        new("Let's Encrypt", "https://acme-v02.api.letsencrypt.org/directory", false, "Free, 90-day certificates."),
        new("Let's Encrypt (staging)", "https://acme-staging-v02.api.letsencrypt.org/directory", false, "For testing: certificates are not trusted."),
        new("DigiCert", "https://acme.digicert.com/v2/acme/directory/", true, "Requires EAB credentials from CertCentral."),
        new("Google Trust Services", "https://dv.acme-v02.api.pki.goog/directory", true, "Requires EAB credentials from Google Cloud."),
        new("ZeroSSL", "https://acme.zerossl.com/v2/DV90", true, "Requires EAB credentials from the ZeroSSL dashboard."),
    ];

    internal static string Actor(HttpContext ctx)
    {
        var actor = ctx.Request.Headers[ActorHeader].ToString();
        return string.IsNullOrWhiteSpace(actor) ? "portal" : actor[..Math.Min(actor.Length, 200)];
    }

    internal static IResult Bad(string message) => Results.BadRequest(new ApiError(message));

    public static void MapAdminEndpoints(this IEndpointRouteBuilder app, int adminPort)
    {
        var api = app.MapGroup("/api/admin")
            .AddEndpointFilter(async (ctx, next) =>
            {
                // Bind the admin API to its own listener: never reachable through the agent port.
                if (ctx.HttpContext.Connection.LocalPort != adminPort)
                {
                    return Results.NotFound();
                }

                var token = ctx.HttpContext.RequestServices.GetRequiredService<ApiToken>();
                var header = ctx.HttpContext.Request.Headers.Authorization.ToString();
                const string prefix = "Bearer ";
                if (!header.StartsWith(prefix, StringComparison.Ordinal) || !token.Verify(header[prefix.Length..]))
                {
                    return Results.Unauthorized();
                }

                try
                {
                    return await next(ctx);
                }
                catch (ArgumentException ex)
                {
                    return Bad(ex.Message);
                }
                catch (AcmeException ex)
                {
                    return Bad(ex.Message);
                }
            });

        api.MapGet("/meta", (KeyAlgorithms algorithms, AgentCa ca, IOptions<CoreOptions> options) => new MetaInfo(
            algorithms.All.Select(a => new KeyAlgorithmInfo(a.Id, a.DisplayName, a.Id == KeyAlgorithms.DefaultId)).ToList(),
            CaPresets,
            options.Value.AgentEndpoint.PublicUrl,
            ca.Fingerprint,
            options.Value.AcmeDns.Zone));

        api.MapGet("/agent-ca.pem", (AgentCa ca) => Results.Text(ca.CertificatePem, "application/x-pem-file"));

        MapDashboard(api);
        MapCaAccounts(api);
        MapDomains(api);
        MapCertificates(api);
        api.MapCertificateFiles();
        MapAgents(api);
        MapSettings(api);

        api.MapGet("/audit", async (CoreDbContext db, int? take, CancellationToken ct) =>
            (await db.AuditEvents.OrderByDescending(e => e.Id).Take(Math.Clamp(take ?? 200, 1, 1000)).ToListAsync(ct)).Select(e => e.ToDto()));

        // Security events raised by the portal (e.g. break-glass sign-in): audited and mailed at once.
        api.MapPost("/security-events", async (SecurityEventRequest req, CoreDbContext db, Audit audit, AlertService alerts, CancellationToken ct) =>
        {
            if (req.Kind is not { Length: > 0 and <= 40 } || !req.Kind.All(ch => char.IsAsciiLetterLower(ch) || ch == '-'))
            {
                return Bad("Invalid event kind.");
            }

            // Failed break-glass sign-ins come from people who are not signed in: past 200 in an hour the
            // activity log stops taking them (the alert below still counts them), so it cannot grow without bound.
            var flooded = false;
            if (req.Kind == "break-glass-failed")
            {
                var recent = await db.AuditEvents.Where(e => e.Action == "security.break-glass-failed")
                    .OrderByDescending(e => e.Id).Skip(MaxFailedSignInEventsPerHour - 1).Select(e => e.At).FirstOrDefaultAsync(ct);
                flooded = recent != default && recent >= DateTimeOffset.UtcNow.AddHours(-1);
            }

            if (!flooded)
            {
                audit.Record(req.Actor, "security." + req.Kind, req.RemoteIp ?? "", req.Details);
                await db.SaveChangesAsync(ct);
            }
            var mail = req.Kind switch
            {
                "break-glass-login" => ("Break-glass account used",
                    $"The break-glass account signed in to the EasyCert portal from {req.RemoteIp} at {DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm:ss} UTC.\n\nIf this was not expected, generate a new break-glass password from the Users page immediately."),
                "break-glass-password-changed" => ("Break-glass password replaced",
                    $"{req.Actor} generated a new break-glass password from {req.RemoteIp} at {DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm:ss} UTC. The previous password no longer works."),
                _ => default((string Subject, string Body)?),
            };
            if (mail is { } m)
            {
                await alerts.RaiseAsync($"{req.Kind}:{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}", m.Subject, m.Body, TimeSpan.Zero, ct);
            }

            // Five failed break-glass sign-ins within 15 minutes: someone may be guessing. At most one mail an hour.
            if (req.Kind == "break-glass-failed")
            {
                var since = DateTimeOffset.UtcNow.AddMinutes(-15);
                var failures = (await db.AuditEvents.Where(e => e.Action == "security.break-glass-failed")
                    .OrderByDescending(e => e.Id).Take(50).AsNoTracking().ToListAsync(ct)).Where(e => e.At >= since).ToList();
                if (failures.Count >= 5)
                {
                    var sources = string.Join(", ", failures.Select(e => e.Target).Where(t => t.Length > 0).Distinct().Take(10));
                    await alerts.RaiseAsync(
                        "break-glass-failures",
                        "Repeated failed break-glass sign-ins",
                        $"{failures.Count} failed break-glass sign-ins to the EasyCert portal in the last 15 minutes, from: {sources}.\n\nThe portal now refuses break-glass sign-ins for 15 minutes. If this was not you, check who can reach the portal and generate a new break-glass password from the Users page.",
                        TimeSpan.FromHours(1),
                        ct);
                }
            }

            return Results.NoContent();
        });
    }

    private static void MapSettings(RouteGroupBuilder api)
    {
        api.MapGet("/settings/notifications", (NotificationSettingsStore store, CancellationToken ct) => store.GetDtoAsync(ct));

        api.MapPut("/settings/notifications", async (UpdateNotificationSettingsRequest req, NotificationSettingsStore store, Audit audit, CoreDbContext db, HttpContext ctx, CancellationToken ct) =>
        {
            var settings = await store.ResolveAsync(req, ct);
            await store.SaveAsync(settings, Actor(ctx), ct);
            audit.Record(Actor(ctx), "settings.notifications-updated", "e-mail alerts",
                $"{settings.Recipients.Count} recipient(s), SMTP {settings.Smtp.Host ?? "not configured"}");
            await db.SaveChangesAsync(ct);
            return Results.Ok(await store.GetDtoAsync(ct));
        });

        api.MapPost("/settings/notifications/test", async (TestEmailRequest req, NotificationSettingsStore store, IEmailSender email, Audit audit, CoreDbContext db, HttpContext ctx, ILoggerFactory loggers, CancellationToken ct) =>
        {
            var settings = await store.ResolveAsync(req.Settings, ct);
            var to = string.IsNullOrWhiteSpace(req.To) ? settings.Recipients : [req.To.Trim()];
            if (!settings.Smtp.IsConfigured || to.Count == 0)
            {
                return Bad("Set the SMTP server and at least one recipient first.");
            }

            _ = await store.ResolveAsync(req.Settings with { Recipients = to }, ct); // validates the test address
            audit.Record(Actor(ctx), "settings.notifications-test", string.Join(", ", to), settings.Smtp.Host);
            await db.SaveChangesAsync(ct);
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromSeconds(45));
                await email.SendAsync(settings.Smtp, to, "[EasyCert] Test message",
                    $"This is a test message sent by {Actor(ctx)} from the EasyCert portal.\nE-mail alerts work.\n\n-- \nEasyCert", timeout.Token);
                return Results.Ok(new TestEmailResult(true, $"Sent to {string.Join(", ", to)}."));
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                loggers.CreateLogger("EasyCert.Core.Settings").LogWarning(ex, "Test e-mail failed");
                return Results.Ok(new TestEmailResult(false, ex is OperationCanceledException ? "Timed out." : ex.Message));
            }
        });
    }

    private static void MapDashboard(RouteGroupBuilder api)
    {
        api.MapGet("/dashboard", async (CoreDbContext db, IOptions<CoreOptions> options, NotificationSettingsStore notifications, CancellationToken ct) =>
        {
            var now = DateTimeOffset.UtcNow;
            var certs = await db.Certificates.Include(c => c.CurrentVersion).Include(c => c.CaAccount).Include(c => c.Deployments).AsNoTracking().ToListAsync(ct);
            var agents = await db.Agents.AsNoTracking().ToListAsync(ct);
            var deployments = await db.Deployments.Include(d => d.Certificate).ThenInclude(c => c!.CurrentVersion).AsNoTracking().ToListAsync(ct);
            var since = now.AddDays(-30);
            var events = await db.AuditEvents.OrderByDescending(e => e.Id).Take(500).AsNoTracking().ToListAsync(ct);
            var poll = options.Value.AgentEndpoint.PollSeconds;
            var alertSettings = await notifications.GetAsync(ct);

            bool ExpiringSoon(ManagedCertificate c) => c.CurrentVersion is { } v && v.NotAfter > now && v.NotAfter - now < TimeSpan.FromDays(14);
            var buckets = new (string Label, Func<TimeSpan, bool> Match)[]
            {
                ("Expired", t => t <= TimeSpan.Zero),
                ("<7 d", t => t > TimeSpan.Zero && t.TotalDays < 7),
                ("7-14 d", t => t.TotalDays is >= 7 and < 14),
                ("14-30 d", t => t.TotalDays is >= 14 and < 30),
                ("30-60 d", t => t.TotalDays is >= 30 and < 60),
                ("60+ d", t => t.TotalDays >= 60),
            };
            var timeline = buckets.Select(b => new ExpiryBucket(b.Label, certs.Count(c => c.CurrentVersion is { } v && b.Match(v.NotAfter - now)))).ToList();

            var history = Enumerable.Range(0, 30).Select(i => DateOnly.FromDateTime(now.UtcDateTime.AddDays(-29 + i))).Select(day => new RenewalPoint(
                day,
                events.Count(e => e.Action == "certificate.issued" && DateOnly.FromDateTime(e.At.UtcDateTime) == day),
                events.Count(e => e.Action == "certificate.renewal-failed" && DateOnly.FromDateTime(e.At.UtcDateTime) == day))).ToList();

            return new DashboardDto(
                certs.Count,
                certs.Count(c => c.CurrentVersion is { } v && v.NotAfter > now && !ExpiringSoon(c)),
                certs.Count(ExpiringSoon),
                certs.Count(c => c.CurrentVersion is { } v && v.NotAfter <= now),
                certs.Count(c => c.Enabled && c.Status == CertificateStatus.Error),
                agents.Count(a => a.State == AgentState.Approved && Mapping.IsOnline(a, now, poll)),
                agents.Count(a => a.State == AgentState.Approved && !Mapping.IsOnline(a, now, poll)),
                agents.Count(a => a.State == AgentState.Pending),
                deployments.Count(d => d.LastSuccess == true && d.Certificate?.CurrentVersion?.Thumbprint == d.InstalledThumbprint),
                deployments.Count(d => d.LastSuccess == false),
                deployments.Count(d => d.LastSuccess != false && d.Certificate?.CurrentVersion?.Thumbprint != d.InstalledThumbprint),
                timeline,
                certs.Where(c => c.CurrentVersion is not null).OrderBy(c => c.CurrentVersion!.NotAfter).Take(8).Select(c => c.ToDto()).ToList(),
                events.Take(12).Select(e => e.ToDto()).ToList(),
                history,
                new GettingStarted(
                    // Uploaded certificates need neither a CA account nor domains.
                    await db.CaAccounts.AnyAsync(ct) || certs.Any(c => c.Source == CertificateSource.Manual),
                    await db.Domains.AnyAsync(ct) || certs.Any(c => c.Source == CertificateSource.Manual),
                    certs.Count > 0,
                    agents.Any(a => a.State == AgentState.Approved),
                    deployments.Count > 0,
                    alertSettings.Smtp.IsConfigured && alertSettings.Recipients.Count > 0));
        });
    }

    private static void MapCaAccounts(RouteGroupBuilder api)
    {
        api.MapGet("/ca-accounts", async (CoreDbContext db, CancellationToken ct) =>
        {
            var counts = await db.Certificates.Where(c => c.CaAccountId != null && c.Source == CertificateSource.Acme)
                .GroupBy(c => c.CaAccountId!.Value).Select(g => new { g.Key, Count = g.Count() }).ToDictionaryAsync(x => x.Key, x => x.Count, ct);
            return (await db.CaAccounts.OrderBy(a => a.Name).AsNoTracking().ToListAsync(ct)).Select(a => a.ToDto(counts.GetValueOrDefault(a.Id)));
        });

        api.MapPost("/ca-accounts", async (CreateCaAccountRequest req, HttpContext http, CoreDbContext db, AcmeService acme, Audit audit, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Name) || !Uri.TryCreate(req.DirectoryUrl, UriKind.Absolute, out var dir) || dir.Scheme != Uri.UriSchemeHttps)
            {
                return Bad("A name and an https directory URL are required.");
            }

            if (!req.AgreeTermsOfService)
            {
                return Bad("You must accept the CA's terms of service.");
            }

            if (await db.CaAccounts.AnyAsync(a => a.Name == req.Name.Trim(), ct))
            {
                return Bad("A CA account with this name already exists.");
            }

            var account = new CaAccount
            {
                Name = req.Name.Trim(),
                DirectoryUrl = dir.ToString(),
                Email = string.IsNullOrWhiteSpace(req.Email) ? null : req.Email.Trim(),
                EabKeyId = string.IsNullOrWhiteSpace(req.EabKeyId) ? null : req.EabKeyId.Trim(),
                KeyAlgorithm = req.KeyAlgorithm ?? KeyAlgorithms.DefaultId,
            };
            await acme.RegisterAsync(account, req.EabHmacKey, ct);
            db.CaAccounts.Add(account);
            audit.Record(Actor(http), "ca-account.created", account.Name, account.DirectoryUrl);
            await db.SaveChangesAsync(ct);
            return Results.Ok(account.ToDto(0));
        });

        api.MapPut("/ca-accounts/{id:guid}", async (Guid id, UpdateCaAccountRequest req, HttpContext http, CoreDbContext db, AcmeService acme, Audit audit, CancellationToken ct) =>
        {
            var account = await db.CaAccounts.FindAsync([id], ct);
            if (account is null)
            {
                return Results.NotFound();
            }

            var name = req.Name?.Trim() ?? "";
            if (name.Length == 0)
            {
                return Bad("A name is required.");
            }

            if (await db.CaAccounts.AnyAsync(a => a.Name == name && a.Id != id, ct))
            {
                return Bad("A CA account with this name already exists.");
            }

            var email = string.IsNullOrWhiteSpace(req.Email) ? null : req.Email.Trim();
            if (email is not null && !new System.ComponentModel.DataAnnotations.EmailAddressAttribute().IsValid(email))
            {
                return Bad("The contact e-mail address is not valid.");
            }

            var changes = new List<string>();
            if (name != account.Name)
            {
                changes.Add($"name {account.Name} -> {name}");
                account.Name = name;
            }

            if (!string.Equals(email, account.Email, StringComparison.OrdinalIgnoreCase))
            {
                // The CA keeps the contact: change it there first, so the two never disagree.
                await acme.UpdateContactAsync(account, email, ct);
                changes.Add($"contact {email ?? "(none)"}");
            }

            if (changes.Count > 0)
            {
                audit.Record(Actor(http), "ca-account.updated", account.Name, string.Join(", ", changes));
                await db.SaveChangesAsync(ct);
            }

            return Results.Ok(account.ToDto(await db.Certificates.CountAsync(c => c.CaAccountId == id && c.Source == CertificateSource.Acme, ct)));
        });

        // moveTo: the account that renews the certificates of this one from now on.
        api.MapDelete("/ca-accounts/{id:guid}", async (Guid id, Guid? moveTo, HttpContext http, CoreDbContext db, Audit audit, CancellationToken ct) =>
        {
            var account = await db.CaAccounts.FindAsync([id], ct);
            if (account is null)
            {
                return Results.NotFound();
            }

            var inUse = await db.Certificates.Where(c => c.CaAccountId == id && c.Source == CertificateSource.Acme).ToListAsync(ct);
            if (inUse.Count > 0)
            {
                var target = moveTo is { } t && t != id ? await db.CaAccounts.FindAsync([t], ct) : null;
                if (target is null)
                {
                    return Bad($"This CA account renews {inUse.Count} certificate(s): choose the CA account that renews them from now on.");
                }

                foreach (var c in inUse)
                {
                    c.CaAccountId = target.Id;
                    audit.Record(Actor(http), "certificate.ca-changed", c.Name, $"{account.Name} -> {target.Name}");
                }
            }

            // Uploaded certificates only remember the account they were issued with before.
            foreach (var c in await db.Certificates.Where(c => c.CaAccountId == id && c.Source != CertificateSource.Acme).ToListAsync(ct))
            {
                c.CaAccountId = null;
            }

            db.CaAccounts.Remove(account);
            audit.Record(Actor(http), "ca-account.deleted", account.Name);
            await db.SaveChangesAsync(ct);
            return Results.NoContent();
        });
    }

    private static void MapDomains(RouteGroupBuilder api)
    {
        api.MapGet("/domains", async (CoreDbContext db, CancellationToken ct) =>
            (await db.Domains.OrderBy(d => d.Name).AsNoTracking().ToListAsync(ct)).Select(d => d.ToDto()));

        api.MapPost("/domains", async (CreateDomainRequest req, HttpContext http, CoreDbContext db, AcmeDnsClient acmeDns, SecretProtector protector, Audit audit, CancellationToken ct) =>
        {
            var name = Names.NormalizeDnsName(Names.BaseName(req.Name.Trim().ToLowerInvariant()), allowWildcard: false);
            if (await db.Domains.AnyAsync(d => d.Name == name, ct))
            {
                return Bad("This domain is already registered.");
            }

            var reg = await acmeDns.RegisterAsync(ct);
            var domain = new Domain
            {
                Name = name,
                AcmeDnsSubdomain = reg.Subdomain,
                AcmeDnsUsername = reg.Username,
                AcmeDnsPasswordProtected = protector.Protect(reg.Password),
                AcmeDnsFullDomain = reg.FullDomain.TrimEnd('.'),
            };
            db.Domains.Add(domain);
            audit.Record(Actor(http), "domain.created", name, $"CNAME target {domain.AcmeDnsFullDomain}");
            await db.SaveChangesAsync(ct);
            return Results.Ok(domain.ToDto());
        });

        api.MapPost("/domains/{id:guid}/check", async (Guid id, CoreDbContext db, DnsDelegationChecker checker, CancellationToken ct) =>
        {
            var domain = await db.Domains.FindAsync([id], ct);
            if (domain is null)
            {
                return Results.NotFound();
            }

            var result = await checker.CheckAsync(domain.Name, domain.AcmeDnsFullDomain, ct);
            domain.Delegation = result.Status switch
            {
                DelegationStatus.Ok => DelegationState.Ok,
                DelegationStatus.Missing => DelegationState.Missing,
                DelegationStatus.WrongTarget => DelegationState.WrongTarget,
                _ => DelegationState.Error,
            };
            domain.DelegationMessage = result.Message;
            domain.LastCheckedAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);
            return Results.Ok(domain.ToDto());
        });

        api.MapDelete("/domains/{id:guid}", async (Guid id, HttpContext http, CoreDbContext db, Audit audit, CancellationToken ct) =>
        {
            var domain = await db.Domains.FindAsync([id], ct);
            if (domain is null)
            {
                return Results.NotFound();
            }

            db.Domains.Remove(domain);
            audit.Record(Actor(http), "domain.deleted", domain.Name);
            await db.SaveChangesAsync(ct);
            return Results.NoContent();
        });
    }

    private static void MapCertificates(RouteGroupBuilder api)
    {
        static IQueryable<ManagedCertificate> Query(CoreDbContext db) => db.Certificates
            .Include(c => c.CaAccount).Include(c => c.CurrentVersion).Include(c => c.Deployments);

        api.MapGet("/certificates", async (CoreDbContext db, CancellationToken ct) =>
            (await Query(db).AsNoTracking().ToListAsync(ct)).OrderBy(c => c.Name).Select(c => c.ToDto()));

        api.MapGet("/certificates/{id:guid}", async (Guid id, CoreDbContext db, CancellationToken ct) =>
        {
            var cert = await Query(db).AsNoTracking().FirstOrDefaultAsync(c => c.Id == id, ct);
            if (cert is null)
            {
                return Results.NotFound();
            }

            var versions = await db.CertificateVersions.Where(v => v.CertificateId == id).AsNoTracking().ToListAsync(ct);
            var deployments = await db.Deployments.Include(d => d.Agent).Include(d => d.Certificate).ThenInclude(c => c!.CurrentVersion)
                .Where(d => d.CertificateId == id).AsNoTracking().ToListAsync(ct);
            return Results.Ok(new CertificateDetailDto(
                cert.ToDto(),
                versions.OrderByDescending(v => v.NotBefore).Select(v => v.ToDto()).ToList(),
                deployments.Select(d => d.ToDto()).ToList()));
        });

        // Lets the portal use a certificate managed by EasyCert for its own HTTPS endpoint.
        api.MapGet("/certificates/by-name/{name}/material", async (string name, CoreDbContext db, SecretProtector protector, CancellationToken ct) =>
        {
            var cert = await db.Certificates.Include(c => c.CurrentVersion).AsNoTracking().FirstOrDefaultAsync(c => c.Name == name, ct);
            if (cert?.CurrentVersion is not { } v)
            {
                return Results.NotFound();
            }

            return Results.Ok(new CertificateMaterial(Guid.Empty, cert.Id, v.Thumbprint, v.FullChainPem, protector.Unprotect(v.PrivateKeyProtected), cert.DnsNames, v.NotAfter));
        });

        api.MapGet("/certificates/{id:guid}/material", async (Guid id, CoreDbContext db, SecretProtector protector, CancellationToken ct) =>
        {
            var cert = await db.Certificates.Include(c => c.CurrentVersion).AsNoTracking().FirstOrDefaultAsync(c => c.Id == id, ct);
            if (cert?.CurrentVersion is not { } v)
            {
                return Results.NotFound();
            }

            return Results.Ok(new CertificateMaterial(Guid.Empty, cert.Id, v.Thumbprint, v.FullChainPem, protector.Unprotect(v.PrivateKeyProtected), cert.DnsNames, v.NotAfter));
        });

        api.MapPost("/certificates", async (CreateCertificateRequest req, HttpContext http, CoreDbContext db, KeyAlgorithms algorithms, Audit audit, RenewalWorker worker, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Name))
            {
                return Bad("A name is required.");
            }

            var names = req.DnsNames.Where(n => !string.IsNullOrWhiteSpace(n)).Select(n => Names.NormalizeDnsName(n, allowWildcard: true)).Distinct().ToList();
            if (names.Count is 0 or > 100)
            {
                return Bad("Between 1 and 100 DNS names are required.");
            }

            var known = await db.Domains.Select(d => d.Name).ToListAsync(ct);
            var missing = names.Select(Names.BaseName).Where(n => !known.Contains(n)).Distinct().ToList();
            if (missing.Count > 0)
            {
                return Bad($"Add these domains on the Domains page first: {string.Join(", ", missing)}.");
            }

            if (!await db.CaAccounts.AnyAsync(a => a.Id == req.CaAccountId, ct))
            {
                return Bad("Unknown CA account.");
            }

            var alg = req.KeyAlgorithm ?? KeyAlgorithms.DefaultId;
            if (!algorithms.TryGet(alg, out _))
            {
                return Bad($"Unknown key algorithm {alg}.");
            }

            if (await db.Certificates.AnyAsync(c => c.Name == req.Name.Trim(), ct))
            {
                return Bad("A certificate with this name already exists.");
            }

            var cert = new ManagedCertificate
            {
                Name = req.Name.Trim(),
                DnsNames = names,
                CaAccountId = req.CaAccountId,
                KeyAlgorithm = alg,
                RenewBeforeDays = Math.Clamp(req.RenewBeforeDays ?? 0, 0, 365),
                Status = CertificateStatus.Pending,
            };
            db.Certificates.Add(cert);
            audit.Record(Actor(http), "certificate.created", cert.Name, string.Join(", ", names));
            await db.SaveChangesAsync(ct);
            worker.Wake();
            return Results.Ok(cert.ToDto());
        });

        api.MapPut("/certificates/{id:guid}", async (Guid id, UpdateCertificateRequest req, HttpContext http, CoreDbContext db, Audit audit, CancellationToken ct) =>
        {
            var cert = await Query(db).FirstOrDefaultAsync(c => c.Id == id, ct);
            if (cert is null)
            {
                return Results.NotFound();
            }

            if (req.Enabled is { } enabled)
            {
                cert.Enabled = enabled;
            }

            if (req.RenewBeforeDays is { } days)
            {
                cert.RenewBeforeDays = Math.Clamp(days, 0, 365);
            }

            if (req.CaAccountId is { } caId && caId != cert.CaAccountId)
            {
                if (cert.Source != CertificateSource.Acme)
                {
                    return Bad("This certificate was uploaded: use \"Issue through ACME\" to choose a CA account.");
                }

                var target = await db.CaAccounts.FindAsync([caId], ct);
                if (target is null)
                {
                    return Bad("Unknown CA account.");
                }

                audit.Record(Actor(http), "certificate.ca-changed", cert.Name, $"{cert.CaAccount?.Name ?? "(none)"} -> {target.Name}");
                cert.CaAccountId = target.Id;
                cert.CaAccount = target;
            }

            audit.Record(Actor(http), "certificate.updated", cert.Name, $"enabled={cert.Enabled}, renewBeforeDays={cert.RenewBeforeDays}");
            await db.SaveChangesAsync(ct);
            return Results.Ok(cert.ToDto());
        });

        api.MapPost("/certificates/{id:guid}/renew", async (Guid id, HttpContext http, CoreDbContext db, Audit audit, RenewalWorker worker, CancellationToken ct) =>
        {
            var cert = await db.Certificates.FindAsync([id], ct);
            if (cert is null)
            {
                return Results.NotFound();
            }

            if (cert.Source == CertificateSource.Manual)
            {
                return Bad("This certificate was uploaded: renew it with the CA that issued it, then use Replace to upload the new one.");
            }

            cert.ForceRenewal = true;
            cert.Enabled = true;
            audit.Record(Actor(http), "certificate.renew-requested", cert.Name);
            await db.SaveChangesAsync(ct);
            worker.Wake();
            return Results.Accepted();
        });

        api.MapDelete("/certificates/{id:guid}", async (Guid id, HttpContext http, CoreDbContext db, Audit audit, CancellationToken ct) =>
        {
            var cert = await db.Certificates.FindAsync([id], ct);
            if (cert is null)
            {
                return Results.NotFound();
            }

            cert.CurrentVersionId = null;
            await db.SaveChangesAsync(ct);
            db.Certificates.Remove(cert);
            audit.Record(Actor(http), "certificate.deleted", cert.Name);
            await db.SaveChangesAsync(ct);
            return Results.NoContent();
        });

        api.MapPost("/deployments", async (CreateDeploymentRequest req, HttpContext http, CoreDbContext db, Audit audit, CancellationToken ct) =>
        {
            var agent = await db.Agents.FindAsync([req.AgentId], ct);
            var cert = await db.Certificates.FindAsync([req.CertificateId], ct);
            if (agent is null || cert is null)
            {
                return Bad("Unknown agent or certificate.");
            }

            if (agent.State == AgentState.Disabled)
            {
                return Bad($"{agent.Name} is disabled.");
            }

            if (await db.Deployments.AnyAsync(d => d.AgentId == agent.Id && d.CertificateId == cert.Id, ct))
            {
                return Bad($"{agent.Name} can already receive {cert.Name}.");
            }

            var d = new Deployment { AgentId = agent.Id, CertificateId = cert.Id };
            db.Deployments.Add(d);
            audit.Record(Actor(http), "deployment.created", $"{cert.Name} -> {agent.Name}", "the server may receive the certificate");
            await db.SaveChangesAsync(ct);
            return Results.Ok(d.Id);
        });

        api.MapDelete("/deployments/{id:guid}", async (Guid id, HttpContext http, CoreDbContext db, Audit audit, CancellationToken ct) =>
        {
            var d = await db.Deployments.Include(x => x.Agent).Include(x => x.Certificate).FirstOrDefaultAsync(x => x.Id == id, ct);
            if (d is null)
            {
                return Results.NotFound();
            }

            db.Deployments.Remove(d);
            audit.Record(Actor(http), "deployment.deleted", $"{d.Certificate?.Name} -> {d.Agent?.Name}", "the server may no longer receive the certificate");
            await db.SaveChangesAsync(ct);
            return Results.NoContent();
        });
    }

    private static void MapAgents(RouteGroupBuilder api)
    {
        api.MapGet("/agents", async (CoreDbContext db, IOptions<CoreOptions> options, CancellationToken ct) =>
        {
            var now = DateTimeOffset.UtcNow;
            var agents = await db.Agents.Include(a => a.Deployments).ThenInclude(d => d.Certificate).ThenInclude(c => c!.CurrentVersion)
                .AsSplitQuery().AsNoTracking().ToListAsync(ct);
            return agents.OrderBy(a => a.State).ThenBy(a => a.Name).Select(a => a.ToDto(now, options.Value.AgentEndpoint.PollSeconds));
        });

        api.MapGet("/agents/{id:guid}/deployments", async (Guid id, CoreDbContext db, CancellationToken ct) =>
            (await db.Deployments.Include(d => d.Agent).Include(d => d.Certificate).ThenInclude(c => c!.CurrentVersion)
                .Where(d => d.AgentId == id).AsNoTracking().ToListAsync(ct)).Select(d => d.ToDto()));

        api.MapPost("/agents/{id:guid}/approve", (Guid id, HttpContext http, CoreDbContext db, Audit audit, CancellationToken ct)
            => SetState(id, AgentState.Approved, Actor(http), db, audit, ct));
        api.MapPost("/agents/{id:guid}/disable", (Guid id, HttpContext http, CoreDbContext db, Audit audit, CancellationToken ct)
            => SetState(id, AgentState.Disabled, Actor(http), db, audit, ct));

        api.MapPut("/agents/{id:guid}/name", async (Guid id, RenameAgentRequest req, HttpContext http, CoreDbContext db, Audit audit, CancellationToken ct) =>
        {
            var agent = await db.Agents.FindAsync([id], ct);
            if (agent is null)
            {
                return Results.NotFound();
            }

            if (string.IsNullOrWhiteSpace(req.Name) || req.Name.Length > 100)
            {
                return Bad("Invalid name.");
            }

            audit.Record(Actor(http), "agent.renamed", agent.Name, req.Name.Trim());
            agent.Name = req.Name.Trim();
            await db.SaveChangesAsync(ct);
            return Results.NoContent();
        });

        api.MapDelete("/agents/{id:guid}", async (Guid id, HttpContext http, CoreDbContext db, Audit audit, CancellationToken ct) =>
        {
            var agent = await db.Agents.FindAsync([id], ct);
            if (agent is null)
            {
                return Results.NotFound();
            }

            db.Agents.Remove(agent);
            audit.Record(Actor(http), "agent.deleted", agent.Name);
            await db.SaveChangesAsync(ct);
            return Results.NoContent();
        });

        api.MapGet("/enrollment-tokens", async (CoreDbContext db, CancellationToken ct) =>
            (await db.EnrollmentTokens.OrderByDescending(t => t.CreatedAt).Take(100).AsNoTracking().ToListAsync(ct)).Select(t => t.ToDto()));

        api.MapPost("/enrollment-tokens", async (CreateEnrollmentTokenRequest req, HttpContext http, CoreDbContext db, AgentCa ca, IOptions<CoreOptions> options, Audit audit, CancellationToken ct) =>
        {
            var secret = AssociationCode.NewSecret();
            var token = new EnrollmentToken
            {
                TokenHash = HashToken(secret),
                Description = string.IsNullOrWhiteSpace(req.Description) ? "Agent enrollment" : req.Description.Trim(),
                ExpiresAt = DateTimeOffset.UtcNow.AddHours(Math.Clamp(req.ValidHours, 1, 24 * 7)),
                CreatedBy = Actor(http),
            };
            db.EnrollmentTokens.Add(token);
            audit.Record(token.CreatedBy, "enrollment-token.created", token.Description, $"expires {token.ExpiresAt:u}");
            await db.SaveChangesAsync(ct);
            var serverUrl = options.Value.AgentEndpoint.PublicUrl.TrimEnd('/');
            return Results.Ok(new CreatedEnrollmentToken(
                token.ToDto(), AssociationCode.Create(secret, ca.Fingerprint), serverUrl, ca.Fingerprint, InstallScript.Command(serverUrl, secret, ca), InstallScript.VerifiedCommand(serverUrl)));
        });

        api.MapGet("/agent-packages", (AgentPackages packages) => packages.List());
        api.MapGet("/agent-packages/{file}", (string file, AgentPackages packages) =>
            packages.Find(file) is { } path ? Results.File(path, "application/octet-stream", file) : Results.NotFound());

        api.MapDelete("/enrollment-tokens/{id:guid}", async (Guid id, CoreDbContext db, CancellationToken ct) =>
        {
            await db.EnrollmentTokens.Where(t => t.Id == id).ExecuteDeleteAsync(ct);
            return Results.NoContent();
        });
    }

    private static async Task<IResult> SetState(Guid id, AgentState state, string actor, CoreDbContext db, Audit audit, CancellationToken ct)
    {
        var agent = await db.Agents.FindAsync([id], ct);
        if (agent is null)
        {
            return Results.NotFound();
        }

        agent.State = state;
        if (state == AgentState.Approved)
        {
            agent.ApprovedAt = DateTimeOffset.UtcNow;
            agent.ApprovedBy = actor;
        }

        audit.Record(actor, state == AgentState.Approved ? "agent.approved" : "agent.disabled", agent.Name, agent.Hostname);
        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    public static string HashToken(string secret) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(secret.Trim())));

    internal static IPEndPoint ParseEndPoint(string s)
        => IPEndPoint.TryParse(s, out var ep) ? (ep.Port == 0 ? new IPEndPoint(ep.Address, 53) : ep) : throw new FormatException($"Invalid DNS server '{s}'.");
}
