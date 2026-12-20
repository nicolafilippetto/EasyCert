using System.Net;
using System.Threading.RateLimiting;
using EasyCert.Contracts;
using EasyCert.Hosting;
using EasyCert.Web;
using EasyCert.Web.Components;
using EasyCert.Web.Components.Account;
using EasyCert.Web.Data;
using EasyCert.Web.Services;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

if (HealthCheck.IsRequested(args))
{
    return await HealthCheck.RunAsync(args, "https://127.0.0.1:8443/healthz");
}

var builder = WebApplication.CreateBuilder(args);
builder.Configuration.AddEnvironmentVariables("EASYCERT_");
var options = builder.Configuration.GetSection(WebOptions.Section).Get<WebOptions>() ?? new WebOptions();
builder.Services.Configure<WebOptions>(builder.Configuration.GetSection(WebOptions.Section));
Directory.CreateDirectory(options.DataDirectory);

builder.Services.AddEasyCertDataProtection("EasyCert.Web", options.DataDirectory, options.MasterKeyFile);

builder.Services.AddRazorComponents().AddInteractiveServerComponents();
builder.Services.AddCascadingAuthenticationState();
builder.Services.AddScoped<IdentityRedirectManager>();
builder.Services.AddScoped<AuthenticationStateProvider, IdentityRevalidatingAuthenticationStateProvider>();

builder.Services.AddAuthentication(o =>
    {
        o.DefaultScheme = IdentityConstants.ApplicationScheme;
        o.DefaultSignInScheme = IdentityConstants.ExternalScheme;
    })
    .AddIdentityCookies(cookies => cookies.ApplicationCookie?.Configure(c =>
    {
        c.LoginPath = "/Account/Login";
        c.AccessDeniedPath = "/Account/AccessDenied";
        c.ExpireTimeSpan = TimeSpan.FromHours(8);
        c.SlidingExpiration = true;
        c.Cookie.Name = "__Host-EasyCert";
        c.Cookie.HttpOnly = true;
        c.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        c.Cookie.SameSite = SameSiteMode.Strict;
    }));
builder.Services.AddAuthorizationBuilder()
    .AddPolicy("Admin", p => p.RequireRole(Roles.Admin));

builder.Services.AddDbContext<WebDbContext>(o => o.UseSqlite($"Data Source={Path.Combine(options.DataDirectory, "portal.db")}"));
builder.Services.AddIdentityCore<PortalUser>(o =>
    {
        o.Stores.SchemaVersion = IdentitySchemaVersions.Version3;
        o.SignIn.RequireConfirmedAccount = false;
        o.User.RequireUniqueEmail = false;
        o.Lockout.MaxFailedAccessAttempts = 5;
    })
    .AddRoles<IdentityRole>()
    .AddEntityFrameworkStores<WebDbContext>()
    .AddSignInManager()
    .AddDefaultTokenProviders();
builder.Services.Configure<IdentityPasskeyOptions>(o =>
{
    if (!string.IsNullOrWhiteSpace(options.PublicHostname))
    {
        o.ServerDomain = options.PublicHostname;
    }

    o.UserVerificationRequirement = "required";
    o.ResidentKeyRequirement = "required";

    // Accept only same-origin ceremonies from the portal's own https origin (any port, e.g. behind a NAT).
    o.ValidateOrigin = ctx =>
    {
        var expectedHost = string.IsNullOrWhiteSpace(options.PublicHostname) ? ctx.HttpContext.Request.Host.Host : options.PublicHostname;
        var ok = !ctx.CrossOrigin
            && Uri.TryCreate(ctx.Origin, UriKind.Absolute, out var origin)
            && origin.Scheme == Uri.UriSchemeHttps
            && string.Equals(origin.Host, expectedHost, StringComparison.OrdinalIgnoreCase);
        return ValueTask.FromResult(ok);
    };
});

builder.Services.AddSingleton<AdminCheck>();
// Cookies are checked against the user's security stamp every minute (default 30): a removed user, or a
// replaced break-glass password, ends existing sessions almost at once.
builder.Services.Configure<SecurityStampValidatorOptions>(o => o.ValidationInterval = TimeSpan.FromMinutes(1));
builder.Services.AddSingleton<BreakGlass>();
builder.Services.AddSingleton<FirstRunSetup>();
builder.Services.AddScoped<Invitations>();
builder.Services.AddSingleton<PortalCertificate>();
builder.Services.AddHostedService<PortalCertificateRefresher>();
builder.Services.AddHttpClient<CoreApiClient>(c =>
    {
        c.BaseAddress = new Uri(options.CoreUrl);
        c.Timeout = TimeSpan.FromSeconds(120);
    })
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { UseProxy = false });

builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    o.KnownProxies.Clear();
    o.KnownIPNetworks.Clear();
    foreach (var proxy in options.TrustedProxies)
    {
        o.KnownProxies.Add(IPAddress.Parse(proxy));
    }
});

builder.Services.AddHsts(o => o.MaxAge = TimeSpan.FromDays(365));
builder.Services.AddAntiforgery(o =>
{
    o.Cookie.Name = "__Host-EasyCert.Antiforgery";
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    o.Cookie.SameSite = SameSiteMode.Strict;
});

// Sign-in and setup forms: at most 20 submissions a minute from one address (on top of the
// break-glass and setup-code throttling). Pages and the interactive circuit are not limited.
builder.Services.AddRateLimiter(r =>
{
    r.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    r.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(ctx =>
        HttpMethods.IsPost(ctx.Request.Method)
        && (ctx.Request.Path.StartsWithSegments("/Account", StringComparison.OrdinalIgnoreCase)
            || ctx.Request.Path.StartsWithSegments("/setup", StringComparison.OrdinalIgnoreCase))
            ? RateLimitPartition.GetFixedWindowLimiter(
                ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = 20, Window = TimeSpan.FromMinutes(1) })
            : RateLimitPartition.GetNoLimiter("other"));
});

builder.WebHost.ConfigureKestrel(k =>
{
    k.AddServerHeader = false;
    k.Limits.MaxRequestBodySize = 1024 * 1024;
    k.ListenAnyIP(options.HttpsPort, l => l.UseHttps(h =>
    {
        h.ServerCertificateSelector = (_, _) => k.ApplicationServices.GetRequiredService<PortalCertificate>().Current;
        h.SslProtocols = System.Security.Authentication.SslProtocols.Tls13 | System.Security.Authentication.SslProtocols.Tls12;
    }));
});

var app = builder.Build();
DataProtectionSetup.LogKeyRingProtection(app.Logger, options.DataDirectory, options.MasterKeyFile);

await Bootstrap.InitializeAsync(app.Services);

if (options.TrustedProxies.Count > 0)
{
    app.UseForwardedHeaders();
}

app.UseMiddleware<IpFilterMiddleware>();
app.UseRateLimiter();
app.Use(async (ctx, next) =>
{
    var h = ctx.Response.Headers;
    h.XFrameOptions = "DENY";
    h.XContentTypeOptions = "nosniff";
    h["Referrer-Policy"] = "same-origin";
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), publickey-credentials-get=(self), publickey-credentials-create=(self)";
    h.ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
    await next();
});
app.UseExceptionHandler("/Error", createScopeForErrors: true);
app.UseHsts();
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);

// Explicit, after the status code pages: the re-executed error and not-found pages go through them too.
app.UseAuthentication();
app.UseAuthorization();
app.UseAntiforgery();

app.MapGet("/healthz", () => Results.Ok(new { status = "ok" })).AllowAnonymous();
app.MapStaticAssets();
// Our own Content-Security-Policy already says frame-ancestors 'none': no second, looser header.
app.MapRazorComponents<App>().AddInteractiveServerRenderMode(o => o.ContentSecurityFrameAncestorsPolicy = null);
app.MapAccountEndpoints();

// Agent packages (the Windows installer), streamed from the core to signed-in users.
app.MapGet("/downloads/agent/{file}", async (string file, HttpContext ctx, CoreApiClient core) =>
{
    var response = await core.DownloadAgentPackageAsync(file, ctx.User.Identity?.Name ?? "unknown", ctx.RequestAborted);
    ctx.Response.RegisterForDispose(response);
    if (!response.IsSuccessStatusCode)
    {
        return Results.NotFound();
    }

    return Results.Stream(await response.Content.ReadAsStreamAsync(ctx.RequestAborted), "application/octet-stream", file, enableRangeProcessing: false);
}).RequireAuthorization();

await app.RunAsync();
return 0;
