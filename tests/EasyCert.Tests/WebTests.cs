using System.Net;
using System.Security.Cryptography;
using EasyCert.Web;
using EasyCert.Web.Data;
using EasyCert.Web.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace EasyCert.Tests;

public sealed class WebTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("easycert-web-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static IpFilterMiddleware Filter(params string[] networks)
        => new(_ => Task.CompletedTask, Options.Create(new WebOptions { AllowedNetworks = [.. networks] }), NullLogger<IpFilterMiddleware>.Instance);

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("10.20.30.40", true)]
    [InlineData("172.31.255.1", true)]
    [InlineData("192.168.1.10", true)]
    [InlineData("::ffff:192.168.1.10", true)]
    [InlineData("fd00::1", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("172.32.0.1", false)]
    [InlineData("2001:db8::1", false)]
    public void Ip_filter_defaults_to_private_networks(string ip, bool allowed)
        => Assert.Equal(allowed, Filter().IsAllowed(IPAddress.Parse(ip)));

    [Fact]
    public void Ip_filter_accepts_comma_separated_and_blank_entries()
    {
        Assert.True(Filter("10.1.0.0/16, 192.0.2.0/24").IsAllowed(IPAddress.Parse("192.0.2.7")));
        Assert.False(Filter("10.1.0.0/16, 192.0.2.0/24").IsAllowed(IPAddress.Parse("10.2.0.1")));
        Assert.True(Filter("").IsAllowed(IPAddress.Parse("10.2.0.1")));
    }

    [Fact]
    public async Task Ip_filter_blocks_before_the_pipeline()
    {
        var reached = false;
        var filter = new IpFilterMiddleware(_ => { reached = true; return Task.CompletedTask; }, Options.Create(new WebOptions { AllowedNetworks = ["10.0.0.0/8"] }), NullLogger<IpFilterMiddleware>.Instance);
        var ctx = new DefaultHttpContext();
        ctx.Connection.RemoteIpAddress = IPAddress.Parse("192.168.1.1");
        await filter.InvokeAsync(ctx);
        Assert.Equal(403, ctx.Response.StatusCode);
        Assert.False(reached);
        Assert.False(filter.IsAllowed(null));
    }

    private BreakGlass BreakGlassWith(string? password)
    {
        var file = Path.Combine(_dir, "bg");
        if (password is not null)
        {
            File.WriteAllText(file, password + "\n");
        }

        var options = new WebOptions { BreakGlass = { PasswordFile = file, UserName = "breakglass" } };
        return new BreakGlass(Options.Create(options), NullLogger<BreakGlass>.Instance);
    }

    [Fact]
    public async Task Break_glass_is_disabled_without_a_password()
    {
        using var portal = await TestPortal.CreateAsync();
        var users = portal.Users;
        Assert.False(BreakGlassWith(null).ManagedByFile);
        Assert.False(await BreakGlassWith(null).IsEnabledAsync(users));
        Assert.False(BreakGlassWith("short-password").ManagedByFile);
        Assert.False(await BreakGlassWith("short-password").IsEnabledAsync(users));
        Assert.False(await BreakGlassWith("short-password").VerifyAsync(users, "breakglass", "short-password", "10.0.0.1"));
    }

    [Fact]
    public async Task Break_glass_file_password_verifies_and_throttles()
    {
        using var portal = await TestPortal.CreateAsync();
        const string password = "a-long-enough-emergency-password";
        var bg = BreakGlassWith(password);
        Assert.True(bg.ManagedByFile);
        Assert.True(await bg.IsEnabledAsync(portal.Users));
        Assert.True(await bg.VerifyAsync(portal.Users, "BreakGlass", password, "10.0.0.1"));
        Assert.False(await bg.VerifyAsync(portal.Users, "someone-else", password, "10.0.0.1"));
        for (var i = 0; i < 4; i++)
        {
            Assert.False(await bg.VerifyAsync(portal.Users, "breakglass", "wrong", "10.0.0.1"));
        }

        Assert.True(bg.IsThrottled("10.0.0.1"));
        Assert.False(await bg.VerifyAsync(portal.Users, "breakglass", password, "10.0.0.1"));

        // Another address is not locked out by the first one's failures.
        Assert.False(bg.IsThrottled("10.0.0.2"));
        Assert.True(await bg.VerifyAsync(portal.Users, "breakglass", password, "10.0.0.2"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => bg.ResetPasswordAsync(portal.Users));
    }

    [Fact]
    public async Task Break_glass_attempts_count_while_their_password_is_still_being_checked()
    {
        using var portal = await TestPortal.CreateAsync();
        var bg = BreakGlassWith(null);
        await portal.AddUserAsync("breakglass", breakGlass: true);
        var password = await bg.ResetPasswordAsync(portal.Users);
        var users = portal.Users;
        var hasher = new ObservingHasher(users.PasswordHasher, () => bg.IsThrottled("10.0.0.1"));
        users.PasswordHasher = hasher;

        // The fifth attempt already closes the door before its password is checked: a sixth one sent at the
        // same time is refused.
        for (var i = 0; i < BreakGlass.FailuresPerAddress; i++)
        {
            Assert.False(await bg.VerifyAsync(users, "breakglass", "wrong", "10.0.0.1"));
        }

        Assert.Equal([false, false, false, false, true], hasher.Seen);

        // Right passwords do not use up attempts.
        for (var i = 0; i < BreakGlass.FailuresPerAddress + 1; i++)
        {
            Assert.True(await bg.VerifyAsync(users, "breakglass", password, "10.0.0.2"));
        }
    }

    private sealed class ObservingHasher(IPasswordHasher<PortalUser> inner, Func<bool> observe) : IPasswordHasher<PortalUser>
    {
        public List<bool> Seen { get; } = [];

        public string HashPassword(PortalUser user, string password) => inner.HashPassword(user, password);

        public PasswordVerificationResult VerifyHashedPassword(PortalUser user, string hashedPassword, string providedPassword)
        {
            if (providedPassword == "wrong")
            {
                Seen.Add(observe());
            }

            return inner.VerifyHashedPassword(user, hashedPassword, providedPassword);
        }
    }

    [Fact]
    public async Task Break_glass_failures_from_many_addresses_lock_everyone_for_a_while()
    {
        using var portal = await TestPortal.CreateAsync();
        const string password = "a-long-enough-emergency-password";
        var clock = new FakeClock();
        var file = Path.Combine(_dir, "bg");
        File.WriteAllText(file, password + "\n");
        var bg = new BreakGlass(Options.Create(new WebOptions { BreakGlass = { PasswordFile = file, UserName = "breakglass" } }), NullLogger<BreakGlass>.Instance, clock);
        for (var i = 0; i < BreakGlass.FailuresInTotal; i++)
        {
            Assert.False(await bg.VerifyAsync(portal.Users, "breakglass", "wrong", $"10.0.{i / 4}.{i % 4}"));
        }

        Assert.True(bg.IsThrottled("10.9.9.9"));
        clock.Now += TimeSpan.FromMinutes(16);
        Assert.False(bg.IsThrottled("10.9.9.9"));
        Assert.True(await bg.VerifyAsync(portal.Users, "breakglass", password, "10.9.9.9"));
    }

    [Fact]
    public async Task Break_glass_generated_password_is_stored_only_as_a_hash()
    {
        using var portal = await TestPortal.CreateAsync();
        var bg = BreakGlassWith(null);
        await portal.AddUserAsync("breakglass", breakGlass: true);
        Assert.False(await bg.IsEnabledAsync(portal.Users));

        var first = await bg.ResetPasswordAsync(portal.Users);
        Assert.Matches("^([A-Za-z2-9]{5}-){4}[A-Za-z2-9]{5}$", first);
        Assert.True(await bg.IsEnabledAsync(portal.Users));
        var stored = (await portal.Users.FindByNameAsync("breakglass"))!;
        Assert.DoesNotContain(first, stored.PasswordHash!, StringComparison.Ordinal);
        Assert.True(await bg.VerifyAsync(portal.Users, "breakglass", first, "10.0.0.1"));

        var stamp = stored.SecurityStamp;
        var second = await bg.ResetPasswordAsync(portal.Users);
        Assert.NotEqual(first, second);
        Assert.NotEqual(stamp, (await portal.Users.FindByNameAsync("breakglass"))!.SecurityStamp);
        Assert.False(await bg.VerifyAsync(portal.Users, "breakglass", first, "10.0.0.1"));
        Assert.True(await bg.VerifyAsync(portal.Users, "breakglass", second, "10.0.0.1"));
    }

    [Fact]
    public void Generated_secrets_have_the_expected_shape()
    {
        Assert.Matches("^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$", FirstRunSetup.NewCode());
        Assert.NotEqual(FirstRunSetup.NewCode(), FirstRunSetup.NewCode());
        Assert.NotEqual(BreakGlass.Generate(), BreakGlass.Generate());
    }

    [Theory]
    [InlineData("certificates/123", true)]
    [InlineData("/certificates?x=1", true)]
    [InlineData("", false)]
    [InlineData("https://evil.example", false)]
    [InlineData("//evil.example", false)]
    [InlineData("/\\evil.example", false)]
    [InlineData("\\\\evil.example", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("/%0d%0aLocation:x", false)]
    public void Sign_in_redirects_only_to_portal_paths(string uri, bool local)
    {
        Assert.Equal(local, EasyCert.Web.Components.Account.IdentityRedirectManager.IsLocal(uri));
    }

    [Fact]
    public void A_failed_break_glass_sign_in_logs_the_name_tried_shortened_and_without_control_characters()
    {
        Assert.Equal("(empty)", EasyCert.Web.Components.Account.Pages.BreakGlassLogin.Tried(null));
        Assert.Equal("adminfake", EasyCert.Web.Components.Account.Pages.BreakGlassLogin.Tried("admin\r\nfake"));
        Assert.Equal(64, EasyCert.Web.Components.Account.Pages.BreakGlassLogin.Tried(new string('a', 500)).Length);
    }

    [Theory]
    [InlineData("certs.example.com", 443, "https://certs.example.com")]
    [InlineData("certs.example.com", 9443, "https://certs.example.com:9443")]
    [InlineData(null, 9443, null)]
    public void Public_base_url_includes_a_port_other_than_443(string? host, int port, string? expected)
    {
        Assert.Equal(expected, new WebOptions { PublicHostname = host, PublicPort = port }.PublicBaseUrl());
    }

    private static async Task<(FirstRunSetup Setup, string Code)> StartSetupAsync(TestPortal portal, FakeClock? clock = null)
    {
        var logger = new CapturingLogger<FirstRunSetup>();
        var setup = new FirstRunSetup(logger, clock ?? new FakeClock());
        await setup.InitializeAsync(portal.Db, "https://certs.example.com");
        var line = Assert.Single(logger.Messages, m => m.Contains("setup code", StringComparison.Ordinal));
        Assert.Contains("https://certs.example.com/setup", line, StringComparison.Ordinal);
        var code = System.Text.RegularExpressions.Regex.Match(line, "[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}").Value;
        Assert.NotEmpty(code);
        return (setup, code);
    }

    [Fact]
    public async Task Setup_code_is_single_use_and_case_insensitive()
    {
        using var portal = await TestPortal.CreateAsync();
        var (setup, code) = await StartSetupAsync(portal);
        Assert.True(setup.Needed);
        Assert.True(setup.CodeActive);
        Assert.True(setup.TryConsume(" " + code.ToLowerInvariant().Replace("-", "", StringComparison.Ordinal) + " ", "10.0.0.1"));
        Assert.False(setup.CodeActive);
        Assert.False(setup.TryConsume(code, "10.0.0.1"));
    }

    [Fact]
    public async Task Too_many_wrong_setup_codes_refuse_only_the_address_they_came_from()
    {
        using var portal = await TestPortal.CreateAsync();
        var (setup, code) = await StartSetupAsync(portal);
        for (var i = 0; i < FirstRunSetup.MaxAttempts; i++)
        {
            Assert.False(setup.IsRefused("10.0.0.1"));
            Assert.False(setup.TryConsume("AAAA-AAAA-AAAA", "10.0.0.1"));
        }

        Assert.True(setup.IsRefused("10.0.0.1"));
        Assert.False(setup.IsCorrect(code, "10.0.0.1"));
        Assert.False(setup.TryConsume(code, "10.0.0.1"));

        Assert.True(setup.CodeActive);
        Assert.False(setup.IsRefused("10.0.0.2"));
        Assert.True(setup.TryConsume(code, "10.0.0.2"));
    }

    [Fact]
    public async Task Checking_the_setup_code_does_not_spend_it_but_counts_wrong_ones()
    {
        using var portal = await TestPortal.CreateAsync();
        var (setup, code) = await StartSetupAsync(portal);
        Assert.True(setup.IsCorrect(code, "10.0.0.1"));
        Assert.True(setup.TryConsume(code, "10.0.0.1"));
        Assert.False(setup.IsCorrect(code, "10.0.0.1"));

        var (other, _) = await StartSetupAsync(portal);
        for (var i = 0; i < FirstRunSetup.MaxAttempts; i++)
        {
            Assert.False(other.IsCorrect("AAAA-AAAA-AAAA", "10.0.0.1"));
        }

        Assert.True(other.IsRefused("10.0.0.1"));
    }

    [Fact]
    public async Task Setup_code_expires()
    {
        using var portal = await TestPortal.CreateAsync();
        var clock = new FakeClock();
        var (setup, code) = await StartSetupAsync(portal, clock);
        clock.Now += FirstRunSetup.CodeLifetime + TimeSpan.FromSeconds(1);
        Assert.False(setup.CodeActive);
        Assert.False(setup.TryConsume(code, "10.0.0.1"));
    }

    [Fact]
    public async Task Setup_is_needed_until_an_administrator_has_a_passkey()
    {
        using var portal = await TestPortal.CreateAsync();
        Assert.True(await FirstRunSetup.IsNeededAsync(portal.Db));

        // Neither the break-glass account nor a non-admin with a passkey counts.
        var bg = await portal.AddUserAsync("breakglass", breakGlass: true, admin: true);
        await portal.AddPasskeyAsync(bg);
        var viewer = await portal.AddUserAsync("viewer");
        await portal.AddPasskeyAsync(viewer);
        var admin = await portal.AddUserAsync("alice", admin: true);
        Assert.True(await FirstRunSetup.IsNeededAsync(portal.Db));

        var (setup, _) = await StartSetupAsync(portal);
        await portal.AddPasskeyAsync(admin);
        Assert.False(await FirstRunSetup.IsNeededAsync(portal.Db));
        await setup.RefreshAsync(portal.Db);
        Assert.False(setup.Needed);
        Assert.False(setup.CodeActive);

        // Once set up, a restart logs no code.
        var logger = new CapturingLogger<FirstRunSetup>();
        var restarted = new FirstRunSetup(logger, new FakeClock());
        await restarted.InitializeAsync(portal.Db, null);
        Assert.False(restarted.Needed);
        Assert.Empty(logger.Messages);
    }

    private sealed class FakeClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public List<string> Messages { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => Messages.Add(formatter(state, exception));
    }

    /// <summary>The portal's identity stack on an in-memory database.</summary>
    private sealed class TestPortal : IDisposable
    {
        private readonly SqliteConnection _connection;
        private readonly ServiceProvider _services;
        private readonly IServiceScope _scope;

        private TestPortal(SqliteConnection connection, ServiceProvider services)
        {
            _connection = connection;
            _services = services;
            _scope = services.CreateScope();
        }

        public WebDbContext Db => _scope.ServiceProvider.GetRequiredService<WebDbContext>();

        public UserManager<PortalUser> Users => _scope.ServiceProvider.GetRequiredService<UserManager<PortalUser>>();

        public static async Task<TestPortal> CreateAsync()
        {
            var connection = new SqliteConnection("DataSource=:memory:");
            await connection.OpenAsync();
            var services = new ServiceCollection()
                .AddLogging()
                .AddDbContext<WebDbContext>(o => o.UseSqlite(connection));
            services.AddIdentityCore<PortalUser>(o => o.Stores.SchemaVersion = IdentitySchemaVersions.Version3)
                .AddRoles<IdentityRole>()
                .AddEntityFrameworkStores<WebDbContext>();
            var portal = new TestPortal(connection, services.BuildServiceProvider());
            await portal.Db.Database.MigrateAsync();
            await portal._scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>().CreateAsync(new IdentityRole(Roles.Admin));
            return portal;
        }

        public async Task<PortalUser> AddUserAsync(string name, bool breakGlass = false, bool admin = false)
        {
            var user = new PortalUser { UserName = name, IsBreakGlass = breakGlass };
            Assert.True((await Users.CreateAsync(user)).Succeeded);
            if (admin)
            {
                Assert.True((await Users.AddToRoleAsync(user, Roles.Admin)).Succeeded);
            }

            return user;
        }

        public async Task AddPasskeyAsync(PortalUser user)
        {
            var passkey = new UserPasskeyInfo(
                RandomNumberGenerator.GetBytes(16), RandomNumberGenerator.GetBytes(77), DateTimeOffset.UtcNow, signCount: 0,
                transports: null, isUserVerified: true, isBackupEligible: false, isBackedUp: false,
                attestationObject: [1], clientDataJson: [1]);
            Assert.True((await Users.AddOrUpdatePasskeyAsync(user, passkey)).Succeeded);
        }

        public void Dispose()
        {
            _scope.Dispose();
            _services.Dispose();
            _connection.Dispose();
        }
    }
}
