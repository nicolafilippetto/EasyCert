using EasyCert.Contracts;
using EasyCert.Core;
using EasyCert.Core.Data;
using EasyCert.Core.Security;
using EasyCert.Core.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace EasyCert.Tests;

public sealed class NotificationSettingsTests : IDisposable
{
    private readonly SqliteConnection _connection = new("DataSource=:memory:");
    private readonly CoreDbContext _db;
    private readonly SecretProtector _protector = new(new EphemeralDataProtectionProvider());
    private readonly CoreOptions _options = new();
    private readonly string _dir = Directory.CreateTempSubdirectory("easycert-settings-").FullName;

    public NotificationSettingsTests()
    {
        _connection.Open();
        _db = new CoreDbContext(new DbContextOptionsBuilder<CoreDbContext>().UseSqlite(_connection).Options);
        _db.Database.Migrate();
    }

    public void Dispose()
    {
        _db.Dispose();
        _connection.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private NotificationSettingsStore Store() => new(_db, _protector, new Monitor(_options));

    private static UpdateNotificationSettingsRequest Request(
        string recipients = "a@example.com, b@example.com", string? host = "smtp.example.com", string? user = "mailer",
        string? password = null, bool clear = false, int[]? days = null, string from = "easycert@example.com")
        => new([recipients], days ?? [14, 7, 7, 1], 60, host, 587, "starttls", user, password, clear, from);

    [Fact]
    public async Task Configuration_applies_until_settings_are_saved()
    {
        var passwordFile = Path.Combine(_dir, "smtp_password");
        await File.WriteAllTextAsync(passwordFile, "from-file\n", TestContext.Current.CancellationToken);
        _options.Alerts.Recipients = ["x@example.com;y@example.com"];
        _options.Alerts.Smtp = new SmtpOptions { Host = "relay.example.com", Username = "u", PasswordFile = passwordFile, From = "e@example.com" };

        var s = await Store().GetAsync(TestContext.Current.CancellationToken);
        Assert.Equal(["x@example.com", "y@example.com"], s.Recipients);
        Assert.Equal([21, 14, 7, 3, 1], s.ExpiryWarningDays);
        Assert.Equal("from-file", s.Smtp.Password);
        Assert.True(s.Smtp.IsConfigured);
        Assert.Null((await Store().GetDtoAsync(TestContext.Current.CancellationToken)).UpdatedAt);
    }

    [Fact]
    public async Task Saved_settings_keep_the_password_encrypted()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = Store();
        await store.SaveAsync(await store.ResolveAsync(Request(password: "s3cret"), ct), "alice", ct);

        var row = await _db.NotificationSettings.AsNoTracking().SingleAsync(ct);
        Assert.NotNull(row.SmtpPasswordProtected);
        Assert.DoesNotContain("s3cret", row.SmtpPasswordProtected);

        var s = await store.GetAsync(ct);
        Assert.Equal("s3cret", s.Smtp.Password);
        Assert.Equal("StartTls", s.Smtp.Security);
        Assert.Equal([14, 7, 1], s.ExpiryWarningDays);
        var dto = await store.GetDtoAsync(ct);
        Assert.True(dto.SmtpPasswordSet);
        Assert.Equal("alice", dto.UpdatedBy);

        // No new password: the stored one is kept. Clear: removed. No user name: no password.
        await store.SaveAsync(await store.ResolveAsync(Request(), ct), "alice", ct);
        Assert.Equal("s3cret", (await store.GetAsync(ct)).Smtp.Password);
        await store.SaveAsync(await store.ResolveAsync(Request(clear: true), ct), "alice", ct);
        Assert.Null((await store.GetAsync(ct)).Smtp.Password);
        await store.SaveAsync(await store.ResolveAsync(Request(user: " ", password: "x"), ct), "alice", ct);
        Assert.Null((await store.GetAsync(ct)).Smtp.Password);
    }

    [Theory]
    [InlineData("not-an-address", "smtp.example.com", "easycert@example.com", "valid e-mail")]
    [InlineData("Bob <b@example.com>", "smtp.example.com", "easycert@example.com", "valid e-mail")]
    [InlineData("a@example.com", "bad host name!", "easycert@example.com", "SMTP server")]
    [InlineData("a@example.com", "smtp.example.com", "nobody", "Sender")]
    [InlineData("", "smtp.example.com", "easycert@example.com", "at least one recipient")]
    public async Task Invalid_settings_are_rejected(string recipients, string host, string from, string message)
    {
        var ex = await Assert.ThrowsAsync<ArgumentException>(() => Store().ResolveAsync(Request(recipients, host, from: from), TestContext.Current.CancellationToken));
        Assert.Contains(message, ex.Message);
    }

    [Fact]
    public async Task Invalid_thresholds_are_rejected()
    {
        var ct = TestContext.Current.CancellationToken;
        await Assert.ThrowsAsync<ArgumentException>(() => Store().ResolveAsync(Request(days: []), ct));
        await Assert.ThrowsAsync<ArgumentException>(() => Store().ResolveAsync(Request(days: [0]), ct));
        await Assert.ThrowsAsync<ArgumentException>(() => Store().ResolveAsync(Request(days: [400]), ct));
        await Assert.ThrowsAsync<ArgumentException>(() => Store().ResolveAsync(Request() with { AgentOfflineMinutes = 1 }, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => Store().ResolveAsync(Request() with { SmtpSecurity = "ssl3" }, ct));
        // E-mail off: no server and no recipients is fine.
        Assert.False((await Store().ResolveAsync(Request("", null), ct)).Smtp.IsConfigured);
    }

    [Fact]
    public async Task Alerts_use_the_saved_settings_and_are_sent_once()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = Store();
        var mail = new FakeSender();
        var alerts = new AlertService(_db, mail, store, NullLogger<AlertService>.Instance);

        // E-mail not configured: nothing sent, but recorded so it is not repeated at every pass.
        await alerts.RaiseAsync("k1", "Subject", "Body", TimeSpan.FromDays(1), ct);
        Assert.Empty(mail.Sent);

        await store.SaveAsync(await store.ResolveAsync(Request(password: "pw"), ct), "alice", ct);
        await alerts.RaiseAsync("k2", "Subject", "Body", TimeSpan.FromDays(1), ct);
        await alerts.RaiseAsync("k2", "Subject", "Body", TimeSpan.FromDays(1), ct);
        var sent = Assert.Single(mail.Sent);
        Assert.Equal("smtp.example.com", sent.Smtp.Host);
        Assert.Equal("pw", sent.Smtp.Password);
        Assert.Equal(["a@example.com", "b@example.com"], sent.To);
        Assert.Equal("[EasyCert] Subject", sent.Subject);
    }

    private sealed class FakeSender : IEmailSender
    {
        public List<(SmtpSettings Smtp, IReadOnlyList<string> To, string Subject)> Sent { get; } = [];

        public Task SendAsync(SmtpSettings smtp, IReadOnlyList<string> to, string subject, string body, CancellationToken ct)
        {
            Sent.Add((smtp, to, subject));
            return Task.CompletedTask;
        }
    }

    private sealed class Monitor(CoreOptions value) : IOptionsMonitor<CoreOptions>
    {
        public CoreOptions CurrentValue => value;

        public CoreOptions Get(string? name) => value;

        public IDisposable? OnChange(Action<CoreOptions, string?> listener) => null;
    }
}
