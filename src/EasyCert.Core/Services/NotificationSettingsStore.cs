using System.Net.Mail;
using EasyCert.Contracts;
using EasyCert.Core.Data;
using EasyCert.Core.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace EasyCert.Core.Services;

public sealed record SmtpSettings(string? Host, int Port, string Security, string? Username, string? Password, string From)
{
    public static readonly IReadOnlyList<string> SecurityModes = ["StartTls", "SslOnConnect", "None"];

    public bool IsConfigured => !string.IsNullOrWhiteSpace(Host);
}

/// <summary>The alert settings in effect: from the portal once saved there, otherwise from the configuration.</summary>
public sealed record EffectiveNotificationSettings(
    IReadOnlyList<string> Recipients,
    IReadOnlyList<int> ExpiryWarningDays,
    int AgentOfflineMinutes,
    SmtpSettings Smtp);

public sealed class NotificationSettingsStore(CoreDbContext db, SecretProtector protector, IOptionsMonitor<CoreOptions> options)
{
    public const int MaxRecipients = 50;

    public async Task<EffectiveNotificationSettings> GetAsync(CancellationToken ct)
    {
        var row = await db.NotificationSettings.AsNoTracking().FirstOrDefaultAsync(r => r.Id == NotificationSettings.SingletonId, ct);
        if (row is null)
        {
            var alerts = options.CurrentValue.Alerts;
            var smtp = alerts.Smtp;
            var password = smtp.PasswordFile is not null && File.Exists(smtp.PasswordFile)
                ? (await File.ReadAllTextAsync(smtp.PasswordFile, ct)).Trim()
                : null;
            return new EffectiveNotificationSettings(
                alerts.EffectiveRecipients,
                alerts.EffectiveExpiryWarningDays,
                alerts.AgentOfflineMinutes,
                new SmtpSettings(Blank(smtp.Host), smtp.Port, NormalizeSecurity(smtp.Security), Blank(smtp.Username), Blank(password), smtp.From));
        }

        return new EffectiveNotificationSettings(
            row.Recipients,
            ParseDays(row.ExpiryWarningDays),
            row.AgentOfflineMinutes,
            new SmtpSettings(row.SmtpHost, row.SmtpPort, row.SmtpSecurity, row.SmtpUsername,
                row.SmtpPasswordProtected is null ? null : protector.Unprotect(row.SmtpPasswordProtected), row.SmtpFrom));
    }

    public async Task<NotificationSettingsDto> GetDtoAsync(CancellationToken ct)
    {
        var row = await db.NotificationSettings.AsNoTracking().FirstOrDefaultAsync(r => r.Id == NotificationSettings.SingletonId, ct);
        var s = await GetAsync(ct);
        return new NotificationSettingsDto(
            s.Recipients, s.ExpiryWarningDays, s.AgentOfflineMinutes,
            s.Smtp.Host, s.Smtp.Port, s.Smtp.Security, s.Smtp.Username, !string.IsNullOrEmpty(s.Smtp.Password), s.Smtp.From,
            row?.UpdatedAt, row?.UpdatedBy);
    }

    /// <summary>Validates a request and returns the settings it describes; the stored password fills a null one.</summary>
    public async Task<EffectiveNotificationSettings> ResolveAsync(UpdateNotificationSettingsRequest req, CancellationToken ct)
    {
        var recipients = req.Recipients
            .SelectMany(r => r.Split([',', ';', ' ', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (recipients.Count > MaxRecipients)
        {
            throw new ArgumentException($"At most {MaxRecipients} recipients.");
        }

        foreach (var r in recipients)
        {
            RequireAddress(r, "Recipient");
        }

        var days = req.ExpiryWarningDays.Distinct().OrderDescending().ToList();
        if (days.Count is 0 or > 10 || days.Any(d => d is < 1 or > 365))
        {
            throw new ArgumentException("Expiry warnings: 1 to 10 values between 1 and 365 days.");
        }

        if (req.AgentOfflineMinutes is < 5 or > 10080)
        {
            throw new ArgumentException("Agent offline after: between 5 minutes and 7 days.");
        }

        var host = Blank(req.SmtpHost);
        if (host is not null && (host.Length > 253 || Uri.CheckHostName(host) == UriHostNameType.Unknown))
        {
            throw new ArgumentException("Invalid SMTP server name.");
        }

        if (req.SmtpPort is < 1 or > 65535)
        {
            throw new ArgumentException("Invalid SMTP port.");
        }

        var security = SmtpSettings.SecurityModes.FirstOrDefault(m => string.Equals(m, req.SmtpSecurity, StringComparison.OrdinalIgnoreCase))
            ?? throw new ArgumentException("SMTP security: StartTls, SslOnConnect or None.");
        var username = Blank(req.SmtpUsername);
        if (username?.Length > 200 || req.SmtpPassword?.Length > 500)
        {
            throw new ArgumentException("SMTP user name or password too long.");
        }

        var from = req.SmtpFrom.Trim();
        RequireAddress(from, "Sender");
        if (host is not null && recipients.Count == 0)
        {
            throw new ArgumentException("Add at least one recipient, or remove the SMTP server.");
        }

        string? password;
        if (req.ClearSmtpPassword)
        {
            password = null;
        }
        else if (!string.IsNullOrEmpty(req.SmtpPassword))
        {
            password = req.SmtpPassword;
        }
        else
        {
            password = (await GetAsync(ct)).Smtp.Password;
        }

        return new EffectiveNotificationSettings(recipients, days, req.AgentOfflineMinutes,
            new SmtpSettings(host, req.SmtpPort, security, username, username is null ? null : password, from));
    }

    public async Task SaveAsync(EffectiveNotificationSettings s, string actor, CancellationToken ct)
    {
        var row = await db.NotificationSettings.FirstOrDefaultAsync(r => r.Id == NotificationSettings.SingletonId, ct);
        if (row is null)
        {
            row = new NotificationSettings();
            db.NotificationSettings.Add(row);
        }

        row.Recipients = [.. s.Recipients];
        row.ExpiryWarningDays = string.Join(",", s.ExpiryWarningDays);
        row.AgentOfflineMinutes = s.AgentOfflineMinutes;
        row.SmtpHost = s.Smtp.Host;
        row.SmtpPort = s.Smtp.Port;
        row.SmtpSecurity = s.Smtp.Security;
        row.SmtpUsername = s.Smtp.Username;
        row.SmtpPasswordProtected = string.IsNullOrEmpty(s.Smtp.Password) ? null : protector.Protect(s.Smtp.Password);
        row.SmtpFrom = s.Smtp.From;
        row.UpdatedAt = DateTimeOffset.UtcNow;
        row.UpdatedBy = actor;
        await db.SaveChangesAsync(ct);
    }

    private static List<int> ParseDays(string value)
    {
        var days = value.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(int.Parse).ToList();
        return days.Count > 0 ? days : [21, 14, 7, 3, 1];
    }

    private static string NormalizeSecurity(string value)
        => SmtpSettings.SecurityModes.FirstOrDefault(m => string.Equals(m, value, StringComparison.OrdinalIgnoreCase)) ?? "StartTls";

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static void RequireAddress(string value, string what)
    {
        if (value.Length > 254 || !MailAddress.TryCreate(value, out var parsed) || parsed.Address != value || !string.IsNullOrEmpty(parsed.DisplayName))
        {
            throw new ArgumentException($"{what}: \"{value}\" is not a valid e-mail address.");
        }
    }
}
