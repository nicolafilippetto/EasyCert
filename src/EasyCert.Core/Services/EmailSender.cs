using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.Options;
using MimeKit;

namespace EasyCert.Core.Services;

public interface IEmailSender
{
    bool IsConfigured { get; }

    Task SendAsync(IReadOnlyList<string> to, string subject, string body, CancellationToken ct);
}

public sealed class SmtpEmailSender(IOptionsMonitor<CoreOptions> options, ILogger<SmtpEmailSender> logger) : IEmailSender
{
    public bool IsConfigured => !string.IsNullOrWhiteSpace(options.CurrentValue.Alerts.Smtp.Host);

    public async Task SendAsync(IReadOnlyList<string> to, string subject, string body, CancellationToken ct)
    {
        var smtp = options.CurrentValue.Alerts.Smtp;
        if (!IsConfigured || to.Count == 0)
        {
            logger.LogWarning("Email not configured, alert not sent: {Subject}", subject);
            return;
        }

        var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(smtp.From));
        foreach (var address in to)
        {
            message.To.Add(MailboxAddress.Parse(address));
        }

        message.Subject = subject;
        message.Body = new TextPart("plain") { Text = body };

        var security = smtp.Security.ToUpperInvariant() switch
        {
            "SSLONCONNECT" => SecureSocketOptions.SslOnConnect,
            "NONE" => SecureSocketOptions.None,
            _ => SecureSocketOptions.StartTls,
        };

        using var client = new SmtpClient();
        await client.ConnectAsync(smtp.Host!, smtp.Port, security, ct);
        if (!string.IsNullOrEmpty(smtp.Username))
        {
            var password = smtp.PasswordFile is not null && File.Exists(smtp.PasswordFile)
                ? (await File.ReadAllTextAsync(smtp.PasswordFile, ct)).Trim()
                : string.Empty;
            await client.AuthenticateAsync(smtp.Username, password, ct);
        }

        await client.SendAsync(new MailKit.SendRequest(message), ct);
        await client.DisconnectAsync(true, ct);
    }
}
