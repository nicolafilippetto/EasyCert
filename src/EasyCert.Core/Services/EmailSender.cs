using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;

namespace EasyCert.Core.Services;

public interface IEmailSender
{
    Task SendAsync(SmtpSettings smtp, IReadOnlyList<string> to, string subject, string body, CancellationToken ct);
}

public sealed class SmtpEmailSender : IEmailSender
{
    public async Task SendAsync(SmtpSettings smtp, IReadOnlyList<string> to, string subject, string body, CancellationToken ct)
    {
        if (!smtp.IsConfigured)
        {
            throw new InvalidOperationException("No SMTP server configured.");
        }

        var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(smtp.From));
        foreach (var address in to)
        {
            message.To.Add(MailboxAddress.Parse(address));
        }

        message.Subject = subject;
        message.Body = new TextPart("plain") { Text = body };

        var security = smtp.Security switch
        {
            "SslOnConnect" => SecureSocketOptions.SslOnConnect,
            "None" => SecureSocketOptions.None,
            _ => SecureSocketOptions.StartTls,
        };

        using var client = new SmtpClient { Timeout = 30_000 };
        await client.ConnectAsync(smtp.Host!, smtp.Port, security, ct);
        if (!string.IsNullOrEmpty(smtp.Username))
        {
            await client.AuthenticateAsync(smtp.Username, smtp.Password ?? string.Empty, ct);
        }

        await client.SendAsync(new MailKit.SendRequest(message), ct);
        await client.DisconnectAsync(true, ct);
    }
}
