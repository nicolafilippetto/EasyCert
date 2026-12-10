using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace EasyCert.Web.Services;

/// <summary>
/// The emergency account. Its password is read from a Docker secret file; only its SHA-512 is kept in
/// memory. Failed attempts are throttled globally, and every successful use is mailed to the alert
/// recipients by the core.
/// </summary>
public sealed class BreakGlass
{
    private readonly byte[]? _hash;
    private readonly Lock _lock = new();
    private readonly Queue<DateTimeOffset> _failures = new();

    public BreakGlass(IOptions<WebOptions> options, ILogger<BreakGlass> logger)
    {
        UserName = options.Value.BreakGlass.UserName;
        var file = options.Value.BreakGlass.PasswordFile;
        if (File.Exists(file))
        {
            var password = File.ReadAllText(file).Trim();
            if (password.Length >= 20)
            {
                _hash = SHA512.HashData(Encoding.UTF8.GetBytes(password));
            }
            else
            {
                logger.LogError("The break-glass password in {File} is shorter than 20 characters: break-glass sign-in is disabled.", file);
            }
        }
        else
        {
            logger.LogWarning("No break-glass password file at {File}: break-glass sign-in is disabled.", file);
        }
    }

    public string UserName { get; }

    public bool Enabled => _hash is not null;

    /// <summary>True when too many failures happened recently (5 in 15 minutes).</summary>
    public bool IsThrottled
    {
        get
        {
            lock (_lock)
            {
                while (_failures.Count > 0 && DateTimeOffset.UtcNow - _failures.Peek() > TimeSpan.FromMinutes(15))
                {
                    _failures.Dequeue();
                }

                return _failures.Count >= 5;
            }
        }
    }

    public bool Verify(string userName, string password)
    {
        if (_hash is null || IsThrottled)
        {
            return false;
        }

        var ok = string.Equals(userName.Trim(), UserName, StringComparison.OrdinalIgnoreCase)
            & CryptographicOperations.FixedTimeEquals(SHA512.HashData(Encoding.UTF8.GetBytes(password)), _hash);
        if (!ok)
        {
            lock (_lock)
            {
                _failures.Enqueue(DateTimeOffset.UtcNow);
            }
        }

        return ok;
    }
}
