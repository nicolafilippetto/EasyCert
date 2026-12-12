using System.Security.Cryptography;
using System.Text;
using EasyCert.Web.Data;
using Microsoft.EntityFrameworkCore;

namespace EasyCert.Web.Services;

/// <summary>
/// First-run setup. While no administrator has a passkey, the portal writes a one-time setup code to its
/// log at start-up: whoever opens /setup must type it, which proves access to the server, not just to
/// the network. The code expires after an hour or a few wrong attempts; restarting the portal makes a
/// new one. It is never stored: only its hash is kept in memory.
/// </summary>
public sealed class FirstRunSetup
{
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromHours(1);
    public const int MaxAttempts = 5;

    private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private readonly Lock _lock = new();
    private byte[]? _codeHash;
    private DateTimeOffset _expiresAt;
    private int _failures;
    private readonly ILogger<FirstRunSetup> _logger;
    private readonly TimeProvider _time;

    public FirstRunSetup(ILogger<FirstRunSetup> logger) : this(logger, TimeProvider.System)
    {
    }

    internal FirstRunSetup(ILogger<FirstRunSetup> logger, TimeProvider time)
    {
        _logger = logger;
        _time = time;
    }

    /// <summary>True while no administrator can sign in with a passkey.</summary>
    public bool Needed { get; private set; }

    /// <summary>A setup code can still be used.</summary>
    public bool CodeActive
    {
        get
        {
            lock (_lock)
            {
                return IsActive();
            }
        }
    }

    public static async Task<bool> IsNeededAsync(WebDbContext db)
    {
        var admins = from u in db.Users
                     join ur in db.UserRoles on u.Id equals ur.UserId
                     join r in db.Roles on ur.RoleId equals r.Id
                     where r.Name == Roles.Admin && !u.IsBreakGlass
                     select u.Id;
        return !await db.UserPasskeys.AnyAsync(p => admins.Contains(p.UserId));
    }

    /// <summary>Called at start-up: creates and logs a code if the setup is needed.</summary>
    public async Task InitializeAsync(WebDbContext db, string? publicBaseUrl)
    {
        Needed = await IsNeededAsync(db);
        if (!Needed)
        {
            return;
        }

        var code = NewCode();
        lock (_lock)
        {
            _codeHash = Hash(code);
            _expiresAt = _time.GetUtcNow() + CodeLifetime;
            _failures = 0;
        }

        var url = string.IsNullOrWhiteSpace(publicBaseUrl) ? "/setup" : publicBaseUrl.TrimEnd('/') + "/setup";
        _logger.LogWarning(
            "First-run setup: open {Url} and enter the setup code {Code}. It is valid for {Minutes} minutes and {Attempts} attempts; restart the portal for a new one.",
            url, code, (int)CodeLifetime.TotalMinutes, MaxAttempts);
    }

    /// <summary>
    /// Checks the code and, if right, spends it at once (so two visitors cannot both use it).
    /// Every wrong attempt counts towards the limit.
    /// </summary>
    public bool TryConsume(string? code)
    {
        lock (_lock)
        {
            if (!IsActive())
            {
                return false;
            }

            var normalized = new string((code ?? "").ToUpperInvariant().Where(char.IsAsciiLetterOrDigit).ToArray());
            if (CryptographicOperations.FixedTimeEquals(Hash(normalized), _codeHash))
            {
                _codeHash = null;
                return true;
            }

            _failures++;
            if (_failures >= MaxAttempts)
            {
                _logger.LogWarning("Too many wrong setup codes: the code is disabled. Restart the portal for a new one.");
            }

            return false;
        }
    }

    /// <summary>The code has been used: it cannot be used again, even if the setup is not finished.</summary>
    public void Consume()
    {
        lock (_lock)
        {
            _codeHash = null;
        }
    }

    /// <summary>Re-evaluates <see cref="Needed"/> (after an administrator registered a passkey).</summary>
    public async Task RefreshAsync(WebDbContext db)
    {
        if (Needed && !await IsNeededAsync(db))
        {
            Needed = false;
            Consume();
            _logger.LogInformation("First-run setup completed.");
        }
    }

    private bool IsActive() => Needed && _codeHash is not null && _time.GetUtcNow() < _expiresAt && _failures < MaxAttempts;

    internal static string NewCode()
    {
        var raw = RandomNumberGenerator.GetString(Alphabet, 12);
        return $"{raw[..4]}-{raw[4..8]}-{raw[8..]}";
    }

    private static byte[] Hash(string code)
        => SHA256.HashData(Encoding.ASCII.GetBytes(new string(code.Where(char.IsAsciiLetterOrDigit).ToArray())));
}
