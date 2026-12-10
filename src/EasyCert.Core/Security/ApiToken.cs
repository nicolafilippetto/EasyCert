using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace EasyCert.Core.Security;

/// <summary>Bearer token shared with the portal for the internal admin API.</summary>
public sealed class ApiToken
{
    private readonly byte[] _hash;

    public ApiToken(IOptions<CoreOptions> options, ILogger<ApiToken> logger)
    {
        var path = options.Value.ApiTokenFile;
        if (!File.Exists(path))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
            var token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            File.WriteAllText(path, token);
            if (!OperatingSystem.IsWindows())
            {
                // Readable by the web container user, writable only by the owner.
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            }

            logger.LogInformation("Created admin API token file {Path}", path);
        }

        var value = File.ReadAllText(path).Trim();
        if (value.Length < 32)
        {
            throw new InvalidOperationException($"The admin API token in {path} is too short (minimum 32 characters).");
        }

        _hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
    }

    public bool Verify(string? presented)
    {
        if (string.IsNullOrEmpty(presented))
        {
            return false;
        }

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(presented));
        return CryptographicOperations.FixedTimeEquals(hash, _hash);
    }
}
