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
            // Created owner-only from the start: core and portal run as the same user (1654), so nobody else
            // needs to read it.
            var create = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
            {
                create.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (var stream = new FileStream(path, create))
            {
                stream.Write(Encoding.UTF8.GetBytes(token));
            }

            logger.LogInformation("Created admin API token file {Path}", path);
        }

        else if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(path) & (UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite)) != 0)
        {
            // Files created by earlier versions were readable by everyone in the volume.
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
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
