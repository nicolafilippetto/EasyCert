using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace EasyCert.Agent.Installers;

internal static class FileWriter
{
    /// <summary>
    /// Writes atomically (temp file + rename) with restrictive permissions for secrets: on Linux the given mode,
    /// on Windows a secret file (a mode that others cannot read) keeps what it inherits from its folder except
    /// any access for Everyone, Users or Authenticated Users.
    /// </summary>
    public static void Write(string path, byte[] content, UnixFileMode? mode)
    {
        var dir = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(dir);
        var temp = Path.Combine(dir, $".{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows() && mode is not null)
            {
                options.UnixCreateMode = mode;
            }

            using (var fs = new FileStream(temp, options))
            {
                if (OperatingSystem.IsWindows() && IsSecret(mode))
                {
                    // Before any content is written, so the secret is never readable by everybody.
                    RemoveBroadAccess(new FileInfo(temp));
                }

                fs.Write(content);
                fs.Flush(true);
            }

            File.Move(temp, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(temp))
            {
                File.Delete(temp);
            }
        }
    }

    /// <summary>A file that others must not read: private keys, keystores, password files, the configuration.</summary>
    public static bool IsSecret(UnixFileMode? mode) => mode is { } m && (m & UnixFileMode.OtherRead) == 0;

    /// <summary>The groups that mean "every user of this server".</summary>
    [SupportedOSPlatform("windows")]
    internal static readonly SecurityIdentifier[] BroadGroups =
    [
        new(WellKnownSidType.WorldSid, null),
        new(WellKnownSidType.BuiltinUsersSid, null),
        new(WellKnownSidType.AuthenticatedUserSid, null),
        new(WellKnownSidType.InteractiveSid, null),
        new(WellKnownSidType.AnonymousSid, null),
    ];

    /// <summary>
    /// Turns the inherited permissions into the file's own and removes every rule for <see cref="BroadGroups"/>:
    /// the service accounts and groups that the folder grants keep their access, everybody else loses it.
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal static void RemoveBroadAccess(FileInfo file)
    {
        var security = file.GetAccessControl();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: true);
        file.SetAccessControl(security);
        security = file.GetAccessControl();
        foreach (var sid in BroadGroups)
        {
            security.PurgeAccessRules(sid);
        }

        file.SetAccessControl(security);
    }

    public static void Write(string path, string content, UnixFileMode? mode) => Write(path, System.Text.Encoding.UTF8.GetBytes(content), mode);

    public static UnixFileMode ParseMode(string octal) => (UnixFileMode)Convert.ToInt32(octal, 8);

    public const UnixFileMode PublicMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;

    /// <summary>Reads the password file, creating it with a random password if it does not exist.</summary>
    public static string ReadOrCreatePassword(string path, PathGuard guard)
    {
        var full = guard.Check(path);
        if (File.Exists(full))
        {
            var existing = File.ReadAllText(full).Trim();
            if (existing.Length > 0)
            {
                return existing;
            }
        }

        var password = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        Write(full, password + "\n", UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return password;
    }
}
