namespace EasyCert.Agent.Installers;

internal static class FileWriter
{
    /// <summary>Writes atomically (temp file + rename) with restrictive permissions for secrets.</summary>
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
