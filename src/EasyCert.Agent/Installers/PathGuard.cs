namespace EasyCert.Agent.Installers;

/// <summary>
/// Ensures that a target writes only inside its own folders (its directory and the folder of its password
/// file), never through symbolic links, and, when AllowedPaths is configured, only inside those.
/// </summary>
public sealed class PathGuard(IEnumerable<string> roots)
{
    private static readonly StringComparison Comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    private readonly List<string> _roots = roots
        .Where(p => !string.IsNullOrWhiteSpace(p))
        .Select(p => Path.TrimEndingDirectorySeparator(Path.GetFullPath(p)) + Path.DirectorySeparatorChar)
        .ToList();

    /// <summary>The folders a target may write to.</summary>
    public static PathGuard ForTarget(TargetOptions target)
    {
        var roots = new List<string>();
        if (!string.IsNullOrWhiteSpace(target.Directory))
        {
            roots.Add(target.Directory);
        }

        if (!string.IsNullOrWhiteSpace(target.PasswordFile) && Path.GetDirectoryName(Path.GetFullPath(target.PasswordFile)) is { } pwDir)
        {
            roots.Add(pwDir);
        }

        return new PathGuard(roots);
    }

    public bool IsAllowed(string path)
    {
        var full = Path.GetFullPath(path);
        return _roots.Any(a => full.StartsWith(a, Comparison) || string.Equals(full + Path.DirectorySeparatorChar, a, Comparison));
    }

    private bool IsStrictlyInside(string full) => _roots.Any(a => full.StartsWith(a, Comparison));

    /// <summary>Returns the full path if allowed and not a symbolic link, otherwise throws.</summary>
    public string Check(string path)
    {
        var full = Path.GetFullPath(path);
        if (!IsAllowed(full))
        {
            throw new UnauthorizedAccessException($"{full} is outside the folders of this target.");
        }

        // Refuse to follow links: a link inside the target folder could point anywhere.
        for (var p = full; p is not null; p = Path.GetDirectoryName(p))
        {
            var info = new FileInfo(p);
            if ((info.Exists || System.IO.Directory.Exists(p))
                && (info.LinkTarget is not null || new DirectoryInfo(p).LinkTarget is not null)
                && IsStrictlyInside(p))
            {
                throw new UnauthorizedAccessException($"{p} is a symbolic link; EasyCert does not write through links.");
            }
        }

        return full;
    }
}
