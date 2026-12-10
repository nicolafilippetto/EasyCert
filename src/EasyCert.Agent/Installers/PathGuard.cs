namespace EasyCert.Agent.Installers;

/// <summary>Ensures that files are written only inside the folders allowed by the local configuration.</summary>
public sealed class PathGuard(IEnumerable<string> allowedPaths)
{
    private static readonly StringComparison Comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    private readonly List<string> _allowed = allowedPaths
        .Where(p => !string.IsNullOrWhiteSpace(p))
        .Select(p => Path.TrimEndingDirectorySeparator(Path.GetFullPath(p)) + Path.DirectorySeparatorChar)
        .ToList();

    public bool IsAllowed(string path)
    {
        var full = Path.GetFullPath(path);
        return _allowed.Any(a => full.StartsWith(a, Comparison) || string.Equals(full + Path.DirectorySeparatorChar, a, Comparison));
    }

    private bool IsStrictlyInside(string full) => _allowed.Any(a => full.StartsWith(a, Comparison));

    /// <summary>Returns the full path if allowed and not a symbolic link, otherwise throws.</summary>
    public string Check(string path)
    {
        var full = Path.GetFullPath(path);
        if (!IsAllowed(full))
        {
            throw new UnauthorizedAccessException($"{full} is outside the AllowedPaths of the agent configuration.");
        }

        // Refuse to follow links: a link inside an allowed folder could point anywhere.
        for (var p = full; p is not null; p = Path.GetDirectoryName(p))
        {
            var info = new FileInfo(p);
            if (info.Exists || System.IO.Directory.Exists(p))
            {
                if (info.LinkTarget is not null || new DirectoryInfo(p).LinkTarget is not null)
                {
                    if (IsStrictlyInside(p))
                    {
                        throw new UnauthorizedAccessException($"{p} is a symbolic link; EasyCert does not write through links.");
                    }
                }
            }
        }

        return full;
    }
}
