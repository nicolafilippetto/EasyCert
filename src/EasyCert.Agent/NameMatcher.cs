namespace EasyCert.Agent;

public static class NameMatcher
{
    /// <summary>True when every certificate name is covered by one of the patterns ("example.com", "*.example.com").</summary>
    public static bool AllCovered(IEnumerable<string> names, IReadOnlyCollection<string> patterns)
        => patterns.Count == 0 || names.All(n => patterns.Any(p => Matches(n, p)));

    public static bool Matches(string name, string pattern)
    {
        name = name.Trim().TrimEnd('.').ToLowerInvariant();
        pattern = pattern.Trim().TrimEnd('.').ToLowerInvariant();
        if (pattern.StartsWith("*.", StringComparison.Ordinal))
        {
            // "*.example.com" covers "a.example.com" and "*.example.com" but not "example.com" or "a.b.example.com".
            var suffix = pattern[1..];
            if (!name.EndsWith(suffix, StringComparison.Ordinal))
            {
                return false;
            }

            var label = name[..^suffix.Length];
            return label == "*" || (label.Length > 0 && !label.Contains('.', StringComparison.Ordinal) && !label.Contains('*', StringComparison.Ordinal));
        }

        return name == pattern;
    }
}
