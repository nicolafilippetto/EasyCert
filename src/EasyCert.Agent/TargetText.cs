using System.Text;

namespace EasyCert.Agent;

/// <summary>Human readable texts for targets and commands, shared by the portal report, the console and the GUI.</summary>
public static class TargetText
{
    public static string Describe(TargetOptions t)
    {
        var text = t.Type switch
        {
            TargetTypes.Iis => "IIS: " + string.Join(", ", t.Sites.Concat(t.SniBindings).Concat(t.IpBindings)),
            TargetTypes.WindowsCertStore => $"Windows store: {t.StoreName}",
            TargetTypes.Folder => $"Folder: {t.Directory} ({(t.Format ?? "Pem").ToUpperInvariant()})",
            TargetTypes.Tomcat => $"Tomcat: {t.Directory} ({(t.Format ?? "Pkcs12").ToUpperInvariant()})",
            _ => t.Type,
        };
        if (t.PreCommand is not null)
        {
            text += $", before: {Path.GetFileName(t.PreCommand.Program)}";
        }

        if (t.PostCommand is not null)
        {
            text += $", then: {Path.GetFileName(t.PostCommand.Program)}";
        }

        return text.Length > 300 ? text[..300] : text;
    }

    /// <summary>Formats a command as one line, quoting arguments with spaces.</summary>
    public static string FormatCommand(CommandOptions? command)
        => command is null ? "" : string.Join(' ', new[] { command.Program }.Concat(command.Arguments).Select(Quote));

    /// <summary>
    /// Parses "program arg1 "arg with spaces"" into a command (no shell: quotes only group words).
    /// Returns null for an empty line.
    /// </summary>
    public static CommandOptions? ParseCommand(string? line, int timeoutSeconds = 120)
    {
        var words = SplitWords(line ?? "");
        return words.Count == 0 ? null : new CommandOptions { Program = words[0], Arguments = words.Skip(1).ToList(), TimeoutSeconds = timeoutSeconds };
    }

    public static List<string> SplitWords(string line)
    {
        var words = new List<string>();
        var current = new StringBuilder();
        var inWord = false;
        char? quote = null;
        foreach (var c in line)
        {
            if (quote is not null)
            {
                if (c == quote)
                {
                    quote = null;
                }
                else
                {
                    current.Append(c);
                }
            }
            else if (c is '"' or '\'')
            {
                quote = c;
                inWord = true;
            }
            else if (char.IsWhiteSpace(c))
            {
                if (inWord)
                {
                    words.Add(current.ToString());
                    current.Clear();
                    inWord = false;
                }
            }
            else
            {
                current.Append(c);
                inWord = true;
            }
        }

        if (quote is not null)
        {
            throw new FormatException("A quote is not closed.");
        }

        if (inWord)
        {
            words.Add(current.ToString());
        }

        return words;
    }

    private static string Quote(string s) => s.Length > 0 && !s.Any(c => char.IsWhiteSpace(c) || c is '"' or '\'')
        ? s
        : s.Contains('"', StringComparison.Ordinal) ? $"'{s}'" : $"\"{s}\"";
}
