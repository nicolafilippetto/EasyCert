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
            TargetTypes.EntraAppProxy => $"Entra application proxy (beta): {t.Applications.Count} app(s)",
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

    /// <summary>How the commands before and after an installation run, with examples (GUI "More information", console "?").</summary>
    public const string CommandHelp =
        """
        HOW THE COMMANDS RUN

        The program is started directly, without a shell, with the agent's account
        (LocalSystem on Windows, root on Linux). Write the full path of the program, then
        its arguments, separated by spaces; put quotes around an argument with spaces.

        {thumbprint} is replaced with the SHA-1 thumbprint of the new certificate,
        {directory} with the folder of the destination. Nothing else is replaced.

        The command must finish within its time limit (120 seconds, or TimeoutSeconds in
        the configuration file) and return exit code 0. If the command BEFORE fails,
        nothing is installed to this destination. Failures are reported in the portal.

        Pipes (|), redirections (>) and && work only inside a script, or through
        cmd.exe /c or /bin/sh -c.

        WINDOWS
          Program (.exe):
            C:\Windows\System32\net.exe stop Tomcat9
          Batch file (.bat, .cmd):
            C:\Windows\System32\cmd.exe /c C:\Scripts\after.cmd {thumbprint}
          PowerShell 5.1 (.ps1):
            C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\Scripts\after.ps1 {thumbprint}
          PowerShell 7 (.ps1):
            "C:\Program Files\PowerShell\7\pwsh.exe" -NoProfile -NonInteractive -File C:\Scripts\after.ps1 {thumbprint}

        LINUX
          Program:
            /usr/bin/systemctl reload nginx
          Shell script:
            /bin/bash /opt/scripts/after.sh {directory}
          Executable script (chmod +x, first line #!/bin/sh):
            /opt/scripts/after.sh {thumbprint}

        Scripts run with full rights: keep them where only administrators (root) can
        change them.
        """;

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
