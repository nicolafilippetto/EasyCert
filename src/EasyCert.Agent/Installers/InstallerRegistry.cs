namespace EasyCert.Agent.Installers;

public sealed class InstallerRegistry(IEnumerable<IInstaller> installers)
{
    private readonly Dictionary<string, IInstaller> _byType = installers.ToDictionary(i => i.Type, StringComparer.OrdinalIgnoreCase);

    public IInstaller? Find(string type) => _byType.GetValueOrDefault(type);

    public IEnumerable<string> Types => _byType.Keys;

    /// <summary>Checks the whole local configuration, returning human readable problems.</summary>
    public List<string> Validate(AgentOptions options)
    {
        var problems = new List<string>();
        if (string.IsNullOrWhiteSpace(options.ServerUrl))
        {
            problems.Add("Agent:ServerUrl is required.");
        }

        if (string.IsNullOrWhiteSpace(options.CaFingerprint))
        {
            problems.Add("Agent:CaFingerprint is required.");
        }

        foreach (var (name, action) in options.Actions)
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(name, "^[A-Za-z0-9._-]{1,64}$"))
            {
                problems.Add($"Action name \"{name}\" may only contain letters, digits, '.', '_' and '-'.");
            }

            var installer = Find(action.Type);
            if (installer is null)
            {
                problems.Add($"Action {name}: unknown Type \"{action.Type}\" (known: {string.Join(", ", Types)}).");
                continue;
            }

            problems.AddRange(installer.Validate(name, action));
            foreach (var command in new[] { action.PreCommand, action.PostCommand })
            {
                if (command is not null && !Path.IsPathFullyQualified(command.Program))
                {
                    problems.Add($"Action {name}: command programs must be absolute paths ({command.Program}).");
                }
            }
        }

        return problems;
    }
}
