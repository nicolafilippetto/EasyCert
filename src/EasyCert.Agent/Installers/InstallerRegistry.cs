namespace EasyCert.Agent.Installers;

public sealed class InstallerRegistry(IEnumerable<IInstaller> installers)
{
    private readonly Dictionary<string, IInstaller> _byType = installers.ToDictionary(i => i.Type, StringComparer.OrdinalIgnoreCase);

    /// <summary>All installers, for the setup screens and the commands that run without the service host.</summary>
    public static InstallerRegistry CreateDefault(CommandRunner runner)
        => new([new FolderInstaller(), new TomcatInstaller(), new WindowsStoreInstaller(), new IisInstaller(runner), new EntraAppProxyInstaller()]);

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

        foreach (var (key, text) in options.InstallWindows.Select(w => (w.Key + ": ", (string?)w.Value)).Prepend(("", options.InstallWindow)))
        {
            try
            {
                InstallWindow.Parse(text);
            }
            catch (FormatException ex)
            {
                problems.Add($"Installation window {key}{ex.Message} New versions are not installed until it is fixed.");
            }
        }

        if (options.Certificates.Values.Any(ts => ts.Any(t => string.Equals(t.Type, TargetTypes.EntraAppProxy, StringComparison.OrdinalIgnoreCase)))
            && options.Entra is not { IsConfigured: true })
        {
            problems.Add("Entra application proxy destinations need the Microsoft Entra ID connection (Agent:Entra: TenantId, ClientId, ObjectId).");
        }

        foreach (var (name, targets) in options.Certificates)
        {
            if (string.IsNullOrWhiteSpace(name) || name.Length > 200)
            {
                problems.Add($"Certificate name \"{name}\" is not valid.");
            }

            for (var i = 0; i < targets.Count; i++)
            {
                problems.AddRange(ValidateTarget($"{name} #{i + 1}", targets[i], options.AllowedPaths));
            }
        }

        return problems;
    }

    public IEnumerable<string> ValidateTarget(string label, TargetOptions target, IReadOnlyCollection<string> allowedPaths)
    {
        var installer = Find(target.Type);
        if (installer is null)
        {
            yield return $"{label}: unknown Type \"{target.Type}\" (known: {string.Join(", ", Types)}).";
            yield break;
        }

        foreach (var p in installer.Validate(label, target))
        {
            yield return p;
        }

        if (allowedPaths.Count > 0)
        {
            var allowed = new PathGuard(allowedPaths);
            foreach (var path in new[] { target.Directory, target.PasswordFile })
            {
                if (!string.IsNullOrWhiteSpace(path) && !allowed.IsAllowed(path))
                {
                    yield return $"{label}: {path} is not inside AllowedPaths.";
                }
            }
        }

        foreach (var command in new[] { target.PreCommand, target.PostCommand })
        {
            if (command is not null && !Path.IsPathFullyQualified(command.Program))
            {
                yield return $"{label}: command programs must be absolute paths ({command.Program}).";
            }
        }
    }
}
