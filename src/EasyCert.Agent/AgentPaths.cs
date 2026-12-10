namespace EasyCert.Agent;

/// <summary>Where the agent lives once installed, per operating system.</summary>
public sealed record AgentPaths(string InstallDirectory, string Executable, string ConfigFile, string StateDirectory, string? UnitFile, string? CommandLink)
{
    public const string ServiceName = "EasyCertAgent";
    public const string LinuxServiceName = "easycert-agent";
    public const string LinuxConfigFile = "/etc/easycert-agent/agentsettings.json";

    public static string DefaultStateDirectory => OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EasyCert", "Agent")
        : "/var/lib/easycert-agent";

    /// <summary>The standard locations; with a prefix (tests, packaging) every path is moved under it.</summary>
    public static AgentPaths ForThisSystem(string? prefix = null)
    {
        string P(string path) => string.IsNullOrEmpty(prefix) ? path : Path.Join(prefix, path.Replace(":", "", StringComparison.Ordinal));
        if (OperatingSystem.IsWindows())
        {
            var dir = P(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "EasyCert Agent"));
            return new AgentPaths(dir, Path.Combine(dir, "easycert-agent.exe"), Path.Combine(dir, "agentsettings.json"), P(DefaultStateDirectory), null, null);
        }

        var opt = P("/opt/easycert-agent");
        return new AgentPaths(opt, Path.Combine(opt, "easycert-agent"), P(LinuxConfigFile), P(DefaultStateDirectory),
            P("/etc/systemd/system/easycert-agent.service"), P("/usr/local/bin/easycert-agent"));
    }

    /// <summary>
    /// The configuration file to use: --config, then EASYCERT_AGENT_CONFIG, then on Linux the file in
    /// /etc/easycert-agent when it exists, then agentsettings.json next to the executable.
    /// </summary>
    public static string ResolveConfigFile(string? explicitPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            return Path.GetFullPath(explicitPath);
        }

        if (Environment.GetEnvironmentVariable("EASYCERT_AGENT_CONFIG") is { Length: > 0 } fromEnv)
        {
            return fromEnv;
        }

        if (!OperatingSystem.IsWindows() && File.Exists(LinuxConfigFile))
        {
            return LinuxConfigFile;
        }

        return Path.Combine(AppContext.BaseDirectory, "agentsettings.json");
    }
}
