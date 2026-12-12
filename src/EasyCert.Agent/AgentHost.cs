using EasyCert.Agent.Installers;

namespace EasyCert.Agent;

/// <summary>The long-running agent ("run"): as a Windows service, a systemd unit or in the foreground.</summary>
public static class AgentHost
{
    public static async Task<int> RunAsync(string[] args, string? configArgument)
    {
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = args, ContentRootPath = AppContext.BaseDirectory });
        var configPath = AgentPaths.ResolveConfigFile(configArgument);

        // The configuration decides which commands run and where files go: it must not be writable by others.
        if (!OperatingSystem.IsWindows() && File.Exists(configPath)
            && (File.GetUnixFileMode(configPath) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
        {
            await Console.Error.WriteLineAsync($"Refusing to start: {configPath} is writable by group or others. Fix it with: chmod go-w {configPath}");
            return 2;
        }

        builder.Configuration.AddJsonFile(configPath, optional: true, reloadOnChange: true);
        builder.Configuration.AddEnvironmentVariables("EASYCERT_");

        builder.Services.Configure<AgentOptions>(builder.Configuration.GetSection(AgentOptions.Section));
        builder.Services.AddWindowsService(o => o.ServiceName = AgentPaths.ServiceName);
        builder.Services.AddSystemd();

        builder.Services.AddSingleton<CommandRunner>();
        builder.Services.AddSingleton<IInstaller, FolderInstaller>();
        builder.Services.AddSingleton<IInstaller, TomcatInstaller>();
        builder.Services.AddSingleton<IInstaller, WindowsStoreInstaller>();
        builder.Services.AddSingleton<IInstaller>(sp => new IisInstaller(sp.GetRequiredService<CommandRunner>()));
        builder.Services.AddSingleton<IInstaller>(_ => new EntraAppProxyInstaller());
        builder.Services.AddSingleton<InstallerRegistry>();
        builder.Services.AddSingleton<Updater>();
        builder.Services.AddHostedService<AgentWorker>();

        using var host = builder.Build();
        await host.RunAsync();
        return 0;
    }
}
