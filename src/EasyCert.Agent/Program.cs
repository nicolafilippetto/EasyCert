using EasyCert.Agent;
using EasyCert.Agent.Installers;
using Microsoft.Extensions.Options;

// easycert-agent [run]                      run as a service / in the foreground
// easycert-agent enroll --token <token>     enroll this server (then approve it in the portal)
// easycert-agent check-config               validate agentsettings.json
// easycert-agent version
var command = args.FirstOrDefault(a => !a.StartsWith('-')) ?? "run";

if (command == "version")
{
    Console.WriteLine($"easycert-agent {AgentInfo.Version} ({AgentInfo.RuntimeId})");
    return 0;
}

if (command == "apply-update" && OperatingSystem.IsWindows())
{
    return Updater.ApplyStaged(Arg("--target") ?? throw new ArgumentException("--target is required"), int.Parse(Arg("--pid") ?? "0", System.Globalization.CultureInfo.InvariantCulture));
}

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = args, ContentRootPath = AppContext.BaseDirectory });
var configPath = Arg("--config") ?? Environment.GetEnvironmentVariable("EASYCERT_AGENT_CONFIG") ?? Path.Combine(AppContext.BaseDirectory, "agentsettings.json");
// The configuration decides which commands run and where files go: it must not be writable by others.
if (!OperatingSystem.IsWindows() && File.Exists(configPath)
    && (File.GetUnixFileMode(configPath) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
{
    Console.Error.WriteLine($"Refusing to start: {configPath} is writable by group or others. Fix it with: chmod go-w {configPath}");
    return 2;
}

builder.Configuration.AddJsonFile(configPath, optional: true, reloadOnChange: true);
builder.Configuration.AddEnvironmentVariables("EASYCERT_");

builder.Services.Configure<AgentOptions>(builder.Configuration.GetSection(AgentOptions.Section));
builder.Services.AddWindowsService(o => o.ServiceName = "EasyCertAgent");
builder.Services.AddSystemd();

builder.Services.AddSingleton(sp => sp.GetRequiredService<IOptionsMonitor<AgentOptions>>().CurrentValue);
builder.Services.AddSingleton(sp => new IdentityStore(sp.GetRequiredService<AgentOptions>().ResolveStateDirectory()));
builder.Services.AddSingleton(sp => new StateStore(sp.GetRequiredService<AgentOptions>().ResolveStateDirectory()));
builder.Services.AddSingleton(sp => new PathGuard(sp.GetRequiredService<AgentOptions>().AllowedPaths));
builder.Services.AddSingleton<CommandRunner>();
builder.Services.AddSingleton<IInstaller, FolderInstaller>();
builder.Services.AddSingleton<IInstaller, TomcatInstaller>();
builder.Services.AddSingleton<IInstaller, WindowsStoreInstaller>();
builder.Services.AddSingleton<IInstaller, IisInstaller>();
builder.Services.AddSingleton<InstallerRegistry>();
builder.Services.AddSingleton<Enrollment>();
builder.Services.AddSingleton<Updater>();
builder.Services.AddHostedService<AgentWorker>();

using var host = builder.Build();
var options = host.Services.GetRequiredService<AgentOptions>();

switch (command)
{
    case "check-config":
    {
        var problems = host.Services.GetRequiredService<InstallerRegistry>().Validate(options);
        foreach (var p in problems)
        {
            Console.Error.WriteLine("ERROR: " + p);
        }

        Console.WriteLine(problems.Count == 0 ? $"Configuration OK ({options.Actions.Count} action(s))." : $"{problems.Count} problem(s) found.");
        return problems.Count == 0 ? 0 : 1;
    }

    case "enroll":
    {
        var token = Arg("--token") ?? options.EnrollmentToken;
        if (string.IsNullOrWhiteSpace(token))
        {
            Console.Error.WriteLine("Usage: easycert-agent enroll --token <token> [--config path]");
            return 2;
        }

        try
        {
            var response = await host.Services.GetRequiredService<Enrollment>().EnrollAsync(token, CancellationToken.None);
            Console.WriteLine($"Enrolled as agent {response.AgentId}. Approve it in the EasyCert portal, then start the service.");
            return 0;
        }
        catch (Exception ex) when (ex is HttpRequestException or ServerException or System.Security.Cryptography.CryptographicException or InvalidOperationException)
        {
            Console.Error.WriteLine("Enrollment failed: " + ex.Message);
            return 1;
        }
    }

    case "run":
        await host.RunAsync();
        return 0;

    default:
        Console.Error.WriteLine($"Unknown command {command}. Commands: run, enroll, check-config, version.");
        return 2;
}

string? Arg(string name)
{
    var i = Array.IndexOf(args, name);
    return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
}
