using EasyCert.Agent;
using EasyCert.Agent.Installers;
using Microsoft.Extensions.Logging.Abstractions;

// easycert-agent install --server <address> --code <code> [--quiet] [--no-start]
//                                             associate this server and install the service; the code can be
//                                             in EASYCERT_CODE instead (arguments are visible to all users)
// easycert-agent setup                        choose where each certificate goes (interactive)
// easycert-agent status                       what is allowed, configured and installed
// easycert-agent check-config                 validate the configuration
// easycert-agent uninstall [--purge]
// easycert-agent run                          run (as a service or in the foreground)
// easycert-agent version
// On Windows, without arguments from Explorer: the installation window, or the management window once installed.
var command = args.FirstOrDefault(a => !a.StartsWith('-'));

#if WINDOWS
if (command == "gui-selftest")
{
    return EasyCert.Agent.Gui.GuiApp.SelfTest(args.Length > 1 ? args[1] : "gui-screenshots");
}

if (EasyCert.Agent.Gui.GuiApp.ShouldUseGui(command, args))
{
    return EasyCert.Agent.Gui.GuiApp.Run(command, args);
}
#endif

command ??= "run";
var quiet = args.Contains("--quiet");
void Log(string line)
{
    if (!quiet)
    {
        Console.WriteLine(line);
    }
}

switch (command)
{
    case "version":
        Console.WriteLine($"easycert-agent {AgentInfo.Version} ({AgentInfo.RuntimeId})");
        return 0;

    case "apply-update" when OperatingSystem.IsWindows():
        return Updater.ApplyStaged(Arg("--target") ?? throw new ArgumentException("--target is required"), int.Parse(Arg("--pid") ?? "0", System.Globalization.CultureInfo.InvariantCulture));

    case "install":
        try
        {
            var paths = await ServiceSetup.InstallAsync(new InstallRequest(Arg("--server"), Arg("--code") ?? Environment.GetEnvironmentVariable("EASYCERT_CODE"), Arg("--prefix"), args.Contains("--no-start")), Log, CancellationToken.None);
            Log("");
            Log($"Done. In the EasyCert portal, approve the server \"{Environment.MachineName}\" and allow it the certificates it needs.");
            Log(OperatingSystem.IsWindows()
                ? "Then choose where each certificate goes: open \"EasyCert Agent\" from the Start menu."
                : $"Then choose where each certificate goes: sudo easycert-agent setup{(Arg("--prefix") is null ? "" : $" --config {paths.ConfigFile}")}");
            return 0;
        }
        catch (Exception ex) when (ex is SetupException or IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("Installation failed: " + ex.Message);
            return 1;
        }

    case "uninstall":
        try
        {
            ServiceSetup.Uninstall(args.Contains("--purge"), Log);
            return 0;
        }
        catch (Exception ex) when (ex is SetupException or IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("Uninstall failed: " + ex.Message);
            return 1;
        }

    case "setup" or "status" or "check-config":
    {
        var config = ConfigFile.Load(AgentPaths.ResolveConfigFile(Arg("--config")));
        var registry = InstallerRegistry.CreateDefault(new CommandRunner(NullLogger<CommandRunner>.Instance));
        var setup = new ConsoleSetup(config, registry, Console.In, Console.Out) { Colors = ConsoleSetup.TerminalSupportsColors };
        try
        {
            if (command == "check-config")
            {
                var problems = registry.Validate(config.Options);
                problems.ForEach(p => Console.Error.WriteLine("ERROR: " + p));
                Console.WriteLine(problems.Count == 0 ? $"Configuration OK ({config.Options.Certificates.Count} certificate(s) configured)." : $"{problems.Count} problem(s) found.");
                return problems.Count == 0 ? 0 : 1;
            }

            return command == "status" ? setup.ShowStatus() : setup.Run();
        }
        catch (UnauthorizedAccessException)
        {
            Console.Error.WriteLine(OperatingSystem.IsWindows() ? "Run it as administrator." : "Run it as root: sudo easycert-agent " + command);
            return 1;
        }
    }

    case "run":
        return await AgentHost.RunAsync(args, Arg("--config"));

    default:
        Console.Error.WriteLine($"Unknown command {command}. Commands: install, setup, status, check-config, uninstall, run, version.");
        return 2;
}

string? Arg(string name)
{
    var i = Array.IndexOf(args, name);
    return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
}
