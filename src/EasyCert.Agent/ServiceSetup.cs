using System.Diagnostics;
using System.Runtime.Versioning;
using EasyCert.Contracts;

namespace EasyCert.Agent;

public sealed class SetupException(string message) : Exception(message);

/// <param name="Server">EasyCert address as typed by the user: host, host:port or URL.</param>
/// <param name="Code">Association code from the portal; may be omitted to update an installed agent.</param>
/// <param name="Prefix">Install under this folder, without a service (tests, packaging).</param>
/// <param name="NoStart">Register the service but do not start it.</param>
public sealed record InstallRequest(string? Server, string? Code, string? Prefix = null, bool NoStart = false);

/// <summary>
/// "easycert-agent install / uninstall": associates the server, copies the program to its standard
/// location, writes the configuration and registers the Windows service or the systemd unit.
/// </summary>
public static class ServiceSetup
{
    public static bool IsInstalled(string? prefix = null)
    {
        var paths = AgentPaths.ForThisSystem(prefix);
        return File.Exists(paths.Executable) && new IdentityStore(paths.StateDirectory).IsEnrolled;
    }

    /// <summary>True when this process runs the installed copy of the program.</summary>
    public static bool IsRunningInstalledCopy()
        => Environment.ProcessPath is { } self && string.Equals(Path.GetFullPath(self), Path.GetFullPath(AgentPaths.ForThisSystem().Executable),
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    public static async Task<AgentPaths> InstallAsync(InstallRequest request, Action<string> log, CancellationToken ct)
    {
        var real = string.IsNullOrEmpty(request.Prefix);
        if (real && !Environment.IsPrivilegedProcess)
        {
            throw new SetupException(OperatingSystem.IsWindows() ? "Run the installation as administrator." : "Run the installation as root (sudo).");
        }

        if (real && !OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
        {
            throw new SetupException("The installation supports Windows and Linux; on other systems run 'easycert-agent run' with your own service manager.");
        }

        var paths = AgentPaths.ForThisSystem(request.Prefix);
        var config = ConfigFile.Load(paths.ConfigFile);
        if (!string.IsNullOrWhiteSpace(request.Code))
        {
            if (!AssociationCode.TryParse(request.Code, out var secret, out var fingerprint))
            {
                throw new SetupException("The association code is not valid: copy it again from the portal (Servers → Add a server).");
            }

            var serverUrl = ServerConnection.NormalizeServerUrl(request.Server)
                ?? throw new SetupException("The EasyCert address is not valid. Use the name or IP address of the EasyCert server, e.g. easycert.example.internal.");

            PrepareStateDirectory(paths.StateDirectory, real);
            log($"Contacting EasyCert at {serverUrl} ...");
            var options = new AgentOptions { ServerUrl = serverUrl, CaFingerprint = fingerprint, StateDirectory = paths.StateDirectory };
            try
            {
                var response = await Enrollment.EnrollAsync(options, secret, ct);
                log($"Associated with EasyCert (server id {response.AgentId}).");
            }
            catch (Exception ex) when (ex is HttpRequestException or ServerException or System.Security.Cryptography.CryptographicException or TaskCanceledException or InvalidOperationException)
            {
                throw new SetupException(DescribeEnrollmentFailure(ex, serverUrl));
            }

            config.SetServer(serverUrl, fingerprint);
        }
        else if (!config.Exists || !new IdentityStore(paths.StateDirectory).IsEnrolled)
        {
            throw new SetupException("This server is not associated yet: give the EasyCert address and the association code shown in the portal.");
        }
        else
        {
            log("Already associated: updating the program and the service.");
        }

        if (real)
        {
            StopService(log);
            if (!OperatingSystem.IsWindows())
            {
                // The service runs as root from these folders: they must not be writable by anybody else,
                // even if they existed before with other permissions.
                InstallPermissions.Secure(paths.InstallDirectory, ReadableByAll, resetContents: false);
                InstallPermissions.Secure(Path.GetDirectoryName(paths.ConfigFile)!, ReadableByAll, resetContents: false);
            }
        }

        CopyExecutable(paths, log);
        config.SetStateDirectory(real ? null : paths.StateDirectory);
        config.Save();
        log($"Configuration: {paths.ConfigFile}");

        if (real)
        {
            if (OperatingSystem.IsWindows())
            {
                RegisterWindows(paths, request.NoStart, log);
            }
            else
            {
                RegisterLinux(paths, request.NoStart, log);
            }
        }

        return paths;
    }

    private static string DescribeEnrollmentFailure(Exception ex, string serverUrl) => ex switch
    {
        ServerException { Status: 400 or 401 or 403 or 404 } => "EasyCert refused the association code: it may be expired or already used. Create a new one in the portal.",
        ServerException { Status: 429 } => "Too many attempts: wait a minute and try again.",
        System.Security.Cryptography.CryptographicException => ex.Message,
        _ => $"Could not reach EasyCert at {serverUrl}: {ex.Message} Check the address, and that this server can reach port {new Uri(serverUrl).Port} of EasyCert.",
    };

    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode ReadableByAll = OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;

    private static void PrepareStateDirectory(string directory, bool real)
    {
        // ProgramData lets ordinary users create folders: a folder made in advance by someone else (EasyCert, or
        // EasyCert\Agent) gets Administrators as owner and only SYSTEM and Administrators, before the identity is
        // written into it. On Linux: root, 0700.
        if (real && OperatingSystem.IsWindows() && Path.GetDirectoryName(directory) is { } parent)
        {
            InstallPermissions.Secure(parent, ReadableByAll, resetContents: false);
        }

        InstallPermissions.Secure(directory, OwnerOnly, resetContents: true);
    }

    private static void CopyExecutable(AgentPaths paths, Action<string> log)
    {
        var self = Environment.ProcessPath;
        // An empty assembly location is exactly how a single-file build is recognized.
#pragma warning disable IL3000
        var singleFile = string.IsNullOrEmpty(typeof(ServiceSetup).Assembly.Location);
#pragma warning restore IL3000
        if (self is null || !singleFile)
        {
            log("Not running as a single-file build: the program is not copied.");
            return;
        }

        Directory.CreateDirectory(paths.InstallDirectory);
        if (string.Equals(Path.GetFullPath(self), Path.GetFullPath(paths.Executable), StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        const UnixFileMode Executable = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                Installers.FileWriter.Write(paths.Executable, File.ReadAllBytes(self), Executable);
                break;
            }
            catch (IOException) when (attempt < 10)
            {
                Thread.Sleep(1000); // The service may still be stopping.
            }
        }

        log($"Program: {paths.Executable}");
    }

    private static void StopService(Action<string> log)
    {
        if (OperatingSystem.IsWindows())
        {
            StopWindowsService(log);
        }

        // On Linux the binary can be replaced while running; the unit is restarted afterwards.
    }

    [SupportedOSPlatform("windows")]
    private static bool WindowsServiceExists()
        => System.ServiceProcess.ServiceController.GetServices().Any(s => string.Equals(s.ServiceName, AgentPaths.ServiceName, StringComparison.OrdinalIgnoreCase));

    [SupportedOSPlatform("windows")]
    private static void StopWindowsService(Action<string> log)
    {
        if (!WindowsServiceExists())
        {
            return;
        }

        using var service = new System.ServiceProcess.ServiceController(AgentPaths.ServiceName);
        if (service.Status is System.ServiceProcess.ServiceControllerStatus.Stopped)
        {
            return;
        }

        log("Stopping the EasyCert Agent service ...");
        service.Stop();
        service.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60));
    }

    [SupportedOSPlatform("windows")]
    private static void RegisterWindows(AgentPaths paths, bool noStart, Action<string> log)
    {
        var sc = Path.Combine(Environment.SystemDirectory, "sc.exe");
        var binPath = $"\"{paths.Executable}\" run";
        if (WindowsServiceExists())
        {
            Exec(sc, ["config", AgentPaths.ServiceName, "binPath=", binPath, "start=", "auto"], check: true);
        }
        else
        {
            Exec(sc, ["create", AgentPaths.ServiceName, "binPath=", binPath, "start=", "auto", "DisplayName=", "EasyCert Agent"], check: true);
        }

        Exec(sc, ["description", AgentPaths.ServiceName, "Installs the TLS certificates managed by EasyCert on this server."], check: false);
        Exec(sc, ["failure", AgentPaths.ServiceName, "reset=", "86400", "actions=", "restart/60000/restart/60000/restart/300000"], check: false);
        log("Service: EasyCert Agent (automatic start)");

        RegisterUninstallEntry(paths);
        CreateStartMenuShortcut(paths);

        if (!noStart)
        {
            using var service = new System.ServiceProcess.ServiceController(AgentPaths.ServiceName);
            service.Start();
            service.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Running, TimeSpan.FromSeconds(60));
            log("Service started.");
        }
    }

    [SupportedOSPlatform("windows")]
    private static void RegisterUninstallEntry(AgentPaths paths)
    {
        using var key = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\" + AgentPaths.ServiceName);
        key.SetValue("DisplayName", "EasyCert Agent");
        key.SetValue("DisplayVersion", AgentInfo.Version);
        key.SetValue("Publisher", "EasyCert");
        key.SetValue("InstallLocation", paths.InstallDirectory);
        key.SetValue("DisplayIcon", paths.Executable);
        key.SetValue("UninstallString", $"\"{paths.Executable}\" uninstall");
        key.SetValue("QuietUninstallString", $"\"{paths.Executable}\" uninstall --quiet");
        key.SetValue("NoModify", 1, Microsoft.Win32.RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, Microsoft.Win32.RegistryValueKind.DWord);
        key.SetValue("EstimatedSize", (int)(new FileInfo(paths.Executable).Length / 1024), Microsoft.Win32.RegistryValueKind.DWord);
    }

    private static string StartMenuShortcut => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "EasyCert Agent.lnk");

    [SupportedOSPlatform("windows")]
    private static void CreateStartMenuShortcut(AgentPaths paths)
    {
        static string Ps(string s) => "'" + s.Replace("'", "''", StringComparison.Ordinal) + "'";
        var script = $"$s=(New-Object -ComObject WScript.Shell).CreateShortcut({Ps(StartMenuShortcut)});$s.TargetPath={Ps(paths.Executable)};$s.Arguments='manage';$s.Description='EasyCert Agent';$s.Save()";
        Exec(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"), ["-NoProfile", "-NonInteractive", "-Command", script], check: false);
    }

    private static void RegisterLinux(AgentPaths paths, bool noStart, Action<string> log)
    {
        using (var unit = typeof(ServiceSetup).Assembly.GetManifestResourceStream("easycert-agent.service")!)
        using (var reader = new StreamReader(unit))
        {
            Installers.FileWriter.Write(paths.UnitFile!, reader.ReadToEnd(), Installers.FileWriter.PublicMode);
        }

        // "sudo easycert-agent setup" from anywhere.
        if (File.Exists(paths.CommandLink) || new FileInfo(paths.CommandLink!).LinkTarget is not null)
        {
            File.Delete(paths.CommandLink!);
        }

        Directory.CreateDirectory(Path.GetDirectoryName(paths.CommandLink)!);
        File.CreateSymbolicLink(paths.CommandLink!, paths.Executable);

        if (FindProgram("restorecon") is { } restorecon)
        {
            Exec(restorecon, ["-R", paths.InstallDirectory], check: false); // SELinux: label the copied binary.
        }

        if (FindProgram("systemctl") is not { } systemctl || !Directory.Exists("/run/systemd/system"))
        {
            log($"systemd is not running here: start '{paths.Executable} run' with your service manager.");
            return;
        }

        Exec(systemctl, ["daemon-reload"], check: true);
        Exec(systemctl, ["enable", AgentPaths.LinuxServiceName], check: true);
        if (!noStart)
        {
            Exec(systemctl, ["restart", AgentPaths.LinuxServiceName], check: true);
            log("Service easycert-agent enabled and started.");
        }
        else
        {
            log("Service easycert-agent enabled (not started).");
        }
    }

    /// <summary>Removes the service, the program and (with purge) the configuration and identity.</summary>
    public static void Uninstall(bool purge, Action<string> log)
    {
        if (!Environment.IsPrivilegedProcess)
        {
            throw new SetupException(OperatingSystem.IsWindows() ? "Run as administrator." : "Run as root (sudo).");
        }

        var paths = AgentPaths.ForThisSystem();
        if (OperatingSystem.IsWindows())
        {
            StopWindowsService(log);
            if (WindowsServiceExists())
            {
                Exec(Path.Combine(Environment.SystemDirectory, "sc.exe"), ["delete", AgentPaths.ServiceName], check: true);
            }

            Microsoft.Win32.Registry.LocalMachine.DeleteSubKeyTree(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\" + AgentPaths.ServiceName, throwOnMissingSubKey: false);
            File.Delete(StartMenuShortcut);
            log("Service removed.");
        }
        else if (FindProgram("systemctl") is { } systemctl && File.Exists(paths.UnitFile))
        {
            Exec(systemctl, ["disable", "--now", AgentPaths.LinuxServiceName], check: false);
            File.Delete(paths.UnitFile!);
            Exec(systemctl, ["daemon-reload"], check: false);
            log("Service removed.");
        }

        if (paths.CommandLink is not null && new FileInfo(paths.CommandLink).LinkTarget is not null)
        {
            File.Delete(paths.CommandLink);
        }

        if (purge)
        {
            try
            {
                // On Windows the Entra ID sign-in key lives in the machine key store, not in the state folder.
                Entra.EntraCredentialStore.ForThisSystem(paths.StateDirectory).DeleteAll();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
            {
                log("Could not delete the Microsoft Entra ID sign-in certificate: " + ex.Message);
            }

            DeleteDirectory(paths.StateDirectory);
            if (File.Exists(paths.ConfigFile))
            {
                File.Delete(paths.ConfigFile);
            }

            log("Configuration and identity removed. Remove the server in the portal too.");
        }
        else
        {
            log($"Kept the configuration ({paths.ConfigFile}) and the identity ({paths.StateDirectory}); use --purge to remove them.");
        }

        if (OperatingSystem.IsWindows() && IsRunningInstalledCopy())
        {
            // A running .exe cannot delete itself: remove it once this process has exited.
            var remove = purge ? $"rmdir /s /q \"{paths.InstallDirectory}\"" : $"del /f /q \"{paths.Executable}\"";
            Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
            {
                Arguments = $"/c ping -n 3 127.0.0.1 >nul & {remove}",
                UseShellExecute = false,
                CreateNoWindow = true,
            });
        }
        else
        {
            if (File.Exists(paths.Executable))
            {
                File.Delete(paths.Executable);
            }

            if (Directory.Exists(paths.InstallDirectory) && !Directory.EnumerateFileSystemEntries(paths.InstallDirectory).Any())
            {
                Directory.Delete(paths.InstallDirectory);
            }
        }

        log("EasyCert agent uninstalled.");
    }

    private static void DeleteDirectory(string directory)
    {
        if (Directory.Exists(directory))
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static readonly string[] SystemBinDirectories = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

    private static string? FindProgram(string name)
        => SystemBinDirectories.Select(d => Path.Combine(d, name)).FirstOrDefault(File.Exists);

    private static string Exec(string program, IEnumerable<string> arguments, bool check)
    {
        var psi = new ProcessStartInfo(program) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        foreach (var a in arguments)
        {
            psi.ArgumentList.Add(a);
        }

        using var process = Process.Start(psi) ?? throw new SetupException($"Could not start {program}.");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        var output = (stdout.Result + stderr).Trim();
        if (check && process.ExitCode != 0)
        {
            throw new SetupException($"{Path.GetFileName(program)} {string.Join(' ', arguments)} failed ({process.ExitCode}): {output}");
        }

        return output;
    }
}
