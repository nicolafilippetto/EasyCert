using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace EasyCert.Agent.Gui;

/// <summary>
/// Windows only: the program opens windows instead of a console when it is started from Explorer
/// (double click, Start menu, "Programs and Features"). From a terminal or a script it stays a command.
/// </summary>
internal static partial class GuiApp
{
    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial uint GetConsoleProcessList([Out] uint[] processList, uint processCount);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool FreeConsole();

    /// <summary>True when the console exists only for this process, i.e. nobody started it from a terminal.</summary>
    private static bool OwnsConsole()
    {
        var list = new uint[4];
        return GetConsoleProcessList(list, (uint)list.Length) <= 1;
    }

    public static bool ShouldUseGui(string? command, string[] args)
    {
        if (command == "manage")
        {
            return true;
        }

        if (args.Contains("--quiet") || !OwnsConsole())
        {
            return false;
        }

        return command is null || command == "uninstall";
    }

    public static int Run(string? command, string[] args)
    {
        FreeConsole();
        if (!Environment.IsPrivilegedProcess)
        {
            return Elevate(args);
        }

        // The entry point is async (MTA); windows, dialogs and the clipboard need an STA thread.
        var exitCode = 1;
        var thread = new Thread(() => exitCode = RunWindows(command));
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        return exitCode;
    }

    private static int RunWindows(string? command)
    {
        ApplicationConfiguration.Initialize();
        try
        {
            if (command == "uninstall")
            {
                return Uninstall();
            }

            if (!ServiceSetup.IsInstalled())
            {
                using var install = new InstallForm();
                Application.Run(install);
                if (!install.OpenManagement)
                {
                    return install.Installed ? 0 : 1;
                }
            }
            else if (!ServiceSetup.IsRunningInstalledCopy() && !OfferUpdate())
            {
                return 1;
            }

            using var manage = new ManageForm();
            Application.Run(manage);
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException)
        {
            MessageBox.Show(ex.Message, "EasyCert Agent", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    /// <summary>Installing and changing the configuration need administrator rights: ask for them (UAC).</summary>
    private static int Elevate(string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" };
            foreach (var a in args.Length == 0 ? ["manage"] : args)
            {
                psi.ArgumentList.Add(a);
            }

            Process.Start(psi)?.Dispose();
            return 0;
        }
        catch (Win32Exception)
        {
            // The user declined the elevation prompt.
            return 1;
        }
    }

    /// <summary>A newer (or older) copy was started while an agent is installed: offer to update the installed one.</summary>
    private static bool OfferUpdate()
    {
        var installed = FileVersionInfo.GetVersionInfo(AgentPaths.ForThisSystem().Executable).ProductVersion?.Split('+')[0] ?? "?";
        if (installed == AgentInfo.Version)
        {
            return true;
        }

        var answer = MessageBox.Show(
            $"EasyCert Agent {installed} is installed on this server.\n\nReplace it with this version ({AgentInfo.Version})? The association and the configuration are kept.",
            "EasyCert Agent", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
        if (answer == DialogResult.Cancel)
        {
            return false;
        }

        if (answer == DialogResult.Yes)
        {
            var log = new List<string>();
            try
            {
                Cursor.Current = Cursors.WaitCursor;
                ServiceSetup.InstallAsync(new InstallRequest(null, null), log.Add, CancellationToken.None).GetAwaiter().GetResult();
                MessageBox.Show($"Updated to {AgentInfo.Version}.", "EasyCert Agent", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex) when (ex is SetupException or IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                MessageBox.Show("The update failed: " + ex.Message, "EasyCert Agent", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                Cursor.Current = Cursors.Default;
            }
        }

        return true;
    }

    private static int Uninstall()
    {
        var answer = MessageBox.Show(
            "Remove EasyCert Agent from this server?\n\nThe certificates already installed stay where they are.\n\n"
            + "Yes: remove the program and the service, keep the configuration (a reinstall picks it up).\n"
            + "No: remove everything, configuration and association included.",
            "Uninstall EasyCert Agent", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
        if (answer == DialogResult.Cancel)
        {
            return 1;
        }

        var log = new List<string>();
        try
        {
            ServiceSetup.Uninstall(purge: answer == DialogResult.No, log.Add);
            MessageBox.Show(string.Join("\n", log), "EasyCert Agent", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }
        catch (Exception ex) when (ex is SetupException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            MessageBox.Show("Uninstall failed: " + ex.Message, "EasyCert Agent", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    /// <summary>
    /// "gui-selftest &lt;folder&gt;" (CI on Windows): builds every window with sample data, renders each one
    /// to a PNG in the folder and closes it, so that the layout can be checked without a desktop session.
    /// </summary>
    public static int SelfTest(string outputDirectory)
    {
        var exitCode = 1;
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                ApplicationConfiguration.Initialize();
                Directory.CreateDirectory(outputDirectory);
                var demo = Directory.CreateTempSubdirectory("easycert-gui").FullName;
                var paths = DemoInstallation(demo);
                var registry = Installers.InstallerRegistry.CreateDefault(new Installers.CommandRunner(Microsoft.Extensions.Logging.Abstractions.NullLogger<Installers.CommandRunner>.Instance));
                var folder = new TargetOptions
                {
                    Type = TargetTypes.Folder, Directory = @"C:\certs\portal", Format = "Pfx", PasswordFile = @"C:\certs\portal\certificate.pass",
                    PostCommand = new CommandOptions { Program = @"C:\Windows\System32\net.exe", Arguments = ["stop", "Tomcat9"] },
                };

                Snap(new InstallForm(), outputDirectory, "1-install");
                Snap(new ManageForm(paths), outputDirectory, "2-manage");
                Snap(new TargetForm("www.example.com", null, registry, []), outputDirectory, "3-target-new");
                Snap(new TargetForm("portal.example.com", folder, registry, []), outputDirectory, "4-target-folder");
                var options = ConfigFile.Load(paths.ConfigFile).Options;
                Snap(new WindowForm(null, options), outputDirectory, "5-window-server");
                Snap(new WindowForm("mail.example.com", options), outputDirectory, "6-window-certificate");
                var entra = new TargetOptions { Type = TargetTypes.EntraAppProxy, Applications = ["11111111-2222-3333-4444-555555555555", "66666666-7777-8888-9999-000000000000"] };
                options.Entra = new EntraOptions { TenantId = Guid.Empty.ToString(), ClientId = Guid.Empty.ToString(), ObjectId = Guid.Empty.ToString() };
                Snap(new TargetForm("apps.example.com", entra, registry, [], options), outputDirectory, "7-target-entra");
                Snap(new EntraForm(paths), outputDirectory, "8-entra");
                Directory.Delete(demo, recursive: true);
                exitCode = 0;
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        if (failure is not null)
        {
            Console.Error.WriteLine(failure);
        }

        return exitCode;
    }

    private static AgentPaths DemoInstallation(string root)
    {
        var paths = AgentPaths.ForThisSystem(root);
        var state = new StateStore(paths.StateDirectory);
        var now = DateTimeOffset.UtcNow;
        state.Save(new AgentStateData
        {
            ServerUrl = "https://easycert.example.internal:8443",
            ServerState = Contracts.AgentState.Approved,
            LastContactAt = now,
            Grants =
            {
                [Guid.NewGuid()] = new GrantState { CertificateName = "www.example.com", NotAfter = now.AddDays(80), Thumbprint = "A1", InstalledThumbprint = "A1", LastSuccess = true, LastAttemptAt = now.AddDays(-10) },
                [Guid.NewGuid()] = new GrantState { CertificateName = "portal.example.com", NotAfter = now.AddDays(45), Thumbprint = "B2", LastSuccess = false, LastAttemptAt = now.AddHours(-1), LastMessage = @"Folder: C:\certs\portal (PFX): FAILED: access denied" },
                [Guid.NewGuid()] = new GrantState { CertificateName = "mail.example.com", NotAfter = now.AddDays(60), Thumbprint = "C3" },
                [Guid.NewGuid()] = new GrantState { CertificateName = "shop.example.com", NotAfter = now.AddDays(89), Thumbprint = "D5", InstalledThumbprint = "D4", LastSuccess = true, LastAttemptAt = now.AddDays(-60), ScheduledAt = now.Date.AddDays(1).AddHours(22) },
                [Guid.NewGuid()] = new GrantState { CertificateName = "intranet.example.com", NotAfter = now.AddDays(300), Thumbprint = "E6" },
            },
        });
        var config = ConfigFile.Load(paths.ConfigFile);
        config.SetServer("https://easycert.example.internal:8443", "sha256:" + new string('0', 64));
        config.SetStateDirectory(paths.StateDirectory);
        config.SetTargets("www.example.com",
        [
            new TargetOptions { Type = TargetTypes.Iis, Sites = ["Default Web Site", "Shop"] },
            new TargetOptions { Type = TargetTypes.WindowsCertStore, StoreName = "WebHosting" },
        ]);
        config.SetTargets("portal.example.com", [new TargetOptions { Type = TargetTypes.Folder, Directory = @"C:\certs\portal", Format = "Pfx", PasswordFile = @"C:\certs\portal\certificate.pass" }]);
        config.SetTargets("mail.example.com", [new TargetOptions { Type = TargetTypes.WindowsCertStore, StoreName = "My" }]);
        config.SetTargets("shop.example.com", [new TargetOptions { Type = TargetTypes.Iis, Sites = ["Shop"] }]);
        config.SetInstallWindow(InstallWindow.Parse("Mon-Fri 22:00-23:30"));
        config.SetCertificateWindow("mail.example.com", useServerWindow: false, InstallWindow.Parse("Sat,Sun 01:00-06:00"));
        config.Save();
        return paths;
    }

    private static void Snap(Form form, string directory, string name)
    {
        using (form)
        {
            form.StartPosition = FormStartPosition.Manual;
            form.Location = new Point(-32000, -32000);
            form.ShowInTaskbar = false;
            form.Show();
            Application.DoEvents();
            using var bitmap = new Bitmap(form.Width, form.Height);
            form.DrawToBitmap(bitmap, new Rectangle(Point.Empty, form.Size));
            bitmap.Save(Path.Combine(directory, name + ".png"), System.Drawing.Imaging.ImageFormat.Png);
            form.Close();
        }
    }
}
