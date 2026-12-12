using System.Globalization;
using EasyCert.Agent.Entra;
using EasyCert.Agent.Installers;

namespace EasyCert.Agent;

/// <summary>
/// "easycert-agent setup" (interactive: where each certificate goes) and "easycert-agent status".
/// Works on every system; on Windows the same is available in the graphical window.
/// </summary>
public sealed class ConsoleSetup(ConfigFile config, InstallerRegistry installers, TextReader input, TextWriter output)
{
    /// <summary>Colour the output (ANSI): on for a terminal unless NO_COLOR is set.</summary>
    public bool Colors { get; init; }

    public static bool TerminalSupportsColors
        => !Console.IsOutputRedirected && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("NO_COLOR"))
            && Environment.GetEnvironmentVariable("TERM") is not "dumb";

    public enum Kind
    {
        Ok,
        Waiting,
        Scheduled,
        Failed,
        NotConfigured,
        Other,
    }

    private string Paint(string text, Kind kind) => !Colors ? text : kind switch
    {
        Kind.Ok => $"\u001b[32m{text}\u001b[0m",
        Kind.Waiting => $"\u001b[33m{text}\u001b[0m",
        Kind.Scheduled => $"\u001b[36m{text}\u001b[0m",
        Kind.Failed => $"\u001b[31m{text}\u001b[0m",
        Kind.NotConfigured => $"\u001b[35m{text}\u001b[0m",
        _ => $"\u001b[2m{text}\u001b[0m",
    };

    private string Bold(string text) => Colors ? $"\u001b[1m{text}\u001b[0m" : text;

    private void Title(string text) => output.WriteLine(Colors ? $"\u001b[1;38;5;33m{text}\u001b[0m" : text);
    /// <summary>A certificate shown in the setup screens: allowed by the portal, configured here, or both.</summary>
    public sealed record Entry(string Name, GrantState? Grant, IReadOnlyList<TargetOptions> Targets);

    /// <summary>Allowed certificates first, then those configured here only.</summary>
    public static List<Entry> Entries(ConfigFile config)
    {
        var options = config.Options;
        var state = new StateStore(options.ResolveStateDirectory()).Load();
        var entries = state.Grants.Values
            .OrderBy(g => g.CertificateName, StringComparer.OrdinalIgnoreCase)
            .Select(g => new Entry(g.CertificateName, g, options.TargetsFor(g.CertificateName)))
            .ToList();
        entries.AddRange(options.Certificates
            .Where(c => entries.All(e => !string.Equals(e.Name, c.Key, StringComparison.OrdinalIgnoreCase)))
            .OrderBy(c => c.Key, StringComparer.OrdinalIgnoreCase)
            .Select(c => new Entry(c.Key, null, c.Value)));
        return entries;
    }

    public static string Status(Entry e) => Describe(e).Text;

    public static (Kind Kind, string Text) Describe(Entry e)
    {
        if (e.Grant is null)
        {
            return (Kind.Other, "configured here, not allowed by the portal");
        }

        if (e.Targets.Count == 0)
        {
            return (Kind.NotConfigured, "allowed, NOT configured on this server");
        }

        if (e.Grant.ScheduledAt is { } at)
        {
            return (Kind.Scheduled, $"new version waits for the installation window ({at.ToLocalTime():yyyy-MM-dd HH:mm})");
        }

        if (e.Grant.LastAttemptAt is null)
        {
            return (Kind.Waiting, "waiting to be installed");
        }

        if (e.Grant.LastSuccess && string.Equals(e.Grant.InstalledThumbprint, e.Grant.Thumbprint, StringComparison.OrdinalIgnoreCase))
        {
            return (Kind.Ok, $"installed {e.Grant.LastAttemptAt.Value.ToLocalTime():yyyy-MM-dd HH:mm}");
        }

        return e.Grant.LastSuccess ? (Kind.Waiting, "new version waiting to be installed") : (Kind.Failed, "FAILED: " + e.Grant.LastMessage);
    }

    /// <summary>The installation window of a certificate, as text, saying where it comes from.</summary>
    public static string WindowText(AgentOptions options, string certificateName)
    {
        var own = options.InstallWindows.Any(w => string.Equals(w.Key, certificateName, StringComparison.OrdinalIgnoreCase));
        var text = AgentWorker.WindowDescription(options, certificateName) ?? "as soon as received";
        return own ? text + " (own setting)" : text;
    }

    public int ShowStatus()
    {
        var options = config.Options;
        var state = new StateStore(options.ResolveStateDirectory()).Load();
        var identity = new IdentityStore(options.ResolveStateDirectory());
        Title($"EasyCert agent {AgentInfo.Version} ({AgentInfo.RuntimeId})");
        output.WriteLine($"Configuration: {config.FilePath}{(config.Exists ? "" : " (missing)")}");
        output.WriteLine($"EasyCert:      {(options.ServerUrl.Length > 0 ? options.ServerUrl : "-")}");
        output.WriteLine($"Associated:    {(identity.IsEnrolled ? $"yes, server id {state.AgentId}" : "no: run easycert-agent install --server <address> --code <code>")}");
        if (identity.IsEnrolled)
        {
            var contact = state.LastContactAt is { } at ? $"last contact {at.ToLocalTime():yyyy-MM-dd HH:mm:ss}" : "no contact yet";
            output.WriteLine($"Approval:      {(state.ServerState?.ToString() ?? "unknown")} ({contact})");
        }

        var serverWindow = AgentWorker.WindowDescription(options, "");
        output.WriteLine($"Installation:  {(serverWindow is null ? "as soon as a new version is received" : "in the window " + serverWindow)}");
        if (state.LastError is { Length: > 0 } error)
        {
            output.WriteLine($"Last error:    {Paint(error, Kind.Failed)}");
        }

        if (options.Entra is not null)
        {
            output.WriteLine($"Entra ID:      tenant {options.Entra.TenantId}, app {options.Entra.ClientId}; {EntraText.SignInStatus(EntraCredentialStore.ForThisSystem(options.ResolveStateDirectory()))}");
        }

        output.WriteLine();
        var entries = Entries(config);
        output.WriteLine(entries.Count == 0 ? "No certificate is allowed for this server yet: allow some in the portal (Servers → Certificates)." : Bold("Certificates:"));
        foreach (var e in entries)
        {
            var (kind, text) = Describe(e);
            output.WriteLine($"  {Bold(e.Name)}{(e.Grant is null ? "" : $"  (expires {e.Grant.NotAfter.ToLocalTime():yyyy-MM-dd})")}");
            output.WriteLine($"      {Paint(text, kind)}");
            if (options.InstallWindows.Any(x => string.Equals(x.Key, e.Name, StringComparison.OrdinalIgnoreCase)))
            {
                output.WriteLine($"      installation window: {WindowText(options, e.Name)}");
            }

            foreach (var t in e.Targets)
            {
                output.WriteLine($"      → {TargetText.Describe(t)}");
            }
        }

        var problems = installers.Validate(options);
        if (problems.Count > 0)
        {
            output.WriteLine();
            output.WriteLine(Paint("Configuration problems:", Kind.Failed));
            problems.ForEach(p => output.WriteLine("  " + p));
        }

        return problems.Count == 0 ? 0 : 1;
    }

    public int Run()
    {
        Title("EasyCert agent setup");
        output.WriteLine("Choose where each certificate is installed on this server, and when.");
        output.WriteLine($"Configuration file: {config.FilePath}");
        while (true)
        {
            var entries = Entries(config);
            output.WriteLine();
            if (entries.Count == 0)
            {
                output.WriteLine("The portal has not allowed any certificate for this server yet (or the agent has not contacted EasyCert since).");
            }

            for (var i = 0; i < entries.Count; i++)
            {
                var (kind, text) = Describe(entries[i]);
                output.WriteLine($"  {i + 1}) {Bold(entries[i].Name)}: {Paint(text, kind)}");
            }

            output.WriteLine($"  w) installation window of this server: {AgentWorker.WindowDescription(config.Options, "") ?? "as soon as received"}");
            output.WriteLine("  n) another certificate, by name");
            output.WriteLine($"  e) Microsoft Entra ID connection (beta): {(config.Options.Entra is { IsConfigured: true } ? "connected" : "not connected")}");
            output.WriteLine("  q) quit");
            var choice = Ask("Choose");
            if (choice is null or "q" or "Q" or "0")
            {
                return 0;
            }

            if (choice is "w" or "W")
            {
                var answer = Ask("When to install new versions: a window such as \"daily 03:00-05:00\" or \"Mon-Fri 22:00-23:30\", or \"immediate\"", AgentWorker.WindowDescription(config.Options, "") ?? InstallWindow.Immediate);
                if (TryWindow(answer, out var window))
                {
                    config.SetInstallWindow(window);
                    config.Save();
                    output.WriteLine(Paint(window is null ? "Saved: new versions are installed as soon as they are received." : $"Saved: new versions are installed {window}.", Kind.Ok));
                }
            }
            else if (choice is "e" or "E")
            {
                EditEntra();
            }
            else if (choice is "n" or "N")
            {
                var name = Ask("Certificate name, as shown in the portal");
                if (!string.IsNullOrWhiteSpace(name))
                {
                    EditCertificate(name.Trim());
                }
            }
            else if (int.TryParse(choice, CultureInfo.InvariantCulture, out var n) && n >= 1 && n <= entries.Count)
            {
                EditCertificate(entries[n - 1].Name);
            }
        }
    }

    private void EditCertificate(string name)
    {
        while (true)
        {
            var targets = config.Targets(name);
            output.WriteLine();
            output.WriteLine(Bold($"{name}:"));
            if (targets.Count == 0)
            {
                output.WriteLine("  not installed anywhere on this server yet.");
            }

            for (var i = 0; i < targets.Count; i++)
            {
                output.WriteLine($"  {i + 1}) {TargetText.Describe(targets[i])}");
            }

            output.WriteLine("  a) add a destination");
            if (targets.Count > 0)
            {
                output.WriteLine("  d) remove a destination");
            }

            output.WriteLine($"  w) installation window: {WindowText(config.Options, name)}");
            output.WriteLine("  b) back");
            var choice = Ask("Choose");
            switch (choice)
            {
                case null or "b" or "B":
                    return;
                case "w" or "W":
                    var answer = Ask("\"server\" (same as this server), \"immediate\", or a window such as \"daily 03:00-05:00\"", "server");
                    if (string.Equals(answer, "server", StringComparison.OrdinalIgnoreCase))
                    {
                        config.SetCertificateWindow(name, useServerWindow: true, null);
                        config.Save();
                        output.WriteLine(Paint("Saved: it follows the server's installation window.", Kind.Ok));
                    }
                    else if (TryWindow(answer, out var window))
                    {
                        config.SetCertificateWindow(name, useServerWindow: false, window);
                        config.Save();
                        output.WriteLine(Paint(window is null ? "Saved: installed as soon as received." : $"Saved: installed {window}.", Kind.Ok));
                    }

                    break;
                case "a" or "A":
                    if (AskTarget(name) is { } target)
                    {
                        targets.Add(target);
                        Save(name, targets);
                    }

                    break;
                case "d" or "D" when targets.Count > 0:
                    if (int.TryParse(Ask("Number to remove"), CultureInfo.InvariantCulture, out var n) && n >= 1 && n <= targets.Count)
                    {
                        targets.RemoveAt(n - 1);
                        Save(name, targets);
                    }

                    break;
            }
        }
    }

    /// <summary>The Microsoft Entra ID connection: the app registration's IDs, the sign-in certificate, a test.</summary>
    private void EditEntra()
    {
        while (true)
        {
            var options = config.Options;
            var store = EntraCredentialStore.ForThisSystem(options.ResolveStateDirectory());
            var entra = options.Entra;
            output.WriteLine();
            output.WriteLine(Bold("Microsoft Entra ID (beta)") + ": replaces the certificate of application proxy apps with a custom domain.");
            output.WriteLine(entra is null
                ? "  App registration: not set"
                : $"  App registration: tenant {entra.TenantId}, client {entra.ClientId}, object {entra.ObjectId}");
            output.WriteLine($"  {EntraText.SignInStatus(store)}");
            output.WriteLine("  h) how to set it up in Entra ID (step by step)");
            output.WriteLine("  i) enter the IDs of the agent's app registration");
            output.WriteLine($"  c) {(store.LoadState().Current is null ? "create the sign-in certificate" : "create a NEW sign-in certificate (replaces the current one)")}");
            output.WriteLine("  t) test the connection");
            output.WriteLine("  d) disconnect");
            output.WriteLine("  b) back");
            switch (Ask("Choose"))
            {
                case null or "b" or "B":
                    return;
                case "h" or "H":
                    output.WriteLine();
                    output.WriteLine(EntraText.SetupHelp);
                    break;
                case "i" or "I":
                    var ids = new EntraOptions
                    {
                        TenantId = Ask("Directory (tenant) ID", entra?.TenantId) ?? "",
                        ClientId = Ask("Application (client) ID", entra?.ClientId) ?? "",
                        ObjectId = Ask("Object ID", entra?.ObjectId) ?? "",
                    };
                    if (!ids.IsConfigured)
                    {
                        output.WriteLine(Paint("Not saved: the three IDs look like 00000000-0000-0000-0000-000000000000 (Overview page of the app registration).", Kind.Failed));
                        break;
                    }

                    config.SetEntra(ids);
                    config.Save();
                    output.WriteLine(Paint("Saved.", Kind.Ok));
                    break;
                case "c" or "C":
                    var state = store.LoadState();
                    if (state.Current is not null && Ask("The current certificate is deleted: the agent cannot sign in until the new one is uploaded. Continue? (yes/no)", "no") != "yes")
                    {
                        break;
                    }

                    var thumbprint = store.Create(DateTimeOffset.UtcNow);
                    foreach (var old in new[] { state.Current, state.Previous }.OfType<string>())
                    {
                        store.Delete(old);
                    }

                    store.SaveState(new EntraCredentialState { Current = thumbprint });
                    using (var cert = store.LoadCurrent()!)
                    {
                        var path = store.WritePublicCertificate(cert);
                        output.WriteLine(Paint($"Created the sign-in certificate {thumbprint} (valid until {cert.NotAfter:yyyy-MM-dd}).", Kind.Ok));
                        output.WriteLine($"Upload it to the app registration (Certificates & secrets > Certificates > Upload certificate): {path}");
                        output.WriteLine("or save this text as a .cer file (public certificate, no private key):");
                        output.WriteLine(cert.ExportCertificatePem());
                    }

                    break;
                case "t" or "T" when entra is { IsConfigured: true }:
                    try
                    {
                        using var client = new EntraConnection(store).ConnectAsync(entra, CancellationToken.None).GetAwaiter().GetResult();
                        output.WriteLine(Paint("The agent signed in to Microsoft Entra ID.", Kind.Ok));
                    }
                    catch (Exception ex) when (ex is EntraException or HttpRequestException or TaskCanceledException or System.Security.Cryptography.CryptographicException)
                    {
                        output.WriteLine(Paint(ex.Message, Kind.Failed));
                    }

                    break;
                case "t" or "T":
                    output.WriteLine(Paint("Enter the IDs of the app registration first (i).", Kind.Failed));
                    break;
                case "d" or "D":
                    if (Ask("Delete the sign-in certificate and the connection? Entra destinations stop working. (yes/no)", "no") == "yes")
                    {
                        store.DeleteAll();
                        config.SetEntra(null);
                        config.Save();
                        output.WriteLine(Paint("Disconnected. Remove the certificate from the app registration too.", Kind.Ok));
                    }

                    break;
            }
        }
    }

    private void Save(string name, List<TargetOptions> targets)
    {
        config.SetTargets(name, targets);
        config.Save();
        output.WriteLine(Paint("Saved: the agent applies the change within a few seconds.", Kind.Ok));
    }

    private bool TryWindow(string? text, out InstallWindow? window)
    {
        try
        {
            window = InstallWindow.Parse(text);
            return true;
        }
        catch (FormatException ex)
        {
            output.WriteLine(Paint(ex.Message, Kind.Failed));
            window = null;
            return false;
        }
    }

    private TargetOptions? AskTarget(string name)
    {
        var types = OperatingSystem.IsWindows()
            ? new[] { (TargetTypes.Iis, "IIS site(s)"), (TargetTypes.WindowsCertStore, "Windows certificate store"), (TargetTypes.Folder, "Folder (PEM, PFX, DER)"), (TargetTypes.Tomcat, "Tomcat keystore"), (TargetTypes.EntraAppProxy, "Entra application proxy apps (beta)") }
            : [(TargetTypes.Folder, "Folder (PEM, PFX, DER)"), (TargetTypes.Tomcat, "Tomcat keystore or PEM files"), (TargetTypes.EntraAppProxy, "Entra application proxy apps (beta)")];
        for (var i = 0; i < types.Length; i++)
        {
            output.WriteLine($"  {i + 1}) {types[i].Item2}");
        }

        if (!int.TryParse(Ask("Destination type"), CultureInfo.InvariantCulture, out var n) || n < 1 || n > types.Length)
        {
            return null;
        }

        var target = new TargetOptions { Type = types[n - 1].Item1 };
        switch (target.Type)
        {
            case TargetTypes.Folder:
                target.Directory = Ask("Folder (full path)");
                target.Format = Choose("Format", FolderInstaller.Formats, "Pem");
                if (target.Format is "Pfx" or "All")
                {
                    target.PasswordFile = Ask("File holding the PFX password (created if missing)", Path.Combine(target.Directory ?? "", "certificate.pass"));
                }

                break;
            case TargetTypes.Tomcat:
                target.Directory = Ask("Folder (full path)");
                target.Format = Choose("Format", TomcatInstaller.Formats, "Pkcs12");
                if (target.Format == "Pkcs12")
                {
                    target.PasswordFile = Ask("File holding the keystore password (created if missing)", Path.Combine(target.Directory ?? "", "keystore.pass"));
                }

                break;
            case TargetTypes.WindowsCertStore:
                target.StoreName = Choose("Store", WindowsStoreInstaller.Stores, "My");
                break;
            case TargetTypes.EntraAppProxy:
                if (config.Options.Entra is not { IsConfigured: true })
                {
                    output.WriteLine(Paint("Connect the agent to Microsoft Entra ID first (e in the main menu).", Kind.Failed));
                }

                target.Applications = (Ask("Applications: Object ID or Application (client) ID of each app registration, separated by commas") ?? "")
                    .Split([',', ';', ' '], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                break;
            case TargetTypes.Iis:
                var sites = IisSites.Read();
                for (var i = 0; i < sites.Count; i++)
                {
                    output.WriteLine($"  {i + 1}) {sites[i].Name}  [{string.Join(", ", sites[i].HttpsBindings.Select(b => b.Information))}]");
                }

                var picked = (Ask("Sites (numbers separated by commas)") ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
                target.Sites = picked.Select(p => int.TryParse(p, CultureInfo.InvariantCulture, out var s) && s >= 1 && s <= sites.Count ? sites[s - 1].Name : null)
                    .OfType<string>().Distinct().ToList();
                target.StoreName = Choose("Store", WindowsStoreInstaller.Stores, "My");
                break;
        }

        try
        {
            output.WriteLine("Commands: full path of the program, then its arguments (? for how they run and examples with .bat, PowerShell and scripts).");
            target.PreCommand = TargetText.ParseCommand(AskCommand("Command to run BEFORE installing (empty for none)"));
            target.PostCommand = TargetText.ParseCommand(AskCommand("Command to run AFTER installing, e.g. /usr/bin/systemctl reload nginx (empty for none)"));
        }
        catch (FormatException ex)
        {
            output.WriteLine(ex.Message);
            return null;
        }

        var problems = installers.ValidateTarget(name, target, config.Options.AllowedPaths).ToList();
        if (problems.Count > 0)
        {
            problems.ForEach(p => output.WriteLine("  " + Paint(p, Kind.Failed)));
            output.WriteLine("Not added.");
            return null;
        }

        return target;
    }

    /// <summary>Asks for a command line; "?" shows how commands run, then asks again.</summary>
    private string? AskCommand(string question)
    {
        while (true)
        {
            var answer = Ask(question, "");
            if (answer != "?")
            {
                return answer;
            }

            output.WriteLine();
            output.WriteLine(TargetText.CommandHelp);
        }
    }

    private string Choose(string question, string[] values, string defaultValue)
    {
        var answer = Ask($"{question} ({string.Join("/", values)})", defaultValue) ?? defaultValue;
        return values.FirstOrDefault(v => string.Equals(v, answer.Trim(), StringComparison.OrdinalIgnoreCase)) ?? defaultValue;
    }

    private string? Ask(string question, string? defaultValue = null)
    {
        output.Write(defaultValue is { Length: > 0 } ? $"{question} [{defaultValue}]: " : $"{question}: ");
        var line = input.ReadLine();
        if (line is null)
        {
            output.WriteLine();
            return null;
        }

        line = line.Trim();
        return line.Length == 0 ? defaultValue : line;
    }
}
