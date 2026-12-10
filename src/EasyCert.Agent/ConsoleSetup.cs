using System.Globalization;
using EasyCert.Agent.Installers;

namespace EasyCert.Agent;

/// <summary>
/// "easycert-agent setup" (interactive: where each certificate goes) and "easycert-agent status".
/// Works on every system; on Windows the same is available in the graphical window.
/// </summary>
public sealed class ConsoleSetup(ConfigFile config, InstallerRegistry installers, TextReader input, TextWriter output)
{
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

    public static string Status(Entry e)
    {
        if (e.Grant is null)
        {
            return "configured here, not allowed by the portal";
        }

        if (e.Targets.Count == 0)
        {
            return "allowed, NOT configured on this server";
        }

        if (e.Grant.LastAttemptAt is null)
        {
            return "waiting to be installed";
        }

        return e.Grant.LastSuccess && string.Equals(e.Grant.InstalledThumbprint, e.Grant.Thumbprint, StringComparison.OrdinalIgnoreCase)
            ? $"installed {e.Grant.LastAttemptAt.Value.ToLocalTime():yyyy-MM-dd HH:mm}"
            : "FAILED: " + e.Grant.LastMessage;
    }

    public int ShowStatus()
    {
        var options = config.Options;
        var state = new StateStore(options.ResolveStateDirectory()).Load();
        var identity = new IdentityStore(options.ResolveStateDirectory());
        output.WriteLine($"EasyCert agent {AgentInfo.Version} ({AgentInfo.RuntimeId})");
        output.WriteLine($"Configuration: {config.FilePath}{(config.Exists ? "" : " (missing)")}");
        output.WriteLine($"EasyCert:      {(options.ServerUrl.Length > 0 ? options.ServerUrl : "-")}");
        output.WriteLine($"Associated:    {(identity.IsEnrolled ? $"yes, server id {state.AgentId}" : "no: run easycert-agent install --server <address> --code <code>")}");
        if (identity.IsEnrolled)
        {
            var contact = state.LastContactAt is { } at ? $"last contact {at.ToLocalTime():yyyy-MM-dd HH:mm:ss}" : "no contact yet";
            output.WriteLine($"Approval:      {(state.ServerState?.ToString() ?? "unknown")} ({contact})");
        }

        if (state.LastError is { Length: > 0 } error)
        {
            output.WriteLine($"Last error:    {error}");
        }

        output.WriteLine();
        var entries = Entries(config);
        output.WriteLine(entries.Count == 0 ? "No certificate is allowed for this server yet: allow some in the portal (Servers → Certificates)." : "Certificates:");
        foreach (var e in entries)
        {
            output.WriteLine($"  {e.Name}{(e.Grant is null ? "" : $"  (expires {e.Grant.NotAfter.ToLocalTime():yyyy-MM-dd})")}");
            output.WriteLine($"      {Status(e)}");
            foreach (var t in e.Targets)
            {
                output.WriteLine($"      → {TargetText.Describe(t)}");
            }
        }

        var problems = installers.Validate(options);
        if (problems.Count > 0)
        {
            output.WriteLine();
            output.WriteLine("Configuration problems:");
            problems.ForEach(p => output.WriteLine("  " + p));
        }

        return problems.Count == 0 ? 0 : 1;
    }

    public int Run()
    {
        output.WriteLine("EasyCert agent setup: choose where each certificate is installed on this server.");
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
                output.WriteLine($"  {i + 1}) {entries[i].Name}: {Status(entries[i])}");
            }

            output.WriteLine("  n) another certificate, by name");
            output.WriteLine("  q) quit");
            var choice = Ask("Choose");
            if (choice is null or "q" or "Q" or "0")
            {
                return 0;
            }

            if (choice is "n" or "N")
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
            output.WriteLine($"{name}:");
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

            output.WriteLine("  b) back");
            var choice = Ask("Choose");
            switch (choice)
            {
                case null or "b" or "B":
                    return;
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

    private void Save(string name, List<TargetOptions> targets)
    {
        config.SetTargets(name, targets);
        config.Save();
        output.WriteLine("Saved: the agent applies the change within a few seconds.");
    }

    private TargetOptions? AskTarget(string name)
    {
        var types = OperatingSystem.IsWindows()
            ? new[] { (TargetTypes.Iis, "IIS site(s)"), (TargetTypes.WindowsCertStore, "Windows certificate store"), (TargetTypes.Folder, "Folder (PEM, PFX, DER)"), (TargetTypes.Tomcat, "Tomcat keystore") }
            : [(TargetTypes.Folder, "Folder (PEM, PFX, DER)"), (TargetTypes.Tomcat, "Tomcat keystore or PEM files")];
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
            target.PreCommand = TargetText.ParseCommand(Ask("Command to run BEFORE installing (full path and arguments, empty for none)", ""));
            target.PostCommand = TargetText.ParseCommand(Ask("Command to run AFTER installing, e.g. /usr/bin/systemctl reload nginx (empty for none)", ""));
        }
        catch (FormatException ex)
        {
            output.WriteLine(ex.Message);
            return null;
        }

        var problems = installers.ValidateTarget(name, target, config.Options.AllowedPaths).ToList();
        if (problems.Count > 0)
        {
            problems.ForEach(p => output.WriteLine("  " + p));
            output.WriteLine("Not added.");
            return null;
        }

        return target;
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
