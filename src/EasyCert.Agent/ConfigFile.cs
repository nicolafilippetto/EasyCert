using System.Text.Json;
using System.Text.Json.Nodes;

namespace EasyCert.Agent;

/// <summary>
/// Reads and edits agentsettings.json for the install command and the setup screens, keeping every
/// part it does not manage (logging, comments are not supported by JSON anyway) as it is.
/// </summary>
public sealed class ConfigFile
{
    private static readonly JsonSerializerOptions ReadOptions = new() { PropertyNameCaseInsensitive = true, ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };
    private static readonly JsonSerializerOptions WriteOptions = new() { WriteIndented = true };
    private static readonly JsonNode DefaultTarget = JsonSerializer.SerializeToNode(new TargetOptions())!;

    private readonly JsonObject _root;

    private ConfigFile(string path, JsonObject root)
    {
        FilePath = path;
        _root = root;
    }

    public string FilePath { get; }

    public bool Exists => File.Exists(FilePath);

    public static ConfigFile Load(string path)
    {
        if (!File.Exists(path))
        {
            return new ConfigFile(path, NewDocument());
        }

        var node = JsonNode.Parse(File.ReadAllText(path), documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        return new ConfigFile(path, node as JsonObject ?? throw new InvalidDataException($"{path} is not a JSON object."));
    }

    private static JsonObject NewDocument() => new()
    {
        ["Logging"] = new JsonObject
        {
            ["LogLevel"] = new JsonObject { ["Default"] = "Information", ["Microsoft.Hosting.Lifetime"] = "Warning" },
        },
        [AgentOptions.Section] = new JsonObject(),
    };

    private JsonObject Agent => Child(_root, AgentOptions.Section, create: true)!;

    private static JsonObject? Child(JsonObject parent, string name, bool create)
    {
        var existing = parent.FirstOrDefault(p => string.Equals(p.Key, name, StringComparison.OrdinalIgnoreCase));
        if (existing.Value is JsonObject obj)
        {
            return obj;
        }

        if (!create)
        {
            return null;
        }

        if (existing.Key is not null)
        {
            parent.Remove(existing.Key);
        }

        var created = new JsonObject();
        parent[name] = created;
        return created;
    }

    /// <summary>The "Agent" section as options (environment variables are not applied here).</summary>
    public AgentOptions Options
    {
        get
        {
            var options = Agent.Deserialize<AgentOptions>(ReadOptions) ?? new AgentOptions();
            options.Certificates = new Dictionary<string, List<TargetOptions>>(options.Certificates, StringComparer.OrdinalIgnoreCase);
            return options;
        }
    }

    public void SetServer(string serverUrl, string caFingerprint)
    {
        Agent["ServerUrl"] = serverUrl;
        Agent["CaFingerprint"] = caFingerprint;
    }

    /// <summary>The server's installation window; null or empty = as soon as received.</summary>
    public void SetInstallWindow(InstallWindow? window)
    {
        if (window is null)
        {
            Agent.Remove("InstallWindow");
        }
        else
        {
            Agent["InstallWindow"] = window.ToString();
        }
    }

    /// <summary>A certificate's own window: <paramref name="useServerWindow"/> removes it; otherwise a window, or null for "immediate".</summary>
    public void SetCertificateWindow(string certificateName, bool useServerWindow, InstallWindow? window)
    {
        var windows = Child(Agent, "InstallWindows", create: true)!;
        var key = windows.Select(p => p.Key).FirstOrDefault(k => string.Equals(k, certificateName, StringComparison.OrdinalIgnoreCase)) ?? certificateName;
        if (useServerWindow)
        {
            windows.Remove(key);
            if (windows.Count == 0)
            {
                Agent.Remove("InstallWindows");
            }
        }
        else
        {
            windows[key] = window?.ToString() ?? InstallWindow.Immediate;
        }
    }

    /// <summary>The Microsoft Entra ID connection; null removes it.</summary>
    public void SetEntra(EntraOptions? entra)
    {
        var existing = Agent.Select(p => p.Key).FirstOrDefault(k => string.Equals(k, "Entra", StringComparison.OrdinalIgnoreCase));
        if (existing is not null)
        {
            Agent.Remove(existing);
        }

        if (entra is not null)
        {
            Agent["Entra"] = new JsonObject { ["TenantId"] = entra.TenantId, ["ClientId"] = entra.ClientId, ["ObjectId"] = entra.ObjectId };
        }
    }

    public void SetStateDirectory(string? directory)
    {
        if (string.IsNullOrEmpty(directory))
        {
            Agent.Remove("StateDirectory");
        }
        else
        {
            Agent["StateDirectory"] = directory;
        }
    }

    public IReadOnlyList<string> CertificateNames
        => Child(Agent, "Certificates", create: false)?.Select(p => p.Key).ToList() ?? [];

    public List<TargetOptions> Targets(string certificateName) => Options.TargetsFor(certificateName).ToList();

    /// <summary>Replaces the targets of a certificate; an empty list removes it.</summary>
    public void SetTargets(string certificateName, IReadOnlyList<TargetOptions> targets)
    {
        var certificates = Child(Agent, "Certificates", create: true)!;
        var key = certificates.Select(p => p.Key).FirstOrDefault(k => string.Equals(k, certificateName, StringComparison.OrdinalIgnoreCase)) ?? certificateName;
        if (targets.Count == 0)
        {
            certificates.Remove(key);
            return;
        }

        certificates[key] = new JsonArray(targets.Select(t => (JsonNode)Compact(t)).ToArray());
    }

    /// <summary>A target without the settings left at their default value, to keep the file readable.</summary>
    private static JsonObject Compact(TargetOptions target)
    {
        var node = JsonSerializer.SerializeToNode(target)!.AsObject();
        foreach (var (name, value) in node.ToList())
        {
            if (name == nameof(TargetOptions.Type))
            {
                continue;
            }

            if (value is null || (value is JsonArray { Count: 0 }) || JsonNode.DeepEquals(value, DefaultTarget[name]))
            {
                node.Remove(name);
            }
        }

        return node;
    }

    public void Save()
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(FilePath))!;
        Directory.CreateDirectory(directory);

        // The configuration decides which commands run: only the owner (root / administrators) may change it.
        Installers.FileWriter.Write(FilePath, _root.ToJsonString(WriteOptions) + "\n", UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }
}
