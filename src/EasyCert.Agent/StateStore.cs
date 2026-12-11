using System.Text.Json;
using EasyCert.Contracts;

namespace EasyCert.Agent;

/// <summary>What the agent knows about one certificate the portal allows this server to receive.</summary>
public sealed class GrantState
{
    public Guid CertificateId { get; set; }
    public string CertificateName { get; set; } = "";
    public List<string> DnsNames { get; set; } = [];
    public DateTimeOffset NotAfter { get; set; }

    /// <summary>Current version offered by the server.</summary>
    public string? Thumbprint { get; set; }

    public string? InstalledThumbprint { get; set; }

    /// <summary>Hash of the targets the installed version was installed to: a configuration change re-installs.</summary>
    public string? InstalledConfigHash { get; set; }

    /// <summary>Expiry of the installed version: it is replaced before then even outside the installation window.</summary>
    public DateTimeOffset? InstalledNotAfter { get; set; }

    /// <summary>The last "Install now" request from the portal that was answered.</summary>
    public DateTimeOffset? HandledInstallNowAt { get; set; }

    /// <summary>The current version waits for the installation window, which opens at this time.</summary>
    public DateTimeOffset? ScheduledAt { get; set; }

    public string? LastAttemptThumbprint { get; set; }
    public string? LastAttemptConfigHash { get; set; }
    public bool LastSuccess { get; set; }
    public DateTimeOffset? LastAttemptAt { get; set; }
    public string? LastMessage { get; set; }
}

public sealed class AgentStateData
{
    public Guid? AgentId { get; set; }
    public string? ServerUrl { get; set; }

    /// <summary>Approval state at the last contact with the server.</summary>
    public AgentState? ServerState { get; set; }

    public DateTimeOffset? LastContactAt { get; set; }
    public string? LastError { get; set; }
    public Dictionary<Guid, GrantState> Grants { get; set; } = [];
    public List<DeploymentReport> PendingReports { get; set; } = [];
}

/// <summary>Small JSON file remembering what was installed (so work is not repeated) and what the portal allows.</summary>
public sealed class StateStore(string stateDirectory)
{
    public string FilePath => Path.Combine(stateDirectory, "state.json");

    public AgentStateData Load()
    {
        if (!File.Exists(FilePath))
        {
            return new AgentStateData();
        }

        try
        {
            return JsonSerializer.Deserialize<AgentStateData>(File.ReadAllText(FilePath), AgentApi.Json) ?? new AgentStateData();
        }
        catch (JsonException)
        {
            // An unreadable state only costs a re-installation.
            return new AgentStateData();
        }
    }

    public void Save(AgentStateData state)
    {
        Directory.CreateDirectory(stateDirectory);
        Installers.FileWriter.Write(FilePath, JsonSerializer.Serialize(state, AgentApi.Json), UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }
}
