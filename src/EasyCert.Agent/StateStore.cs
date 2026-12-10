using System.Text.Json;
using EasyCert.Contracts;

namespace EasyCert.Agent;

public sealed class DeploymentState
{
    public string? InstalledThumbprint { get; set; }
    public string? LastAttemptThumbprint { get; set; }
    public bool LastSuccess { get; set; }
    public DateTimeOffset? LastAttemptAt { get; set; }
}

public sealed class AgentStateData
{
    public Guid? AgentId { get; set; }
    public Dictionary<Guid, DeploymentState> Deployments { get; set; } = [];
    public List<DeploymentReport> PendingReports { get; set; } = [];
}

/// <summary>Small JSON file remembering what was installed, so work is not repeated after a restart.</summary>
public sealed class StateStore(string stateDirectory)
{
    private string Path_ => Path.Combine(stateDirectory, "state.json");

    public AgentStateData Load()
    {
        if (!File.Exists(Path_))
        {
            return new AgentStateData();
        }

        return JsonSerializer.Deserialize<AgentStateData>(File.ReadAllText(Path_), AgentApi.Json) ?? new AgentStateData();
    }

    public void Save(AgentStateData state)
    {
        Directory.CreateDirectory(stateDirectory);
        Installers.FileWriter.Write(Path_, JsonSerializer.Serialize(state, AgentApi.Json), UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }
}
