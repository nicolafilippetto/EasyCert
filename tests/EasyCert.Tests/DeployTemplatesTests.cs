namespace EasyCert.Tests;

/// <summary>The templates shown in docs/installation.md stay the same as the files in deploy/.</summary>
public sealed class DeployTemplatesTests
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "EasyCert.slnx")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }

    private static string Read(params string[] parts) => File.ReadAllText(Path.Combine([RepoRoot(), .. parts])).ReplaceLineEndings("\n");

    [Theory]
    [InlineData("docker-compose.yml", "yaml")]
    [InlineData(".env.example", "bash")]
    public void Installation_guide_shows_the_current_template(string file, string language)
    {
        var template = Read("deploy", file).TrimEnd('\n');
        var guide = Read("docs", "installation.md");
        Assert.True(
            guide.Contains($"```{language}\n{template}\n```", StringComparison.Ordinal),
            $"docs/installation.md does not show the current deploy/{file}: copy it into the Templates section.");
    }

    [Fact]
    public void Ports_are_set_from_the_env_file()
    {
        var compose = Read("deploy", "docker-compose.yml");
        Assert.Contains("${PORTAL_PORT:-443}:8443", compose, StringComparison.Ordinal);
        Assert.Contains("${AGENT_PORT:-8443}:8443", compose, StringComparison.Ordinal);
        Assert.Contains("PublicUrl: https://${EASYCERT_HOSTNAME}:${AGENT_PORT:-8443}", compose, StringComparison.Ordinal);
        Assert.Contains("EasyCert__PublicPort: ${PORTAL_PORT:-443}", compose, StringComparison.Ordinal);

        var env = Read("deploy", ".env.example");
        Assert.Contains("\nPORTAL_PORT=443\n", env, StringComparison.Ordinal);
        Assert.Contains("\nAGENT_PORT=8443\n", env, StringComparison.Ordinal);
    }
}
