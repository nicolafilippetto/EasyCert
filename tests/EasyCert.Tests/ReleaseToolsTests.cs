using System.Diagnostics;
using System.Text.Json;
using EasyCert.Agent;
using EasyCert.Contracts;

namespace EasyCert.Tests;

/// <summary>The release scripts (bash + openssl + jq) must produce manifests the agent accepts.</summary>
public sealed class ReleaseToolsTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("easycert-tools-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "EasyCert.slnx")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }

    private static void Run(string script, params string[] args)
    {
        var psi = new ProcessStartInfo("bash") { RedirectStandardOutput = true, RedirectStandardError = true };
        psi.ArgumentList.Add(Path.Combine(RepoRoot(), "tools", script));
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        var stderr = p.StandardError.ReadToEnd();
        p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, $"{script} failed: {stderr}");
    }

    private static bool ToolsAvailable()
    {
        if (OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            using var p = Process.Start(new ProcessStartInfo("bash", ["-c", "command -v openssl && command -v jq"]) { RedirectStandardOutput = true })!;
            p.WaitForExit();
            return p.ExitCode == 0;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    [Fact]
    public void Signed_update_from_release_script_verifies_in_the_agent()
    {
        if (!ToolsAvailable())
        {
            Assert.Skip("bash, openssl or jq not available");
        }

        var packages = Directory.CreateDirectory(Path.Combine(_dir, "pkgs")).FullName;
        File.WriteAllText(Path.Combine(packages, "easycert-agent-linux-x64"), "binary");
        Run("new-update-signing-key.sh", Path.Combine(_dir, "keys"));
        Run("make-agent-update.sh", "2.3.4", packages, Path.Combine(_dir, "keys", "update-signing-key.pem"), Path.Combine(_dir, "out"));

        var envelope = JsonSerializer.Deserialize<AgentUpdateManifestEnvelope>(File.ReadAllText(Path.Combine(_dir, "out", "manifest.json")), AgentApi.Json)!;
        var trusted = Updater.LoadTrustedKeys(File.ReadAllText(Path.Combine(_dir, "keys", "update-signing-key.pub.pem")));
        var manifest = Updater.VerifyManifest(envelope, trusted);
        Assert.Equal("2.3.4", manifest.Version);
        var package = Assert.Single(manifest.Packages);
        Assert.Equal("linux-x64", package.Runtime);
        Assert.Equal(6, package.Size);

        // Another key must not be accepted.
        Run("new-update-signing-key.sh", Path.Combine(_dir, "other"));
        var other = Updater.LoadTrustedKeys(File.ReadAllText(Path.Combine(_dir, "other", "update-signing-key.pub.pem")));
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() => Updater.VerifyManifest(envelope, other));
    }
}
