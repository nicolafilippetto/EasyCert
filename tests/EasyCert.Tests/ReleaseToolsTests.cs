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

    [Fact]
    public void Release_install_script_checks_the_agent_and_keeps_the_code_out_of_the_arguments()
    {
        if (!ToolsAvailable())
        {
            Assert.Skip("bash, openssl or jq not available");
        }

        // A stand-in for the agent that writes down how it was started.
        var seen = Path.Combine(_dir, "seen");
        var agent = $"#!/bin/sh\necho \"args: $* code: $EASYCERT_CODE\" > '{seen}'\n";
        var packages = Directory.CreateDirectory(Path.Combine(_dir, "pkgs")).FullName;
        File.WriteAllText(Path.Combine(packages, "easycert-agent-linux-x64"), agent);
        File.WriteAllText(Path.Combine(packages, "easycert-agent-linux-arm64"), agent);
        var script = Path.Combine(_dir, "install-agent.sh");
        Run("make-install-script.sh", "1.2.3", packages, script);

        // A stand-in for curl that "downloads" from the packages folder.
        var bin = Directory.CreateDirectory(Path.Combine(_dir, "bin")).FullName;
        var curl = Path.Combine(bin, "curl");
        File.WriteAllText(curl, $$"""
            #!/bin/bash
            while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2 ;; https://*) url="$1"; shift ;; *) shift ;; esac; done
            [[ "$url" == https://github.com/nicolafilippetto/EasyCert/releases/download/v1.2.3/* ]] || exit 22
            cp "{{packages}}/${url##*/}" "$out"
            """);
        using (var chmod = Process.Start("chmod", ["755", curl]))
        {
            chmod.WaitForExit();
        }

        (int Exit, string Error) Install(string? code)
        {
            var psi = new ProcessStartInfo("setsid", ["-w", "sh", script, "--server", "https://easycert.test:8443"]) { RedirectStandardError = true, RedirectStandardOutput = true };
            psi.Environment["PATH"] = bin + ":" + Environment.GetEnvironmentVariable("PATH");
            psi.Environment["EASYCERT_AGENT_PREFIX"] = Path.Combine(_dir, "prefix");
            psi.Environment["EASYCERT_CODE"] = code;
            using var p = Process.Start(psi)!;
            var error = p.StandardError.ReadToEnd();
            p.WaitForExit();
            return (p.ExitCode, error);
        }

        var (exit, stderr) = Install("EC1.secret.fingerprint");
        Assert.True(exit == 0, stderr);
        Assert.Equal($"args: install --server https://easycert.test:8443 --prefix {_dir}/prefix code: EC1.secret.fingerprint", File.ReadAllText(seen).Trim());

        // Without a terminal and without a code there is nothing to ask.
        (exit, stderr) = Install(null);
        Assert.NotEqual(0, exit);
        Assert.Contains("EASYCERT_CODE", stderr, StringComparison.Ordinal);

        // Any other file is refused and not started.
        File.Delete(seen);
        File.AppendAllText(Path.Combine(packages, "easycert-agent-linux-x64"), "# altered");
        File.AppendAllText(Path.Combine(packages, "easycert-agent-linux-arm64"), "# altered");
        (exit, stderr) = Install("EC1.secret.fingerprint");
        Assert.NotEqual(0, exit);
        Assert.Contains("does not match its checksum", stderr, StringComparison.Ordinal);
        Assert.False(File.Exists(seen));
    }

    [Theory]
    [InlineData("0.4.4", "v0.4.4")]
    [InlineData("1.2.3+0123abc", "v1.2.3")]
    [InlineData("0.4.3", null)]
    [InlineData("0.1.0+0123abc", null)]
    [InlineData("0.0.0-dev", null)]
    public void The_verified_install_command_exists_only_for_releases_with_the_script(string version, string? tag)
    {
        var command = Core.Agents.InstallScript.VerifiedCommand("https://easycert.test:8443/", version);
        Assert.Equal(tag is null ? null : $"curl -fsSL https://github.com/nicolafilippetto/EasyCert/releases/download/{tag}/install-agent.sh | sudo sh -s -- --server https://easycert.test:8443", command);
    }
}
