using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EasyCert.Agent;
using EasyCert.Agent.Installers;
using EasyCert.Contracts;
using EasyCert.Crypto;

namespace EasyCert.Tests;

public class AgentTests
{
    [Theory]
    [InlineData("www.example.com", "www.example.com", true)]
    [InlineData("a.example.com", "*.example.com", true)]
    [InlineData("*.example.com", "*.example.com", true)]
    [InlineData("example.com", "*.example.com", false)]
    [InlineData("a.b.example.com", "*.example.com", false)]
    [InlineData("evilexample.com", "*.example.com", false)]
    [InlineData("WWW.Example.COM.", "www.example.com", true)]
    public void Name_patterns(string name, string pattern, bool expected)
        => Assert.Equal(expected, NameMatcher.Matches(name, pattern));

    [Fact]
    public void Empty_allowed_names_allow_everything()
        => Assert.True(NameMatcher.AllCovered(["anything.test"], []));

    [Fact]
    public void Path_guard_blocks_paths_outside_allowed_folders()
    {
        var root = Directory.CreateTempSubdirectory("easycert-guard").FullName;
        try
        {
            var guard = new PathGuard([Path.Combine(root, "allowed")]);
            Assert.True(guard.IsAllowed(Path.Combine(root, "allowed", "web", "cert.pem")));
            Assert.False(guard.IsAllowed(Path.Combine(root, "allowed-not", "x")));
            Assert.False(guard.IsAllowed(Path.Combine(root, "allowed", "..", "etc", "passwd")));
            Assert.Throws<UnauthorizedAccessException>(() => guard.Check(Path.Combine(root, "other", "x")));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void Path_guard_refuses_symbolic_links()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Creating symbolic links needs privileges on Windows.");
        }

        var root = Directory.CreateTempSubdirectory("easycert-guard").FullName;
        try
        {
            var allowed = Directory.CreateDirectory(Path.Combine(root, "allowed")).FullName;
            Directory.CreateSymbolicLink(Path.Combine(allowed, "escape"), "/tmp");
            var guard = new PathGuard([allowed]);
            Assert.Throws<UnauthorizedAccessException>(() => guard.Check(Path.Combine(allowed, "escape", "key.pem")));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void Config_validation_rejects_unknown_types_relative_commands_and_outside_paths()
    {
        var registry = new InstallerRegistry([new FolderInstaller(new PathGuard(["/srv/certs"])), new TomcatInstaller(new PathGuard(["/srv/certs"]))]);
        var options = new AgentOptions
        {
            ServerUrl = "https://easycert.test:8443",
            CaFingerprint = "sha256:" + new string('a', 64),
            Actions =
            {
                ["ok"] = new ActionOptions { Type = "Folder", Directory = "/srv/certs/web" },
                ["outside"] = new ActionOptions { Type = "Folder", Directory = "/etc" },
                ["bad-type"] = new ActionOptions { Type = "Nginx" },
                ["relative"] = new ActionOptions { Type = "Folder", Directory = "/srv/certs/x", PostCommand = new CommandOptions { Program = "systemctl" } },
                ["bad name!"] = new ActionOptions { Type = "Folder", Directory = "/srv/certs/y" },
            },
        };
        var problems = registry.Validate(options);
        Assert.Contains(problems, p => p.Contains("outside", StringComparison.Ordinal) && p.Contains("AllowedPaths", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.Contains("Nginx", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.Contains("absolute", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.Contains("bad name!", StringComparison.Ordinal));
        Assert.DoesNotContain(problems, p => p.StartsWith("Action ok:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Folder_installer_writes_all_formats_with_private_key_protected()
    {
        var root = Directory.CreateTempSubdirectory("easycert-folder").FullName;
        try
        {
            var (chain, key) = TestCerts.CreateChain(EcdsaKeyAlgorithm.P384, "app.example.test");
            using var bundle = CertificateBundle.FromPem(chain, key);
            var action = new ActionOptions { Type = "Folder", Directory = Path.Combine(root, "web"), Format = "All", PasswordFile = Path.Combine(root, "web", "pfx.pass") };
            var assignment = new DeploymentAssignment(Guid.NewGuid(), Guid.NewGuid(), "app", bundle.ThumbprintSha1, "web");
            var material = new CertificateMaterial(assignment.DeploymentId, assignment.CertificateId, bundle.ThumbprintSha1, chain, key, ["app.example.test"], DateTimeOffset.UtcNow.AddDays(90));
            var installer = new FolderInstaller(new PathGuard([root]));

            await installer.InstallAsync(new InstallContext("web", action, assignment, material, bundle), TestContext.Current.CancellationToken);

            foreach (var f in new[] { "cert.pem", "chain.pem", "fullchain.pem", "privkey.pem", "certificate.pfx", "certificate.der" })
            {
                Assert.True(File.Exists(Path.Combine(root, "web", f)), f);
            }

            if (!OperatingSystem.IsWindows())
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(root, "web", "privkey.pem")));
            }

            var password = File.ReadAllText(Path.Combine(root, "web", "pfx.pass")).Trim();
            var pfx = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12CollectionFromFile(Path.Combine(root, "web", "certificate.pfx"), password);
            Assert.Contains(pfx, c => c.HasPrivateKey);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void Verify_rejects_wrong_thumbprint_and_disallowed_names()
    {
        var (chain, key) = TestCerts.CreateChain(EcdsaKeyAlgorithm.P384, "app.example.test");
        using var bundle = CertificateBundle.FromPem(chain, key);
        var good = new DeploymentAssignment(Guid.NewGuid(), Guid.NewGuid(), "app", bundle.ThumbprintSha1, "web");
        AgentWorker.Verify(bundle, good, new ActionOptions());
        Assert.Throws<InvalidOperationException>(() => AgentWorker.Verify(bundle, good with { Thumbprint = new string('0', 40) }, new ActionOptions()));
        Assert.Throws<InvalidOperationException>(() => AgentWorker.Verify(bundle, good, new ActionOptions { AllowedNames = ["*.other.test"] }));
    }

    [Fact]
    public void Update_manifest_signature_is_enforced()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var trusted = Updater.LoadTrustedKeys("# comment\n" + signer.ExportSubjectPublicKeyInfoPem() + "\n");
        Assert.Single(trusted);

        var manifest = new AgentUpdateManifest("9.9.9", [new AgentUpdatePackage("linux-x64", "easycert-agent-linux-x64", new string('a', 64), 10)], DateTimeOffset.UtcNow);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(manifest, AgentApi.Json);
        var sig = signer.SignData(bytes, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence);
        var envelope = new AgentUpdateManifestEnvelope(Convert.ToBase64String(bytes), Convert.ToBase64String(sig), "test");

        Assert.Equal("9.9.9", Updater.VerifyManifest(envelope, trusted).Version);

        // Tampered manifest.
        var tampered = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(bytes).Replace("9.9.9", "9.9.8", StringComparison.Ordinal));
        Assert.Throws<CryptographicException>(() => Updater.VerifyManifest(envelope with { Manifest = Convert.ToBase64String(tampered) }, trusted));

        // Signed by somebody else.
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Assert.Throws<CryptographicException>(() => Updater.VerifyManifest(envelope, Updater.LoadTrustedKeys(other.ExportSubjectPublicKeyInfoPem())));

        // No key built in: updates disabled.
        Assert.Throws<CryptographicException>(() => Updater.VerifyManifest(envelope, []));
    }

    [Fact]
    public void Fingerprint_normalization()
    {
        var hex = new string('A', 64);
        Assert.Equal(new string('a', 64), ServerConnection.NormalizeFingerprint("sha256:" + hex));
        Assert.Throws<InvalidOperationException>(() => ServerConnection.NormalizeFingerprint("sha256:1234"));
    }
}
