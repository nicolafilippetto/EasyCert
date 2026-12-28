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
    public void Allowed_names_refuse_a_certificate_without_names()
    {
        Assert.False(NameMatcher.AllCovered([], ["*.example.test"]));
        Assert.False(NameMatcher.AllCovered(["a.example.test", "10.0.0.1"], ["*.example.test"]));
        Assert.True(NameMatcher.AllCovered(["a.example.test", "10.0.0.1"], ["*.example.test", "10.0.0.1"]));
    }

    [Fact]
    public void Verify_refuses_a_certificate_with_only_a_subject_when_names_are_restricted()
    {
        using var key = System.Security.Cryptography.ECDsa.Create();
        var req = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=a.example.test", key, System.Security.Cryptography.HashAlgorithmName.SHA256);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(30));
        using var bundle = CertificateBundle.FromPem(cert.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());
        var grant = new CertificateGrant(Guid.NewGuid(), Guid.NewGuid(), "c", bundle.ThumbprintSha1, ["a.example.test"], cert.NotAfter, null);
        var ex = Assert.Throws<InvalidOperationException>(() => AgentWorker.Verify(bundle, grant, new TargetOptions { AllowedNames = ["*.example.test"] }));
        Assert.Contains("AllowedNames", ex.Message, StringComparison.Ordinal);
        AgentWorker.Verify(bundle, grant, new TargetOptions());
    }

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
    public void Path_guard_refuses_folders_any_user_can_write_to()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix permissions only.");
        }
        else
        {
            PathGuardRefusesWorldWritableFolders();
        }
    }

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private static void PathGuardRefusesWorldWritableFolders()
    {
        var root = Directory.CreateTempSubdirectory("easycert-guard").FullName;
        try
        {
            var allowed = Directory.CreateDirectory(Path.Combine(root, "allowed")).FullName;
            var shared = Directory.CreateDirectory(Path.Combine(allowed, "shared")).FullName;
            File.SetUnixFileMode(shared, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute);
            var guard = new PathGuard([allowed]);
            Assert.Equal(Path.Combine(allowed, "key.pem"), guard.Check(Path.Combine(allowed, "key.pem")));
            var ex = Assert.Throws<UnauthorizedAccessException>(() => guard.Check(Path.Combine(shared, "key.pem")));
            Assert.Contains("any user", ex.Message, StringComparison.Ordinal);

            // A folder below it is no better, whatever its own permissions, nor is a configured link to it.
            var below = Directory.CreateDirectory(Path.Combine(shared, "certs")).FullName;
            Assert.Throws<UnauthorizedAccessException>(() => new PathGuard([below]).Check(Path.Combine(below, "key.pem")));
            var link = Path.Combine(root, "link");
            Directory.CreateSymbolicLink(link, below);
            Assert.Throws<UnauthorizedAccessException>(() => new PathGuard([link]).Check(Path.Combine(link, "key.pem")));

            // A configured link to a proper folder is the administrator's choice.
            var good = Path.Combine(root, "good");
            Directory.CreateSymbolicLink(good, allowed);
            Assert.Equal(Path.Combine(good, "key.pem"), new PathGuard([good]).Check(Path.Combine(good, "key.pem")));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void Secret_files_on_Windows_do_not_inherit_access_for_all_users()
    {
        if (OperatingSystem.IsWindows())
        {
            SecretFilesDropBroadAccess();
        }
        else
        {
            Assert.Skip("Windows ACLs only.");
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void SecretFilesDropBroadAccess()
    {
        var root = Directory.CreateTempSubdirectory("easycert-acl");
        try
        {
            var security = root.GetAccessControl();
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null),
                System.Security.AccessControl.FileSystemRights.Read,
                System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                System.Security.AccessControl.PropagationFlags.None,
                System.Security.AccessControl.AccessControlType.Allow));
            root.SetAccessControl(security);

            var secret = Path.Combine(root.FullName, "privkey.pem");
            FileWriter.Write(secret, "secret", UnixFileMode.UserRead | UnixFileMode.UserWrite);
            var rules = new FileInfo(secret).GetAccessControl().GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier));
            var broad = FileWriter.BroadGroups.ToHashSet();
            Assert.DoesNotContain(rules.Cast<System.Security.AccessControl.FileSystemAccessRule>(), r => broad.Contains((System.Security.Principal.SecurityIdentifier)r.IdentityReference));
            Assert.Equal("secret", File.ReadAllText(secret));
        }
        finally
        {
            root.Delete(true);
        }
    }

    [Fact]
    public void Config_validation_rejects_unknown_types_relative_commands_and_paths_outside_AllowedPaths()
    {
        var srv = OperatingSystem.IsWindows() ? @"C:\srv\certs" : "/srv/certs";
        var outside = OperatingSystem.IsWindows() ? @"C:\Windows" : "/etc";
        var registry = InstallerRegistry.CreateDefault(new CommandRunner(Microsoft.Extensions.Logging.Abstractions.NullLogger<CommandRunner>.Instance));
        var options = new AgentOptions
        {
            ServerUrl = "https://easycert.test:8443",
            CaFingerprint = "sha256:" + new string('a', 64),
            AllowedPaths = [srv],
            Certificates =
            {
                ["ok"] = [new TargetOptions { Type = TargetTypes.Folder, Directory = Path.Combine(srv, "web") }],
                ["mixed"] =
                [
                    new TargetOptions { Type = TargetTypes.Folder, Directory = outside },
                    new TargetOptions { Type = "Nginx" },
                    new TargetOptions { Type = TargetTypes.Folder, Directory = Path.Combine(srv, "x"), PostCommand = new CommandOptions { Program = "systemctl" } },
                    new TargetOptions { Type = TargetTypes.Folder, Directory = "relative/dir" },
                    new TargetOptions { Type = TargetTypes.Folder, Directory = Path.Combine(srv, "p"), Format = "Pfx" },
                ],
            },
        };
        var problems = registry.Validate(options);
        Assert.Contains(problems, p => p.StartsWith("mixed #1:", StringComparison.Ordinal) && p.Contains("AllowedPaths", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("mixed #2:", StringComparison.Ordinal) && p.Contains("Nginx", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("mixed #3:", StringComparison.Ordinal) && p.Contains("absolute", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("mixed #4:", StringComparison.Ordinal) && p.Contains("full path", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("mixed #5:", StringComparison.Ordinal) && p.Contains("password", StringComparison.Ordinal));
        Assert.DoesNotContain(problems, p => p.StartsWith("ok", StringComparison.Ordinal));
    }

    [Fact]
    public void Targets_are_found_by_certificate_name_ignoring_case()
    {
        var options = new AgentOptions { Certificates = { ["App.Example"] = [new TargetOptions { Type = TargetTypes.Folder }] } };
        Assert.Single(options.TargetsFor("app.example"));
        Assert.Empty(options.TargetsFor("other"));
    }

    [Fact]
    public async Task Folder_installer_writes_all_formats_with_private_key_protected()
    {
        var root = Directory.CreateTempSubdirectory("easycert-folder").FullName;
        try
        {
            var (chain, key) = TestCerts.CreateChain(EcdsaKeyAlgorithm.P384, "app.example.test");
            using var bundle = CertificateBundle.FromPem(chain, key);
            var target = new TargetOptions { Type = TargetTypes.Folder, Directory = Path.Combine(root, "web"), Format = "All", PasswordFile = Path.Combine(root, "secrets", "pfx.pass") };
            var grant = Grant(bundle);
            var material = new CertificateMaterial(grant.GrantId, grant.CertificateId, bundle.ThumbprintSha1, chain, key, ["app.example.test"], DateTimeOffset.UtcNow.AddDays(90));

            await new FolderInstaller().InstallAsync(new InstallContext(target, grant, material, bundle), TestContext.Current.CancellationToken);

            foreach (var f in new[] { "cert.pem", "chain.pem", "fullchain.pem", "privkey.pem", "certificate.pfx", "certificate.der" })
            {
                Assert.True(File.Exists(Path.Combine(root, "web", f)), f);
            }

            if (!OperatingSystem.IsWindows())
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(root, "web", "privkey.pem")));
            }

            var password = File.ReadAllText(Path.Combine(root, "secrets", "pfx.pass")).Trim();
            var pfx = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12CollectionFromFile(Path.Combine(root, "web", "certificate.pfx"), password);
            Assert.Contains(pfx, c => c.HasPrivateKey);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void A_target_writes_only_inside_its_own_folders()
    {
        var guard = PathGuard.ForTarget(new TargetOptions { Directory = "/srv/web", PasswordFile = "/etc/easycert/web.pass" });
        Assert.True(guard.IsAllowed("/srv/web/cert.pem"));
        Assert.True(guard.IsAllowed("/etc/easycert/web.pass"));
        Assert.False(guard.IsAllowed("/srv/other/cert.pem"));
        Assert.False(guard.IsAllowed("/etc/passwd"));
    }

    [Fact]
    public void Verify_rejects_wrong_thumbprint_and_disallowed_names()
    {
        var (chain, key) = TestCerts.CreateChain(EcdsaKeyAlgorithm.P384, "app.example.test");
        using var bundle = CertificateBundle.FromPem(chain, key);
        var good = Grant(bundle);
        AgentWorker.Verify(bundle, good, new TargetOptions());
        Assert.Throws<InvalidOperationException>(() => AgentWorker.Verify(bundle, good with { Thumbprint = new string('0', 40) }, new TargetOptions()));
        Assert.Throws<InvalidOperationException>(() => AgentWorker.Verify(bundle, good, new TargetOptions { AllowedNames = ["*.other.test"] }));
    }

    private static CertificateGrant Grant(CertificateBundle bundle)
        => new(Guid.NewGuid(), Guid.NewGuid(), "app", bundle.ThumbprintSha1, ["app.example.test"], DateTimeOffset.UtcNow.AddDays(90));

    [Fact]
    public void Configured_targets_are_described_for_the_portal_and_changes_are_detected()
    {
        var targets = new List<TargetOptions>
        {
            new() { Type = TargetTypes.Iis, Sites = ["Default Web Site", "Shop"] },
            new() { Type = TargetTypes.Folder, Directory = "/etc/ssl/app", Format = "Pfx", PostCommand = new CommandOptions { Program = "/usr/bin/systemctl", Arguments = ["reload", "nginx"] } },
        };
        var options = new AgentOptions { Certificates = { ["app"] = targets, ["empty"] = [] } };

        var configured = Assert.Single(AgentWorker.Configured(options));
        Assert.Equal("app", configured.CertificateName);
        Assert.Equal(["IIS: Default Web Site, Shop", "Folder: /etc/ssl/app (PFX), then: systemctl"], configured.Targets);

        var before = AgentWorker.ConfigHash(targets);
        targets[1].Format = "Pem";
        Assert.NotEqual(before, AgentWorker.ConfigHash(targets));
    }

    [Fact]
    public void Iis_https_bindings_are_read_from_applicationHost_config()
    {
        var doc = System.Xml.Linq.XDocument.Parse("""
            <configuration>
              <system.applicationHost>
                <sites>
                  <site name="Default Web Site" id="1">
                    <bindings>
                      <binding protocol="http" bindingInformation="*:80:" />
                      <binding protocol="https" bindingInformation="*:443:" sslFlags="0" />
                    </bindings>
                  </site>
                  <site name="Shop" id="2">
                    <bindings>
                      <binding protocol="https" bindingInformation="*:443:shop.example.com" sslFlags="1" />
                      <binding protocol="https" bindingInformation="10.0.0.5:8443:" />
                      <binding protocol="https" bindingInformation="[::1]:9443:" />
                      <binding protocol="https" bindingInformation="*:443:ccs.example.com" sslFlags="3" />
                    </bindings>
                  </site>
                  <site name="HttpOnly" id="3"><bindings><binding protocol="http" bindingInformation="*:8080:" /></bindings></site>
                  <siteDefaults />
                </sites>
              </system.applicationHost>
            </configuration>
            """);
        var sites = IisSites.Parse(doc);
        Assert.Equal(["Default Web Site", "Shop", "HttpOnly"], sites.Select(s => s.Name));
        Assert.Equal(("ipport", "0.0.0.0:443"), (sites[0].HttpsBindings[0].Kind, sites[0].HttpsBindings[0].Endpoint));
        var shop = sites[1].HttpsBindings;
        Assert.Equal(("hostnameport", "shop.example.com:443"), (shop[0].Kind, shop[0].Endpoint));
        Assert.Equal(("ipport", "10.0.0.5:8443"), (shop[1].Kind, shop[1].Endpoint));
        Assert.Equal(("ipport", "[::1]:9443"), (shop[2].Kind, shop[2].Endpoint));
        Assert.NotNull(shop[3].Problem);
        Assert.Empty(sites[2].HttpsBindings);
    }

    [Fact]
    public void Iis_target_resolves_site_bindings_and_explains_sites_without_https()
    {
        var file = Path.GetTempFileName();
        try
        {
            File.WriteAllText(file, """
                <configuration><system.applicationHost><sites>
                  <site name="Shop"><bindings><binding protocol="https" bindingInformation="*:443:shop.example.com" sslFlags="1" /></bindings></site>
                  <site name="Plain"><bindings><binding protocol="http" bindingInformation="*:80:" /></bindings></site>
                </sites></system.applicationHost></configuration>
                """);
            var iis = new IisInstaller(new CommandRunner(Microsoft.Extensions.Logging.Abstractions.NullLogger<CommandRunner>.Instance), file);
            var notes = new List<string>();
            Assert.Equal([("hostnameport", "shop.example.com:443"), ("ipport", "0.0.0.0:8443")],
                iis.ResolveBindings(new TargetOptions { Type = TargetTypes.Iis, Sites = ["shop"], IpBindings = ["0.0.0.0:8443"] }, notes));
            var ex = Assert.Throws<InvalidOperationException>(() => iis.ResolveBindings(new TargetOptions { Sites = ["Plain"] }, notes));
            Assert.Contains("no https binding", ex.Message, StringComparison.Ordinal);
            Assert.Throws<InvalidOperationException>(() => iis.ResolveBindings(new TargetOptions { Sites = ["Missing"] }, notes));
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Theory]
    [InlineData("easycert.example.internal", "https://easycert.example.internal:8443")]
    [InlineData("10.0.0.5", "https://10.0.0.5:8443")]
    [InlineData("10.0.0.5:9443", "https://10.0.0.5:9443")]
    [InlineData("https://easycert.example.internal:8443/", "https://easycert.example.internal:8443")]
    [InlineData("https://easycert.example.internal", "https://easycert.example.internal")]
    [InlineData("fd00::5", "https://[fd00::5]:8443")]
    [InlineData("[fd00::5]:9443", "https://[fd00::5]:9443")]
    [InlineData("http://easycert.example.internal", null)]
    [InlineData("https://easycert.example.internal/path", null)]
    [InlineData("easy cert", null)]
    [InlineData("", null)]
    public void Server_addresses_are_normalized(string typed, string? expected)
        => Assert.Equal(expected, ServerConnection.NormalizeServerUrl(typed));

    [Fact]
    public void Association_code_round_trips_and_rejects_garbage()
    {
        var fingerprint = "sha256:" + Convert.ToHexStringLower(SHA256.HashData("ca"u8));
        var secret = AssociationCode.NewSecret();
        var code = AssociationCode.Create(secret, fingerprint);
        Assert.True(AssociationCode.TryParse(code, out var s, out var f));
        Assert.Equal((secret, fingerprint), (s, f));
        Assert.False(AssociationCode.TryParse(code[..^2], out _, out _));
        Assert.False(AssociationCode.TryParse("EC1.short.x", out _, out _));
        Assert.False(AssociationCode.TryParse(secret, out _, out _));
    }

    [Theory]
    [InlineData("/usr/bin/systemctl reload nginx", new[] { "/usr/bin/systemctl", "reload", "nginx" })]
    [InlineData("\"C:\\Program Files\\App\\restart.exe\" --now", new[] { "C:\\Program Files\\App\\restart.exe", "--now" })]
    [InlineData("  /bin/echo 'a b'  \"\" ", new[] { "/bin/echo", "a b", "" })]
    public void Command_lines_are_split_without_a_shell(string line, string[] expected)
    {
        Assert.Equal(expected, TargetText.SplitWords(line));
        var command = TargetText.ParseCommand(line)!;
        Assert.Equal(expected, TargetText.SplitWords(TargetText.FormatCommand(command)));
    }

    [Fact]
    public void Config_file_edits_keep_other_settings_and_stay_compact()
    {
        var dir = Directory.CreateTempSubdirectory("easycert-config").FullName;
        try
        {
            var path = Path.Combine(dir, "agentsettings.json");
            File.WriteAllText(path, """
                {
                  // comment
                  "Logging": { "LogLevel": { "Default": "Warning" } },
                  "agent": { "AllowUpdates": false, "Certificates": { "App": [ { "Type": "Folder", "Directory": "/old" } ] } }
                }
                """);
            var config = ConfigFile.Load(path);
            config.SetServer("https://easycert.test:8443", "sha256:" + new string('b', 64));
            config.SetTargets("app", [new TargetOptions { Type = TargetTypes.Folder, Directory = "/srv/app", Format = "Pem" }]);
            config.SetTargets("other", [new TargetOptions { Type = TargetTypes.Tomcat, Directory = "/opt/tomcat/conf", PasswordFile = "/opt/tomcat/conf/ks.pass", RemovePrevious = false }]);
            config.Save();

            var json = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(path))!;
            Assert.Equal("Warning", (string?)json["Logging"]!["LogLevel"]!["Default"]);
            Assert.False((bool)json["agent"]!["AllowUpdates"]!);
            Assert.Equal("/srv/app", (string?)json["agent"]!["Certificates"]!["App"]![0]!["Directory"]);
            Assert.Null(json["agent"]!["Certificates"]!["App"]![0]!["StoreName"]); // defaults are not written
            Assert.False((bool)json["agent"]!["Certificates"]!["other"]![0]!["RemovePrevious"]!);
            if (!OperatingSystem.IsWindows())
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
            }

            var reloaded = ConfigFile.Load(path).Options;
            Assert.Equal("https://easycert.test:8443", reloaded.ServerUrl);
            Assert.False(reloaded.AllowUpdates);
            Assert.True(reloaded.Certificates["OTHER"][0].RemovePrevious is false);

            config.SetTargets("APP", []);
            Assert.Equal(["other"], config.CertificateNames);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void Console_setup_adds_a_folder_destination_for_an_allowed_certificate()
    {
        var dir = Directory.CreateTempSubdirectory("easycert-setup").FullName;
        try
        {
            var state = Path.Combine(dir, "state");
            new StateStore(state).Save(new AgentStateData
            {
                Grants = { [Guid.NewGuid()] = new GrantState { CertificateName = "app.example.test", NotAfter = DateTimeOffset.UtcNow.AddDays(60) } },
            });
            var path = Path.Combine(dir, "agentsettings.json");
            var config = ConfigFile.Load(path);
            config.SetStateDirectory(state);
            config.Save();

            var web = Path.Combine(dir, "web");
            // The destination menu lists IIS and the Windows store first on Windows.
            var folderChoice = OperatingSystem.IsWindows() ? "3" : "1";
            var program = OperatingSystem.IsWindows() ? @"C:\Windows\System32\net.exe" : "/usr/bin/systemctl";
            var input = new StringReader(string.Join('\n', "1", "a", folderChoice, web, "pfx", "", "", program + " reload nginx", "b", "q") + "\n");
            var output = new StringWriter();
            var registry = InstallerRegistry.CreateDefault(new CommandRunner(Microsoft.Extensions.Logging.Abstractions.NullLogger<CommandRunner>.Instance));
            Assert.Equal(0, new ConsoleSetup(ConfigFile.Load(path), registry, input, output).Run());

            var target = Assert.Single(ConfigFile.Load(path).Options.TargetsFor("app.example.test"));
            Assert.Equal((TargetTypes.Folder, web, "Pfx", Path.Combine(web, "certificate.pass")), (target.Type, target.Directory, target.Format, target.PasswordFile));
            Assert.Equal(program, target.PostCommand!.Program);
            Assert.Equal(["reload", "nginx"], target.PostCommand.Arguments);
            Assert.Null(target.PreCommand);
            Assert.Contains("Saved", output.ToString(), StringComparison.Ordinal);

            var status = new StringWriter();
            new ConsoleSetup(ConfigFile.Load(path), registry, new StringReader(""), status).ShowStatus();
            Assert.Contains("waiting to be installed", status.ToString(), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public async Task Install_refuses_an_invalid_association_code_before_touching_anything()
    {
        var prefix = Directory.CreateTempSubdirectory("easycert-install").FullName;
        try
        {
            var ex = await Assert.ThrowsAsync<SetupException>(() => ServiceSetup.InstallAsync(new InstallRequest("easycert.test", "not-a-code", prefix), _ => { }, TestContext.Current.CancellationToken));
            Assert.Contains("association code", ex.Message, StringComparison.Ordinal);
            Assert.False(File.Exists(AgentPaths.ForThisSystem(prefix).ConfigFile));
        }
        finally
        {
            Directory.Delete(prefix, true);
        }
    }

    [Fact]
    public void Embedded_update_keys_are_valid_p384_keys()
    {
        var keys = Updater.LoadTrustedKeys();
        Assert.NotEmpty(keys);
        Assert.All(keys, k => Assert.Equal(384, k.KeySize));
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
