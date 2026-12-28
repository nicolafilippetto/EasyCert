using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using EasyCert.Agent;
using EasyCert.Agent.Entra;
using EasyCert.Agent.Installers;
using EasyCert.Contracts;
using EasyCert.Crypto;

namespace EasyCert.Tests;

/// <summary>The Microsoft Entra ID connection and the application proxy destination, against a fake Entra / Graph.</summary>
public sealed class EntraTests : IDisposable
{
    private const string Tenant = "aaaaaaaa-0000-1111-2222-bbbbbbbbbbbb";
    private const string Client = "cccccccc-3333-4444-5555-dddddddddddd";
    private const string Object = "eeeeeeee-6666-7777-8888-ffffffffffff";
    private const string ProxyApp = "12345678-1234-1234-1234-123456789abc";

    private static readonly EntraOptions Options = new() { TenantId = Tenant, ClientId = Client, ObjectId = Object };

    private readonly string _state = Directory.CreateTempSubdirectory("easycert-entra").FullName;
    private readonly FakeClock _clock = new();

    public void Dispose() => Directory.Delete(_state, recursive: true);

    private EntraCredentialStore NewStore() => new(_state, useMachineStore: false);

    private EntraCredentialStore StoreWithCertificate()
    {
        var store = NewStore();
        store.SaveState(new EntraCredentialState { Current = store.Create(_clock.GetUtcNow()) });
        return store;
    }

    [Fact]
    public void Sign_in_certificate_is_RSA_3072_valid_five_years_and_kept_private()
    {
        var store = NewStore();
        var thumbprint = store.Create(_clock.GetUtcNow());
        using var cert = store.Load(thumbprint);

        Assert.NotNull(cert);
        Assert.True(cert.HasPrivateKey);
        using var rsa = cert.GetRSAPublicKey();
        Assert.Equal(3072, rsa!.KeySize);
        Assert.InRange((cert.NotAfter - cert.NotBefore).TotalDays, 5 * 365, (5 * 365) + 2);
        Assert.Contains(cert.Extensions.OfType<X509KeyUsageExtension>(), k => k.KeyUsages == X509KeyUsageFlags.DigitalSignature);

        var keyFile = Assert.Single(Directory.GetFiles(_state, "entra-*.key"));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(keyFile));
        }

        // The .cer for the app registration holds the public certificate only.
        var cer = X509CertificateLoader.LoadCertificate(EntraCredentialStore.PublicCertificate(cert));
        Assert.False(cer.HasPrivateKey);
        Assert.Equal(thumbprint, cer.Thumbprint);

        store.Delete(thumbprint);
        Assert.Null(store.Load(thumbprint));
        Assert.Empty(Directory.GetFiles(_state, "entra-*"));
    }

    [Fact]
    public void On_Windows_the_sign_in_key_is_a_machine_key_that_cannot_be_exported()
    {
        if (!OperatingSystem.IsWindows() || !Environment.IsPrivilegedProcess)
        {
            Assert.Skip("Needs Windows and administrator rights (LocalMachine store).");
        }

        var store = new EntraCredentialStore(_state, useMachineStore: true);
        var thumbprint = store.Create(_clock.GetUtcNow());
        try
        {
            store.SaveState(new EntraCredentialState { Current = thumbprint });
            using var cert = store.LoadCurrent();
            Assert.NotNull(cert);
            Assert.Equal(EntraCredentialStore.FriendlyName, cert.FriendlyName);
            using var rsa = cert.GetRSAPrivateKey()!;
            byte[] data = [1, 2, 3];
            var signature = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            using var publicKey = cert.GetRSAPublicKey()!;
            Assert.True(publicKey.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
            Assert.ThrowsAny<CryptographicException>(() => rsa.ExportPkcs8PrivateKey());
            Assert.Empty(Directory.GetFiles(_state, "entra-*.key"));
        }
        finally
        {
            store.Delete(thumbprint);
        }

        Assert.Null(store.Load(thumbprint));
    }

    [Fact]
    public void Client_assertion_and_proof_of_possession_follow_the_documented_format()
    {
        var store = StoreWithCertificate();
        using var cert = store.LoadCurrent()!;
        using var client = new EntraClient(Options, cert, time: _clock);
        var tokenUrl = $"https://login.microsoftonline.com/{Tenant}/oauth2/v2.0/token";
        using var publicKey = cert.GetRSAPublicKey()!;

        var (header, claims) = Verify(client.ClientAssertion(tokenUrl), publicKey, RSASignaturePadding.Pss);
        Assert.Equal("PS256", header["alg"]!.GetValue<string>());
        Assert.Equal(EntraClient.Base64Url(SHA256.HashData(cert.RawData)), header["x5t#S256"]!.GetValue<string>());
        Assert.Equal(tokenUrl, claims["aud"]!.GetValue<string>());
        Assert.Equal(Client, claims["iss"]!.GetValue<string>());
        Assert.Equal(Client, claims["sub"]!.GetValue<string>());
        Assert.True(Guid.TryParse(claims["jti"]!.GetValue<string>(), out _));
        Assert.Equal(600, claims["exp"]!.GetValue<long>() - claims["nbf"]!.GetValue<long>());

        (header, claims) = Verify(client.ProofOfPossession(), publicKey, RSASignaturePadding.Pkcs1);
        Assert.Equal("RS256", header["alg"]!.GetValue<string>());
        Assert.Equal(EntraClient.Base64Url(cert.GetCertHash()), header["x5t"]!.GetValue<string>());
        Assert.Equal("00000002-0000-0000-c000-000000000000", claims["aud"]!.GetValue<string>());
        Assert.Equal(Object, claims["iss"]!.GetValue<string>());
        Assert.Equal(600, claims["exp"]!.GetValue<long>() - claims["nbf"]!.GetValue<long>());
    }

    [Fact]
    public async Task Installer_uploads_the_certificate_as_a_PFX_and_checks_the_result()
    {
        var store = StoreWithCertificate();
        using var bundle = Bundle("apps.example.test");
        var fake = new FakeEntra { ExternalUrl = "https://apps.example.test/", Thumbprint = "0000000000000000000000000000000000000000" };
        var target = new TargetOptions { Type = TargetTypes.EntraAppProxy, Applications = [ProxyApp] };

        var result = await Install(store, fake, bundle, target);

        Assert.Contains("certificate replaced", result, StringComparison.Ordinal);
        var patch = Assert.Single(fake.Patches);
        var publishing = patch["onPremisesPublishing"]!;
        Assert.Equal("X509CertAndPassword", publishing["verifiedCustomDomainKeyCredential"]!["type"]!.GetValue<string>());
        var pfx = Convert.FromBase64String(publishing["verifiedCustomDomainKeyCredential"]!["value"]!.GetValue<string>());
        var password = publishing["verifiedCustomDomainPasswordCredential"]!["value"]!.GetValue<string>();
        var uploaded = X509CertificateLoader.LoadPkcs12Collection(pfx, password, X509KeyStorageFlags.EphemeralKeySet);
        Assert.Contains(uploaded, c => c.Thumbprint == bundle.ThumbprintSha1 && c.HasPrivateKey);
        Assert.True(uploaded.Count >= 2, "the PFX carries the intermediate certificates too");
        Assert.Equal($"Bearer {FakeEntra.AccessToken}", fake.Authorization);

        // Same certificate again: nothing is uploaded.
        result = await Install(store, fake, bundle, target);
        Assert.Contains("already has this certificate", result, StringComparison.Ordinal);
        Assert.Single(fake.Patches);
    }

    [Fact]
    public async Task Installer_finds_apps_by_client_ID_and_refuses_certificates_that_do_not_cover_them()
    {
        var store = StoreWithCertificate();
        using var bundle = Bundle("other.example.test");
        var fake = new FakeEntra { ExternalUrl = "https://apps.example.test/", OnlyByAppId = true };
        var target = new TargetOptions { Type = TargetTypes.EntraAppProxy, Applications = [ProxyApp] };

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => Install(store, fake, bundle, target));

        Assert.Contains("does not cover apps.example.test", ex.Message, StringComparison.Ordinal);
        Assert.Contains(fake.Requests, r => r.Contains("applications(appId=", StringComparison.Ordinal));
        Assert.Empty(fake.Patches);
    }

    [Fact]
    public async Task Missing_permissions_and_default_domains_are_explained()
    {
        var store = StoreWithCertificate();
        using var bundle = Bundle("apps.example.test");
        var target = new TargetOptions { Type = TargetTypes.EntraAppProxy, Applications = [ProxyApp] };

        var denied = await Assert.ThrowsAsync<InvalidOperationException>(() => Install(store, new FakeEntra { Forbidden = true }, bundle, target));
        Assert.Contains("Application.ReadWrite.OwnedBy", denied.Message, StringComparison.Ordinal);

        var msappproxy = await Assert.ThrowsAsync<InvalidOperationException>(() => Install(store, new FakeEntra { ExternalUrl = "https://apps-contoso.msappproxy.net/" }, bundle, target));
        Assert.Contains("default domain", msappproxy.Message, StringComparison.Ordinal);

        var badSignIn = new FakeEntra { RejectSignIn = true };
        var signIn = await Assert.ThrowsAsync<EntraException>(() => Install(store, badSignIn, bundle, target));
        Assert.Contains("upload the agent's sign-in certificate", signIn.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_first_certificate_uploaded_by_hand_is_found_by_thumbprint_and_removed_after_renewal()
    {
        var store = NewStore();
        var first = store.Create(_clock.GetUtcNow());
        store.SaveState(new EntraCredentialState { Current = first });
        var manualKeyId = Guid.NewGuid();
        var fake = new FakeEntra { OwnKeys = { [Convert.ToBase64String(Convert.FromHexString(first))] = manualKeyId } };
        var connection = new EntraConnection(store, fake, _clock);

        _clock.Now = _clock.Now.Add(EntraCredentialStore.Lifetime - TimeSpan.FromDays(30));
        var done = await connection.RenewIfNeededAsync(Options, TestContext.Current.CancellationToken);
        Assert.DoesNotContain("cannot be removed", done, StringComparison.Ordinal);
        Assert.Equal(manualKeyId, store.LoadState().PreviousKeyId);

        using (await connection.ConnectAsync(Options, TestContext.Current.CancellationToken))
        {
        }

        Assert.Equal(manualKeyId, Assert.Single(fake.RemovedKeys));
    }

    [Fact]
    public async Task A_previous_certificate_Entra_does_not_remove_is_tried_again_every_day()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = NewStore();
        var first = store.Create(_clock.GetUtcNow());
        var firstKeyId = Guid.NewGuid();
        store.SaveState(new EntraCredentialState { Current = first, CurrentKeyId = firstKeyId });
        var fake = new FakeEntra { RefuseRemoval = true };
        var connection = new EntraConnection(store, fake, _clock);
        _clock.Now = _clock.Now.Add(EntraCredentialStore.Lifetime - TimeSpan.FromDays(30));
        Assert.NotNull(await connection.RenewIfNeededAsync(Options, ct));

        // An hour later the renewal is finished without waiting for the next upload; Entra refuses.
        _clock.Now += TimeSpan.FromHours(1);
        var ex = await Assert.ThrowsAsync<EntraException>(() => connection.RenewIfNeededAsync(Options, ct));
        Assert.Contains(first, ex.Message, StringComparison.Ordinal);
        var state = store.LoadState();
        Assert.Null(state.Previous);
        Assert.Null(store.Load(first));
        Assert.Equal(firstKeyId, Assert.Single(state.KeysToRemove).KeyId);
        Assert.Contains("could not be removed", EntraText.SignInStatus(store), StringComparison.Ordinal);

        // The agent still works, and tries again only the day after.
        Assert.Equal(1, fake.RemovalAttempts);
        using (await connection.ConnectAsync(Options, ct))
        {
        }

        Assert.Null(await connection.RenewIfNeededAsync(Options, ct));
        Assert.Equal(1, fake.RemovalAttempts);

        fake.RefuseRemoval = false;
        _clock.Now += TimeSpan.FromDays(1);
        Assert.NotNull(await connection.RenewIfNeededAsync(Options, ct));
        Assert.Equal(firstKeyId, Assert.Single(fake.RemovedKeys));
        state = store.LoadState();
        Assert.Empty(state.KeysToRemove);
        Assert.Null(state.LastRemovalError);
        _clock.Now += TimeSpan.FromDays(1);
        Assert.Null(await connection.RenewIfNeededAsync(Options, ct));
    }

    [Fact]
    public async Task A_previous_certificate_deleted_by_hand_is_not_tried_again()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = NewStore();
        var first = store.Create(_clock.GetUtcNow());
        store.SaveState(new EntraCredentialState { Current = first, KeysToRemove = [new EntraKeyToRemove(Guid.NewGuid(), "AB", null)] });
        // The app registration can be read and has other keys only.
        var fake = new FakeEntra { RefuseRemoval = true, OwnKeys = { ["AAAA"] = Guid.NewGuid() } };
        Assert.NotNull(await new EntraConnection(store, fake, _clock).RenewIfNeededAsync(Options, ct));
        Assert.Empty(store.LoadState().KeysToRemove);
    }

    [Fact]
    public async Task When_the_first_certificate_cannot_be_found_the_renewal_says_to_remove_it_by_hand()
    {
        var store = NewStore();
        var first = store.Create(_clock.GetUtcNow());
        store.SaveState(new EntraCredentialState { Current = first });
        var connection = new EntraConnection(store, new FakeEntra(), _clock);

        _clock.Now = _clock.Now.Add(EntraCredentialStore.Lifetime - TimeSpan.FromDays(30));
        var done = await connection.RenewIfNeededAsync(Options, TestContext.Current.CancellationToken);
        Assert.Contains($"previous certificate {first} cannot be removed automatically", done, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sign_in_certificate_is_renewed_before_it_expires_and_the_old_one_removed()
    {
        var store = NewStore();
        var first = store.Create(_clock.GetUtcNow());
        var firstKeyId = Guid.NewGuid();
        store.SaveState(new EntraCredentialState { Current = first, CurrentKeyId = firstKeyId });
        var fake = new FakeEntra();
        var connection = new EntraConnection(store, fake, _clock);

        Assert.Null(await connection.RenewIfNeededAsync(Options, TestContext.Current.CancellationToken));

        _clock.Now = _clock.Now.Add(EntraCredentialStore.Lifetime - TimeSpan.FromDays(30));
        var done = await connection.RenewIfNeededAsync(Options, TestContext.Current.CancellationToken);

        Assert.NotNull(done);
        var state = store.LoadState();
        Assert.NotEqual(first, state.Current);
        Assert.Equal(first, state.Previous);
        Assert.Equal(FakeEntra.NewKeyId, state.CurrentKeyId);
        var added = Assert.Single(fake.AddedKeys);
        Assert.Equal("AsymmetricX509Cert", added["keyCredential"]!["type"]!.GetValue<string>());
        Assert.Equal(state.Current, X509CertificateLoader.LoadCertificate(Convert.FromBase64String(added["keyCredential"]!["key"]!.GetValue<string>())).Thumbprint);
        Assert.False(string.IsNullOrEmpty(added["proof"]!.GetValue<string>()));
        Assert.True(File.Exists(store.PublicCertificatePath));

        // Tried once a day at most.
        Assert.Null(await connection.RenewIfNeededAsync(Options, TestContext.Current.CancellationToken));

        // The next sign-in uses the new certificate and removes the old one, in Entra and here.
        using (await connection.ConnectAsync(Options, TestContext.Current.CancellationToken))
        {
        }

        Assert.Equal(firstKeyId, Assert.Single(fake.RemovedKeys));
        state = store.LoadState();
        Assert.Null(state.Previous);
        Assert.Null(store.Load(first));
    }

    [Fact]
    public async Task Previous_certificate_is_used_while_Entra_does_not_accept_the_new_one_yet()
    {
        var store = NewStore();
        var old = store.Create(_clock.GetUtcNow());
        var next = store.Create(_clock.GetUtcNow());
        store.SaveState(new EntraCredentialState { Current = next, Previous = old });
        var fake = new FakeEntra();
        using (var oldCert = store.Load(old)!)
        {
            fake.AcceptedX5t = EntraClient.Base64Url(SHA256.HashData(oldCert.RawData));
        }


        using var client = await new EntraConnection(store, fake, _clock).ConnectAsync(Options, TestContext.Current.CancellationToken);

        Assert.Equal(old, client.SignInCertificate.Thumbprint);
        Assert.Equal(old, store.LoadState().Previous);
    }

    [Fact]
    public void Configuration_needs_the_connection_and_valid_application_IDs()
    {
        var registry = InstallerRegistry.CreateDefault(new CommandRunner(Microsoft.Extensions.Logging.Abstractions.NullLogger<CommandRunner>.Instance));
        var options = new AgentOptions
        {
            ServerUrl = "https://easycert.test:8443",
            CaFingerprint = "sha256:" + new string('a', 64),
            Certificates =
            {
                ["apps"] = [new TargetOptions { Type = TargetTypes.EntraAppProxy, Applications = [ProxyApp, "not-an-id"] }],
                ["none"] = [new TargetOptions { Type = TargetTypes.EntraAppProxy }],
            },
        };

        var problems = registry.Validate(options);
        Assert.Contains(problems, p => p.Contains("Agent:Entra", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("apps #1:", StringComparison.Ordinal) && p.Contains("not-an-id", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("none #1:", StringComparison.Ordinal) && p.Contains("at least one", StringComparison.Ordinal));

        options.Entra = Options;
        Assert.DoesNotContain(registry.Validate(options), p => p.Contains("Agent:Entra", StringComparison.Ordinal));
    }

    [Fact]
    public void Connection_and_destinations_are_saved_in_the_configuration_file()
    {
        var path = Path.Combine(_state, "agentsettings.json");
        var config = ConfigFile.Load(path);
        config.SetEntra(Options);
        config.SetTargets("apps", [new TargetOptions { Type = TargetTypes.EntraAppProxy, Applications = [ProxyApp] }]);
        config.SetTargets("web", [new TargetOptions { Type = TargetTypes.Folder, Directory = _state }]);
        config.Save();

        var text = File.ReadAllText(path);
        Assert.DoesNotContain("IsConfigured", text, StringComparison.Ordinal);
        var reloaded = ConfigFile.Load(path).Options;
        Assert.Equal(Object, reloaded.Entra!.ObjectId);
        Assert.Equal(ProxyApp, Assert.Single(Assert.Single(reloaded.TargetsFor("apps")).Applications));
        Assert.Empty(Assert.Single(reloaded.TargetsFor("web")).Applications);
        Assert.Equal("Entra application proxy (beta): 1 app(s)", TargetText.Describe(reloaded.TargetsFor("apps")[0]));

        var again = ConfigFile.Load(path);
        again.SetEntra(null);
        again.Save();
        Assert.Null(ConfigFile.Load(path).Options.Entra);
    }

    [Fact]
    public void Command_help_covers_executables_batch_files_and_PowerShell()
    {
        foreach (var expected in new[] { "cmd.exe /c", "powershell.exe", "-File", "pwsh.exe", "{thumbprint}", "/bin/bash", "exit code 0" })
        {
            Assert.Contains(expected, TargetText.CommandHelp, StringComparison.Ordinal);
        }
    }

    private async Task<string> Install(EntraCredentialStore store, FakeEntra fake, CertificateBundle bundle, TargetOptions target)
    {
        var agent = new AgentOptions { StateDirectory = _state, Entra = Options };
        var grant = new CertificateGrant(Guid.NewGuid(), Guid.NewGuid(), "apps", bundle.ThumbprintSha1, ["apps.example.test"], DateTimeOffset.UtcNow.AddDays(90));
        var material = new CertificateMaterial(grant.GrantId, grant.CertificateId, bundle.ThumbprintSha1, bundle.FullChainPem, bundle.PrivateKeyPem, [], DateTimeOffset.UtcNow.AddDays(90));
        var installer = new EntraAppProxyInstaller(_ => new EntraConnection(store, fake, _clock));
        return await installer.InstallAsync(new InstallContext(target, grant, material, bundle, agent), TestContext.Current.CancellationToken);
    }

    private static CertificateBundle Bundle(string name)
    {
        var (chain, key) = TestCerts.CreateChain(RsaKeyAlgorithm.Rsa2048, name);
        return CertificateBundle.FromPem(chain, key);
    }

    private static (JsonNode Header, JsonNode Claims) Verify(string jwt, RSA key, RSASignaturePadding padding)
    {
        var parts = jwt.Split('.');
        Assert.Equal(3, parts.Length);
        Assert.DoesNotContain('=', jwt);
        var signed = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
        Assert.True(key.VerifyData(signed, FromBase64Url(parts[2]), HashAlgorithmName.SHA256, padding), "signature");
        return (JsonNode.Parse(FromBase64Url(parts[0]))!, JsonNode.Parse(FromBase64Url(parts[1]))!);
    }

    private static byte[] FromBase64Url(string s)
    {
        s = s.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s + new string('=', (4 - (s.Length % 4)) % 4));
    }

    private sealed class FakeClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;

        public override DateTimeOffset GetUtcNow() => Now;
    }

    /// <summary>login.microsoftonline.com and graph.microsoft.com, as far as the agent uses them.</summary>
    private sealed class FakeEntra : HttpMessageHandler
    {
        public const string AccessToken = "fake-access-token";
        public static readonly Guid NewKeyId = Guid.Parse("99999999-8888-7777-6666-555555555555");

        public string? ExternalUrl { get; set; } = "https://apps.example.test/";
        public string? Thumbprint { get; set; }
        public bool OnlyByAppId { get; set; }
        public bool Forbidden { get; set; }
        public bool RejectSignIn { get; set; }
        /// <summary>When set: only the certificate with this x5t#S256 may sign in.</summary>
        public string? AcceptedX5t { get; set; }

        public List<string> Requests { get; } = [];
        public List<JsonNode> Patches { get; } = [];
        public List<JsonNode> AddedKeys { get; } = [];
        public List<Guid> RemovedKeys { get; } = [];
        public bool RefuseRemoval { get; set; }
        public int RemovalAttempts { get; private set; }
        /// <summary>Keys on the agent's own app registration: customKeyIdentifier (base64 thumbprint) to key ID.</summary>
        public Dictionary<string, Guid> OwnKeys { get; } = [];
        public string? Authorization { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = Uri.UnescapeDataString(request.RequestUri!.ToString());
            Requests.Add($"{request.Method} {url}");
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);

            if (request.RequestUri.Host == EntraClient.LoginHost)
            {
                Assert.Equal($"/{Tenant}/oauth2/v2.0/token", request.RequestUri.AbsolutePath);
                var form = body.Split('&').Select(p => p.Split('=')).ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1].Replace('+', ' ')));
                Assert.Equal("client_credentials", form["grant_type"]);
                Assert.Equal(Client, form["client_id"]);
                Assert.Equal("https://graph.microsoft.com/.default", form["scope"]);
                var header = JsonNode.Parse(FromBase64Url(form["client_assertion"].Split('.')[0]))!;
                var signedWith = header["x5t#S256"]!.GetValue<string>();
                var rejected = RejectSignIn || (AcceptedX5t is not null && signedWith != AcceptedX5t);
                return rejected
                    ? Json(HttpStatusCode.Unauthorized, new JsonObject { ["error"] = "invalid_client", ["error_description"] = "AADSTS700027: The certificate with identifier used to sign the client assertion is not registered on application." })
                    : Json(HttpStatusCode.OK, new JsonObject { ["token_type"] = "Bearer", ["expires_in"] = 3599, ["access_token"] = AccessToken });
            }

            Assert.Equal(EntraClient.GraphHost, request.RequestUri.Host);
            Authorization = request.Headers.Authorization?.ToString();
            if (Forbidden)
            {
                return Json(HttpStatusCode.Forbidden, new JsonObject { ["error"] = new JsonObject { ["code"] = "Authorization_RequestDenied", ["message"] = "Insufficient privileges to complete the operation." } });
            }

            if (url.Contains("/addKey", StringComparison.Ordinal))
            {
                AddedKeys.Add(JsonNode.Parse(body)!);
                return Json(HttpStatusCode.OK, new JsonObject { ["keyId"] = NewKeyId.ToString(), ["type"] = "AsymmetricX509Cert", ["usage"] = "Verify" });
            }

            if (url.Contains("/removeKey", StringComparison.Ordinal))
            {
                RemovalAttempts++;
                if (RefuseRemoval)
                {
                    return Json(HttpStatusCode.Forbidden, new JsonObject { ["error"] = new JsonObject { ["code"] = "Authorization_RequestDenied", ["message"] = "Insufficient privileges to complete the operation." } });
                }

                RemovedKeys.Add(Guid.Parse(JsonNode.Parse(body)!["keyId"]!.GetValue<string>()));
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }

            if (request.Method == HttpMethod.Get && url.Contains($"/v1.0/applications/{Object}?$select=keyCredentials", StringComparison.Ordinal))
            {
                if (OwnKeys.Count == 0)
                {
                    return Json(HttpStatusCode.Forbidden, new JsonObject { ["error"] = new JsonObject { ["code"] = "Authorization_RequestDenied", ["message"] = "Insufficient privileges to complete the operation." } });
                }

                var keys = new JsonArray();
                foreach (var (custom, keyId) in OwnKeys)
                {
                    keys.Add(new JsonObject { ["customKeyIdentifier"] = custom, ["keyId"] = keyId.ToString(), ["type"] = "AsymmetricX509Cert" });
                }

                return Json(HttpStatusCode.OK, new JsonObject { ["keyCredentials"] = keys });
            }

            if (request.Method == HttpMethod.Patch)
            {
                Assert.EndsWith($"/beta/applications/{ProxyApp}", url, StringComparison.Ordinal);
                var patch = JsonNode.Parse(body)!;
                Patches.Add(patch);
                var pfx = Convert.FromBase64String(patch["onPremisesPublishing"]!["verifiedCustomDomainKeyCredential"]!["value"]!.GetValue<string>());
                var password = patch["onPremisesPublishing"]!["verifiedCustomDomainPasswordCredential"]!["value"]!.GetValue<string>();
                Thumbprint = X509CertificateLoader.LoadPkcs12Collection(pfx, password, X509KeyStorageFlags.EphemeralKeySet).First(c => c.HasPrivateKey).Thumbprint;
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }

            var byObjectId = url.Contains($"/beta/applications/{ProxyApp}?", StringComparison.Ordinal);
            var byAppId = url.Contains($"/beta/applications(appId='{ProxyApp}')?", StringComparison.Ordinal);
            if ((byObjectId && !OnlyByAppId) || byAppId)
            {
                Assert.Contains("$select=id,displayName,onPremisesPublishing", url, StringComparison.Ordinal);
                return Json(HttpStatusCode.OK, new JsonObject
                {
                    ["id"] = ProxyApp,
                    ["displayName"] = "Intranet",
                    ["onPremisesPublishing"] = new JsonObject
                    {
                        ["externalUrl"] = ExternalUrl,
                        ["verifiedCustomDomainCertificatesMetadata"] = Thumbprint is null ? null : new JsonObject { ["thumbprint"] = Thumbprint, ["expiryDate"] = "2031-01-01T00:00:00Z" },
                    },
                });
            }

            return Json(HttpStatusCode.NotFound, new JsonObject { ["error"] = new JsonObject { ["code"] = "Request_ResourceNotFound", ["message"] = "Resource does not exist." } });
        }

        private static HttpResponseMessage Json(HttpStatusCode status, JsonNode body)
            => new(status) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };
    }
}
