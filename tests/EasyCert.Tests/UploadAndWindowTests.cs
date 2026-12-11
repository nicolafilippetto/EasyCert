using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using EasyCert.Agent;
using EasyCert.Contracts;
using EasyCert.Crypto;

namespace EasyCert.Tests;

/// <summary>Certificates obtained elsewhere (upload) and the agent's installation window.</summary>
public class UploadAndWindowTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    /// <summary>A root, an intermediate and a leaf for <paramref name="dnsName"/>; the leaf key is RSA 2048.</summary>
    private sealed class Pki : IDisposable
    {
        public Pki(string dnsName = "www.example.test", bool serverAuth = true, TimeSpan? lifetime = null, int rsaBits = 2048)
        {
            using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var rootReq = new CertificateRequest("CN=Upload Test Root", rootKey, HashAlgorithmName.SHA384);
            rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
            Root = rootReq.CreateSelfSigned(Now.AddDays(-2), Now.AddYears(2));

            using var midKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var midReq = new CertificateRequest("CN=Upload Test Intermediate", midKey, HashAlgorithmName.SHA256);
            midReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            midReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(midReq.PublicKey, false));
            midReq.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Root, true, false));
            using (var midPublic = midReq.Create(Root, Now.AddDays(-1), Now.AddYears(1), RandomNumberGenerator.GetBytes(8)))
            {
                Intermediate = midPublic.CopyWithPrivateKey(midKey);
            }

            Key = RSA.Create(rsaBits);
            var leafReq = new CertificateRequest($"CN={dnsName}", Key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(dnsName);
            leafReq.CertificateExtensions.Add(san.Build());
            // Without serverAuth: a client certificate (no extended usage at all would mean "any use").
            leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(serverAuth ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2")], false));

            leafReq.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Intermediate, true, false));
            var notAfter = Now + (lifetime ?? TimeSpan.FromDays(90));
            var notBefore = notAfter < Now ? notAfter.AddDays(-30) : Now.AddMinutes(-5);
            using var signer = Intermediate.GetECDsaPrivateKey()!;
            Leaf = leafReq.Create(Intermediate.SubjectName, X509SignatureGenerator.CreateForECDsa(signer), notBefore, notAfter, RandomNumberGenerator.GetBytes(12));
        }

        public X509Certificate2 Root { get; }

        public X509Certificate2 Intermediate { get; }

        public X509Certificate2 Leaf { get; }

        public RSA Key { get; }

        public byte[] LeafPem => Encoding.ASCII.GetBytes(Leaf.ExportCertificatePem());

        public byte[] KeyPem => Encoding.ASCII.GetBytes(Key.ExportPkcs8PrivateKeyPem());

        public byte[] ChainPem(bool withRoot = false)
            => Encoding.ASCII.GetBytes((withRoot ? Root.ExportCertificatePem() + "\n" : "") + Intermediate.ExportCertificatePem());

        public byte[] Pfx(string password)
        {
            using var withKey = Leaf.CopyWithPrivateKey(Key);
            var collection = new X509Certificate2Collection { withKey, X509CertificateLoader.LoadCertificate(Intermediate.RawData), X509CertificateLoader.LoadCertificate(Root.RawData) };
            return collection.Export(X509ContentType.Pkcs12, password)!;
        }

        public void Dispose()
        {
            Root.Dispose();
            Intermediate.Dispose();
            Leaf.Dispose();
            Key.Dispose();
        }
    }

    [Fact]
    public void Imports_a_pfx_with_its_chain_and_leaves_out_the_root()
    {
        using var pki = new Pki();
        using var imported = CertificateImporter.Import(new CertificateFiles(Pfx: pki.Pfx("s3cret-pass"), PfxPassword: "s3cret-pass"), Now);
        Assert.Equal(pki.Leaf.Thumbprint, imported.Bundle.Leaf.Thumbprint);
        Assert.Equal(["www.example.test"], imported.DnsNames);
        Assert.Equal([pki.Intermediate.Thumbprint], imported.Bundle.Chain.Select(c => c.Thumbprint));
        Assert.DoesNotContain(imported.Warnings, w => w.Contains("incomplete", StringComparison.Ordinal));

        // Valid since a few minutes, whatever the machine's time zone (certificate times are local times).
        Assert.DoesNotContain(imported.Warnings, w => w.Contains("valid only from", StringComparison.Ordinal));
    }

    [Fact]
    public void A_wrong_pfx_password_is_refused()
    {
        using var pki = new Pki();
        var ex = Assert.Throws<ArgumentException>(() => CertificateImporter.Import(new CertificateFiles(Pfx: pki.Pfx("right-password"), PfxPassword: "wrong"), Now));
        Assert.Contains("password", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Imports_pem_files_in_any_order()
    {
        using var pki = new Pki();

        // Certificate file with the leaf after the intermediate, chain file with the root too.
        var certificate = Encoding.ASCII.GetBytes(pki.Intermediate.ExportCertificatePem() + "\n" + pki.Leaf.ExportCertificatePem());
        using var imported = CertificateImporter.Import(new CertificateFiles(Certificate: certificate, PrivateKey: pki.KeyPem, Chain: pki.ChainPem(withRoot: true)), Now);
        Assert.Equal(pki.Leaf.Thumbprint, imported.Bundle.Leaf.Thumbprint);
        Assert.Equal([pki.Intermediate.Thumbprint], imported.Bundle.Chain.Select(c => c.Thumbprint));
    }

    [Fact]
    public void Imports_der_certificate_and_encrypted_key()
    {
        using var pki = new Pki();
        var encrypted = pki.Key.ExportEncryptedPkcs8PrivateKeyPem("key-pass".AsSpan(), new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000));
        var files = new CertificateFiles(Certificate: pki.Leaf.RawData, PrivateKey: Encoding.ASCII.GetBytes(encrypted), Chain: pki.ChainPem());
        Assert.Throws<ArgumentException>(() => CertificateImporter.Import(files, Now));
        using var imported = CertificateImporter.Import(files with { KeyPassword = "key-pass" }, Now);
        Assert.Equal(pki.Leaf.Thumbprint, imported.Bundle.Leaf.Thumbprint);
    }

    [Fact]
    public void A_key_of_another_certificate_is_refused()
    {
        using var pki = new Pki();
        using var other = new Pki();
        Assert.Throws<ArgumentException>(() => CertificateImporter.Import(new CertificateFiles(Certificate: pki.LeafPem, PrivateKey: other.KeyPem), Now));
    }

    [Fact]
    public void Expired_and_weak_certificates_are_refused()
    {
        using var expired = new Pki(lifetime: TimeSpan.FromDays(-1));
        var ex = Assert.Throws<ArgumentException>(() => CertificateImporter.Import(new CertificateFiles(Certificate: expired.LeafPem, PrivateKey: expired.KeyPem), Now));
        Assert.Contains("expired", ex.Message, StringComparison.Ordinal);

        using var weak = new Pki(rsaBits: 1024);
        Assert.Throws<ArgumentException>(() => CertificateImporter.Import(new CertificateFiles(Certificate: weak.LeafPem, PrivateKey: weak.KeyPem), Now));
    }

    [Fact]
    public void Warns_about_a_missing_intermediate_and_a_missing_server_usage()
    {
        using var pki = new Pki(serverAuth: false);
        using var imported = CertificateImporter.Import(new CertificateFiles(Certificate: pki.LeafPem, PrivateKey: pki.KeyPem), Now);
        Assert.Contains(imported.Warnings, w => w.Contains("incomplete", StringComparison.Ordinal));
        Assert.Contains(imported.Warnings, w => w.Contains("Server Authentication", StringComparison.Ordinal));
    }

    [Fact]
    public void Requires_the_key_with_a_certificate()
    {
        using var pki = new Pki();
        Assert.Throws<ArgumentException>(() => CertificateImporter.Import(new CertificateFiles(Certificate: pki.LeafPem), Now));
        Assert.Throws<ArgumentException>(() => CertificateImporter.Import(new CertificateFiles(), Now));
        Assert.Throws<ArgumentException>(() => CertificateImporter.Import(new CertificateFiles(Certificate: new byte[CertificateImporter.MaxFileBytes + 1], PrivateKey: pki.KeyPem), Now));
    }

    [Theory]
    [InlineData("daily 03:00-05:00", "daily 03:00-05:00")]
    [InlineData("03:00-05:00", "daily 03:00-05:00")]
    [InlineData("mon-fri 22:00-23:30", "Mon-Fri 22:00-23:30")]
    [InlineData("Sat,Sun 1:00-6:00", "Sat,Sun 01:00-06:00")]
    [InlineData("Fri-Mon 23:00-02:00", "Mon,Fri-Sun 23:00-02:00")]
    [InlineData("Mon,Wed,Fri 12:00-13:00", "Mon,Wed,Fri 12:00-13:00")]
    public void Parses_and_formats_windows(string text, string expected)
        => Assert.Equal(expected, InstallWindow.Parse(text)!.ToString());

    [Theory]
    [InlineData("")]
    [InlineData("immediate")]
    [InlineData(" Immediate ")]
    public void No_window_means_immediate(string text) => Assert.Null(InstallWindow.Parse(text));

    [Theory]
    [InlineData("daily")]
    [InlineData("daily 03:00")]
    [InlineData("Xyz 03:00-04:00")]
    [InlineData("daily 03:00-03:00")]
    [InlineData("daily 25:00-26:00")]
    [InlineData("Mon Tue 03:00-04:00")]
    public void Invalid_windows_are_refused(string text) => Assert.Throws<FormatException>(() => InstallWindow.Parse(text));

    [Fact]
    public void Window_open_and_next_opening()
    {
        // 2026-12-07 is a Monday.
        var w = InstallWindow.Parse("Mon-Fri 22:00-23:30")!;
        var monday = new DateTime(2026, 12, 7);
        Assert.False(w.IsOpen(monday.AddHours(21)));
        Assert.True(w.IsOpen(monday.AddHours(22)));
        Assert.False(w.IsOpen(monday.AddHours(23.5)));
        Assert.Equal(monday.AddHours(22), w.NextOpen(monday.AddHours(10)));
        Assert.Equal(monday.AddHours(22.5), w.NextOpen(monday.AddHours(22.5)));
        Assert.Equal(monday.AddDays(1).AddHours(22), w.NextOpen(monday.AddHours(23.75)));

        // Friday night: the next window is on Monday.
        Assert.Equal(monday.AddDays(7).AddHours(22), w.NextOpen(monday.AddDays(4).AddHours(23.75)));
    }

    [Fact]
    public void A_window_crossing_midnight_belongs_to_its_start_day()
    {
        var w = InstallWindow.Parse("Sun 23:00-02:00")!;
        var sunday = new DateTime(2026, 12, 13);
        Assert.True(w.IsOpen(sunday.AddHours(23.5)));
        Assert.True(w.IsOpen(sunday.AddDays(1).AddHours(1)));
        Assert.False(w.IsOpen(sunday.AddDays(1).AddHours(2)));
        Assert.False(w.IsOpen(sunday.AddHours(1)));
        Assert.Equal(sunday.AddHours(23), w.NextOpen(sunday.AddHours(3)));
    }

    private static CertificateGrant Grant(string thumbprint = "NEW", DateTimeOffset? installNow = null)
        => new(Guid.NewGuid(), Guid.NewGuid(), "www.example.test", thumbprint, ["www.example.test"], Now.AddDays(90), installNow);

    private static GrantState Installed(DateTimeOffset? installedNotAfter = null) => new()
    {
        CertificateName = "www.example.test",
        Thumbprint = "OLD",
        InstalledThumbprint = "OLD",
        InstalledConfigHash = "H",
        InstalledNotAfter = installedNotAfter ?? Now.AddDays(20),
        LastSuccess = true,
        LastAttemptAt = Now.AddDays(-60),
    };

    private static AgentOptions Options(string? window, string? own = null)
    {
        var options = new AgentOptions { InstallWindow = window };
        if (own is not null)
        {
            options.InstallWindows["WWW.example.test"] = own;
        }

        return options;
    }

    /// <summary>A window that is closed now, opening in about 12 hours (UTC is used as the local zone).</summary>
    private static string ClosedWindow()
    {
        var from = Now.UtcDateTime.AddHours(12);
        return $"daily {from:HH}:00-{from.AddHours(1):HH}:00";
    }

    private static string OpenWindow()
    {
        var from = Now.UtcDateTime.AddHours(-1);
        return $"daily {from:HH}:00-{from.AddHours(3):HH}:00";
    }

    [Fact]
    public void Without_a_window_new_versions_install_at_once()
        => Assert.Equal(AgentWorker.Decision.Install, AgentWorker.Decide(Installed(), Grant(), "H", Options(null), Now, TimeZoneInfo.Utc).Decision);

    [Fact]
    public void Up_to_date_when_the_current_version_is_installed()
        => Assert.Equal(AgentWorker.Decision.UpToDate, AgentWorker.Decide(Installed(), Grant("OLD"), "H", Options(ClosedWindow()), Now, TimeZoneInfo.Utc).Decision);

    [Fact]
    public void A_new_version_waits_for_the_window()
    {
        var (decision, opens, _) = AgentWorker.Decide(Installed(), Grant(), "H", Options(ClosedWindow()), Now, TimeZoneInfo.Utc);
        Assert.Equal(AgentWorker.Decision.Wait, decision);
        Assert.NotNull(opens);
        Assert.InRange(opens!.Value - Now, TimeSpan.FromHours(10), TimeSpan.FromHours(13));

        Assert.Equal(AgentWorker.Decision.Install, AgentWorker.Decide(Installed(), Grant(), "H", Options(OpenWindow()), Now, TimeZoneInfo.Utc).Decision);
    }

    [Fact]
    public void The_certificate_setting_overrides_the_server_window()
    {
        Assert.Equal(AgentWorker.Decision.Install, AgentWorker.Decide(Installed(), Grant(), "H", Options(ClosedWindow(), InstallWindow.Immediate), Now, TimeZoneInfo.Utc).Decision);
        Assert.Equal(AgentWorker.Decision.Wait, AgentWorker.Decide(Installed(), Grant(), "H", Options(null, ClosedWindow()), Now, TimeZoneInfo.Utc).Decision);
    }

    [Fact]
    public void First_installation_and_local_changes_do_not_wait()
    {
        var fresh = new GrantState { CertificateName = "www.example.test" };
        Assert.Equal(AgentWorker.Decision.Install, AgentWorker.Decide(fresh, Grant(), "H", Options(ClosedWindow()), Now, TimeZoneInfo.Utc).Decision);
        Assert.Equal(AgentWorker.Decision.Install, AgentWorker.Decide(Installed(), Grant(), "CHANGED", Options(ClosedWindow()), Now, TimeZoneInfo.Utc).Decision);
    }

    [Fact]
    public void Install_now_from_the_portal_skips_the_window_once()
    {
        var requested = Now.AddMinutes(-2);
        var state = Installed();
        var (decision, _, installNow) = AgentWorker.Decide(state, Grant(installNow: requested), "H", Options(ClosedWindow()), Now, TimeZoneInfo.Utc);
        Assert.Equal(AgentWorker.Decision.Install, decision);
        Assert.True(installNow);

        // Once answered, the same request does not bypass the window again.
        state.HandledInstallNowAt = requested;
        Assert.Equal(AgentWorker.Decision.Wait, AgentWorker.Decide(state, Grant(installNow: requested), "H", Options(ClosedWindow()), Now, TimeZoneInfo.Utc).Decision);
    }

    [Fact]
    public void A_certificate_about_to_expire_does_not_wait()
        => Assert.Equal(AgentWorker.Decision.Install, AgentWorker.Decide(Installed(Now.AddHours(3)), Grant(), "H", Options(ClosedWindow()), Now, TimeZoneInfo.Utc).Decision);

    [Fact]
    public void An_invalid_window_holds_new_versions_until_the_last_day()
    {
        Assert.Equal(AgentWorker.Decision.Wait, AgentWorker.Decide(Installed(), Grant(), "H", Options("whenever"), Now, TimeZoneInfo.Utc).Decision);
        Assert.Equal(AgentWorker.Decision.Install, AgentWorker.Decide(Installed(Now.AddHours(20)), Grant(), "H", Options("whenever"), Now, TimeZoneInfo.Utc).Decision);
    }

    [Fact]
    public void A_failed_attempt_is_retried_later_unless_install_now()
    {
        var state = Installed();
        state.LastSuccess = false;
        state.LastAttemptAt = Now.AddMinutes(-1);
        state.LastAttemptThumbprint = "NEW";
        state.LastAttemptConfigHash = "H";
        Assert.Equal(AgentWorker.Decision.RetryLater, AgentWorker.Decide(state, Grant(), "H", Options(null), Now, TimeZoneInfo.Utc).Decision);
        Assert.Equal(AgentWorker.Decision.Install, AgentWorker.Decide(state, Grant(installNow: Now), "H", Options(null), Now, TimeZoneInfo.Utc).Decision);
    }

    [Fact]
    public void Config_file_keeps_windows()
    {
        var dir = Directory.CreateTempSubdirectory("easycert-window").FullName;
        try
        {
            var path = Path.Combine(dir, "agentsettings.json");
            var config = ConfigFile.Load(path);
            config.SetInstallWindow(InstallWindow.Parse("Mon-Fri 22:00-23:30"));
            config.SetCertificateWindow("www.example.test", useServerWindow: false, null);
            config.SetCertificateWindow("mail.example.test", useServerWindow: false, InstallWindow.Parse("Sat 01:00-02:00"));
            config.Save();

            var options = ConfigFile.Load(path).Options;
            Assert.Equal("Mon-Fri 22:00-23:30", options.InstallWindow);
            Assert.Null(options.WindowFor("WWW.example.test"));
            Assert.Equal("Sat 01:00-02:00", options.WindowFor("mail.example.test")!.ToString());
            Assert.Equal("Mon-Fri 22:00-23:30", options.WindowFor("other.example.test")!.ToString());

            config = ConfigFile.Load(path);
            config.SetCertificateWindow("www.example.test", useServerWindow: true, null);
            config.SetCertificateWindow("mail.example.test", useServerWindow: true, null);
            config.SetInstallWindow(null);
            config.Save();
            options = ConfigFile.Load(path).Options;
            Assert.Null(options.InstallWindow);
            Assert.Empty(options.InstallWindows);
            Assert.DoesNotContain("InstallWindows", File.ReadAllText(path), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
