using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EasyCert.Contracts;
using EasyCert.Crypto;
using EasyCert.Web;
using EasyCert.Web.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace EasyCert.Tests;

public sealed class PortalCertificateTests : IDisposable
{
    private const string Host = "easycert.example.test";
    private readonly string _dir = Directory.CreateTempSubdirectory("easycert-portal-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private PortalCertificate Portal(string? coreName = null) => new(
        Options.Create(new WebOptions { DataDirectory = _dir, PublicHostname = Host, Tls = new PortalTlsOptions { CoreCertificateName = coreName } }),
        NullLogger<PortalCertificate>.Instance,
        Microsoft.AspNetCore.DataProtection.DataProtectionProvider.Create(new DirectoryInfo(Path.Combine(_dir, "keys"))));

    private static CertificateMaterial Material(string dnsName, TimeSpan? lifetime = null, Guid? id = null)
    {
        var (chain, key) = TestCerts.CreateChain(EcdsaKeyAlgorithm.P256, dnsName, lifetime);
        using var leaf = X509Certificate2.CreateFromPem(chain);
        return new CertificateMaterial(Guid.Empty, id ?? Guid.NewGuid(), leaf.Thumbprint, chain, key, [dnsName], leaf.NotAfter);
    }

    [Fact]
    public void Starts_self_signed_for_the_public_hostname()
    {
        var portal = Portal();
        Assert.Equal(PortalTlsSource.SelfSigned, portal.Status.Source);
        Assert.True(portal.Current.MatchesHostname(Host));
        // The private key is kept encrypted, never as a plain PEM file.
        Assert.True(File.Exists(Path.Combine(_dir, "portal-selfsigned.key.protected")));
        Assert.False(File.Exists(Path.Combine(_dir, "portal-selfsigned.key")));
        Assert.DoesNotContain("PRIVATE KEY", File.ReadAllText(Path.Combine(_dir, "portal-selfsigned.key.protected")), StringComparison.Ordinal);

        // The same self-signed certificate after a restart, so browsers that accepted it keep accepting it.
        Assert.Equal(portal.Current.Thumbprint, Portal().Current.Thumbprint);
    }

    [Fact]
    public void A_plain_key_from_an_earlier_version_is_encrypted_and_kept()
    {
        var first = Portal().Current.Thumbprint;
        File.Delete(Path.Combine(_dir, "portal-selfsigned.key.protected"));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var req = new CertificateRequest($"CN={Host}", key, HashAlgorithmName.SHA384);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(Host);
        req.CertificateExtensions.Add(san.Build());
        using var old = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));
        File.WriteAllText(Path.Combine(_dir, "portal-selfsigned.crt"), old.ExportCertificatePem());
        File.WriteAllText(Path.Combine(_dir, "portal-selfsigned.key"), key.ExportPkcs8PrivateKeyPem());

        Assert.Equal(old.Thumbprint, Portal().Current.Thumbprint);
        Assert.NotEqual(first, old.Thumbprint);
        Assert.False(File.Exists(Path.Combine(_dir, "portal-selfsigned.key")));
        Assert.True(File.Exists(Path.Combine(_dir, "portal-selfsigned.key.protected")));
        Assert.Equal(old.Thumbprint, Portal().Current.Thumbprint);
    }

    [Fact]
    public async Task A_working_certificate_is_used_and_remembered()
    {
        var portal = Portal();
        var material = Material(Host);
        Assert.Null(await portal.UseManagedAsync(material, "portal-cert", TestContext.Current.CancellationToken));
        Assert.Equal(material.Thumbprint, portal.Current.Thumbprint);
        Assert.Equal(PortalTlsSource.Managed, portal.Status.Source);
        Assert.Equal(material.CertificateId, portal.Status.CertificateId);

        // After a restart.
        var restarted = Portal();
        Assert.Equal(material.Thumbprint, restarted.Current.Thumbprint);
        Assert.Equal(PortalTlsSource.Managed, restarted.Status.Source);
        Assert.Equal(material.CertificateId, restarted.Choice?.CertificateId);
    }

    [Fact]
    public async Task A_wildcard_covers_the_portal_name()
    {
        var portal = Portal();
        Assert.Null(await portal.UseManagedAsync(Material("*.example.test"), "wildcard", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_certificate_for_another_name_is_refused_and_the_portal_stays_self_signed()
    {
        var portal = Portal();
        var before = portal.Current.Thumbprint;
        var problem = await portal.UseManagedAsync(Material("other.example.test"), "other", TestContext.Current.CancellationToken);
        Assert.Contains("does not cover", problem, StringComparison.Ordinal);
        Assert.Equal(before, portal.Current.Thumbprint);
        Assert.Equal(PortalTlsSource.SelfSigned, portal.Status.Source);
        Assert.Null(portal.Choice);
    }

    [Fact]
    public async Task A_certificate_whose_key_does_not_match_is_refused()
    {
        var portal = Portal();
        var good = Material(Host);
        var other = Material(Host);
        var problem = await portal.UseManagedAsync(good with { PrivateKeyPem = other.PrivateKeyPem }, "mismatch", TestContext.Current.CancellationToken);
        Assert.NotNull(problem);
        Assert.Equal(PortalTlsSource.SelfSigned, portal.Status.Source);
    }

    [Fact]
    public async Task Certificates_that_cannot_serve_tls_are_refused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={Host}", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(Host);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
        using var clientOnly = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        Assert.Contains("Server Authentication", await PortalCertificate.CheckAsync(clientOnly, Host, TestContext.Current.CancellationToken), StringComparison.Ordinal);

        using var publicOnly = X509CertificateLoader.LoadCertificate(clientOnly.RawData);
        Assert.Contains("no private key", await PortalCertificate.CheckAsync(publicOnly, Host, TestContext.Current.CancellationToken), StringComparison.Ordinal);

        var req2 = new CertificateRequest($"CN={Host}", key, HashAlgorithmName.SHA256);
        req2.CertificateExtensions.Add(san.Build());
        using var expired = req2.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddDays(-1));
        Assert.Contains("not valid now", await PortalCertificate.CheckAsync(expired, Host, TestContext.Current.CancellationToken), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Going_back_to_self_signed_is_remembered_over_the_configured_name()
    {
        var portal = Portal("portal");
        Assert.Null(await portal.UseManagedAsync(Material(Host), "portal", TestContext.Current.CancellationToken));
        portal.UseSelfSigned();
        Assert.Equal(PortalTlsSource.SelfSigned, portal.Status.Source);
        Assert.True(portal.Choice?.IsSelfSigned);
        Assert.False(File.Exists(Path.Combine(_dir, "portal-tls.crt")));

        var restarted = Portal("portal");
        Assert.Equal(PortalTlsSource.SelfSigned, restarted.Status.Source);
        Assert.Equal(portal.Current.Thumbprint, restarted.Current.Thumbprint);
    }

    [Fact]
    public async Task A_renewed_version_replaces_the_old_one_and_a_broken_one_does_not()
    {
        var portal = Portal();
        var id = Guid.NewGuid();
        var v1 = Material(Host, id: id);
        Assert.Null(await portal.UseManagedAsync(v1, "portal-cert", TestContext.Current.CancellationToken));

        var v2 = Material(Host, id: id);
        await portal.RefreshAsync(v2, "portal-cert", TestContext.Current.CancellationToken);
        Assert.Equal(v2.Thumbprint, portal.Current.Thumbprint);

        // A broken new version: v2 is still valid, so it stays, and the problem is shown.
        var broken = Material("other.example.test", id: id);
        await portal.RefreshAsync(broken, "portal-cert", TestContext.Current.CancellationToken);
        Assert.Equal(v2.Thumbprint, portal.Current.Thumbprint);
        Assert.Equal(PortalTlsSource.Managed, portal.Status.Source);
        Assert.NotNull(portal.Status.LastError);
    }
}
