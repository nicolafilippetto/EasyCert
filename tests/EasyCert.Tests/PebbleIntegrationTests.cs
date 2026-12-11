using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using EasyCert.Acme;
using EasyCert.Crypto;

namespace EasyCert.Tests;

[Collection(PebbleCollection.Name)]
public class PebbleIntegrationTests(PebbleFixture pebble)
{
    [Fact]
    public async Task Issues_certificate_with_dns01_including_wildcard()
    {
        pebble.EnsureAvailable();
        using var http = pebble.CreateAcmeHttpClient();
        using var key = AccountKey.Generate();
        var client = new AcmeClient(http, pebble.DirectoryUrl, key) { PollInterval = TimeSpan.FromMilliseconds(250) };
        await client.RegisterAccountAsync(["admin@example.test"], termsOfServiceAgreed: true, ct: TestContext.Current.CancellationToken);

        var solver = new ChallTestSrvSolver(pebble.ChallSrv);
        var issuer = new CertificateIssuer(client, solver);
        var issued = await issuer.IssueAsync(["pebble.example.test", "*.pebble.example.test"], KeyAlgorithms.Default.DefaultAlgorithm, TestContext.Current.CancellationToken);

        using var bundle = CertificateBundle.FromPem(issued.FullChainPem, issued.PrivateKeyPem);
        var san = bundle.Leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Equal(["*.pebble.example.test", "pebble.example.test"], san.EnumerateDnsNames().Order().ToArray());
        Assert.Equal("ecdsa-p384", issued.KeyAlgorithmId);
        Assert.NotEmpty(bundle.Chain);
        Assert.Equal(2, solver.Presented.Count);
    }

    [Fact]
    public async Task Registers_account_with_external_account_binding()
    {
        pebble.EnsureAvailable();
        using var http = pebble.CreateAcmeHttpClient();
        using var key = AccountKey.Generate(EcdsaKeyAlgorithm.P256);
        var client = new AcmeClient(http, pebble.EabDirectoryUrl, key);
        var eab = new ExternalAccountBinding(PebbleFixture.EabCredentials.Kid, PebbleFixture.EabCredentials.Key);
        var url = await client.RegisterAccountAsync([], true, eab, TestContext.Current.CancellationToken);
        Assert.NotNull(url);

        var issued = await new CertificateIssuer(client, new ChallTestSrvSolver(pebble.ChallSrv))
            .IssueAsync(["eab.example.test"], EcdsaKeyAlgorithm.P384, TestContext.Current.CancellationToken);
        Assert.Contains("BEGIN CERTIFICATE", issued.FullChainPem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Account_contact_can_be_changed_and_removed()
    {
        pebble.EnsureAvailable();
        using var http = pebble.CreateAcmeHttpClient();
        using var key = AccountKey.Generate();
        var client = new AcmeClient(http, pebble.DirectoryUrl, key);
        await client.RegisterAccountAsync(["old@example.test"], true, ct: TestContext.Current.CancellationToken);
        await client.UpdateContactAsync(["new@example.test"], TestContext.Current.CancellationToken);
        await client.UpdateContactAsync([], TestContext.Current.CancellationToken);

        var unregistered = new AcmeClient(http, pebble.DirectoryUrl, key);
        await Assert.ThrowsAsync<AcmeException>(() => unregistered.UpdateContactAsync(["x@example.test"], TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Account_registration_without_eab_fails_when_required()
    {
        pebble.EnsureAvailable();
        using var http = pebble.CreateAcmeHttpClient();
        using var key = AccountKey.Generate();
        var client = new AcmeClient(http, pebble.EabDirectoryUrl, key);
        var ex = await Assert.ThrowsAsync<AcmeException>(() => client.RegisterAccountAsync([], true, ct: TestContext.Current.CancellationToken));
        Assert.Contains("External Account Binding", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Delegation_checker_detects_ok_missing_and_wrong_cname()
    {
        pebble.EnsureAvailable();
        var ct = TestContext.Current.CancellationToken;
        var checker = new DnsDelegationChecker([IpEndPoints.ChallSrvDns]);
        (await pebble.ChallSrv.PostAsJsonAsync("set-cname", new { host = "_acme-challenge.good.example.test.", target = "abc.auth.example.net." }, ct)).EnsureSuccessStatusCode();
        (await pebble.ChallSrv.PostAsJsonAsync("set-cname", new { host = "_acme-challenge.bad.example.test.", target = "other.example.net." }, ct)).EnsureSuccessStatusCode();

        Assert.Equal(DelegationStatus.Ok, (await checker.CheckAsync("*.good.example.test", "abc.auth.example.net", ct)).Status);
        Assert.Equal(DelegationStatus.WrongTarget, (await checker.CheckAsync("bad.example.test", "abc.auth.example.net", ct)).Status);
        Assert.Equal(DelegationStatus.Missing, (await checker.CheckAsync("none.example.test", "abc.auth.example.net", ct)).Status);
    }
}
