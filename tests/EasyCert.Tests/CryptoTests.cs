using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EasyCert.Crypto;

namespace EasyCert.Tests;

public class CryptoTests
{
    [Fact]
    public void Default_algorithm_is_ecdsa_p384()
    {
        var alg = KeyAlgorithms.Default.DefaultAlgorithm;
        Assert.Equal("ecdsa-p384", alg.Id);
        using var key = alg.Generate();
        Assert.Equal(384, key.KeySize);
        Assert.Equal("ES384", alg.JwsAlgorithm);
    }

    [Fact]
    public void Csr_contains_all_names_as_san()
    {
        var alg = EcdsaKeyAlgorithm.P384;
        using var key = alg.Generate();
        var der = CsrBuilder.Build(alg, key, ["www.example.test", "*.example.test"]);
        var parsed = CertificateRequest.LoadSigningRequest(der, HashAlgorithmName.SHA384, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        Assert.Equal("CN=www.example.test", parsed.SubjectName.Name);
        var san = parsed.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Equal(["www.example.test", "*.example.test"], san.EnumerateDnsNames().ToArray());
    }

    [Theory]
    [InlineData("ecdsa-p384")]
    [InlineData("ecdsa-p256")]
    [InlineData("rsa-2048")]
    public void Bundle_roundtrips_pem_and_pkcs12(string algorithmId)
    {
        var (chainPem, keyPem) = TestCerts.CreateChain(KeyAlgorithms.Default.Get(algorithmId), "app.example.test");
        using var bundle = CertificateBundle.FromPem(chainPem, keyPem);
        Assert.Single(bundle.Chain);
        Assert.Contains("BEGIN PRIVATE KEY", bundle.PrivateKeyPem, StringComparison.Ordinal);

        var pfx = bundle.ToPkcs12("s3cret-pass");
        var loaded = X509CertificateLoader.LoadPkcs12Collection(pfx, "s3cret-pass");
        Assert.Equal(2, loaded.Count);
        Assert.Contains(loaded, c => c.HasPrivateKey && c.Thumbprint == bundle.ThumbprintSha1);
    }

    [Fact]
    public void Bundle_rejects_mismatched_key()
    {
        var (chainPem, _) = TestCerts.CreateChain(EcdsaKeyAlgorithm.P384, "a.example.test");
        using var other = EcdsaKeyAlgorithm.P384.Generate();
        Assert.Throws<CryptographicException>(() => CertificateBundle.FromPem(chainPem, other.ExportPkcs8PrivateKeyPem()));
    }

    [Fact]
    public void Detect_finds_profile_from_key()
    {
        using var key = RsaKeyAlgorithm.Rsa3072.Generate();
        Assert.Equal("rsa-3072", KeyAlgorithms.Default.Detect(key).Id);
    }
}
