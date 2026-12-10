using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EasyCert.Crypto;

namespace EasyCert.Tests;

internal static class TestCerts
{
    /// <summary>Creates a throw-away root CA, intermediate-less leaf, returning (leaf + root PEM, leaf key PEM).</summary>
    public static (string ChainPem, string KeyPem) CreateChain(IKeyAlgorithm algorithm, string dnsName, TimeSpan? lifetime = null)
    {
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var caReq = new CertificateRequest("CN=EasyCert Test Root", caKey, HashAlgorithmName.SHA384);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var ca = caReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

        using var key = algorithm.Generate();
        var req = algorithm.CreateRequest(new X500DistinguishedName($"CN={dnsName}"), key);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(dnsName);
        req.CertificateExtensions.Add(san.Build());
        var notAfter = DateTimeOffset.UtcNow + (lifetime ?? TimeSpan.FromDays(90));
        using var leaf = req.Create(ca.SubjectName, X509SignatureGenerator.CreateForECDsa(caKey), DateTimeOffset.UtcNow.AddMinutes(-5), notAfter, RandomNumberGenerator.GetBytes(12));
        return (leaf.ExportCertificatePem() + "\n" + ca.ExportCertificatePem() + "\n", key.ExportPkcs8PrivateKeyPem());
    }
}
