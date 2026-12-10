using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace EasyCert.Crypto;

public static class CsrBuilder
{
    /// <summary>Builds a DER-encoded CSR for the given DNS names (the first becomes the CN).</summary>
    public static byte[] Build(IKeyAlgorithm algorithm, AsymmetricAlgorithm key, IReadOnlyList<string> dnsNames)
    {
        if (dnsNames.Count == 0)
        {
            throw new ArgumentException("At least one DNS name is required.", nameof(dnsNames));
        }

        var cn = dnsNames[0];
        var request = algorithm.CreateRequest(new X500DistinguishedName($"CN={cn.Replace(",", string.Empty, StringComparison.Ordinal)}"), key);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var name in dnsNames)
        {
            san.AddDnsName(name);
        }

        request.CertificateExtensions.Add(san.Build());
        return request.CreateSigningRequest();
    }
}
