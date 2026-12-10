using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace EasyCert.Crypto;

public static class PemUtil
{
    public static string ExportPrivateKeyPem(AsymmetricAlgorithm key) => key.ExportPkcs8PrivateKeyPem();

    /// <summary>Loads any supported PKCS#8/SEC1/PKCS#1 private key from PEM.</summary>
    public static AsymmetricAlgorithm ImportPrivateKeyPem(string pem)
    {
        if (pem.Contains("BEGIN RSA PRIVATE KEY", StringComparison.Ordinal))
        {
            var rsa = RSA.Create();
            rsa.ImportFromPem(pem);
            return rsa;
        }

        if (pem.Contains("BEGIN EC PRIVATE KEY", StringComparison.Ordinal))
        {
            var ec = ECDsa.Create();
            ec.ImportFromPem(pem);
            return ec;
        }

        // PKCS#8: try EC first, then RSA.
        try
        {
            var ec = ECDsa.Create();
            ec.ImportFromPem(pem);
            return ec;
        }
        catch (CryptographicException)
        {
            var rsa = RSA.Create();
            rsa.ImportFromPem(pem);
            return rsa;
        }
    }

    public static string ToPem(X509Certificate2 cert) => cert.ExportCertificatePem();

    public static string ToPem(IEnumerable<X509Certificate2> certs)
    {
        var sb = new StringBuilder();
        foreach (var c in certs)
        {
            sb.Append(c.ExportCertificatePem()).Append('\n');
        }

        return sb.ToString();
    }

    /// <summary>Parses a PEM bundle (leaf first, then intermediates) into certificates.</summary>
    public static List<X509Certificate2> ParseChain(string pem)
    {
        var collection = new X509Certificate2Collection();
        collection.ImportFromPem(pem);
        return [.. collection];
    }
}
