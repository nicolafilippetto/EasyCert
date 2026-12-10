using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace EasyCert.Crypto;

/// <summary>
/// A certificate with its chain and private key, convertible to the formats that the different
/// installation targets need (PEM files, PKCS#12 for IIS/Windows/Tomcat, DER).
/// </summary>
public sealed class CertificateBundle : IDisposable
{
    private CertificateBundle(X509Certificate2 leaf, IReadOnlyList<X509Certificate2> chain, AsymmetricAlgorithm key)
    {
        Leaf = leaf;
        Chain = chain;
        PrivateKey = key;
    }

    public X509Certificate2 Leaf { get; }

    /// <summary>Intermediate certificates, excluding the leaf.</summary>
    public IReadOnlyList<X509Certificate2> Chain { get; }

    public AsymmetricAlgorithm PrivateKey { get; }

    public static CertificateBundle FromPem(string fullChainPem, string privateKeyPem)
    {
        var certs = PemUtil.ParseChain(fullChainPem);
        if (certs.Count == 0)
        {
            throw new CryptographicException("The certificate bundle does not contain any certificate.");
        }

        var key = PemUtil.ImportPrivateKeyPem(privateKeyPem);
        var leaf = certs[0];
        var bundle = new CertificateBundle(leaf, certs.Skip(1).ToList(), key);
        bundle.EnsureKeyMatches();
        return bundle;
    }

    public string LeafPem => Leaf.ExportCertificatePem() + "\n";

    public string ChainPem => PemUtil.ToPem(Chain);

    public string FullChainPem => LeafPem + ChainPem;

    public string PrivateKeyPem => PrivateKey.ExportPkcs8PrivateKeyPem() + "\n";

    public byte[] LeafDer => Leaf.RawData;

    /// <summary>Exports a PKCS#12 with the leaf, its private key and the intermediates.</summary>
    /// <param name="password">Password protecting the file; never empty in practice.</param>
    /// <param name="legacy">Use 3DES/SHA1 for systems that cannot read AES-protected PKCS#12 (e.g. Windows Server 2016).</param>
    public byte[] ToPkcs12(string password, bool legacy = false, string? friendlyName = null)
    {
        using var withKey = KeyAlgorithms.Default.Detect(PrivateKey).AttachPrivateKey(Leaf, PrivateKey);
        var collection = new X509Certificate2Collection { withKey };
        foreach (var c in Chain)
        {
            collection.Add(c);
        }

        if (friendlyName is not null && OperatingSystem.IsWindows())
        {
            withKey.FriendlyName = friendlyName;
        }

        var pbe = legacy
            ? Pkcs12ExportPbeParameters.Pkcs12TripleDesSha1
            : Pkcs12ExportPbeParameters.Pbes2Aes256Sha256;
        return collection.ExportPkcs12(pbe, password);
    }

    public string ThumbprintSha1 => Leaf.Thumbprint;

    private void EnsureKeyMatches()
    {
        var leafKey = (AsymmetricAlgorithm?)Leaf.GetECDsaPublicKey() ?? Leaf.GetRSAPublicKey()
            ?? throw new CryptographicException("Unsupported certificate public key.");
        using (leafKey)
        {
            var a = leafKey.ExportSubjectPublicKeyInfo();
            var b = PrivateKey.ExportSubjectPublicKeyInfo();
            if (!CryptographicOperations.FixedTimeEquals(a, b))
            {
                throw new CryptographicException("The private key does not match the certificate.");
            }
        }
    }

    public void Dispose()
    {
        Leaf.Dispose();
        foreach (var c in Chain)
        {
            c.Dispose();
        }

        PrivateKey.Dispose();
    }
}
