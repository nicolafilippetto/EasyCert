using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace EasyCert.Crypto;

/// <summary>RSA profiles, kept for compatibility with legacy systems that cannot use ECDSA.</summary>
public sealed class RsaKeyAlgorithm : IKeyAlgorithm
{
    private readonly int _bits;

    private RsaKeyAlgorithm(int bits)
    {
        _bits = bits;
        Id = $"rsa-{bits}";
        DisplayName = $"RSA {bits}";
    }

    public static RsaKeyAlgorithm Rsa2048 { get; } = new(2048);
    public static RsaKeyAlgorithm Rsa3072 { get; } = new(3072);
    public static RsaKeyAlgorithm Rsa4096 { get; } = new(4096);

    public string Id { get; }
    public string DisplayName { get; }
    public string? JwsAlgorithm => "RS256";

    public AsymmetricAlgorithm Generate() => RSA.Create(_bits);

    public AsymmetricAlgorithm ImportPem(string pem)
    {
        var key = RSA.Create();
        key.ImportFromPem(pem);
        return key;
    }

    public CertificateRequest CreateRequest(X500DistinguishedName subject, AsymmetricAlgorithm key)
        => new(subject, (RSA)key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    public byte[] SignJws(AsymmetricAlgorithm key, ReadOnlySpan<byte> data)
        => ((RSA)key).SignData(data.ToArray(), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    public SortedDictionary<string, string> PublicJwk(AsymmetricAlgorithm key)
    {
        var p = ((RSA)key).ExportParameters(false);
        return new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["e"] = Base64Url.EncodeToString(p.Exponent),
            ["kty"] = "RSA",
            ["n"] = Base64Url.EncodeToString(p.Modulus),
        };
    }

    public X509Certificate2 AttachPrivateKey(X509Certificate2 certificate, AsymmetricAlgorithm key)
        => certificate.CopyWithPrivateKey((RSA)key);
}
