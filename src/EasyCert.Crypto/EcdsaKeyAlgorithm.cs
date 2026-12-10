using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace EasyCert.Crypto;

public sealed class EcdsaKeyAlgorithm : IKeyAlgorithm
{
    private readonly ECCurve _curve;
    private readonly HashAlgorithmName _hash;
    private readonly string _crv;

    private EcdsaKeyAlgorithm(string id, string displayName, ECCurve curve, HashAlgorithmName hash, string jwsAlg, string crv)
    {
        Id = id;
        DisplayName = displayName;
        _curve = curve;
        _hash = hash;
        JwsAlgorithm = jwsAlg;
        _crv = crv;
    }

    public static EcdsaKeyAlgorithm P256 { get; } = new("ecdsa-p256", "ECDSA P-256", ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256, "ES256", "P-256");
    public static EcdsaKeyAlgorithm P384 { get; } = new("ecdsa-p384", "ECDSA P-384", ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384, "ES384", "P-384");

    public string Id { get; }
    public string DisplayName { get; }
    public string? JwsAlgorithm { get; }

    public AsymmetricAlgorithm Generate() => ECDsa.Create(_curve);

    public AsymmetricAlgorithm ImportPem(string pem)
    {
        var key = ECDsa.Create();
        key.ImportFromPem(pem);
        return key;
    }

    public CertificateRequest CreateRequest(X500DistinguishedName subject, AsymmetricAlgorithm key)
        => new(subject, (ECDsa)key, _hash);

    public byte[] SignJws(AsymmetricAlgorithm key, ReadOnlySpan<byte> data)
        => ((ECDsa)key).SignData(data, _hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    public SortedDictionary<string, string> PublicJwk(AsymmetricAlgorithm key)
    {
        var p = ((ECDsa)key).ExportParameters(false);
        return new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["crv"] = _crv,
            ["kty"] = "EC",
            ["x"] = Base64Url.EncodeToString(p.Q.X),
            ["y"] = Base64Url.EncodeToString(p.Q.Y),
        };
    }

    public X509Certificate2 AttachPrivateKey(X509Certificate2 certificate, AsymmetricAlgorithm key)
        => certificate.CopyWithPrivateKey((ECDsa)key);
}
