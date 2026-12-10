using System.Security.Cryptography;

namespace EasyCert.Crypto;

/// <summary>
/// Registry of the key algorithms EasyCert knows about. The default for new certificates and
/// accounts is ECDSA P-384 (CNSA 1.0 baseline and the strongest classical curve broadly accepted
/// by public CAs). Register additional algorithms at startup to make them selectable.
/// </summary>
public sealed class KeyAlgorithms
{
    public const string DefaultId = "ecdsa-p384";

    private readonly Dictionary<string, IKeyAlgorithm> _byId = new(StringComparer.OrdinalIgnoreCase);

    public KeyAlgorithms(IEnumerable<IKeyAlgorithm>? algorithms = null)
    {
        foreach (var a in algorithms ?? BuiltIn)
        {
            _byId[a.Id] = a;
        }
    }

    public static IReadOnlyList<IKeyAlgorithm> BuiltIn { get; } =
    [
        EcdsaKeyAlgorithm.P384,
        EcdsaKeyAlgorithm.P256,
        RsaKeyAlgorithm.Rsa3072,
        RsaKeyAlgorithm.Rsa2048,
        RsaKeyAlgorithm.Rsa4096,
    ];

    public static KeyAlgorithms Default { get; } = new();

    public IKeyAlgorithm DefaultAlgorithm => Get(DefaultId);

    public IEnumerable<IKeyAlgorithm> All => _byId.Values;

    public IKeyAlgorithm Get(string id)
        => _byId.TryGetValue(id, out var a) ? a : throw new NotSupportedException($"Key algorithm '{id}' is not registered.");

    public bool TryGet(string id, out IKeyAlgorithm algorithm) => _byId.TryGetValue(id, out algorithm!);

    /// <summary>Finds the profile that matches an existing key (used when importing PEM of unknown type).</summary>
    public IKeyAlgorithm Detect(AsymmetricAlgorithm key) => key switch
    {
        ECDsa ec => ec.KeySize switch
        {
            256 => EcdsaKeyAlgorithm.P256,
            384 => EcdsaKeyAlgorithm.P384,
            _ => throw new NotSupportedException($"ECDSA key size {ec.KeySize} is not supported."),
        },
        RSA rsa => rsa.KeySize switch
        {
            2048 => RsaKeyAlgorithm.Rsa2048,
            3072 => RsaKeyAlgorithm.Rsa3072,
            4096 => RsaKeyAlgorithm.Rsa4096,
            _ => throw new NotSupportedException($"RSA key size {rsa.KeySize} is not supported."),
        },
        _ => throw new NotSupportedException($"Key type {key.GetType().Name} is not supported."),
    };
}
