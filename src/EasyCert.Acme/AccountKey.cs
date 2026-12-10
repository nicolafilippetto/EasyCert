using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EasyCert.Crypto;

namespace EasyCert.Acme;

/// <summary>An ACME account key together with its algorithm profile.</summary>
public sealed class AccountKey : IDisposable
{
    public AccountKey(IKeyAlgorithm algorithm, AsymmetricAlgorithm key)
    {
        if (algorithm.JwsAlgorithm is null)
        {
            throw new NotSupportedException($"Algorithm {algorithm.Id} cannot sign JWS.");
        }

        Algorithm = algorithm;
        Key = key;
    }

    public IKeyAlgorithm Algorithm { get; }

    public AsymmetricAlgorithm Key { get; }

    public static AccountKey Generate(IKeyAlgorithm? algorithm = null)
    {
        algorithm ??= KeyAlgorithms.Default.DefaultAlgorithm;
        return new AccountKey(algorithm, algorithm.Generate());
    }

    public static AccountKey FromPem(string algorithmId, string pem)
    {
        var alg = KeyAlgorithms.Default.Get(algorithmId);
        return new AccountKey(alg, alg.ImportPem(pem));
    }

    public string ExportPem() => Key.ExportPkcs8PrivateKeyPem();

    public SortedDictionary<string, string> Jwk => Algorithm.PublicJwk(Key);

    /// <summary>RFC 7638 JWK thumbprint, base64url encoded.</summary>
    public string Thumbprint()
    {
        var json = JsonSerializer.Serialize(Jwk);
        return Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(json)));
    }

    /// <summary>The TXT record value for a dns-01 challenge (RFC 8555 section 8.4).</summary>
    public string Dns01TxtValue(string token)
    {
        var keyAuthorization = $"{token}.{Thumbprint()}";
        return Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(keyAuthorization)));
    }

    public void Dispose() => Key.Dispose();
}
