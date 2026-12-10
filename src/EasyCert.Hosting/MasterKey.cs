using System.Security.Cryptography;
using System.Text;

namespace EasyCert.Hosting;

/// <summary>
/// The master key, kept outside the data volume (a Docker secret). It encrypts the data protection key
/// ring, which in turn encrypts every secret stored by EasyCert, so a copy of the volume alone (a backup,
/// a stolen disk) reveals nothing. Losing it means losing those secrets: keep it with the backups.
/// </summary>
public sealed class MasterKey
{
    /// <summary>Minimum length of the key text: setup.sh generates 64 random base64 characters.</summary>
    public const int MinimumLength = 32;

    private const int NonceSize = 12;
    private const int TagSize = 16;
    private static readonly byte[] EncryptionInfo = "EasyCert key ring encryption v1"u8.ToArray();
    private static readonly byte[] IdInfo = "EasyCert master key id v1"u8.ToArray();

    private readonly byte[] _key;

    public MasterKey(string secret)
    {
        ArgumentNullException.ThrowIfNull(secret);
        secret = secret.Trim();
        if (secret.Length < MinimumLength)
        {
            throw new InvalidOperationException($"The master key must be at least {MinimumLength} characters long.");
        }

        var material = Encoding.UTF8.GetBytes(secret);
        _key = HKDF.DeriveKey(HashAlgorithmName.SHA256, material, 32, salt: null, info: EncryptionInfo);
        KeyId = Convert.ToHexStringLower(HKDF.DeriveKey(HashAlgorithmName.SHA256, material, 8, salt: null, info: IdInfo));
        CryptographicOperations.ZeroMemory(material);
    }

    /// <summary>Public identifier of the key, stored next to what it encrypts to explain a wrong key.</summary>
    public string KeyId { get; }

    public static MasterKey FromFile(string path)
    {
        if (!File.Exists(path))
        {
            throw new FileNotFoundException($"Master key file not found: {path}. Run deploy/setup.sh to create it.", path);
        }

        return new MasterKey(File.ReadAllText(path));
    }

    /// <summary>AES-256-GCM. Output: nonce | ciphertext | tag.</summary>
    public byte[] Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        var output = new byte[NonceSize + plaintext.Length + TagSize];
        var nonce = output.AsSpan(0, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(_key, TagSize);
        aes.Encrypt(nonce, plaintext, output.AsSpan(NonceSize, plaintext.Length), output.AsSpan(NonceSize + plaintext.Length), associatedData);
        return output;
    }

    public byte[] Decrypt(ReadOnlySpan<byte> data, ReadOnlySpan<byte> associatedData)
    {
        if (data.Length < NonceSize + TagSize)
        {
            throw new CryptographicException("Encrypted data is too short.");
        }

        var length = data.Length - NonceSize - TagSize;
        var plaintext = new byte[length];
        using var aes = new AesGcm(_key, TagSize);
        aes.Decrypt(data[..NonceSize], data.Slice(NonceSize, length), data[(NonceSize + length)..], plaintext, associatedData);
        return plaintext;
    }
}
