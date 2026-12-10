using System.Security.Cryptography;
using EasyCert.Hosting;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;

namespace EasyCert.Tests;

public sealed class MasterKeyTests : IDisposable
{
    // Generated as deploy/setup.sh does: 48 random bytes, base64.
    private static readonly string Key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
    private static readonly string OtherKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
    private readonly string _dir = Directory.CreateTempSubdirectory("easycert-mk-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string KeyFile(string name, string value)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllText(path, value + "\n");
        return path;
    }

    private IDataProtector Protector(string? keyFile)
    {
        var services = new ServiceCollection();
        services.AddEasyCertDataProtection("EasyCert.Tests", _dir, keyFile);
        return services.BuildServiceProvider().GetRequiredService<IDataProtectionProvider>().CreateProtector("test");
    }

    [Fact]
    public void Encrypts_and_decrypts_with_the_same_key_only()
    {
        var key = new MasterKey(Key);
        var blob = key.Encrypt("secret"u8, "ad"u8);
        Assert.Equal("secret"u8.ToArray(), new MasterKey(Key + "  \n").Decrypt(blob, "ad"u8));
        Assert.ThrowsAny<CryptographicException>(() => new MasterKey(OtherKey).Decrypt(blob, "ad"u8));
        Assert.ThrowsAny<CryptographicException>(() => key.Decrypt(blob, "other"u8));
        Assert.NotEqual(key.KeyId, new MasterKey(OtherKey).KeyId);
    }

    [Fact]
    public void Rejects_short_or_missing_keys()
    {
        Assert.Throws<InvalidOperationException>(() => new MasterKey("too-short"));
        Assert.Throws<FileNotFoundException>(() => MasterKey.FromFile(Path.Combine(_dir, "missing")));
    }

    [Fact]
    public void Key_ring_is_encrypted_and_needs_the_same_master_key()
    {
        var keyFile = KeyFile("master_key", Key);
        var protectedText = Protector(keyFile).Protect("hello");

        var ring = Directory.GetFiles(DataProtectionSetup.KeyRingDirectory(_dir), "key-*.xml");
        var xml = File.ReadAllText(Assert.Single(ring));
        Assert.Contains("masterKeyId=\"" + new MasterKey(Key).KeyId + "\"", xml);
        Assert.DoesNotContain("<masterKey", xml);
        Assert.Equal(0, DataProtectionSetup.CountUnencryptedKeys(_dir));

        // Same master key, new process: readable.
        Assert.Equal("hello", Protector(keyFile).Unprotect(protectedText));

        // Another master key, or none: the key ring cannot be read.
        var wrong = Assert.ThrowsAny<CryptographicException>(() => Protector(KeyFile("other", OtherKey)).Unprotect(protectedText));
        Assert.Contains("another master key", wrong.ToString());
        Assert.ThrowsAny<CryptographicException>(() => Protector(null).Unprotect(protectedText));
    }

    [Fact]
    public void Counts_keys_created_without_a_master_key()
    {
        Protector(null).Protect("x");
        Assert.Equal(1, DataProtectionSetup.CountUnencryptedKeys(_dir));
    }
}
