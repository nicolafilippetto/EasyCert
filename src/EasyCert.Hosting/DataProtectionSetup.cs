using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace EasyCert.Hosting;

public static class DataProtectionSetup
{
    /// <summary>
    /// Data protection with its key ring in <c>&lt;dataDirectory&gt;/keys</c>, encrypted with the master key
    /// when a key file is given (always the case in the Docker images set up by setup.sh).
    /// </summary>
    public static IDataProtectionBuilder AddEasyCertDataProtection(
        this IServiceCollection services, string applicationName, string dataDirectory, string? masterKeyFile)
    {
        var builder = services.AddDataProtection()
            .SetApplicationName(applicationName)
            .PersistKeysToFileSystem(new DirectoryInfo(KeyRingDirectory(dataDirectory)));
        if (!string.IsNullOrWhiteSpace(masterKeyFile))
        {
            var key = MasterKey.FromFile(masterKeyFile);
            services.AddSingleton(key);
            services.Configure<KeyManagementOptions>(o => o.XmlEncryptor = new MasterKeyXmlEncryptor(key));
        }

        return builder;
    }

    public static string KeyRingDirectory(string dataDirectory) => Path.Combine(dataDirectory, "keys");

    /// <summary>Logs what protects the key ring; call once at startup.</summary>
    public static void LogKeyRingProtection(ILogger logger, string dataDirectory, string? masterKeyFile)
    {
        if (string.IsNullOrWhiteSpace(masterKeyFile))
        {
            logger.LogWarning("No master key configured (EasyCert__MasterKeyFile): the data protection keys are stored "
                + "unencrypted in {Directory}, next to the data they protect.", KeyRingDirectory(dataDirectory));
            return;
        }

        var plain = CountUnencryptedKeys(dataDirectory);
        if (plain > 0)
        {
            logger.LogWarning("{Count} data protection key(s) in {Directory} were created before the master key was set "
                + "and are stored unencrypted; they are replaced at the next key rotation.", plain, KeyRingDirectory(dataDirectory));
        }
    }

    internal static int CountUnencryptedKeys(string dataDirectory)
    {
        var dir = new DirectoryInfo(KeyRingDirectory(dataDirectory));
        if (!dir.Exists)
        {
            return 0;
        }

        return dir.EnumerateFiles("key-*.xml").Count(f => !File.ReadAllText(f.FullName).Contains("<encryptedSecret", StringComparison.Ordinal));
    }
}

/// <summary>Encrypts each key of the data protection key ring with the master key.</summary>
internal sealed class MasterKeyXmlEncryptor(MasterKey key) : IXmlEncryptor
{
    internal static readonly byte[] AssociatedData = "EasyCert data protection key v1"u8.ToArray();

    public EncryptedXmlInfo Encrypt(XElement plaintextElement)
    {
        var plaintext = Encoding.UTF8.GetBytes(plaintextElement.ToString(SaveOptions.DisableFormatting));
        try
        {
            var element = new XElement("encryptedKey",
                new XComment(" Encrypted with the EasyCert master key (AES-256-GCM). "),
                new XAttribute("masterKeyId", key.KeyId),
                new XElement("value", Convert.ToBase64String(key.Encrypt(plaintext, AssociatedData))));
            return new EncryptedXmlInfo(element, typeof(MasterKeyXmlDecryptor));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }
}

/// <summary>Created by data protection (through its service provider constructor) to read the key ring.</summary>
public sealed class MasterKeyXmlDecryptor(IServiceProvider services) : IXmlDecryptor
{
    public XElement Decrypt(XElement encryptedElement)
    {
        ArgumentNullException.ThrowIfNull(encryptedElement);
        var key = services.GetService<MasterKey>()
            ?? throw new CryptographicException("The data protection key ring is encrypted with a master key, but none is configured (EasyCert__MasterKeyFile).");
        var keyId = (string?)encryptedElement.Attribute("masterKeyId");
        if (keyId != key.KeyId)
        {
            throw new CryptographicException($"The data protection key ring was encrypted with another master key (id {keyId}); the configured one is {key.KeyId}.");
        }

        var value = (string?)encryptedElement.Element("value") ?? throw new CryptographicException("Encrypted key without value.");
        var plaintext = key.Decrypt(Convert.FromBase64String(value), MasterKeyXmlEncryptor.AssociatedData);
        try
        {
            return XElement.Parse(Encoding.UTF8.GetString(plaintext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }
}
