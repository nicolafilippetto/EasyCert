using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace EasyCert.Crypto;

/// <summary>Files of a certificate obtained elsewhere (a commercial CA, an internal PKI), as uploaded.</summary>
/// <param name="Pfx">A PKCS#12 file (.pfx/.p12) with certificate, key and usually the chain.</param>
/// <param name="Certificate">The certificate (.crt/.cer/.pem, PEM or DER); may also contain the chain.</param>
/// <param name="PrivateKey">The private key (.key/.pem): PKCS#8, PKCS#1 or SEC1, possibly encrypted PKCS#8.</param>
/// <param name="Chain">Intermediate certificates (PEM or DER), optional.</param>
public sealed record CertificateFiles(byte[]? Pfx = null, string? PfxPassword = null, byte[]? Certificate = null, byte[]? PrivateKey = null, string? KeyPassword = null, byte[]? Chain = null);

/// <summary>A certificate read from uploaded files: the leaf with its key, the chain in order, and what to point out.</summary>
public sealed class ImportedCertificate(CertificateBundle bundle, IReadOnlyList<string> dnsNames, IReadOnlyList<string> warnings) : IDisposable
{
    public CertificateBundle Bundle { get; } = bundle;

    /// <summary>DNS names from the subject alternative names (or the common name when there are none).</summary>
    public IReadOnlyList<string> DnsNames { get; } = dnsNames;

    public IReadOnlyList<string> Warnings { get; } = warnings;

    public void Dispose() => Bundle.Dispose();
}

/// <summary>
/// Reads certificates obtained outside ACME. Accepts a PFX, or a certificate and its key (PEM or DER),
/// with an optional chain; finds the certificate that matches the key, puts the intermediates in order
/// and refuses what cannot work (no key, key of another certificate, expired, unsupported key).
/// </summary>
public static class CertificateImporter
{
    /// <summary>Upper bound for any uploaded file: certificates and keys are a few KB.</summary>
    public const int MaxFileBytes = 256 * 1024;

    public static ImportedCertificate Import(CertificateFiles files, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(files);
        foreach (var f in new[] { files.Pfx, files.Certificate, files.PrivateKey, files.Chain })
        {
            if (f is { Length: > MaxFileBytes })
            {
                throw new ArgumentException("A file is too large to be a certificate or a key.");
            }
        }

        var certs = new List<X509Certificate2>();
        AsymmetricAlgorithm? key = null;
        try
        {
            if (files.Pfx is { Length: > 0 })
            {
                key = ReadPfx(files.Pfx, files.PfxPassword, certs);
            }
            else
            {
                if (files.Certificate is not { Length: > 0 })
                {
                    throw new ArgumentException("Upload a PFX file, or the certificate and its private key.");
                }

                if (files.PrivateKey is not { Length: > 0 })
                {
                    throw new ArgumentException("The private key is missing: upload the .key file that goes with the certificate.");
                }

                certs.AddRange(ReadCertificates(files.Certificate, "certificate"));
                key = ReadKey(files.PrivateKey, files.KeyPassword);
            }

            if (files.Chain is { Length: > 0 })
            {
                certs.AddRange(ReadCertificates(files.Chain, "chain"));
            }

            return Build(certs, key, now);
        }
        catch
        {
            key?.Dispose();
            throw;
        }
        finally
        {
            foreach (var c in certs)
            {
                c.Dispose();
            }
        }
    }

    private static AsymmetricAlgorithm ReadPfx(byte[] data, string? password, List<X509Certificate2> certs)
    {
        X509Certificate2Collection collection;
        try
        {
            collection = X509CertificateLoader.LoadPkcs12Collection(
                data,
                password ?? "",
                X509KeyStorageFlags.Exportable | (OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet));
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException(string.IsNullOrEmpty(password)
                ? "The PFX file could not be opened: it probably needs its password."
                : $"The PFX file could not be opened: wrong password or damaged file ({ex.Message}).", ex);
        }

        AsymmetricAlgorithm? key = null;
        foreach (var c in collection)
        {
            if (key is null && c.HasPrivateKey)
            {
                key = CopyKey(c);
            }

            // Keep public copies only: the key is held separately.
            certs.Add(X509CertificateLoader.LoadCertificate(c.RawData));
            c.Dispose();
        }

        return key ?? throw new ArgumentException("The PFX file contains no private key.");
    }

    private static AsymmetricAlgorithm CopyKey(X509Certificate2 cert)
    {
        AsymmetricAlgorithm? source = (AsymmetricAlgorithm?)cert.GetECDsaPrivateKey() ?? cert.GetRSAPrivateKey()
            ?? throw new ArgumentException("The key in the PFX file is neither RSA nor ECDSA.");
        using (source)
        {
            // Through an encrypted export: works for keys that refuse a plain-text export (Windows CNG).
            var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1);
            var transfer = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            var encrypted = source.ExportEncryptedPkcs8PrivateKey(transfer, pbe);
            AsymmetricAlgorithm copy = source is ECDsa ? ECDsa.Create() : RSA.Create();
            copy.ImportEncryptedPkcs8PrivateKey(transfer, encrypted, out _);
            return copy;
        }
    }

    private static List<X509Certificate2> ReadCertificates(byte[] data, string what)
    {
        var text = AsText(data);
        if (text is not null && text.Contains("-----BEGIN", StringComparison.Ordinal))
        {
            if (text.Contains("PRIVATE KEY-----", StringComparison.Ordinal) && !text.Contains("CERTIFICATE-----", StringComparison.Ordinal))
            {
                throw new ArgumentException($"The {what} file contains a private key, not a certificate.");
            }

            var collection = new X509Certificate2Collection();
            try
            {
                collection.ImportFromPem(text);
            }
            catch (CryptographicException ex)
            {
                throw new ArgumentException($"The {what} file could not be read: {ex.Message}", ex);
            }

            if (collection.Count == 0)
            {
                throw new ArgumentException($"The {what} file contains no certificate.");
            }

            return [.. collection];
        }

        try
        {
            // DER (.cer/.crt), or a PKCS#7 bundle (.p7b) of a whole chain.
            if (LooksLikePkcs7(data))
            {
                var collection = new X509Certificate2Collection();
#pragma warning disable SYSLIB0057 // PKCS#7 has no X509CertificateLoader equivalent.
                collection.Import(data);
#pragma warning restore SYSLIB0057
                return [.. collection];
            }

            return [X509CertificateLoader.LoadCertificate(data)];
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException($"The {what} file is not a certificate in PEM or DER format.", ex);
        }
    }

    private static bool LooksLikePkcs7(byte[] data)
    {
        try
        {
            var reader = new AsnReader(data, AsnEncodingRules.BER);
            var seq = reader.ReadSequence();
            return seq.ReadObjectIdentifier() == "1.2.840.113549.1.7.2";
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    private static AsymmetricAlgorithm ReadKey(byte[] data, string? password)
    {
        var text = AsText(data);
        if (text is null || !text.Contains("-----BEGIN", StringComparison.Ordinal))
        {
            return ReadDerKey(data, password);
        }

        if (text.Contains("Proc-Type: 4,ENCRYPTED", StringComparison.Ordinal))
        {
            throw new ArgumentException("This key uses the old OpenSSL encryption. Convert it with: openssl pkey -in old.key -out new.key (then upload new.key).");
        }

        if (text.Contains("BEGIN ENCRYPTED PRIVATE KEY", StringComparison.Ordinal))
        {
            if (string.IsNullOrEmpty(password))
            {
                throw new ArgumentException("The private key is encrypted: enter its password.");
            }

            foreach (var factory in new Func<AsymmetricAlgorithm>[] { () => ECDsa.Create(), () => RSA.Create() })
            {
                var key = factory();
                try
                {
                    key.ImportFromEncryptedPem(text, password);
                    return key;
                }
                catch (CryptographicException)
                {
                    key.Dispose();
                }
            }

            throw new ArgumentException("The private key could not be decrypted: check the password.");
        }

        if (!text.Contains("PRIVATE KEY-----", StringComparison.Ordinal))
        {
            throw new ArgumentException("The key file contains no private key.");
        }

        try
        {
            return PemUtil.ImportPrivateKeyPem(text);
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException($"The private key could not be read: {ex.Message}", ex);
        }
    }

    private static AsymmetricAlgorithm ReadDerKey(byte[] data, string? password)
    {
        foreach (var factory in new Func<AsymmetricAlgorithm>[] { () => ECDsa.Create(), () => RSA.Create() })
        {
            var key = factory();
            try
            {
                if (!string.IsNullOrEmpty(password))
                {
                    key.ImportEncryptedPkcs8PrivateKey(password, data, out _);
                }
                else
                {
                    key.ImportPkcs8PrivateKey(data, out _);
                }

                return key;
            }
            catch (CryptographicException)
            {
                key.Dispose();
            }
        }

        throw new ArgumentException("The key file is not a private key in PEM or DER (PKCS#8) format.");
    }

    private static ImportedCertificate Build(List<X509Certificate2> certs, AsymmetricAlgorithm key, DateTimeOffset now)
    {
        var supported = KeyAlgorithms.Default;
        try
        {
            supported.Detect(key);
        }
        catch (NotSupportedException ex)
        {
            throw new ArgumentException($"{ex.Message} Supported keys: RSA 2048, 3072 or 4096; ECDSA P-256 or P-384.", ex);
        }

        var publicKey = key.ExportSubjectPublicKeyInfo();
        var leaf = certs.FirstOrDefault(c => c.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(publicKey))
            ?? throw new ArgumentException(certs.Count == 1
                ? "The private key does not belong to this certificate."
                : "None of the certificates belongs to this private key.");

        // NotBefore/NotAfter are local times: compare them as UTC (DateTime comparison ignores the kind).
        var warnings = new List<string>();
        if (leaf.NotAfter.ToUniversalTime() <= now.UtcDateTime)
        {
            throw new ArgumentException($"The certificate expired on {leaf.NotAfter.ToUniversalTime():yyyy-MM-dd HH:mm} UTC.");
        }

        if (leaf.NotBefore.ToUniversalTime() > now.UtcDateTime)
        {
            warnings.Add($"The certificate is valid only from {leaf.NotBefore.ToUniversalTime():yyyy-MM-dd HH:mm} UTC.");
        }

        if (key is RSA { KeySize: < 2048 })
        {
            throw new ArgumentException("RSA keys shorter than 2048 bits are not accepted.");
        }

        var eku = leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        if (eku is not null && !eku.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == "1.3.6.1.5.5.7.3.1"))
        {
            warnings.Add("The certificate is not meant for servers (no \"Server Authentication\" usage): browsers will refuse it.");
        }

        if (SelfIssued(leaf))
        {
            warnings.Add("The certificate is self-signed: clients will not trust it unless it is installed on them.");
        }

        // Chain: from the leaf up, by issuer name (and key identifier when present). Roots are left out:
        // clients have their own, and a server sends only the intermediates.
        var pool = certs.Where(c => !ReferenceEquals(c, leaf)).GroupBy(c => c.Thumbprint).Select(g => g.First()).ToList();
        var chain = new List<X509Certificate2>();
        var current = leaf;
        while (!SelfIssued(current))
        {
            var issuer = pool.Where(c => c.SubjectName.RawData.AsSpan().SequenceEqual(current.IssuerName.RawData))
                .OrderByDescending(c => KeyIdentifiersMatch(current, c))
                .ThenByDescending(c => c.NotAfter)
                .FirstOrDefault();
            if (issuer is null)
            {
                // Above the first intermediate a missing certificate is normally the root, which is not needed.
                if (ReferenceEquals(current, leaf))
                {
                    warnings.Add($"The chain is incomplete: the certificate of \"{current.Issuer}\" is missing. Some clients will not trust the certificate; upload the intermediate certificate(s) supplied by the CA.");
                }

                break;
            }

            pool.Remove(issuer);
            if (SelfIssued(issuer))
            {
                break;
            }

            chain.Add(issuer);
            current = issuer;
        }

        var unrelated = pool.Count(c => !SelfIssued(c));
        if (unrelated > 0)
        {
            warnings.Add($"{unrelated} certificate(s) in the files are not part of this certificate's chain and were left out.");
        }

        var names = DnsNamesOf(leaf);
        if (names.Count == 0)
        {
            throw new ArgumentException("The certificate contains no DNS name.");
        }

        var fullChain = new StringBuilder(leaf.ExportCertificatePem()).Append('\n');
        foreach (var c in chain)
        {
            fullChain.Append(c.ExportCertificatePem()).Append('\n');
        }

        var bundle = CertificateBundle.FromPem(fullChain.ToString(), key.ExportPkcs8PrivateKeyPem());
        key.Dispose();
        return new ImportedCertificate(bundle, names, warnings);
    }

    /// <summary>DNS names of a certificate: the subject alternative names, else the common name.</summary>
    public static IReadOnlyList<string> DnsNamesOf(X509Certificate2 cert)
    {
        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
        var names = san?.EnumerateDnsNames().Select(n => n.Trim().TrimEnd('.').ToLowerInvariant()).Where(n => n.Length > 0).Distinct().ToList() ?? [];
        if (names.Count == 0)
        {
            var cn = cert.GetNameInfo(X509NameType.SimpleName, false)?.Trim().ToLowerInvariant();
            if (!string.IsNullOrEmpty(cn) && cn.Contains('.', StringComparison.Ordinal) && !cn.Contains(' ', StringComparison.Ordinal))
            {
                names.Add(cn);
            }
        }

        return names;
    }

    private static bool SelfIssued(X509Certificate2 c) => c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData);

    private static bool KeyIdentifiersMatch(X509Certificate2 child, X509Certificate2 issuer)
    {
        var aki = child.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().FirstOrDefault()?.KeyIdentifier;
        var ski = issuer.Extensions.OfType<X509SubjectKeyIdentifierExtension>().FirstOrDefault()?.SubjectKeyIdentifierBytes;
        return aki is { } a && ski is { } s && a.Span.SequenceEqual(s.Span);
    }

    private static string? AsText(byte[] data)
    {
        // PEM is ASCII; a BOM or CRLF line ends are fine.
        if (data.Any(b => b == 0))
        {
            return null;
        }

        try
        {
            return new UTF8Encoding(false, true).GetString(data).TrimStart('﻿');
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }
}
