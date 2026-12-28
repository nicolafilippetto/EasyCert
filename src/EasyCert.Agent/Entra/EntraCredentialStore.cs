using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace EasyCert.Agent.Entra;

/// <summary>Which sign-in certificates the agent uses for Microsoft Entra ID (entra.json in the state folder).</summary>
public sealed class EntraCredentialState
{
    /// <summary>Thumbprint of the certificate the agent signs in with.</summary>
    public string? Current { get; set; }

    /// <summary>Key ID in Entra of <see cref="Current"/>, when the agent added it itself (renewal).</summary>
    public Guid? CurrentKeyId { get; set; }

    /// <summary>The certificate used before a renewal, kept until the new one has signed in once.</summary>
    public string? Previous { get; set; }

    public Guid? PreviousKeyId { get; set; }

    public DateTimeOffset? LastRenewalAttempt { get; set; }

    public string? LastRenewalError { get; set; }

    /// <summary>Certificates replaced by a renewal that Entra still has to forget (tried once a day until it does).</summary>
    public List<EntraKeyToRemove> KeysToRemove { get; set; } = [];

    public DateTimeOffset? LastRemovalAttempt { get; set; }

    public string? LastRemovalError { get; set; }
}

/// <summary>A certificate to remove from the agent's app registration; its private key is already deleted here.</summary>
public sealed record EntraKeyToRemove(Guid KeyId, string Thumbprint, DateTimeOffset? Expires);

/// <summary>
/// The agent's own sign-in certificates for Microsoft Entra ID. The private key is created here and never
/// leaves the server. On Windows it is a non-exportable key of the machine (CNG) with its certificate in
/// LocalMachine\My; elsewhere a key file readable only by the agent's account.
/// </summary>
public sealed class EntraCredentialStore(string stateDirectory, bool useMachineStore)
{
    public const int KeySize = 3072;
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays((5 * 365) + 1);
    public const string FriendlyName = "EasyCert agent - Microsoft Entra ID sign-in";

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public static EntraCredentialStore ForThisSystem(string stateDirectory) => new(stateDirectory, OperatingSystem.IsWindows());

    private string StatePath => Path.Combine(stateDirectory, "entra.json");

    /// <summary>Where the public certificate to upload to the app registration is written.</summary>
    public string PublicCertificatePath => Path.Combine(stateDirectory, "entra-signin.cer");

    public EntraCredentialState LoadState()
    {
        try
        {
            return File.Exists(StatePath) ? JsonSerializer.Deserialize<EntraCredentialState>(File.ReadAllText(StatePath)) ?? new() : new();
        }
        catch (JsonException)
        {
            return new();
        }
    }

    public void SaveState(EntraCredentialState state)
        => Installers.FileWriter.Write(StatePath, JsonSerializer.Serialize(state, Json), Installers.FileWriter.PublicMode);

    /// <summary>The certificate the agent signs in with, with its private key; null when there is none.</summary>
    public X509Certificate2? LoadCurrent() => LoadState().Current is { Length: > 0 } t ? Load(t) : null;

    /// <summary>Creates a new key pair and a self-signed certificate valid for five years. Returns its thumbprint.</summary>
    public string Create(DateTimeOffset now)
    {
        Directory.CreateDirectory(stateDirectory);
        var subject = $"CN=EasyCert agent {Environment.MachineName.Replace(",", "", StringComparison.Ordinal)}";
        var notBefore = now.AddMinutes(-10);
        var notAfter = now.Add(Lifetime);
        if (useMachineStore && OperatingSystem.IsWindows())
        {
            return CreateInMachineStore(subject, notBefore, notAfter);
        }

        using var rsa = RSA.Create(KeySize);
        using var cert = Request(subject, rsa).CreateSelfSigned(notBefore, notAfter);
        IdentityStore.WriteSecret(KeyPath(cert.Thumbprint), rsa.ExportPkcs8PrivateKeyPem());
        Installers.FileWriter.Write(CertPath(cert.Thumbprint), cert.ExportCertificatePem(), Installers.FileWriter.PublicMode);
        return cert.Thumbprint;
    }

    /// <summary>A sign-in certificate with its private key, or null when it is not there.</summary>
    public X509Certificate2? Load(string thumbprint)
    {
        if (useMachineStore && OperatingSystem.IsWindows())
        {
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
            var cert = found.FirstOrDefault(c => c.HasPrivateKey);
            foreach (var other in found.Where(c => !ReferenceEquals(c, cert)))
            {
                other.Dispose();
            }

            return cert;
        }

        if (!File.Exists(KeyPath(thumbprint)) || !File.Exists(CertPath(thumbprint)))
        {
            return null;
        }

        using var rsa = RSA.Create();
        rsa.ImportFromPem(IdentityStore.ReadSecret(KeyPath(thumbprint)));
        using var publicOnly = X509Certificate2.CreateFromPem(File.ReadAllText(CertPath(thumbprint)));
        using var withKey = publicOnly.CopyWithPrivateKey(rsa);

        // A certificate that owns its key (in memory only), independent of the RSA object disposed here.
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.EphemeralKeySet);
    }

    /// <summary>The public part only (what is uploaded to the app registration).</summary>
    public static byte[] PublicCertificate(X509Certificate2 cert) => cert.Export(X509ContentType.Cert);

    /// <summary>Writes the public certificate (.cer, DER) to upload to the app registration; returns its path.</summary>
    public string WritePublicCertificate(X509Certificate2 cert, string? path = null)
    {
        path ??= PublicCertificatePath;
        Installers.FileWriter.Write(path, PublicCertificate(cert), Installers.FileWriter.PublicMode);
        return path;
    }

    /// <summary>Deletes a sign-in certificate and its private key.</summary>
    public void Delete(string thumbprint)
    {
        if (useMachineStore && OperatingSystem.IsWindows())
        {
            DeleteFromMachineStore(thumbprint);
            return;
        }

        File.Delete(KeyPath(thumbprint));
        File.Delete(CertPath(thumbprint));
    }

    /// <summary>Forgets the connection: deletes every sign-in certificate the agent created.</summary>
    public void DeleteAll()
    {
        if (!Directory.Exists(stateDirectory))
        {
            return;
        }

        var state = LoadState();
        foreach (var t in new[] { state.Current, state.Previous }.OfType<string>())
        {
            Delete(t);
        }

        File.Delete(StatePath);
        File.Delete(PublicCertificatePath);
    }

    private string KeyPath(string thumbprint) => Path.Combine(stateDirectory, $"entra-{Safe(thumbprint)}.key");

    private string CertPath(string thumbprint) => Path.Combine(stateDirectory, $"entra-{Safe(thumbprint)}.crt");

    private static string Safe(string thumbprint)
        => thumbprint.All(Uri.IsHexDigit) ? thumbprint.ToUpperInvariant() : throw new ArgumentException("Not a certificate thumbprint.", nameof(thumbprint));

    private static CertificateRequest Request(string subject, RSA rsa)
    {
        var request = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request;
    }

    [SupportedOSPlatform("windows")]
    private static string CreateInMachineStore(string subject, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        // A named key of the machine that cannot be exported: the agent (LocalSystem) and administrators can
        // sign with it, nobody can copy it with the Windows tools.
        var parameters = new CngKeyCreationParameters
        {
            ExportPolicy = CngExportPolicies.None,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            KeyUsage = CngKeyUsages.Signing,
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
        };
        parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(KeySize), CngPropertyOptions.None));
        using var key = CngKey.Create(CngAlgorithm.Rsa, $"EasyCert-Entra-{Guid.NewGuid():N}", parameters);
        using var rsa = new RSACng(key);
        using var cert = Request(subject, rsa).CreateSelfSigned(notBefore, notAfter);
        cert.FriendlyName = FriendlyName;
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        store.Add(cert);
        return cert.Thumbprint;
    }

    [SupportedOSPlatform("windows")]
    private static void DeleteFromMachineStore(string thumbprint)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
        foreach (var cert in store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false))
        {
            using (cert)
            {
                try
                {
                    using var rsa = cert.GetRSAPrivateKey();
                    (rsa as RSACng)?.Key.Delete();
                }
                catch (CryptographicException)
                {
                    // The key is already gone: remove the certificate anyway.
                }

                store.Remove(cert);
            }
        }
    }
}
