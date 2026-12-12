using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace EasyCert.Agent;

/// <summary>
/// The agent's mTLS identity (key pair + client certificate) and the pinned agent CA.
/// The private key is generated here and never leaves the machine; on Windows it is additionally
/// encrypted with DPAPI (machine scope), on Linux the file is readable by the agent user only.
/// </summary>
public sealed class IdentityStore(string stateDirectory)
{
    private string KeyPath => Path.Combine(stateDirectory, "identity.key");
    private string CertPath => Path.Combine(stateDirectory, "identity.crt");
    private string CaPath => Path.Combine(stateDirectory, "agent-ca.crt");

    public bool IsEnrolled => File.Exists(KeyPath) && File.Exists(CertPath) && File.Exists(CaPath);

    public static ECDsa NewKey() => ECDsa.Create(ECCurve.NamedCurves.nistP384);

    public static string CreateCsrPem(ECDsa key, string hostname)
    {
        var req = new CertificateRequest($"CN={hostname.Replace(",", "", StringComparison.Ordinal)}", key, HashAlgorithmName.SHA384);
        return req.CreateSigningRequestPem();
    }

    public void Save(ECDsa key, string certificatePem, string? caPem = null)
    {
        Directory.CreateDirectory(stateDirectory);
        WriteSecret(KeyPath, key.ExportPkcs8PrivateKeyPem());
        Installers.FileWriter.Write(CertPath, certificatePem, Installers.FileWriter.PublicMode);
        if (caPem is not null)
        {
            Installers.FileWriter.Write(CaPath, caPem, Installers.FileWriter.PublicMode);
        }
    }

    public X509Certificate2 LoadClientCertificate()
    {
        using var key = ECDsa.Create();
        key.ImportFromPem(ReadSecret(KeyPath));
        using var cert = X509Certificate2.CreateFromPem(File.ReadAllText(CertPath));
        using var withKey = cert.CopyWithPrivateKey(key);

        // Round-trip through PKCS#12. On Windows the TLS stack (Schannel, in another process) cannot use a
        // key that lives only in this process (EphemeralKeySet): the client certificate would never be sent
        // and every mutual-TLS connection would fail. The key goes into a temporary container of the machine
        // key store instead, deleted when the certificate is disposed (no PersistKeySet).
        var pfx = withKey.Export(X509ContentType.Pkcs12);
        return X509CertificateLoader.LoadPkcs12(pfx, null, OperatingSystem.IsWindows() ? X509KeyStorageFlags.MachineKeySet : X509KeyStorageFlags.DefaultKeySet);
    }

    public X509Certificate2 LoadCa() => X509CertificateLoader.LoadCertificateFromFile(CaPath);

    internal static void WriteSecret(string path, string pem)
    {
        if (OperatingSystem.IsWindows())
        {
            var data = ProtectedData.Protect(Encoding.UTF8.GetBytes(pem), null, DataProtectionScope.LocalMachine);
            Installers.FileWriter.Write(path, data, null);
        }
        else
        {
            Installers.FileWriter.Write(path, pem, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    internal static string ReadSecret(string path)
    {
        var bytes = File.ReadAllBytes(path);
        return OperatingSystem.IsWindows()
            ? Encoding.UTF8.GetString(ProtectedData.Unprotect(bytes, null, DataProtectionScope.LocalMachine))
            : Encoding.UTF8.GetString(bytes);
    }
}
