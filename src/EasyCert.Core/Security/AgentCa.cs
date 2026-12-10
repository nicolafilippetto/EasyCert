using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Options;

namespace EasyCert.Core.Security;

/// <summary>
/// Private CA used only between the core and its agents: it issues the agent endpoint's TLS
/// certificate and the agents' client certificates (mTLS). Agents pin this CA by its SHA-256
/// fingerprint, which the portal shows together with the enrollment token.
/// </summary>
public sealed class AgentCa : IDisposable
{
    private const string AgentCnPrefix = "easycert-agent:";
    private static readonly Oid ClientAuth = new("1.3.6.1.5.5.7.3.2");
    private static readonly Oid ServerAuth = new("1.3.6.1.5.5.7.3.1");

    private readonly CoreOptions _options;
    private readonly SecretProtector _protector;
    private readonly ILogger<AgentCa> _logger;
    private readonly string _dir;
    private readonly Lock _lock = new();
    private X509Certificate2 _serverCertificate;
    private System.Net.Security.SslStreamCertificateContext? _context;

    public AgentCa(IOptions<CoreOptions> options, SecretProtector protector, ILogger<AgentCa> logger)
    {
        _options = options.Value;
        _protector = protector;
        _logger = logger;
        _dir = Path.Combine(_options.DataDirectory, "agent-ca");
        Directory.CreateDirectory(_dir);
        (Certificate, Key) = LoadOrCreateRoot();
        _serverCertificate = LoadOrCreateServerCertificate();
    }

    public X509Certificate2 Certificate { get; }

    private ECDsa Key { get; }

    /// <summary>SHA-256 fingerprint of the CA certificate, as "sha256:hex".</summary>
    public string Fingerprint => "sha256:" + Convert.ToHexStringLower(SHA256.HashData(Certificate.RawData));

    public string CertificatePem => Certificate.ExportCertificatePem() + "\n";

    /// <summary>The current TLS certificate of the agent endpoint, renewed in place when close to expiry.</summary>
    public X509Certificate2 ServerCertificate
    {
        get
        {
            lock (_lock)
            {
                if (_serverCertificate.NotAfter.ToUniversalTime() - DateTime.UtcNow < TimeSpan.FromDays(30))
                {
                    _serverCertificate = IssueServerCertificate();
                }

                return _serverCertificate;
            }
        }
    }

    /// <summary>Cached TLS context for the agent endpoint (rebuilt when the server certificate is renewed).</summary>
    public System.Net.Security.SslStreamCertificateContext ServerCertificateContext
    {
        get
        {
            var cert = ServerCertificate;
            lock (_lock)
            {
                if (_context is null || !ReferenceEquals(_context.TargetCertificate, cert))
                {
                    _context = System.Net.Security.SslStreamCertificateContext.Create(cert, [Certificate], offline: true);
                }

                return _context;
            }
        }
    }

    /// <summary>Signs an agent CSR. The subject is forced to the agent id; only the public key is taken from the CSR.</summary>
    public X509Certificate2 SignAgentCsr(string csrPem, Guid agentId)
    {
        CertificateRequest csr;
        try
        {
            csr = CertificateRequest.LoadSigningRequestPem(csrPem, HashAlgorithmName.SHA384, CertificateRequestLoadOptions.Default);
        }
        catch (CryptographicException ex)
        {
            throw new InvalidOperationException("The certificate request is not valid or its signature does not verify.", ex);
        }

        var pub = csr.PublicKey;
        var keyOk = pub.Oid.Value switch
        {
            "1.2.840.10045.2.1" => pub.GetECDsaPublicKey() is { KeySize: >= 256 },
            "1.2.840.113549.1.1.1" => pub.GetRSAPublicKey() is { KeySize: >= 2048 },
            _ => false,
        };
        if (!keyOk)
        {
            throw new InvalidOperationException("The agent key must be ECDSA P-256/P-384 or RSA 2048+.");
        }

        var request = new CertificateRequest(new X500DistinguishedName($"CN={AgentCnPrefix}{agentId:D}"), pub, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement | X509KeyUsageFlags.KeyEncipherment, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ClientAuth], false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Certificate, true, false));
        var now = DateTimeOffset.UtcNow;
        return request.Create(Certificate.SubjectName, X509SignatureGenerator.CreateForECDsa(Key), now.AddMinutes(-5), now.AddDays(_options.AgentEndpoint.ClientCertificateDays), NewSerial());
    }

    /// <summary>Validates a client certificate presented on the agent endpoint and returns the agent id.</summary>
    public bool TryValidateAgentCertificate(X509Certificate2? cert, out Guid agentId)
    {
        agentId = Guid.Empty;
        if (cert is null)
        {
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(Certificate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // Revocation = agent disabled in the database.
        chain.ChainPolicy.ApplicationPolicy.Add(ClientAuth);
        if (!chain.Build(cert))
        {
            return false;
        }

        var cn = cert.GetNameInfo(X509NameType.SimpleName, false);
        return cn.StartsWith(AgentCnPrefix, StringComparison.Ordinal) && Guid.TryParse(cn[AgentCnPrefix.Length..], out agentId);
    }

    private (X509Certificate2, ECDsa) LoadOrCreateRoot()
    {
        var certPath = Path.Combine(_dir, "ca.crt");
        var keyPath = Path.Combine(_dir, "ca.key.protected");
        if (File.Exists(certPath) && File.Exists(keyPath))
        {
            var cert = X509CertificateLoader.LoadCertificateFromFile(certPath);
            var key = ECDsa.Create();
            key.ImportFromPem(_protector.Unprotect(File.ReadAllText(keyPath)));
            return (cert, key);
        }

        _logger.LogInformation("Creating the EasyCert agent CA");
        var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var req = new CertificateRequest("CN=EasyCert Agent CA, O=EasyCert", caKey, HashAlgorithmName.SHA384);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        var now = DateTimeOffset.UtcNow;
        var ca = req.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(20));
        File.WriteAllText(certPath, ca.ExportCertificatePem());
        File.WriteAllText(keyPath, _protector.Protect(caKey.ExportPkcs8PrivateKeyPem()));
        return (X509CertificateLoader.LoadCertificate(ca.RawData), caKey);
    }

    private X509Certificate2 LoadOrCreateServerCertificate()
    {
        var path = Path.Combine(_dir, "server.pfx.protected");
        if (File.Exists(path))
        {
            var pfx = Convert.FromBase64String(_protector.Unprotect(File.ReadAllText(path)));
            var cert = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
            if (cert.NotAfter.ToUniversalTime() - DateTime.UtcNow > TimeSpan.FromDays(30) && HasExpectedNames(cert))
            {
                return cert;
            }
        }

        return IssueServerCertificate();
    }

    private IEnumerable<string> ServerNames()
    {
        var names = new List<string> { new Uri(_options.AgentEndpoint.PublicUrl).Host };
        names.AddRange(_options.AgentEndpoint.AdditionalNames);
        return names.Where(n => !string.IsNullOrWhiteSpace(n)).Select(n => n.Trim().ToLowerInvariant()).Distinct();
    }

    private bool HasExpectedNames(X509Certificate2 cert)
    {
        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
        if (san is null)
        {
            return false;
        }

        var present = san.EnumerateDnsNames().Concat(san.EnumerateIPAddresses().Select(i => i.ToString())).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return ServerNames().All(present.Contains);
    }

    private X509Certificate2 IssueServerCertificate()
    {
        var names = ServerNames().ToList();
        _logger.LogInformation("Issuing agent endpoint certificate for {Names}", string.Join(", ", names));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var req = new CertificateRequest($"CN={names[0]}", key, HashAlgorithmName.SHA384);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var n in names)
        {
            if (IPAddress.TryParse(n, out var ip))
            {
                san.AddIpAddress(ip);
            }
            else
            {
                san.AddDnsName(n);
            }
        }

        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ServerAuth], false));
        req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Certificate, true, false));
        var now = DateTimeOffset.UtcNow;
        using var issued = req.Create(Certificate.SubjectName, X509SignatureGenerator.CreateForECDsa(Key), now.AddMinutes(-5), now.AddDays(397), NewSerial());
        using var withKey = issued.CopyWithPrivateKey(key);
        var pfx = withKey.Export(X509ContentType.Pkcs12);
        File.WriteAllText(Path.Combine(_dir, "server.pfx.protected"), _protector.Protect(Convert.ToBase64String(pfx)));
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
    }

    private static byte[] NewSerial()
    {
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F; // positive
        return serial;
    }

    public void Dispose()
    {
        Certificate.Dispose();
        Key.Dispose();
        _serverCertificate.Dispose();
    }
}
