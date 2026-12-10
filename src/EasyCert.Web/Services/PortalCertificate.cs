using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Options;

namespace EasyCert.Web.Services;

/// <summary>
/// The portal's TLS certificate: a certificate managed by EasyCert itself (refreshed hourly), a PEM
/// pair mounted into the container, or as a last resort a self-signed certificate.
/// </summary>
public sealed class PortalCertificate(IOptions<WebOptions> options, ILogger<PortalCertificate> logger)
{
    private X509Certificate2? _current;

    public X509Certificate2 Current => _current ??= LoadInitial();

    public void Replace(X509Certificate2 certificate)
    {
        _current = certificate;
        logger.LogInformation("Portal TLS certificate is now {Subject} (expires {NotAfter:u})", certificate.Subject, certificate.NotAfter);
    }

    public static X509Certificate2 FromPem(string certPem, string keyPem)
    {
        using var cert = X509Certificate2.CreateFromPem(certPem, keyPem);
        // Re-import so the key works with SslStream on every platform.
        return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pkcs12), null);
    }

    private X509Certificate2 LoadInitial()
    {
        var tls = options.Value.Tls;
        var cached = Path.Combine(options.Value.DataDirectory, "portal-tls");
        if (!string.IsNullOrEmpty(tls.CertificatePemFile) && !string.IsNullOrEmpty(tls.KeyPemFile) && File.Exists(tls.CertificatePemFile))
        {
            return FromPem(File.ReadAllText(tls.CertificatePemFile), File.ReadAllText(tls.KeyPemFile));
        }

        if (File.Exists(cached + ".crt") && File.Exists(cached + ".key"))
        {
            var cert = FromPem(File.ReadAllText(cached + ".crt"), File.ReadAllText(cached + ".key"));
            if (cert.NotAfter > DateTime.Now)
            {
                return cert;
            }
        }

        logger.LogWarning("No portal certificate configured: using a self-signed certificate. Set EasyCert:Tls:CoreCertificateName once EasyCert manages one for the portal.");
        var host = options.Value.PublicHostname ?? "localhost";
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var req = new CertificateRequest($"CN={host}", key, HashAlgorithmName.SHA384);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(host);
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        using var self = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));
        Directory.CreateDirectory(options.Value.DataDirectory);
        File.WriteAllText(cached + ".crt", self.ExportCertificatePem());
        File.WriteAllText(cached + ".key", key.ExportPkcs8PrivateKeyPem());
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(cached + ".key", UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        return X509CertificateLoader.LoadPkcs12(self.Export(X509ContentType.Pkcs12), null);
    }

    public void SaveCache(string certPem, string keyPem)
    {
        var cached = Path.Combine(options.Value.DataDirectory, "portal-tls");
        File.WriteAllText(cached + ".crt", certPem);
        File.WriteAllText(cached + ".key", keyPem);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(cached + ".key", UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }
}

/// <summary>Keeps the portal certificate in sync with the EasyCert-managed certificate, if configured.</summary>
public sealed class PortalCertificateRefresher(IServiceScopeFactory scopes, PortalCertificate portal, IOptions<WebOptions> options, ILogger<PortalCertificateRefresher> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var name = options.Value.Tls.CoreCertificateName;
        if (string.IsNullOrWhiteSpace(name))
        {
            return;
        }

        using var timer = new PeriodicTimer(TimeSpan.FromHours(1));
        do
        {
            try
            {
                using var scope = scopes.CreateScope();
                var api = scope.ServiceProvider.GetRequiredService<CoreApiClient>();
                var material = await api.PortalCertificateAsync(name);
                if (!string.Equals(material.Thumbprint, portal.Current.Thumbprint, StringComparison.OrdinalIgnoreCase))
                {
                    portal.Replace(PortalCertificate.FromPem(material.FullChainPem, material.PrivateKeyPem));
                    portal.SaveCache(material.FullChainPem, material.PrivateKeyPem);
                }
            }
            catch (Exception ex) when (ex is CoreApiException or HttpRequestException or IOException or CryptographicException)
            {
                logger.LogWarning("Could not refresh the portal certificate \"{Name}\": {Error}", name, ex.Message);
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
