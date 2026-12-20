using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using EasyCert.Contracts;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;

namespace EasyCert.Web.Services;

/// <summary>Where the portal's TLS certificate comes from.</summary>
public enum PortalTlsSource
{
    /// <summary>PEM files mounted into the container (EasyCert:Tls:CertificatePemFile): they always win.</summary>
    Mounted,

    /// <summary>A certificate managed by EasyCert, chosen in the portal or by EasyCert:Tls:CoreCertificateName.</summary>
    Managed,

    /// <summary>The portal's own self-signed certificate.</summary>
    SelfSigned,
}

public sealed record PortalTlsStatus(PortalTlsSource Source, Guid? CertificateId, string? CertificateName, string Subject, DateTime NotAfter, string? LastError);

/// <summary>
/// The portal's TLS certificate: PEM files mounted into the container, a certificate managed by EasyCert
/// (chosen in the portal, refreshed hourly), or the portal's own self-signed certificate. A managed
/// certificate is used only after it has passed a real TLS handshake; when it cannot be used the portal
/// stays on (or returns to) the self-signed certificate, so it is never left without HTTPS. Private keys kept in
/// the data volume are encrypted with Data Protection, whose key ring is protected by the master key.
/// </summary>
public sealed class PortalCertificate(IOptions<WebOptions> options, ILogger<PortalCertificate> logger, IDataProtectionProvider protection)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly IDataProtector _keys = protection.CreateProtector("EasyCert.Web.PortalTlsKey");
    private readonly Lock _gate = new();
    private X509Certificate2? _current;
    private PortalTlsSource _source;
    private string? _lastError;

    public X509Certificate2 Current
    {
        get
        {
            lock (_gate)
            {
                return _current ??= LoadInitial();
            }
        }
    }

    private string DataDirectory => options.Value.DataDirectory;
    private string ManagedCache => Path.Combine(DataDirectory, "portal-tls");
    private string SelfSignedFile => Path.Combine(DataDirectory, "portal-selfsigned");
    private string ChoiceFile => Path.Combine(DataDirectory, "portal-tls.json");

    /// <summary>True when PEM files are mounted: the portal cannot change its certificate then.</summary>
    public bool IsMounted => !string.IsNullOrEmpty(options.Value.Tls.CertificatePemFile) && !string.IsNullOrEmpty(options.Value.Tls.KeyPemFile) && File.Exists(options.Value.Tls.CertificatePemFile);

    /// <summary>The certificate chosen in the portal, if any.</summary>
    public PortalChoice? Choice
    {
        get
        {
            try
            {
                return File.Exists(ChoiceFile) ? JsonSerializer.Deserialize<PortalChoice>(File.ReadAllText(ChoiceFile), Json) : null;
            }
            catch (Exception ex) when (ex is IOException or JsonException)
            {
                logger.LogWarning("Could not read {File}: {Error}", ChoiceFile, ex.Message);
                return null;
            }
        }
    }

    public PortalTlsStatus Status
    {
        get
        {
            var cert = Current;
            var choice = _source == PortalTlsSource.Managed ? Choice : null;
            return new PortalTlsStatus(_source, choice?.CertificateId, choice?.Name ?? (_source == PortalTlsSource.Managed ? options.Value.Tls.CoreCertificateName : null), cert.Subject, cert.NotAfter, _lastError);
        }
    }

    /// <summary>
    /// Checks a managed certificate and, if it works, makes it the portal's certificate and remembers the
    /// choice. Returns null on success, or why it was not used (the portal then keeps its current certificate).
    /// </summary>
    public async Task<string?> UseManagedAsync(CertificateMaterial material, string name, CancellationToken ct)
    {
        if (IsMounted)
        {
            return "The portal uses the PEM files mounted into its container (EasyCert__Tls__CertificatePemFile): remove them to choose a certificate here.";
        }

        X509Certificate2 candidate;
        try
        {
            candidate = FromPem(material.FullChainPem, material.PrivateKeyPem);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            return $"The certificate or its key cannot be read: {ex.Message}";
        }

        var problem = await CheckAsync(candidate, options.Value.PublicHostname, ct);
        if (problem is not null)
        {
            candidate.Dispose();
            return problem;
        }

        lock (_gate)
        {
            SaveCache(material.FullChainPem, material.PrivateKeyPem);
            File.WriteAllText(ChoiceFile, JsonSerializer.Serialize(new PortalChoice(material.CertificateId, name), Json));
            Replace(candidate, PortalTlsSource.Managed);
            _lastError = null;
        }

        return null;
    }

    /// <summary>Goes back to the portal's own self-signed certificate and forgets the chosen one.</summary>
    public void UseSelfSigned(string? reason = null)
    {
        lock (_gate)
        {
            if (reason is null)
            {
                // Remembered explicitly, so that a certificate named as EasyCert:Tls:CoreCertificateName is not picked up again.
                Directory.CreateDirectory(DataDirectory);
                File.WriteAllText(ChoiceFile, JsonSerializer.Serialize(PortalChoice.SelfSigned, Json));
            }

            Delete(ManagedCache + ".crt");
            Delete(ManagedCache + ProtectedKeySuffix);
            Delete(ManagedCache + PlainKeySuffix);
            Replace(LoadSelfSigned(), PortalTlsSource.SelfSigned);
            _lastError = reason;
        }
    }

    /// <summary>Called by the hourly refresh: a newer version of the managed certificate, or a reason to give up on it.</summary>
    internal async Task RefreshAsync(CertificateMaterial material, string name, CancellationToken ct)
    {
        if (IsMounted || string.Equals(material.Thumbprint, Current.Thumbprint, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var problem = await UseManagedAsync(material, name, ct);
        if (problem is null)
        {
            return;
        }

        logger.LogWarning("Portal certificate \"{Name}\" not used: {Problem}", name, problem);
        lock (_gate)
        {
            _lastError = problem;
            if (_source == PortalTlsSource.Managed && !IsUsable(_current!))
            {
                // The version in use expired or became unusable and the new one does not work either.
                UseSelfSigned(problem);
            }
        }
    }

    /// <summary>The chosen certificate could not be fetched: keep it while it is valid, then fall back.</summary>
    internal void RecordError(string error)
    {
        lock (_gate)
        {
            _lastError = error;
            if (_source == PortalTlsSource.Managed && !IsUsable(Current))
            {
                UseSelfSigned(error);
            }
        }
    }

    public static X509Certificate2 FromPem(string certPem, string keyPem)
    {
        using var cert = X509Certificate2.CreateFromPem(certPem, keyPem);
        // Re-import so the key works with SslStream on every platform.
        return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pkcs12), null);
    }

    /// <summary>Why the certificate cannot serve the portal, or null when it can (checked with a real TLS handshake).</summary>
    public static async Task<string?> CheckAsync(X509Certificate2 cert, string? hostname, CancellationToken ct)
    {
        if (!cert.HasPrivateKey)
        {
            return "The certificate has no private key.";
        }

        var now = DateTime.UtcNow;
        if (cert.NotBefore.ToUniversalTime() > now || cert.NotAfter.ToUniversalTime() <= now)
        {
            return $"The certificate is not valid now (valid {cert.NotBefore.ToUniversalTime():yyyy-MM-dd} to {cert.NotAfter.ToUniversalTime():yyyy-MM-dd} UTC).";
        }

        var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        if (eku is not null && !eku.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value is "1.3.6.1.5.5.7.3.1" or "2.5.29.37.0"))
        {
            return "The certificate is not for TLS servers (no Server Authentication usage).";
        }

        if (!string.IsNullOrWhiteSpace(hostname) && !cert.MatchesHostname(hostname))
        {
            return $"The certificate does not cover the portal's name {hostname}: browsers would refuse it.";
        }

        try
        {
            await HandshakeAsync(cert, ct);
        }
        catch (Exception ex) when (ex is AuthenticationException or IOException or SocketException or CryptographicException or System.ComponentModel.Win32Exception
            || (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return $"A TLS connection with this certificate failed: {ex.Message}";
        }

        return null;
    }

    private static bool IsUsable(X509Certificate2 cert) => cert.NotAfter.ToUniversalTime() > DateTime.UtcNow;

    /// <summary>A TLS handshake over loopback with the certificate, so a key the TLS stack cannot use is caught before it is served.</summary>
    private static async Task HandshakeAsync(X509Certificate2 cert, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var serverSide = Task.Run(async () =>
            {
                using var socket = await listener.AcceptTcpClientAsync(timeout.Token);
                await using var ssl = new SslStream(socket.GetStream());
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert }, timeout.Token);
            }, timeout.Token);

            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
            await using var clientSsl = new SslStream(client.GetStream());
            await clientSsl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                // Only the key is being tested here, not trust: the server must present exactly this certificate.
                RemoteCertificateValidationCallback = (_, presented, _, _) =>
                    presented is not null && string.Equals(presented.GetCertHashString(), cert.Thumbprint, StringComparison.OrdinalIgnoreCase),
            }, timeout.Token);
            await serverSide;
        }
        finally
        {
            listener.Stop();
        }
    }

    private void Replace(X509Certificate2 certificate, PortalTlsSource source)
    {
        _current = certificate;
        _source = source;
        logger.LogInformation("Portal TLS certificate is now {Subject} (expires {NotAfter:u}, {Source})", certificate.Subject, certificate.NotAfter, source);
    }

    private X509Certificate2 LoadInitial()
    {
        var tls = options.Value.Tls;
        if (IsMounted)
        {
            _source = PortalTlsSource.Mounted;
            return FromPem(File.ReadAllText(tls.CertificatePemFile!), File.ReadAllText(tls.KeyPemFile!));
        }

        if (File.Exists(ManagedCache + ".crt") && ReadKey(ManagedCache) is { } managedKey)
        {
            try
            {
                var cert = FromPem(File.ReadAllText(ManagedCache + ".crt"), managedKey);
                if (IsUsable(cert))
                {
                    // Before version 0.3 the self-signed certificate was kept in this file too.
                    _source = cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData) ? PortalTlsSource.SelfSigned : PortalTlsSource.Managed;
                    return cert;
                }
            }
            catch (CryptographicException ex)
            {
                logger.LogWarning("The cached portal certificate cannot be read ({Error}): using the self-signed certificate.", ex.Message);
            }
        }

        _source = PortalTlsSource.SelfSigned;
        return LoadSelfSigned();
    }

    private X509Certificate2 LoadSelfSigned()
    {
        if (File.Exists(SelfSignedFile + ".crt") && ReadKey(SelfSignedFile) is { } selfSignedKey)
        {
            try
            {
                var cert = FromPem(File.ReadAllText(SelfSignedFile + ".crt"), selfSignedKey);
                if (cert.NotAfter.ToUniversalTime() > DateTime.UtcNow.AddDays(7))
                {
                    return cert;
                }
            }
            catch (CryptographicException ex)
            {
                logger.LogWarning("The self-signed portal certificate cannot be read ({Error}): creating a new one.", ex.Message);
            }
        }

        logger.LogWarning("No portal certificate chosen: using a self-signed certificate. Choose one on its certificate page (\"Use for this portal\").");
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
        WriteKeyPair(SelfSignedFile, self.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());
        return X509CertificateLoader.LoadPkcs12(self.Export(X509ContentType.Pkcs12), null);
    }

    private void SaveCache(string certPem, string keyPem) => WriteKeyPair(ManagedCache, certPem, keyPem);

    private const string ProtectedKeySuffix = ".key.protected";

    /// <summary>Plain PEM key written by versions before 0.4.2: read once, then replaced by the encrypted file.</summary>
    private const string PlainKeySuffix = ".key";

    private void WriteKeyPair(string basePath, string certPem, string keyPem)
    {
        Directory.CreateDirectory(DataDirectory);
        File.WriteAllText(basePath + ".crt", certPem);
        var temp = basePath + ProtectedKeySuffix + ".tmp";
        Delete(temp);
        var create = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            create.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using (var writer = new StreamWriter(new FileStream(temp, create)))
        {
            writer.Write(_keys.Protect(keyPem));
        }

        File.Move(temp, basePath + ProtectedKeySuffix, overwrite: true);
        Delete(basePath + PlainKeySuffix);
    }

    /// <summary>The private key PEM kept for this certificate, or null; an old plain key is encrypted on the way.</summary>
    private string? ReadKey(string basePath)
    {
        try
        {
            if (File.Exists(basePath + ProtectedKeySuffix))
            {
                return _keys.Unprotect(File.ReadAllText(basePath + ProtectedKeySuffix));
            }

            if (File.Exists(basePath + PlainKeySuffix) && File.Exists(basePath + ".crt"))
            {
                var plain = File.ReadAllText(basePath + PlainKeySuffix);
                WriteKeyPair(basePath, File.ReadAllText(basePath + ".crt"), plain);
                logger.LogInformation("The portal's TLS key in {File} is now encrypted.", basePath + ProtectedKeySuffix);
                return plain;
            }
        }
        catch (CryptographicException ex)
        {
            logger.LogWarning("The portal's TLS key in {File} cannot be read ({Error}).", basePath, ex.Message);
        }

        return null;
    }

    private static void Delete(string path)
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }
}

/// <summary>The certificate chosen in the portal; <see cref="SelfSigned"/> when the self-signed one was chosen.</summary>
public sealed record PortalChoice(Guid CertificateId, string Name)
{
    public static readonly PortalChoice SelfSigned = new(Guid.Empty, "");

    public bool IsSelfSigned => CertificateId == Guid.Empty;
}

/// <summary>Keeps the portal certificate in sync with the managed certificate chosen for it, if any.</summary>
public sealed class PortalCertificateRefresher(IServiceScopeFactory scopes, PortalCertificate portal, IOptions<WebOptions> options, ILogger<PortalCertificateRefresher> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1));
        do
        {
            var choice = portal.Choice;
            var name = choice?.Name ?? options.Value.Tls.CoreCertificateName;
            if (portal.IsMounted || choice is { IsSelfSigned: true } || string.IsNullOrWhiteSpace(name))
            {
                continue;
            }

            try
            {
                using var scope = scopes.CreateScope();
                var api = scope.ServiceProvider.GetRequiredService<CoreApiClient>();
                var material = choice is not null ? await api.PortalCertificateAsync(choice.CertificateId) : await api.PortalCertificateAsync(name);
                await portal.RefreshAsync(material, name, stoppingToken);
            }
            catch (CoreApiException ex) when (choice is null)
            {
                // No certificate with the configured name (yet): the normal state until one is created.
                logger.LogDebug("Portal certificate \"{Name}\" not available: {Error}", name, ex.Message);
            }
            catch (Exception ex) when (ex is CoreApiException or HttpRequestException or IOException or CryptographicException)
            {
                logger.LogWarning("Could not refresh the portal certificate \"{Name}\": {Error}", name, ex.Message);
                portal.RecordError($"Could not refresh \"{name}\": {ex.Message}");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
