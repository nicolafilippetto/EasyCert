namespace EasyCert.Web;

public sealed class WebOptions
{
    public const string Section = "EasyCert";

    public string DataDirectory { get; set; } = "/data";

    /// <summary>Internal URL of the core admin API.</summary>
    public string CoreUrl { get; set; } = "http://core:8080/";

    /// <summary>Bearer token file written by the core (shared volume, read-only here).</summary>
    public string CoreApiTokenFile { get; set; } = "/shared/core-api-token";

    /// <summary>Host name users type in the browser; also the passkey relying party id.</summary>
    public string? PublicHostname { get; set; }

    public int HttpsPort { get; set; } = 8443;

    /// <summary>
    /// Client networks allowed to reach the portal (CIDR). Default: loopback and private ranges.
    /// Requests from anywhere else get 403 before any page or login is served.
    /// </summary>
    public List<string> AllowedNetworks { get; set; } = [];

    /// <summary>Private and loopback ranges, used when <see cref="AllowedNetworks"/> is empty.</summary>
    public static readonly IReadOnlyList<string> DefaultAllowedNetworks = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];

    /// <summary>Reverse proxies whose X-Forwarded-For is trusted (IP addresses). Empty = none.</summary>
    public List<string> TrustedProxies { get; set; } = [];

    public BreakGlassOptions BreakGlass { get; set; } = new();

    public PortalTlsOptions Tls { get; set; } = new();
}

public sealed class BreakGlassOptions
{
    /// <summary>File with the break-glass password (Docker secret). If the file is missing the account is disabled.</summary>
    public string PasswordFile { get; set; } = "/run/secrets/breakglass_password";

    public string UserName { get; set; } = "breakglass";

    public int SessionMinutes { get; set; } = 60;
}

public sealed class PortalTlsOptions
{
    /// <summary>Use a certificate managed by EasyCert itself (by its name in the portal) for the portal.</summary>
    public string? CoreCertificateName { get; set; }

    /// <summary>Or a PEM certificate and key mounted into the container.</summary>
    public string? CertificatePemFile { get; set; }
    public string? KeyPemFile { get; set; }
}
