namespace EasyCert.Core;

public sealed class CoreOptions
{
    public const string Section = "EasyCert";

    /// <summary>Folder for the SQLite database, data protection keys and the agent CA.</summary>
    public string DataDirectory { get; set; } = "/data";

    /// <summary>
    /// File with the master key that encrypts the data protection key ring (a Docker secret created by
    /// setup.sh). Without it the key ring is stored unencrypted next to the database.
    /// </summary>
    public string? MasterKeyFile { get; set; }

    /// <summary>
    /// File holding the bearer token the portal uses to call the admin API. Created with a random
    /// value at first start if missing; mount the same file read-only into the web container.
    /// </summary>
    public string ApiTokenFile { get; set; } = "/shared/core-api-token";

    /// <summary>Port of the internal admin API (plain HTTP, never published outside the Docker network).</summary>
    public int AdminPort { get; set; } = 8080;

    public AgentEndpointOptions AgentEndpoint { get; set; } = new();

    public AcmeDnsOptions AcmeDns { get; set; } = new();

    public RenewalOptions Renewal { get; set; } = new();

    public AlertOptions Alerts { get; set; } = new();

    /// <summary>Optional PEM file with extra roots trusted when talking to ACME CAs (internal CAs, Pebble).</summary>
    public string? AcmeExtraTrustedRootsFile { get; set; }

    /// <summary>Folder containing the signed agent update manifest and packages.</summary>
    public string? AgentUpdatesDirectory { get; set; }
}

public sealed class AgentEndpointOptions
{
    /// <summary>Port where agents connect (HTTPS with client certificates).</summary>
    public int Port { get; set; } = 8443;

    /// <summary>URL agents use to reach the core, shown in the enrollment instructions.</summary>
    public string PublicUrl { get; set; } = "https://easycert.example.internal:8443";

    /// <summary>Extra DNS names / IPs for the agent endpoint certificate (the host of PublicUrl is always included).</summary>
    public List<string> AdditionalNames { get; set; } = [];

    public int PollSeconds { get; set; } = 60;

    /// <summary>Lifetime of agent client certificates; agents renew them automatically.</summary>
    public int ClientCertificateDays { get; set; } = 90;
}

public sealed class AcmeDnsOptions
{
    /// <summary>acme-dns HTTP API, reachable only on the internal Docker network.</summary>
    public string ApiUrl { get; set; } = "http://acme-dns:80/";

    /// <summary>The zone served by acme-dns, e.g. auth.example.net (for display).</summary>
    public string Zone { get; set; } = "auth.example.net";

    /// <summary>DNS servers used to verify CNAME delegations ("ip" or "ip:port"). Empty = system resolvers.</summary>
    public List<string> CheckNameServers { get; set; } = [];

    /// <summary>Seconds to wait after updating TXT records before asking the CA to validate.</summary>
    public int PropagationSeconds { get; set; } = 5;
}

public sealed class RenewalOptions
{
    public int CheckIntervalMinutes { get; set; } = 15;

    /// <summary>Maximum back-off after repeated failures.</summary>
    public int MaxRetryHours { get; set; } = 12;
}

/// <summary>Initial alert settings; once saved in the portal (Settings), those apply instead.</summary>
public sealed class AlertOptions
{
    /// <summary>Alert recipients. Each entry may also hold several addresses separated by commas.</summary>
    public List<string> Recipients { get; set; } = [];

    public IReadOnlyList<string> EffectiveRecipients => Recipients
        .SelectMany(r => r.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .ToList();

    /// <summary>Days before expiry at which a warning is mailed. Empty = 21, 14, 7, 3, 1.</summary>
    public List<int> ExpiryWarningDays { get; set; } = [];

    public IReadOnlyList<int> EffectiveExpiryWarningDays => ExpiryWarningDays.Count > 0 ? ExpiryWarningDays.Distinct().ToList() : [21, 14, 7, 3, 1];

    public int AgentOfflineMinutes { get; set; } = 60;

    public SmtpOptions Smtp { get; set; } = new();
}

public sealed class SmtpOptions
{
    public string? Host { get; set; }
    public int Port { get; set; } = 587;

    /// <summary>"StartTls" (default), "SslOnConnect" or "None" (only for a relay on a trusted network).</summary>
    public string Security { get; set; } = "StartTls";
    public string? Username { get; set; }

    /// <summary>Read the password from a file (Docker secret) instead of configuration.</summary>
    public string? PasswordFile { get; set; }
    public string From { get; set; } = "easycert@localhost";
}
