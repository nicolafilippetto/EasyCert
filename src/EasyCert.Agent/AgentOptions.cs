namespace EasyCert.Agent;

/// <summary>
/// Local agent configuration (agentsettings.json). The portal only decides which certificates this
/// server may receive; where each one goes (IIS sites, certificate store, folders, commands) is decided
/// here, on the server, and nowhere else.
/// </summary>
public sealed class AgentOptions
{
    public const string Section = "Agent";

    /// <summary>Agent endpoint of the EasyCert core, e.g. https://easycert.example.internal:8443.</summary>
    public string ServerUrl { get; set; } = "";

    /// <summary>SHA-256 fingerprint of the EasyCert agent CA ("sha256:..."); it is part of the association code.</summary>
    public string CaFingerprint { get; set; } = "";

    /// <summary>Where the agent keeps its identity and state. Defaults per OS.</summary>
    public string? StateDirectory { get; set; }

    /// <summary>Optional extra restriction: when not empty, every file a target writes must be inside one of these folders.</summary>
    public List<string> AllowedPaths { get; set; } = [];

    /// <summary>Allow signed self-updates (the signature is always verified).</summary>
    public bool AllowUpdates { get; set; } = true;

    /// <summary>Retry a failed installation of the same certificate after this many minutes.</summary>
    public int RetryFailedAfterMinutes { get; set; } = 30;

    /// <summary>
    /// Certificate name (as shown in the portal) → where to install it. A certificate the portal allows
    /// but that is not listed here is received by nobody: nothing is installed until it is configured.
    /// </summary>
    public Dictionary<string, List<TargetOptions>> Certificates { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// When new versions are installed, for every certificate: e.g. "daily 03:00-05:00" or "Mon-Fri 22:00-23:30",
    /// in this server's local time. Empty: as soon as they are received. A first installation, a change made
    /// here, "Install now" from the portal, and a certificate about to expire are installed at once anyway.
    /// </summary>
    public string? InstallWindow { get; set; }

    /// <summary>
    /// Connection to Microsoft Entra ID (beta), for the EntraAppProxy destinations: the app registration
    /// this agent signs in as. Its sign-in certificate is kept by the agent, never in this file.
    /// </summary>
    public EntraOptions? Entra { get; set; }

    /// <summary>Per certificate name: its own window, or "immediate"; overrides <see cref="InstallWindow"/>.</summary>
    public Dictionary<string, string> InstallWindows { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The window text that applies to a certificate (its own, else the server's); null = immediately.</summary>
    public string? WindowTextFor(string certificateName)
        => InstallWindows.FirstOrDefault(w => string.Equals(w.Key, certificateName, StringComparison.OrdinalIgnoreCase)).Value is { Length: > 0 } own
            ? own
            : InstallWindow;

    /// <summary>The window that applies to a certificate; null = immediately. Throws <see cref="FormatException"/> when it is not valid.</summary>
    public InstallWindow? WindowFor(string certificateName) => Agent.InstallWindow.Parse(WindowTextFor(certificateName));

    public string ResolveStateDirectory() => StateDirectory is { Length: > 0 } dir ? dir : AgentPaths.DefaultStateDirectory;

    /// <summary>The targets configured for a certificate name (names are compared case-insensitively).</summary>
    public IReadOnlyList<TargetOptions> TargetsFor(string certificateName)
        => Certificates.FirstOrDefault(c => string.Equals(c.Key, certificateName, StringComparison.OrdinalIgnoreCase)).Value ?? [];
}

public static class TargetTypes
{
    public const string Iis = "Iis";
    public const string WindowsCertStore = "WindowsCertStore";
    public const string Folder = "Folder";
    public const string Tomcat = "Tomcat";
    public const string EntraAppProxy = "EntraAppProxy";
}

/// <summary>The app registration in Microsoft Entra ID the agent signs in as (Overview page of the app registration).</summary>
public sealed class EntraOptions
{
    /// <summary>Directory (tenant) ID.</summary>
    public string TenantId { get; set; } = "";

    /// <summary>Application (client) ID.</summary>
    public string ClientId { get; set; } = "";

    /// <summary>Object ID of the app registration: needed to renew its own sign-in certificate.</summary>
    public string ObjectId { get; set; } = "";

    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsConfigured => Guid.TryParse(TenantId, out _) && Guid.TryParse(ClientId, out _) && Guid.TryParse(ObjectId, out _);
}

/// <summary>One place a certificate is installed to.</summary>
public sealed class TargetOptions
{
    /// <summary>Iis, WindowsCertStore, Folder, Tomcat or EntraAppProxy.</summary>
    public string Type { get; set; } = "";

    /// <summary>Optional: refuse certificates whose names are not covered by these patterns (e.g. "*.example.com").</summary>
    public List<string> AllowedNames { get; set; } = [];

    // Folder / Tomcat
    public string? Directory { get; set; }

    /// <summary>Folder: Pem (default), Pfx, Der or All. Tomcat: Pkcs12 (default) or Pem.</summary>
    public string? Format { get; set; }

    /// <summary>Base file name for PFX/DER/PKCS#12 output (default "certificate", Tomcat "keystore").</summary>
    public string? FileName { get; set; }

    /// <summary>File holding the PFX/PKCS#12 password. Created with a random password when missing.</summary>
    public string? PasswordFile { get; set; }

    /// <summary>Write PKCS#12 with 3DES/SHA1 for old systems (Windows Server 2016, Java 8 before 8u301).</summary>
    public bool LegacyPkcs12 { get; set; }

    /// <summary>Unix permissions of private key files (octal), default 600.</summary>
    public string KeyFileMode { get; set; } = "600";

    // WindowsCertStore / Iis
    public string StoreName { get; set; } = "My";

    /// <summary>Remove older certificates installed by EasyCert for the same certificate.</summary>
    public bool RemovePrevious { get; set; } = true;

    /// <summary>Iis: site names; their https bindings are read from IIS and pointed at the new certificate.</summary>
    public List<string> Sites { get; set; } = [];

    /// <summary>Iis (advanced): extra HTTP.sys SNI bindings "hostname:port".</summary>
    public List<string> SniBindings { get; set; } = [];

    /// <summary>Iis (advanced): extra HTTP.sys IP bindings "ip:port" (e.g. "0.0.0.0:443").</summary>
    public List<string> IpBindings { get; set; } = [];

    /// <summary>
    /// EntraAppProxy: the application proxy apps whose custom domain certificate is replaced, by the
    /// Object ID or the Application (client) ID of their app registration.
    /// </summary>
    public List<string> Applications { get; set; } = [];

    public CommandOptions? PreCommand { get; set; }

    public CommandOptions? PostCommand { get; set; }
}

/// <summary>
/// A program run before/after installation. No shell is involved: Program is executed directly with
/// Arguments. The only placeholders are {thumbprint} and {directory}, both produced locally.
/// </summary>
public sealed class CommandOptions
{
    public string Program { get; set; } = "";
    public List<string> Arguments { get; set; } = [];
    public int TimeoutSeconds { get; set; } = 120;
}
