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
}

/// <summary>One place a certificate is installed to.</summary>
public sealed class TargetOptions
{
    /// <summary>Iis, WindowsCertStore, Folder or Tomcat.</summary>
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
