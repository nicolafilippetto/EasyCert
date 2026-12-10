using System.Xml.Linq;

namespace EasyCert.Agent.Installers;

/// <summary>An https binding of an IIS site, translated to the HTTP.sys binding netsh works with.</summary>
/// <param name="Information">IIS bindingInformation, "ip:port:host".</param>
/// <param name="Kind">"hostnameport" (SNI) or "ipport".</param>
/// <param name="Endpoint">"host:port" or "ip:port".</param>
/// <param name="Problem">Set when EasyCert cannot manage this binding (e.g. Centralized Certificate Store).</param>
public sealed record IisBinding(string Information, string Kind, string Endpoint, string? Problem);

public sealed record IisSite(string Name, IReadOnlyList<IisBinding> HttpsBindings);

/// <summary>Reads the IIS sites and their https bindings from applicationHost.config (no IIS module needed).</summary>
public static class IisSites
{
    private const int SslFlagSni = 1;
    private const int SslFlagCentralStore = 2;

    public static string DefaultConfigPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "inetsrv", "config", "applicationHost.config");

    public static bool IsInstalled(string? path = null) => OperatingSystem.IsWindows() && File.Exists(path ?? DefaultConfigPath);

    /// <summary>The sites, or an empty list when IIS is not installed.</summary>
    public static IReadOnlyList<IisSite> Read(string? path = null)
    {
        path ??= DefaultConfigPath;
        if (!File.Exists(path))
        {
            return [];
        }

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return Parse(XDocument.Load(stream));
    }

    public static IReadOnlyList<IisSite> Parse(XDocument doc)
    {
        var sites = doc.Root?.Element("system.applicationHost")?.Element("sites")?.Elements("site") ?? [];
        return sites
            .Where(s => !string.IsNullOrWhiteSpace((string?)s.Attribute("name")))
            .Select(s => new IisSite(
                (string)s.Attribute("name")!,
                (s.Element("bindings")?.Elements("binding") ?? [])
                    .Where(b => string.Equals((string?)b.Attribute("protocol"), "https", StringComparison.OrdinalIgnoreCase))
                    .Select(b => ToBinding((string?)b.Attribute("bindingInformation") ?? "", (string?)b.Attribute("sslFlags")))
                    .ToList()))
            .ToList();
    }

    public static IisBinding ToBinding(string information, string? sslFlags)
    {
        var flags = int.TryParse(sslFlags, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var f) ? f : 0;

        // "ip:port:host", where ip may be "*", empty or "[v6]": the host is after the last colon, the port before it.
        var lastColon = information.LastIndexOf(':');
        var portColon = lastColon > 0 ? information.LastIndexOf(':', lastColon - 1) : -1;
        if (portColon < 0)
        {
            return new IisBinding(information, "", "", $"unrecognized binding \"{information}\"");
        }

        var ip = information[..portColon];
        var port = information[(portColon + 1)..lastColon];
        var host = information[(lastColon + 1)..];
        if (!int.TryParse(port, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var p) || p is < 1 or > 65535)
        {
            return new IisBinding(information, "", "", $"unrecognized port in \"{information}\"");
        }

        if ((flags & SslFlagCentralStore) != 0)
        {
            return new IisBinding(information, "", "", "uses the Centralized Certificate Store, which EasyCert does not manage");
        }

        if ((flags & SslFlagSni) != 0)
        {
            return host.Length == 0
                ? new IisBinding(information, "", "", "SNI binding without a host name")
                : new IisBinding(information, "hostnameport", $"{host}:{p}", null);
        }

        var address = ip is "" or "*" ? "0.0.0.0" : ip;
        return new IisBinding(information, "ipport", $"{address}:{p}", null);
    }
}
