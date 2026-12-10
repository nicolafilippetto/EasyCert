using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;

namespace EasyCert.Agent.Installers;

/// <summary>Imports the certificate with its private key into the LocalMachine store (and intermediates into "CA").</summary>
public class WindowsStoreInstaller : IInstaller
{
    public const string FriendlyNamePrefix = "EasyCert ";
    public static readonly string[] Stores = ["My", "WebHosting"];

    public virtual string Type => TargetTypes.WindowsCertStore;

    public virtual IEnumerable<string> Validate(string label, TargetOptions target)
    {
        if (!OperatingSystem.IsWindows())
        {
            yield return $"{label}: {Type} is only available on Windows.";
        }

        if (!Stores.Contains(target.StoreName))
        {
            yield return $"{label}: StoreName must be My or WebHosting.";
        }
    }

    public virtual Task<string> InstallAsync(InstallContext ctx, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("The Windows certificate store is only available on Windows.");
        }

        Import(ctx);
        return Task.FromResult($"imported {ctx.Bundle.ThumbprintSha1} into LocalMachine\\{ctx.Target.StoreName}");
    }

    [SupportedOSPlatform("windows")]
    protected static void Import(InstallContext ctx)
    {
        var tag = $"{FriendlyNamePrefix}{ctx.Grant.GrantId:N}";
        using (var store = new X509Store(ctx.Target.StoreName, StoreLocation.LocalMachine))
        {
            store.Open(OpenFlags.ReadWrite);

            // Several targets of the same certificate share the store entry: import it once.
            var present = store.Certificates.Find(X509FindType.FindByThumbprint, ctx.Bundle.ThumbprintSha1, validOnly: false)
                .Any(c => c.HasPrivateKey);
            if (!present)
            {
                var password = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(18));
                var pfx = ctx.Bundle.ToPkcs12(password);
                using var cert = X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
                cert.FriendlyName = $"{tag} {ctx.Grant.CertificateName} {cert.NotAfter:yyyy-MM-dd}";
                store.Add(cert);
            }

            if (ctx.Target.RemovePrevious)
            {
                foreach (var old in store.Certificates.Where(c => c.FriendlyName.StartsWith(tag, StringComparison.Ordinal)
                    && !string.Equals(c.Thumbprint, ctx.Bundle.ThumbprintSha1, StringComparison.OrdinalIgnoreCase)).ToList())
                {
                    store.Remove(old);
                }
            }
        }

        using var caStore = new X509Store(StoreName.CertificateAuthority, StoreLocation.LocalMachine);
        caStore.Open(OpenFlags.ReadWrite);
        foreach (var intermediate in ctx.Bundle.Chain.Where(c => !c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData)))
        {
            caStore.Add(intermediate);
        }
    }
}

/// <summary>
/// Imports into the store and points the https bindings of the chosen IIS sites (HTTP.sys) at the new
/// certificate with netsh. Sites and bindings come from the local configuration only.
/// </summary>
public sealed class IisInstaller(CommandRunner runner, string? applicationHostConfig = null) : WindowsStoreInstaller
{
    // The application id IIS itself uses for its HTTP.sys certificate bindings.
    private const string IisAppId = "{4dc3e181-e14b-4a21-b022-59fc669b0914}";

    public override string Type => TargetTypes.Iis;

    public override IEnumerable<string> Validate(string label, TargetOptions target)
    {
        foreach (var p in base.Validate(label, target))
        {
            yield return p;
        }

        if (target.Sites.Count + target.SniBindings.Count + target.IpBindings.Count == 0)
        {
            yield return $"{label}: choose at least one IIS site.";
        }

        foreach (var b in target.SniBindings.Concat(target.IpBindings))
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(b, @"^[A-Za-z0-9.\-\[\]:*]+:\d{1,5}$"))
            {
                yield return $"{label}: invalid binding \"{b}\".";
            }
        }
    }

    /// <summary>The HTTP.sys bindings to update: the https bindings of the chosen sites plus the extra ones.</summary>
    public List<(string Kind, string Endpoint)> ResolveBindings(TargetOptions target, List<string> notes)
    {
        var sites = target.Sites.Count == 0 ? [] : IisSites.Read(applicationHostConfig);
        var bindings = new List<(string, string)>();
        foreach (var name in target.Sites)
        {
            var site = sites.FirstOrDefault(s => string.Equals(s.Name, name, StringComparison.OrdinalIgnoreCase));
            if (site is null)
            {
                throw new InvalidOperationException($"IIS has no site named \"{name}\".");
            }

            var usable = site.HttpsBindings.Where(b => b.Problem is null).ToList();
            notes.AddRange(site.HttpsBindings.Where(b => b.Problem is not null).Select(b => $"{site.Name} {b.Information}: {b.Problem}"));
            if (usable.Count == 0)
            {
                throw new InvalidOperationException($"The IIS site \"{site.Name}\" has no https binding EasyCert can use: add one in IIS Manager (any certificate), then try again.");
            }

            bindings.AddRange(usable.Select(b => (b.Kind, b.Endpoint)));
        }

        bindings.AddRange(target.SniBindings.Select(b => ("hostnameport", b)));
        bindings.AddRange(target.IpBindings.Select(b => ("ipport", b)));
        return bindings.Distinct().ToList();
    }

    public override async Task<string> InstallAsync(InstallContext ctx, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("IIS is only available on Windows.");
        }

        var notes = new List<string>();
        var bindings = ResolveBindings(ctx.Target, notes);
        Import(ctx);
        var thumb = ctx.Bundle.ThumbprintSha1;
        var netsh = Path.Combine(Environment.SystemDirectory, "netsh.exe");
        var store = ctx.Target.StoreName.ToUpperInvariant();
        foreach (var (kind, endpoint) in bindings)
        {
            string[] Args(string verb) => ["http", verb, "sslcert", $"{kind}={endpoint}", $"certhash={thumb}", $"appid={IisAppId}", $"certstorename={store}"];
            var update = await runner.RunAsync(netsh, Args("update"), TimeSpan.FromSeconds(60), ct);
            if (update.ExitCode != 0)
            {
                var add = await runner.RunAsync(netsh, Args("add"), TimeSpan.FromSeconds(60), ct);
                if (add.ExitCode != 0)
                {
                    throw new InvalidOperationException($"netsh could not bind {endpoint}: {add.Output}");
                }
            }
        }

        var result = $"imported {thumb} and bound it to {string.Join(", ", bindings.Select(b => b.Endpoint))}";
        return notes.Count == 0 ? result : $"{result} (skipped: {string.Join("; ", notes)})";
    }
}
