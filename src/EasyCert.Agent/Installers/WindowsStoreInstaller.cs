using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;

namespace EasyCert.Agent.Installers;

/// <summary>Imports the certificate with its private key into the LocalMachine store (and intermediates into "CA").</summary>
public class WindowsStoreInstaller : IInstaller
{
    public const string FriendlyNamePrefix = "EasyCert ";

    public virtual string Type => "WindowsCertStore";

    public virtual IEnumerable<string> Validate(string actionName, ActionOptions action)
    {
        if (!OperatingSystem.IsWindows())
        {
            yield return $"Action {actionName}: {Type} is only available on Windows.";
        }

        if (action.StoreName is not ("My" or "WebHosting"))
        {
            yield return $"Action {actionName}: StoreName must be My or WebHosting.";
        }
    }

    public virtual Task<string> InstallAsync(InstallContext ctx, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("The Windows certificate store is only available on Windows.");
        }

        Import(ctx);
        return Task.FromResult($"Imported {ctx.Bundle.ThumbprintSha1} into LocalMachine\\{ctx.Action.StoreName}");
    }

    [SupportedOSPlatform("windows")]
    protected static void Import(InstallContext ctx)
    {
        var password = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(18));
        var pfx = ctx.Bundle.ToPkcs12(password);
        var tag = $"{FriendlyNamePrefix}{ctx.Assignment.DeploymentId:N}";
        using var cert = X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
        cert.FriendlyName = $"{tag} {ctx.Assignment.CertificateName} {cert.NotAfter:yyyy-MM-dd}";

        using (var store = new X509Store(ctx.Action.StoreName, StoreLocation.LocalMachine))
        {
            store.Open(OpenFlags.ReadWrite);
            store.Add(cert);
            if (ctx.Action.RemovePrevious)
            {
                foreach (var old in store.Certificates.Where(c => c.FriendlyName.StartsWith(tag, StringComparison.Ordinal) && c.Thumbprint != cert.Thumbprint).ToList())
                {
                    store.Remove(old);
                }
            }
        }

        using var caStore = new X509Store(StoreName.CertificateAuthority, StoreLocation.LocalMachine);
        caStore.Open(OpenFlags.ReadWrite);
        foreach (var intermediate in ctx.Bundle.Chain.Where(c => c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData) == false))
        {
            caStore.Add(intermediate);
        }
    }
}

/// <summary>
/// Imports into the store and points IIS (HTTP.sys) bindings at the new certificate with netsh.
/// The bindings themselves are listed in the local configuration.
/// </summary>
public sealed class IisInstaller(CommandRunner runner) : WindowsStoreInstaller
{
    // The application id IIS itself uses for its HTTP.sys certificate bindings.
    private const string IisAppId = "{4dc3e181-e14b-4a21-b022-59fc669b0914}";

    public override string Type => "Iis";

    public override IEnumerable<string> Validate(string actionName, ActionOptions action)
    {
        foreach (var p in base.Validate(actionName, action))
        {
            yield return p.Replace("WindowsCertStore", Type, StringComparison.Ordinal);
        }

        if (action.SniBindings.Count + action.IpBindings.Count == 0)
        {
            yield return $"Action {actionName}: list at least one SniBindings (\"host:443\") or IpBindings (\"0.0.0.0:443\") entry.";
        }

        foreach (var b in action.SniBindings.Concat(action.IpBindings))
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(b, @"^[A-Za-z0-9.\-\[\]:*]+:\d{1,5}$"))
            {
                yield return $"Action {actionName}: invalid binding \"{b}\".";
            }
        }
    }

    public override async Task<string> InstallAsync(InstallContext ctx, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("IIS is only available on Windows.");
        }

        Import(ctx);
        var thumb = ctx.Bundle.ThumbprintSha1;
        var netsh = Path.Combine(Environment.SystemDirectory, "netsh.exe");
        var store = ctx.Action.StoreName.ToUpperInvariant();
        var done = new List<string>();
        foreach (var (kind, binding) in ctx.Action.SniBindings.Select(b => ("hostnameport", b)).Concat(ctx.Action.IpBindings.Select(b => ("ipport", b))))
        {
            string[] Args(string verb) => ["http", verb, "sslcert", $"{kind}={binding}", $"certhash={thumb}", $"appid={IisAppId}", $"certstorename={store}"];
            var update = await runner.RunAsync(netsh, Args("update"), TimeSpan.FromSeconds(60), ct);
            if (update.ExitCode != 0)
            {
                var add = await runner.RunAsync(netsh, Args("add"), TimeSpan.FromSeconds(60), ct);
                if (add.ExitCode != 0)
                {
                    throw new InvalidOperationException($"netsh could not bind {binding}: {add.Output}");
                }
            }

            done.Add(binding);
        }

        return $"Imported {thumb} and bound it to {string.Join(", ", done)}";
    }
}
