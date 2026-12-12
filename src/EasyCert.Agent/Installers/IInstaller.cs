using EasyCert.Contracts;
using EasyCert.Crypto;

namespace EasyCert.Agent.Installers;

public sealed record InstallContext(TargetOptions Target, CertificateGrant Grant, CertificateMaterial Material, CertificateBundle Bundle, AgentOptions? Agent = null)
{
    public PathGuard Guard { get; } = PathGuard.ForTarget(Target);
}

public interface IInstaller
{
    string Type { get; }

    /// <summary>Checks a target's settings; returns problems (empty if fine). <paramref name="label"/> prefixes messages.</summary>
    IEnumerable<string> Validate(string label, TargetOptions target);

    /// <summary>Installs the certificate. Returns a short human readable result.</summary>
    Task<string> InstallAsync(InstallContext ctx, CancellationToken ct);
}
