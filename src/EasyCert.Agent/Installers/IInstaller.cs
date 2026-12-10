using EasyCert.Contracts;
using EasyCert.Crypto;

namespace EasyCert.Agent.Installers;

public sealed record InstallContext(string ActionName, ActionOptions Action, DeploymentAssignment Assignment, CertificateMaterial Material, CertificateBundle Bundle);

public interface IInstaller
{
    string Type { get; }

    /// <summary>Validates configuration at start-up; returns problems (empty if fine).</summary>
    IEnumerable<string> Validate(string actionName, ActionOptions action);

    /// <summary>Installs the certificate. Returns a short human readable result.</summary>
    Task<string> InstallAsync(InstallContext ctx, CancellationToken ct);
}
