using System.Security.Cryptography;
using EasyCert.Agent.Entra;

namespace EasyCert.Agent.Installers;

/// <summary>
/// Replaces the custom domain certificate of Microsoft Entra application proxy apps (beta), through
/// Microsoft Graph, signed in as the agent's own app registration. The PFX sent to Entra exists only in
/// memory, protected by a random password used once.
/// </summary>
public sealed class EntraAppProxyInstaller(Func<AgentOptions, EntraConnection>? connection = null) : IInstaller
{
    private readonly Func<AgentOptions, EntraConnection> _connection = connection ?? EntraConnection.ForThisSystem;

    public string Type => TargetTypes.EntraAppProxy;

    public IEnumerable<string> Validate(string label, TargetOptions target)
    {
        if (target.Applications.Count == 0)
        {
            yield return $"{label}: list at least one application proxy app (Object ID or Application (client) ID of its app registration).";
        }

        foreach (var id in target.Applications.Where(a => !Guid.TryParse(a, out _)))
        {
            yield return $"{label}: \"{id}\" is not an ID (expected e.g. 00000000-0000-0000-0000-000000000000).";
        }
    }

    public async Task<string> InstallAsync(InstallContext ctx, CancellationToken ct)
    {
        var agent = ctx.Agent ?? throw new InvalidOperationException("The agent configuration is missing.");
        if (agent.Entra is not { IsConfigured: true } entra)
        {
            throw new InvalidOperationException("This agent is not connected to Microsoft Entra ID: set it up first (Entra ID in the agent window, or easycert-agent setup).");
        }

        using var client = await _connection(agent).ConnectAsync(entra, ct);
        var password = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
        var pfx = ctx.Bundle.ToPkcs12(password, ctx.Target.LegacyPkcs12);
        var results = new List<string>();
        var failed = 0;
        try
        {
            foreach (var id in ctx.Target.Applications.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                try
                {
                    results.Add(await ReplaceAsync(client, id, ctx, pfx, password, ct));
                }
                catch (EntraException ex)
                {
                    failed++;
                    results.Add($"{id}: FAILED: {ex.Message}");
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
        }

        var text = string.Join("; ", results);
        return failed == 0 ? text : throw new InvalidOperationException($"{failed} of {results.Count} application(s) failed: {text}");
    }

    private static async Task<string> ReplaceAsync(EntraClient client, string id, InstallContext ctx, byte[] pfx, string password, CancellationToken ct)
    {
        var app = await client.GetAppProxyApplicationAsync(id, ct);
        var name = app.DisplayName.Length > 0 ? app.DisplayName : app.ObjectId;
        if (app.ExternalUrl is not { Length: > 0 } url || !Uri.TryCreate(url, UriKind.Absolute, out var external))
        {
            throw new EntraException($"\"{name}\" is not published with application proxy.");
        }

        var host = external.IdnHost;
        if (host.EndsWith(".msappproxy.net", StringComparison.OrdinalIgnoreCase))
        {
            throw new EntraException($"\"{name}\" uses the default domain ({host}): Microsoft provides its certificate, there is nothing to replace.");
        }

        if (!ctx.Bundle.Leaf.MatchesHostname(host))
        {
            throw new EntraException($"the certificate does not cover {host}, the external URL of \"{name}\": not uploaded.");
        }

        if (string.Equals(app.Thumbprint, ctx.Bundle.ThumbprintSha1, StringComparison.OrdinalIgnoreCase))
        {
            return $"{name} ({host}): already has this certificate";
        }

        await client.UploadAppProxyCertificateAsync(app.ObjectId, pfx, password, ct);
        var after = await client.GetAppProxyApplicationAsync(app.ObjectId, ct);
        return string.Equals(after.Thumbprint, ctx.Bundle.ThumbprintSha1, StringComparison.OrdinalIgnoreCase)
            ? $"{name} ({host}): certificate replaced"
            : $"{name} ({host}): certificate uploaded (Entra still reports {after.Thumbprint ?? "no certificate"})";
    }
}
