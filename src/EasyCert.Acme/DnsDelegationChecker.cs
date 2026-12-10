using System.Net;
using DnsClient;
using DnsClient.Protocol;

namespace EasyCert.Acme;

public enum DelegationStatus
{
    Ok,
    Missing,
    WrongTarget,
    Error,
}

public sealed record DelegationResult(DelegationStatus Status, string? FoundTarget, string Message);

/// <summary>Checks that _acme-challenge.&lt;domain&gt; is a CNAME to the acme-dns registration.</summary>
public sealed class DnsDelegationChecker
{
    private readonly ILookupClient _lookup;

    public DnsDelegationChecker(IEnumerable<IPEndPoint>? nameServers = null)
    {
        var servers = nameServers?.ToArray();
        var options = servers is { Length: > 0 } ? new LookupClientOptions(servers) : new LookupClientOptions();
        options.UseCache = false;
        options.Timeout = TimeSpan.FromSeconds(5);
        options.Retries = 2;
        _lookup = new LookupClient(options);
    }

    public static string ChallengeName(string domain) => "_acme-challenge." + domain.TrimStart('*', '.').TrimEnd('.');

    public async Task<DelegationResult> CheckAsync(string domain, string expectedTarget, CancellationToken ct = default)
    {
        var name = ChallengeName(domain);
        try
        {
            var result = await _lookup.QueryAsync(name, QueryType.CNAME, cancellationToken: ct);
            var cname = result.Answers.OfType<DnsClient.Protocol.CNameRecord>().FirstOrDefault();
            if (cname is null)
            {
                return new DelegationResult(DelegationStatus.Missing, null, $"No CNAME found at {name}.");
            }

            var found = cname.CanonicalName.Value.TrimEnd('.');
            return string.Equals(found, expectedTarget.TrimEnd('.'), StringComparison.OrdinalIgnoreCase)
                ? new DelegationResult(DelegationStatus.Ok, found, "Delegation is correct.")
                : new DelegationResult(DelegationStatus.WrongTarget, found, $"{name} points to {found} instead of {expectedTarget}.");
        }
        catch (DnsResponseException ex)
        {
            return new DelegationResult(DelegationStatus.Error, null, $"DNS lookup failed: {ex.Message}");
        }
    }
}
