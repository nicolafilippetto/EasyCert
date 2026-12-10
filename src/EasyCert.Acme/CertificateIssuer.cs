using EasyCert.Crypto;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace EasyCert.Acme;

public sealed record IssuedCertificate(string FullChainPem, string PrivateKeyPem, string KeyAlgorithmId);

/// <summary>Runs a complete ACME order with dns-01 validation and returns the issued certificate.</summary>
public sealed class CertificateIssuer(AcmeClient client, IDnsChallengeSolver solver, ILogger? logger = null)
{
    private readonly ILogger _logger = logger ?? NullLogger.Instance;

    /// <summary>Optional wait after publishing TXT records, before asking the CA to validate.</summary>
    public TimeSpan PropagationDelay { get; set; } = TimeSpan.Zero;

    public async Task<IssuedCertificate> IssueAsync(IReadOnlyList<string> dnsNames, IKeyAlgorithm keyAlgorithm, CancellationToken ct = default)
    {
        var order = await client.NewOrderAsync(dnsNames, ct);
        _logger.LogInformation("Created ACME order {Order} for {Names}", order.Location, string.Join(", ", dnsNames));

        var published = new List<(string Domain, string Txt)>();
        try
        {
            var pending = new List<(Uri Authz, AcmeChallenge Challenge)>();
            foreach (var authzUrl in order.Authorizations)
            {
                var authz = await client.GetAuthorizationAsync(authzUrl, ct);
                if (authz.Status == "valid")
                {
                    continue;
                }

                var challenge = authz.Challenges.FirstOrDefault(c => c.Type == "dns-01")
                    ?? throw new AcmeException($"The CA offered no dns-01 challenge for {authz.Identifier.Value}.");
                var txt = client.AccountKey.Dns01TxtValue(challenge.Token ?? throw new AcmeException("Challenge without token."));
                var domain = authz.Identifier.Value.TrimStart('*', '.');
                await solver.PresentAsync(domain, txt, ct);
                published.Add((domain, txt));
                pending.Add((authzUrl, challenge));
            }

            if (pending.Count > 0 && PropagationDelay > TimeSpan.Zero)
            {
                await Task.Delay(PropagationDelay, ct);
            }

            foreach (var (_, challenge) in pending)
            {
                await client.AnswerChallengeAsync(challenge.Url, ct);
            }

            foreach (var (authzUrl, _) in pending)
            {
                await client.WaitForAuthorizationAsync(authzUrl, ct);
            }
        }
        finally
        {
            foreach (var (domain, txt) in published)
            {
                try
                {
                    await solver.CleanupAsync(domain, txt, CancellationToken.None);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "Could not clean up the challenge record for {Domain}", domain);
                }
            }
        }

        using var key = keyAlgorithm.Generate();
        var csr = CsrBuilder.Build(keyAlgorithm, key, dnsNames);
        var finalOrder = await client.FinalizeAsync(order, csr, ct);
        var pem = await client.DownloadCertificateAsync(finalOrder, ct);
        _logger.LogInformation("Certificate issued for {Names}", string.Join(", ", dnsNames));
        return new IssuedCertificate(pem, PemUtil.ExportPrivateKeyPem(key), keyAlgorithm.Id);
    }
}
