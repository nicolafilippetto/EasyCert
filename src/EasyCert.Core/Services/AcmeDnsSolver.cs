using EasyCert.Acme;
using EasyCert.Core.Data;
using EasyCert.Core.Security;
using Microsoft.EntityFrameworkCore;

namespace EasyCert.Core.Services;

/// <summary>dns-01 solver that writes the TXT value through acme-dns for the delegated domain.</summary>
public sealed class AcmeDnsSolver(CoreDbContext db, AcmeDnsClient acmeDns, SecretProtector protector) : IDnsChallengeSolver
{
    public async Task PresentAsync(string domain, string txtValue, CancellationToken ct)
    {
        var name = domain.ToLowerInvariant();
        var d = await db.Domains.AsNoTracking().FirstOrDefaultAsync(x => x.Name == name, ct)
            ?? throw new AcmeException($"Domain {domain} is not registered in EasyCert: add it on the Domains page first.");
        var registration = new AcmeDnsRegistration
        {
            Username = d.AcmeDnsUsername,
            Password = protector.Unprotect(d.AcmeDnsPasswordProtected),
            Subdomain = d.AcmeDnsSubdomain,
            FullDomain = d.AcmeDnsFullDomain,
        };
        await acmeDns.UpdateTxtAsync(registration, txtValue, ct);
    }

    // acme-dns keeps only the two most recent TXT values per subdomain; there is nothing to remove.
    public Task CleanupAsync(string domain, string txtValue, CancellationToken ct) => Task.CompletedTask;
}
