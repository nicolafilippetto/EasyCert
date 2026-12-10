namespace EasyCert.Acme;

/// <summary>Publishes and removes the TXT records for dns-01 challenges.</summary>
public interface IDnsChallengeSolver
{
    /// <param name="domain">The identifier being validated, without any "*." prefix.</param>
    /// <param name="txtValue">The value that must appear at _acme-challenge.&lt;domain&gt;.</param>
    Task PresentAsync(string domain, string txtValue, CancellationToken ct);

    Task CleanupAsync(string domain, string txtValue, CancellationToken ct);
}
