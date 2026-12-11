using EasyCert.Core.Data;

namespace EasyCert.Core.Services;

public sealed class Audit(CoreDbContext db, ILogger<Audit> logger)
{
    /// <summary>Adds an audit entry to the current unit of work (saved with the caller's SaveChanges).</summary>
    public void Record(string actor, string action, string target, string? details = null)
    {
        db.AuditEvents.Add(new AuditEvent { Actor = actor, Action = action, Target = target, Details = details });
        // The details (names, addresses) stay in the audit log, which only administrators read; the
        // application log gets one line per event, with line breaks removed so it cannot be forged.
        logger.LogInformation("AUDIT {Action} {Target}", OneLine(action), OneLine(target));
    }

    private static string OneLine(string value) => value.Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);
}
