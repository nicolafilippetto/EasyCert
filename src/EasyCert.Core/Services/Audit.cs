using EasyCert.Core.Data;

namespace EasyCert.Core.Services;

public sealed class Audit(CoreDbContext db, ILogger<Audit> logger)
{
    /// <summary>Adds an audit entry to the current unit of work (saved with the caller's SaveChanges).</summary>
    public void Record(string actor, string action, string target, string? details = null)
    {
        db.AuditEvents.Add(new AuditEvent { Actor = actor, Action = action, Target = target, Details = details });
        logger.LogInformation("AUDIT {Actor} {Action} {Target} {Details}", actor, action, target, details);
    }
}
